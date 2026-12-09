//! Compact zero-allocation authoritative DNS responder for deterministic simulation & testing.
//!
//! Runs identically over `LinuxUring` and `SimEngine` via `ShardCtx::recv_from_peer` / TCP.

use core::mem::MaybeUninit;

use carbyne_bytes::ByteBuf;
use carbyne_collections::{CapError, InlineVec};
use carbyne_io::{IoPool, StreamBuf, TcpConn, UdpSock};
use carbyne_net::{
    DnsClass, DnsHeader, DnsMessage, DnsName, DnsOpcode, DnsRcode, DnsRdata, DnsRecord,
    DnsRecordType, Ipv4Addr, Ipv6Addr, decode_dns_tcp_frame, encode_dns_message,
    encode_dns_tcp_frame,
};
use carbyne_runtime::ShardCtx;
use carbyne_sys::OsError;
use carbyne_time::Deadline;

/// Single static DNS zone record stored inline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum StaticZoneRdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(DnsName),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StaticZoneEntry {
    name: DnsName,
    ttl: u32,
    rdata: StaticZoneRdata,
}

/// Fixed-capacity in-memory DNS zone supporting A, AAAA, CNAME, and optional UDP truncation (`TC=1`).
#[derive(Debug, Clone)]
pub struct StaticDnsZone<const MAX_RECORDS: usize = 64> {
    entries: InlineVec<StaticZoneEntry, MAX_RECORDS>,
    truncate_udp_over: Option<usize>,
    force_udp_truncate: bool,
    soa_min_ttl: u32,
}

impl<const MAX_RECORDS: usize> Default for StaticDnsZone<MAX_RECORDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_RECORDS: usize> StaticDnsZone<MAX_RECORDS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: InlineVec::new(),
            truncate_udp_over: Some(512),
            force_udp_truncate: false,
            soa_min_ttl: 60,
        }
    }

    pub const fn set_force_udp_truncate(&mut self, force: bool) {
        self.force_udp_truncate = force;
    }

    pub const fn set_truncate_udp_over(&mut self, limit: Option<usize>) {
        self.truncate_udp_over = limit;
    }

    pub const fn set_soa_min_ttl(&mut self, ttl: u32) {
        self.soa_min_ttl = ttl;
    }

    pub fn add_a(&mut self, name: DnsName, ttl: u32, ip: Ipv4Addr) -> Result<(), CapError> {
        self.entries
            .try_push(StaticZoneEntry {
                name,
                ttl,
                rdata: StaticZoneRdata::A(ip),
            })
            .map(|_| ())
            .map_err(|_| CapError)
    }

    pub fn add_aaaa(&mut self, name: DnsName, ttl: u32, ip: Ipv6Addr) -> Result<(), CapError> {
        self.entries
            .try_push(StaticZoneEntry {
                name,
                ttl,
                rdata: StaticZoneRdata::Aaaa(ip),
            })
            .map(|_| ())
            .map_err(|_| CapError)
    }

    pub fn add_cname(&mut self, name: DnsName, ttl: u32, target: DnsName) -> Result<(), CapError> {
        self.entries
            .try_push(StaticZoneEntry {
                name,
                ttl,
                rdata: StaticZoneRdata::Cname(target),
            })
            .map(|_| ())
            .map_err(|_| CapError)
    }

    /// Builds a DNS wire response to `query_packet` into `out`, returning response byte length.
    #[allow(clippy::too_many_lines)]
    pub fn answer_query(
        &self,
        query_packet: &[u8],
        is_tcp: bool,
        out: &mut ByteBuf<'_>,
    ) -> Option<usize> {
        let Ok(msg) = DnsMessage::parse(query_packet) else {
            return None;
        };

        let req_hdr = msg.header();
        if req_hdr.is_response || req_hdr.qdcount != 1 {
            return None;
        }

        let q = msg.questions().next()?;

        let mut answers: InlineVec<DnsRecord<'_>, 32> = InlineVec::new();
        let mut cur_name = q.name;
        let mut name_exists = false;

        // Follow up to 8 CNAME hops in the zone and collect terminal answers.
        for _ in 0..8 {
            let mut next_cname: Option<DnsName> = None;
            for entry in self.entries.as_slice() {
                if !entry.name.eq_ignore_ascii_case(&cur_name) {
                    continue;
                }

                name_exists = true;
                match (q.qtype, entry.rdata) {
                    (DnsRecordType::A, StaticZoneRdata::A(ip)) => {
                        let _ = answers.try_push(DnsRecord {
                            name: cur_name,
                            rtype: DnsRecordType::A,
                            class: DnsClass::In,
                            ttl: entry.ttl,
                            rdata: DnsRdata::A(ip),
                        });
                    }
                    (DnsRecordType::Aaaa, StaticZoneRdata::Aaaa(ip)) => {
                        let _ = answers.try_push(DnsRecord {
                            name: cur_name,
                            rtype: DnsRecordType::Aaaa,
                            class: DnsClass::In,
                            ttl: entry.ttl,
                            rdata: DnsRdata::Aaaa(ip),
                        });
                    }
                    (_, StaticZoneRdata::Cname(target)) => {
                        let _ = answers.try_push(DnsRecord {
                            name: cur_name,
                            rtype: DnsRecordType::Cname,
                            class: DnsClass::In,
                            ttl: entry.ttl,
                            rdata: DnsRdata::Cname(target),
                        });

                        if q.qtype != DnsRecordType::Cname {
                            next_cname = Some(target);
                        }
                    }
                    _ => {}
                }
            }

            if let Some(target) = next_cname {
                cur_name = target;
            } else {
                break;
            }
        }

        let rcode = if !answers.is_empty() || name_exists {
            DnsRcode::NoError
        } else {
            DnsRcode::NxDomain
        };

        let mut authorities: InlineVec<DnsRecord<'_>, 1> = InlineVec::new();
        if answers.is_empty() {
            let _ = authorities.try_push(DnsRecord {
                name: DnsName::root(),
                rtype: DnsRecordType::Soa,
                class: DnsClass::In,
                ttl: self.soa_min_ttl,
                rdata: DnsRdata::Soa {
                    mname: DnsName::root(),
                    rname: DnsName::root(),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86_400,
                    minimum: self.soa_min_ttl,
                },
            });
        }

        let mut hdr = DnsHeader {
            id: req_hdr.id,
            is_response: true,
            opcode: DnsOpcode::Query,
            authoritative: true,
            truncated: !is_tcp && self.force_udp_truncate,
            recursion_desired: req_hdr.recursion_desired,
            recursion_available: true,
            authentic_data: false,
            checking_disabled: false,
            rcode,
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        };

        if hdr.truncated {
            return encode_dns_message(hdr, &[q], &[], &[], &[], out).ok();
        }

        let start = out.len();
        let encoded_len = encode_dns_message(
            hdr,
            &[q],
            answers.as_slice(),
            authorities.as_slice(),
            &[],
            out,
        )
        .ok()?;

        if !is_tcp
            && let Some(limit) = self.truncate_udp_over
            && encoded_len > limit
        {
            out.truncate(start);
            hdr.truncated = true;
            return encode_dns_message(hdr, &[q], &[], &[], &[], out).ok();
        }

        Some(encoded_len)
    }

    fn build_udp_reply_into_iobuf(&self, query: &[u8], tx_buf: &mut carbyne_io::IoBuf<'_>) -> bool {
        tx_buf.clear();
        tx_buf.write_with(|out| self.answer_query(query, false, out).is_some())
    }

    fn build_tcp_reply_into_iobuf(&self, query: &[u8], tx_buf: &mut carbyne_io::IoBuf<'_>) -> bool {
        let mut resp_raw = [MaybeUninit::<u8>::uninit(); 2048];
        let mut resp_buf = ByteBuf::from_uninit_slice(&mut resp_raw);
        if self.answer_query(query, true, &mut resp_buf).is_none() {
            return false;
        }

        tx_buf.clear();
        tx_buf.write_with(|out| encode_dns_tcp_frame(resp_buf.as_bytes(), out).is_ok())
    }

    /// Receives one UDP DNS query on `sock` via `recv_from_peer` and replies to the exact peer.
    pub async fn serve_udp_once<'a>(
        &self,
        ctx: ShardCtx<'a>,
        sock: &UdpSock,
        pool: &'a IoPool<'a>,
        deadline: Option<Deadline>,
    ) -> Result<bool, OsError> {
        let Some(rx_buf) = pool.acquire_one() else {
            return Err(OsError::out_of_memory());
        };

        let (res, rx_buf) = ctx.recv_from_peer(sock, rx_buf, deadline).await;
        let (n, peer) = match res {
            Ok(v) => v,
            Err(e) => {
                drop(rx_buf);
                return Err(e);
            }
        };

        let Some(mut tx_buf) = pool.acquire_one() else {
            drop(rx_buf);
            return Err(OsError::out_of_memory());
        };

        let answered =
            self.build_udp_reply_into_iobuf(rx_buf.as_slice().get(..n).unwrap_or(&[]), &mut tx_buf);
        drop(rx_buf);
        if answered {
            let (sres, tx_ret) = ctx.send_to(sock, peer, tx_buf, deadline).await;
            drop(tx_ret);
            let _ = sres?;
        }

        Ok(answered)
    }

    /// Serves one TCP DNS query on an accepted `conn` (RFC 1035 §4.2.2 2-byte length framing).
    pub async fn serve_tcp_once<'a>(
        &self,
        ctx: ShardCtx<'a>,
        conn: &TcpConn,
        pool: &'a IoPool<'a>,
        deadline: Option<Deadline>,
    ) -> Result<bool, OsError> {
        let Some(raw_rx) = pool.acquire_one() else {
            return Err(OsError::out_of_memory());
        };

        let mut stream = StreamBuf::new(raw_rx);
        loop {
            match decode_dns_tcp_frame(stream.readable()) {
                Ok(Some((frame, _consumed))) => {
                    let Some(mut tx_buf) = pool.acquire_one() else {
                        return Err(OsError::out_of_memory());
                    };

                    let answered = self.build_tcp_reply_into_iobuf(frame, &mut tx_buf);
                    if answered {
                        let (sres, tx_ret) = ctx.send_all(conn, tx_buf, deadline).await;
                        drop(tx_ret);
                        if let Err(err) = sres {
                            return Err(err.err);
                        }
                    }

                    return Ok(answered);
                }
                Ok(None) => {
                    let n = ctx.recv_into_stream(conn, &mut stream, deadline).await?;
                    if n == 0 {
                        return Ok(false);
                    }
                }
                Err(_) => return Err(OsError::protocol()),
            }
        }
    }
}
