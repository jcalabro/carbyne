#![forbid(unsafe_code)]

use crate::Errno;
use crate::alloc::{AllocError, Arena};
use crate::collections::SlotKey;
use crate::io::{
    CompletionFlags, OpDescriptor, RawIoHandle, ShutdownHow, TcpConn, TcpListenerCap, UdpSock,
};
use crate::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use super::fault::{FaultController, FaultKind};

pub const NET_HANDLE_TAG: u16 = 0x8000;
const SOCK_RX_BUF_BYTES: usize = 16_384;
const MAX_PACKET_BYTES: usize = 4_096;
const ACCEPT_BACKLOG_CAP: usize = 32;
const UDP_QUEUE_CAP: usize = 16;
const NONE_PKT: u32 = u32::MAX;
const NONE_SOCK: u16 = u16::MAX;

/// Directional link connectivity state between `(src_node -> dst_node)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkState {
    /// Normal packet delivery (subject to configured latency, jitter, and fault rates).
    Up,
    /// Silent packet drop (blackhole partition: `Connect` / `Recv` hang until `Deadline` expires).
    Blackhole,
    /// Immediate ICMP/TCP rejection (`ECONNREFUSED` / `ECONNRESET` / `ENETUNREACH`).
    Reject,
}

/// Per-directed-edge `(src_node -> dst_node)` link parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkPolicy {
    pub state: LinkState,
    pub extra_latency_ns: u64,
}

impl Default for LinkPolicy {
    #[inline]
    fn default() -> Self {
        Self {
            state: LinkState::Up,
            extra_latency_ns: 0,
        }
    }
}

/// Capacity limits for [`SimNet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimNetConfig {
    pub num_nodes: u16,
    pub max_sockets: u16,
    pub packet_pool_cap: u32,
    pub ephemeral_port_limit: u16,
}

impl Default for SimNetConfig {
    #[inline]
    fn default() -> Self {
        Self {
            num_nodes: 3,
            max_sockets: 128,
            packet_pool_cap: 512,
            ephemeral_port_limit: 4096,
        }
    }
}

/// Network wire event scheduled onto `SimCluster`'s central `EventWheel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetWireEvent {
    TcpSyn {
        client_sock: u16,
        client_gen: u16,
        dst_node: u16,
        dst_port: u16,
    },
    TcpSynAck {
        client_sock: u16,
        client_gen: u16,
        server_sock: u16,
        server_gen: u16,
        accepted: bool,
    },
    TcpData {
        dst_sock: u16,
        dst_gen: u16,
        pkt_idx: u32,
    },
    TcpFin {
        dst_sock: u16,
        dst_gen: u16,
    },
    TcpRst {
        dst_sock: u16,
        dst_gen: u16,
    },
    UdpDatagram {
        dst_node: u16,
        dst_port: u16,
        pkt_idx: u32,
    },
}

/// Deferred completion emitted by [`SimNet`] for `SimEngine` to deliver into `(node_id, shard_id)`.
#[derive(Debug, Clone, Copy)]
pub struct NetCompletion {
    pub node_id: u16,
    pub shard_id: u16,
    pub op_key: SlotKey,
    pub delay_ns: u64,
    pub result: Result<u32, Errno>,
    pub flags: CompletionFlags,
}

/// Pending DMA write into a parked receiver's pinned `IoBuf` when bytes arrive asynchronously.
#[derive(Debug, Clone, Copy)]
pub struct NetRxFill {
    pub node_id: u16,
    pub shard_id: u16,
    pub op_key: SlotKey,
    pub sock_idx: u16,
    pub max_len: u32,
    pub is_udp: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SockKind {
    Free,
    TcpUnbound,
    TcpListener,
    TcpConnecting,
    TcpEstablished,
    Udp,
}

#[derive(Clone, Copy)]
struct PendingWaiter {
    node_id: u16,
    shard_id: u16,
    op_key: SlotKey,
    req_len: u32,
    multishot: bool,
}

#[derive(Clone, Copy)]
struct SocketEntry {
    kind: SockKind,
    generation: u16,
    node_id: u16,
    local_port: u16,
    peer_sock: u16,
    peer_gen: u16,
    peer_node: u16,
    shutdown_rd: bool,
    shutdown_wr: bool,
    peer_eof: bool,
    rst_err: Option<Errno>,
    last_tx_deliver_ns: u64,
    rx_head: usize,
    rx_len: usize,
    accept_q: [u16; ACCEPT_BACKLOG_CAP],
    accept_head: usize,
    accept_len: usize,
    udp_q: [u32; UDP_QUEUE_CAP],
    udp_head: usize,
    udp_len: usize,
    blocked_tx_head: u32,
    blocked_tx_tail: u32,
    wait_accept: Option<PendingWaiter>,
    wait_connect: Option<PendingWaiter>,
    wait_recv: Option<PendingWaiter>,
}

impl SocketEntry {
    const fn empty() -> Self {
        Self {
            kind: SockKind::Free,
            generation: 0,
            node_id: 0,
            local_port: 0,
            peer_sock: NONE_SOCK,
            peer_gen: 0,
            peer_node: 0,
            shutdown_rd: false,
            shutdown_wr: false,
            peer_eof: false,
            rst_err: None,
            last_tx_deliver_ns: 0,
            rx_head: 0,
            rx_len: 0,
            accept_q: [NONE_SOCK; ACCEPT_BACKLOG_CAP],
            accept_head: 0,
            accept_len: 0,
            udp_q: [NONE_PKT; UDP_QUEUE_CAP],
            udp_head: 0,
            udp_len: 0,
            blocked_tx_head: NONE_PKT,
            blocked_tx_tail: NONE_PKT,
            wait_accept: None,
            wait_connect: None,
            wait_recv: None,
        }
    }
}

#[derive(Clone, Copy)]
struct PacketSlot {
    in_use: bool,
    next: u32,
    dst_sock: u16,
    dst_gen: u16,
    len: u16,
}

/// Action step produced by `SimNet` during submission or wire-event processing.
#[derive(Debug, Clone, Copy)]
pub struct NetStepOutput {
    pub wire_events: [(u64, NetWireEvent); 4],
    pub wire_len: usize,
    pub completions: [Option<NetCompletion>; 4],
    pub comp_len: usize,
    pub rx_fills: [Option<NetRxFill>; 2],
    pub rx_fill_len: usize,
}

impl NetStepOutput {
    const fn empty() -> Self {
        Self {
            wire_events: [(
                0,
                NetWireEvent::TcpFin {
                    dst_sock: 0,
                    dst_gen: 0,
                },
            ); 4],
            wire_len: 0,
            completions: [None; 4],
            comp_len: 0,
            rx_fills: [None; 2],
            rx_fill_len: 0,
        }
    }

    fn push_wire(&mut self, deliver_ns: u64, ev: NetWireEvent) {
        if let Some(slot) = self.wire_events.get_mut(self.wire_len) {
            *slot = (deliver_ns, ev);
            self.wire_len += 1;
        }
    }

    fn push_comp(&mut self, comp: NetCompletion) {
        if let Some(slot) = self.completions.get_mut(self.comp_len) {
            *slot = Some(comp);
            self.comp_len += 1;
        }
    }

    fn push_rx_fill(&mut self, fill: NetRxFill) {
        if let Some(slot) = self.rx_fills.get_mut(self.rx_fill_len) {
            *slot = Some(fill);
            self.rx_fill_len += 1;
        }
    }
}

/// Multi-node hostile TCP + UDP virtual network stack (`rcore::sim::SimNet`).
pub struct SimNet<'a> {
    cfg: SimNetConfig,
    links: &'a mut [LinkPolicy],
    next_ephemeral_offset: &'a mut [u16],
    ephemeral_in_use: &'a mut [u16],
    sockets: &'a mut [SocketEntry],
    rx_buffers: &'a mut [[u8; SOCK_RX_BUF_BYTES]],
    packets: &'a mut [PacketSlot],
    pkt_buffers: &'a mut [[u8; MAX_PACKET_BYTES]],
    free_pkt_head: u32,
}

impl core::fmt::Debug for SimNet<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SimNet").field("cfg", &self.cfg).finish()
    }
}

impl<'a> SimNet<'a> {
    #[allow(clippy::cast_possible_truncation)]
    pub fn new_in(arena: &mut Arena<'a>, cfg: SimNetConfig) -> Result<Self, AllocError> {
        let nodes = (cfg.num_nodes.max(1)) as usize;
        let link_cap = nodes.checked_mul(nodes).ok_or(AllocError::LayoutOverflow)?;
        let sock_cap = cfg.max_sockets.clamp(8, NET_HANDLE_TAG - 1) as usize;
        let pkt_cap = (cfg.packet_pool_cap.max(16)) as usize;

        let link_bytes = link_cap
            .checked_mul(size_of::<LinkPolicy>())
            .ok_or(AllocError::LayoutOverflow)?;
        let u16_nodes_bytes = nodes
            .checked_mul(size_of::<u16>())
            .ok_or(AllocError::LayoutOverflow)?;
        let sock_bytes = sock_cap
            .checked_mul(size_of::<SocketEntry>())
            .ok_or(AllocError::LayoutOverflow)?;
        let rx_bytes = sock_cap
            .checked_mul(size_of::<[u8; SOCK_RX_BUF_BYTES]>())
            .ok_or(AllocError::LayoutOverflow)?;
        let pkt_meta_bytes = pkt_cap
            .checked_mul(size_of::<PacketSlot>())
            .ok_or(AllocError::LayoutOverflow)?;
        let pkt_buf_bytes = pkt_cap
            .checked_mul(size_of::<[u8; MAX_PACKET_BYTES]>())
            .ok_or(AllocError::LayoutOverflow)?;
        arena.ensure_chunks_fit(&[
            (link_bytes, crate::alloc::Align::of::<LinkPolicy>()),
            (u16_nodes_bytes, crate::alloc::Align::of::<u16>()),
            (u16_nodes_bytes, crate::alloc::Align::of::<u16>()),
            (sock_bytes, crate::alloc::Align::of::<SocketEntry>()),
            (
                rx_bytes,
                crate::alloc::Align::of::<[u8; SOCK_RX_BUF_BYTES]>(),
            ),
            (pkt_meta_bytes, crate::alloc::Align::of::<PacketSlot>()),
            (
                pkt_buf_bytes,
                crate::alloc::Align::of::<[u8; MAX_PACKET_BYTES]>(),
            ),
        ])?;

        let links = arena.alloc_copied(link_cap, LinkPolicy::default())?;
        let next_ephemeral_offset = arena.alloc_zeroed::<u16>(nodes)?;
        let ephemeral_in_use = arena.alloc_zeroed::<u16>(nodes)?;
        let sockets = arena.alloc_copied(sock_cap, SocketEntry::empty())?;
        let rx_buffers = arena.alloc_zeroed::<[u8; SOCK_RX_BUF_BYTES]>(sock_cap)?;
        let packets = arena.alloc_with(pkt_cap, |i| PacketSlot {
            in_use: false,
            next: if i + 1 < pkt_cap {
                (i + 1) as u32
            } else {
                NONE_PKT
            },
            dst_sock: NONE_SOCK,
            dst_gen: 0,
            len: 0,
        })?;
        let pkt_buffers = arena.alloc_zeroed::<[u8; MAX_PACKET_BYTES]>(pkt_cap)?;

        Ok(Self {
            cfg: SimNetConfig {
                num_nodes: nodes as u16,
                max_sockets: sock_cap as u16,
                packet_pool_cap: pkt_cap as u32,
                ephemeral_port_limit: cfg.ephemeral_port_limit.max(1),
            },
            links,
            next_ephemeral_offset,
            ephemeral_in_use,
            sockets,
            rx_buffers,
            packets,
            pkt_buffers,
            free_pkt_head: 0,
        })
    }

    /// Canonical virtual IPv4 address `10.0.{hi}.{lo}` assigned to `node_id`.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn node_ip(node_id: u16) -> IpAddr {
        let n = node_id.saturating_add(1);
        IpAddr::V4(Ipv4Addr::new(10, 0, (n >> 8) as u8, (n & 0xFF) as u8))
    }

    /// Canonical virtual [`SocketAddr`] for `(node_id, port)`.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn node_addr(node_id: u16, port: u16) -> SocketAddr {
        let n = node_id.saturating_add(1);
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(10, 0, (n >> 8) as u8, (n & 0xFF) as u8),
            port,
        ))
    }

    #[must_use]
    #[inline]
    pub const fn is_net_handle(raw: RawIoHandle) -> bool {
        matches!(raw, RawIoHandle::Virtual { id, .. } if (id & (NET_HANDLE_TAG as u32)) != 0)
    }

    /// Configures directional connectivity on `(src_node -> dst_node)` (supports asymmetric partitions!).
    ///
    /// When healing a previously `Blackhole`d link back to `LinkState::Up`, callers can invoke
    /// [`Self::flush_healed_streams`] to transmit buffered in-order TCP segments.
    pub fn set_link_state(&mut self, src_node: u16, dst_node: u16, state: LinkState) {
        if let Some(lp) = self.link_mut(src_node, dst_node) {
            lp.state = state;
        }
    }

    pub fn set_symmetric_partition(&mut self, node_a: u16, node_b: u16, state: LinkState) {
        self.set_link_state(node_a, node_b, state);
        self.set_link_state(node_b, node_a, state);
    }

    #[must_use]
    pub fn link_state(&self, src_node: u16, dst_node: u16) -> LinkState {
        self.link(src_node, dst_node)
            .map_or(LinkState::Reject, |l| l.state)
    }

    /// Repairs all `N x N` directional links back to `LinkState::Up`.
    pub fn heal_all_links(&mut self) {
        for lp in self.links.iter_mut() {
            lp.state = LinkState::Up;
            lp.extra_latency_ns = 0;
        }
    }

    /// Flushes any TCP stream segments queued behind a healed `Blackhole` partition.
    pub fn flush_healed_streams(
        &mut self,
        at_ns: u64,
        faults: &mut FaultController<'_>,
        out: &mut [(u64, NetWireEvent)],
    ) -> usize {
        let mut emitted = 0usize;
        let sock_len = self.sockets.len();
        for idx in 0..sock_len {
            let Some((src_node, dst_node, has_blocked)) = self.sockets.get(idx).map(|s| {
                (
                    s.node_id,
                    s.peer_node,
                    s.kind == SockKind::TcpEstablished && s.blocked_tx_head != NONE_PKT,
                )
            }) else {
                continue;
            };
            if !has_blocked || self.link_state(src_node, dst_node) != LinkState::Up {
                continue;
            }
            while emitted < out.len() {
                let pkt_idx = self
                    .sockets
                    .get_mut(idx)
                    .map_or(NONE_PKT, |s| s.blocked_tx_head);
                if pkt_idx == NONE_PKT {
                    break;
                }
                let Some((next_pkt, dst_sock, dst_gen)) =
                    self.packets.get_mut(pkt_idx as usize).map(|p| {
                        let n = p.next;
                        p.next = NONE_PKT;
                        (n, p.dst_sock, p.dst_gen)
                    })
                else {
                    break;
                };
                let raw_lat = self.sample_wire_latency(src_node, dst_node, faults);
                let deliver_ns = if let Some(s) = self.sockets.get_mut(idx) {
                    s.blocked_tx_head = next_pkt;
                    if next_pkt == NONE_PKT {
                        s.blocked_tx_tail = NONE_PKT;
                    }
                    let d = at_ns
                        .saturating_add(raw_lat)
                        .max(s.last_tx_deliver_ns.saturating_add(1));
                    s.last_tx_deliver_ns = d;
                    d
                } else {
                    at_ns.saturating_add(raw_lat)
                };
                if let Some(dst) = out.get_mut(emitted) {
                    *dst = (
                        deliver_ns,
                        NetWireEvent::TcpData {
                            dst_sock,
                            dst_gen,
                            pkt_idx,
                        },
                    );
                    emitted += 1;
                }
            }
        }
        emitted
    }

    /// Binds a listening TCP socket on `(node_id, port)` (`port == 0` assigns an ephemeral port).
    pub fn bind_tcp_listener(
        &mut self,
        node_id: u16,
        port: u16,
    ) -> Result<(TcpListenerCap, SocketAddr), Errno> {
        let bound_port = if port == 0 {
            self.alloc_ephemeral_port(node_id, true)?
        } else {
            if self.port_in_use(node_id, port, true) {
                return Err(Errno::EADDRINUSE);
            }
            port
        };
        let (idx, generation) = self.alloc_socket(node_id, SockKind::TcpListener, bound_port)?;
        let raw = RawIoHandle::unpack_virtual_u32(RawIoHandle::pack_virtual_u32(
            idx | NET_HANDLE_TAG,
            generation,
        ));
        Ok((
            TcpListenerCap::from_raw(raw),
            Self::node_addr(node_id, bound_port),
        ))
    }

    /// Creates an unbound client TCP stream socket on `node_id` ready for `ctx.connect(...)`.
    pub fn open_tcp_socket(&mut self, node_id: u16) -> Result<TcpConn, Errno> {
        let (idx, generation) = self.alloc_socket(node_id, SockKind::TcpUnbound, 0)?;
        let raw = RawIoHandle::unpack_virtual_u32(RawIoHandle::pack_virtual_u32(
            idx | NET_HANDLE_TAG,
            generation,
        ));
        Ok(TcpConn::from_raw(raw))
    }

    /// Binds a UDP socket on `(node_id, port)` (`port == 0` assigns an ephemeral port).
    pub fn bind_udp_socket(
        &mut self,
        node_id: u16,
        port: u16,
    ) -> Result<(UdpSock, SocketAddr), Errno> {
        let bound_port = if port == 0 {
            self.alloc_ephemeral_port(node_id, false)?
        } else {
            if self.port_in_use(node_id, port, false) {
                return Err(Errno::EADDRINUSE);
            }
            port
        };
        let (idx, generation) = self.alloc_socket(node_id, SockKind::Udp, bound_port)?;
        let raw = RawIoHandle::unpack_virtual_u32(RawIoHandle::pack_virtual_u32(
            idx | NET_HANDLE_TAG,
            generation,
        ));
        Ok((UdpSock::from_raw(raw), Self::node_addr(node_id, bound_port)))
    }

    /// Stages/executes a network `OpDescriptor` on `(node_id, shard_id)`.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn submit_op(
        &mut self,
        node_id: u16,
        shard_id: u16,
        at_ns: u64,
        op_key: SlotKey,
        op: &OpDescriptor,
        dma_in: &[u8],
        dma_out: &mut [u8],
        faults: &mut FaultController<'_>,
    ) -> NetStepOutput {
        let mut out = NetStepOutput::empty();
        match *op {
            OpDescriptor::Accept {
                listener,
                multishot,
                ..
            } => {
                self.submit_accept(node_id, shard_id, op_key, listener, multishot, &mut out);
            }
            OpDescriptor::Connect { sock, peer } => {
                self.submit_connect(
                    node_id, shard_id, at_ns, op_key, sock, peer, faults, &mut out,
                );
            }
            OpDescriptor::Send {
                sock,
                len,
                zero_copy,
                ..
            } => {
                self.submit_send(
                    node_id, shard_id, at_ns, op_key, sock, len, zero_copy, dma_in, faults,
                    &mut out,
                );
            }
            OpDescriptor::Recv {
                sock,
                len,
                multishot,
                ..
            } => {
                self.submit_recv(
                    node_id, shard_id, at_ns, op_key, sock, len, multishot, dma_out, faults,
                    &mut out,
                );
            }
            OpDescriptor::SendTo {
                sock, peer, len, ..
            } => {
                self.submit_send_to(
                    node_id, shard_id, at_ns, op_key, sock, peer, len, dma_in, faults, &mut out,
                );
            }
            OpDescriptor::RecvFrom { sock, len, .. } => {
                self.submit_recv_from(node_id, shard_id, op_key, sock, len, dma_out, &mut out);
            }
            OpDescriptor::Shutdown { sock, how } => {
                self.submit_shutdown(
                    node_id, shard_id, at_ns, op_key, sock, how, faults, &mut out,
                );
            }
            OpDescriptor::Close { handle } => {
                let res = self.close_socket_handle(node_id, at_ns, handle, faults, &mut out);
                out.push_comp(NetCompletion {
                    node_id,
                    shard_id,
                    op_key,
                    delay_ns: 1,
                    result: res,
                    flags: CompletionFlags::NONE,
                });
            }
            _ => {
                out.push_comp(NetCompletion {
                    node_id,
                    shard_id,
                    op_key,
                    delay_ns: 1,
                    result: Err(Errno::ENOTSOCK),
                    flags: CompletionFlags::NONE,
                });
            }
        }
        out
    }

    /// Processes an arriving `NetWireEvent` popped from `EventWheel`.
    #[allow(clippy::too_many_lines)]
    pub fn on_wire_event(
        &mut self,
        at_ns: u64,
        ev: NetWireEvent,
        faults: &mut FaultController<'_>,
    ) -> NetStepOutput {
        let mut out = NetStepOutput::empty();
        match ev {
            NetWireEvent::TcpSyn {
                client_sock,
                client_gen,
                dst_node,
                dst_port,
            } => {
                let client_node = self
                    .sockets
                    .get(client_sock as usize)
                    .filter(|s| s.generation == client_gen && s.kind == SockKind::TcpConnecting)
                    .map(|s| s.node_id);
                let Some(c_node) = client_node else {
                    return out;
                };

                let listener_idx = self.find_listener(dst_node, dst_port);
                let Some(l_idx) = listener_idx else {
                    // Port closed -> send RST/SYN-ACK refusal back if reverse link allows.
                    self.schedule_syn_ack_reply(
                        at_ns,
                        dst_node,
                        c_node,
                        client_sock,
                        client_gen,
                        NONE_SOCK,
                        0,
                        false,
                        faults,
                        &mut out,
                    );
                    return out;
                };

                let backlog_full = self
                    .sockets
                    .get(l_idx)
                    .is_none_or(|l| l.accept_len >= ACCEPT_BACKLOG_CAP);
                if backlog_full {
                    return out;
                }

                let Ok((srv_idx, srv_gen)) =
                    self.alloc_socket(dst_node, SockKind::TcpEstablished, dst_port)
                else {
                    return out;
                };
                if let Some(srv) = self.sockets.get_mut(srv_idx as usize) {
                    srv.peer_sock = client_sock;
                    srv.peer_gen = client_gen;
                    srv.peer_node = c_node;
                }

                let waiter = self.sockets.get_mut(l_idx).and_then(|l| {
                    if let Some(w) = l.wait_accept {
                        if !w.multishot {
                            l.wait_accept = None;
                        }
                        Some(w)
                    } else {
                        let q_pos = (l.accept_head + l.accept_len) % ACCEPT_BACKLOG_CAP;
                        if let Some(qs) = l.accept_q.get_mut(q_pos) {
                            *qs = srv_idx;
                            l.accept_len += 1;
                        }
                        None
                    }
                });

                if let Some(w) = waiter {
                    let packed = RawIoHandle::pack_virtual_u32(srv_idx | NET_HANDLE_TAG, srv_gen);
                    out.push_comp(NetCompletion {
                        node_id: w.node_id,
                        shard_id: w.shard_id,
                        op_key: w.op_key,
                        delay_ns: 0,
                        result: Ok(packed),
                        flags: if w.multishot {
                            CompletionFlags::MORE
                        } else {
                            CompletionFlags::NONE
                        },
                    });
                }

                self.schedule_syn_ack_reply(
                    at_ns,
                    dst_node,
                    c_node,
                    client_sock,
                    client_gen,
                    srv_idx,
                    srv_gen,
                    true,
                    faults,
                    &mut out,
                );
            }
            NetWireEvent::TcpSynAck {
                client_sock,
                client_gen,
                server_sock,
                server_gen,
                accepted,
            } => {
                let Some(c_sock) = self.sockets.get_mut(client_sock as usize) else {
                    return out;
                };
                if c_sock.generation != client_gen || c_sock.kind != SockKind::TcpConnecting {
                    // Client closed/cancelled before SYN-ACK arrived; notify server half of reset!
                    if accepted && server_sock != NONE_SOCK {
                        out.push_wire(
                            at_ns + 1,
                            NetWireEvent::TcpRst {
                                dst_sock: server_sock,
                                dst_gen: server_gen,
                            },
                        );
                    }
                    return out;
                }
                let waiter = c_sock.wait_connect.take();
                if accepted {
                    c_sock.kind = SockKind::TcpEstablished;
                    c_sock.peer_sock = server_sock;
                    c_sock.peer_gen = server_gen;
                    if let Some(w) = waiter {
                        out.push_comp(NetCompletion {
                            node_id: w.node_id,
                            shard_id: w.shard_id,
                            op_key: w.op_key,
                            delay_ns: 0,
                            result: Ok(0),
                            flags: CompletionFlags::NONE,
                        });
                    }
                } else {
                    c_sock.kind = SockKind::TcpUnbound;
                    if let Some(w) = waiter {
                        out.push_comp(NetCompletion {
                            node_id: w.node_id,
                            shard_id: w.shard_id,
                            op_key: w.op_key,
                            delay_ns: 0,
                            result: Err(Errno::ECONNREFUSED),
                            flags: CompletionFlags::NONE,
                        });
                    }
                }
            }
            NetWireEvent::TcpData {
                dst_sock,
                dst_gen,
                pkt_idx,
            } => {
                let valid = self.sockets.get(dst_sock as usize).is_some_and(|s| {
                    s.generation == dst_gen && s.kind == SockKind::TcpEstablished && !s.shutdown_rd
                });
                if !valid {
                    self.free_packet(pkt_idx);
                    return out;
                }
                let pkt_len = self
                    .packets
                    .get(pkt_idx as usize)
                    .map_or(0, |p| p.len as usize);
                if pkt_len > 0 {
                    // Append into `dst_sock`'s receive stream buffer (coalesces adjacent segments!).
                    let mut tmp = [0u8; MAX_PACKET_BYTES];
                    if let Some(p_buf) = self.pkt_buffers.get(pkt_idx as usize)
                        && let Some(src) = p_buf.get(..pkt_len)
                        && let Some(dst) = tmp.get_mut(..pkt_len)
                    {
                        dst.copy_from_slice(src);
                    }
                    let coalesced = self
                        .sockets
                        .get(dst_sock as usize)
                        .is_some_and(|s| s.rx_len > 0);
                    if coalesced {
                        let c_ppm = faults.profile().tcp_coalesce_ppm;
                        let _ = faults.decide_ppm(
                            FaultKind::NetTcpCoalesce,
                            c_ppm,
                            at_ns,
                            0,
                            u64::from(dst_sock),
                        );
                    }
                    let _ =
                        self.append_rx_bytes(dst_sock as usize, tmp.get(..pkt_len).unwrap_or(&[]));
                }
                self.free_packet(pkt_idx);

                if let Some(w) = self
                    .sockets
                    .get_mut(dst_sock as usize)
                    .and_then(|s| s.wait_recv.take())
                {
                    out.push_rx_fill(NetRxFill {
                        node_id: w.node_id,
                        shard_id: w.shard_id,
                        op_key: w.op_key,
                        sock_idx: dst_sock,
                        max_len: w.req_len,
                        is_udp: false,
                    });
                }
            }
            NetWireEvent::TcpFin { dst_sock, dst_gen } => {
                if let Some(s) = self.sockets.get_mut(dst_sock as usize)
                    && s.generation == dst_gen
                    && s.kind == SockKind::TcpEstablished
                {
                    s.peer_eof = true;
                    if let Some(w) = s.wait_recv.take() {
                        if s.rx_len == 0 {
                            out.push_comp(NetCompletion {
                                node_id: w.node_id,
                                shard_id: w.shard_id,
                                op_key: w.op_key,
                                delay_ns: 0,
                                result: Ok(0),
                                flags: CompletionFlags::NONE,
                            });
                        } else {
                            out.push_rx_fill(NetRxFill {
                                node_id: w.node_id,
                                shard_id: w.shard_id,
                                op_key: w.op_key,
                                sock_idx: dst_sock,
                                max_len: w.req_len,
                                is_udp: false,
                            });
                        }
                    }
                }
            }
            NetWireEvent::TcpRst { dst_sock, dst_gen } => {
                if let Some(s) = self.sockets.get_mut(dst_sock as usize)
                    && s.generation == dst_gen
                    && s.kind != SockKind::Free
                {
                    s.rst_err = Some(Errno::ECONNRESET);
                    if let Some(w) = s.wait_connect.take() {
                        out.push_comp(NetCompletion {
                            node_id: w.node_id,
                            shard_id: w.shard_id,
                            op_key: w.op_key,
                            delay_ns: 0,
                            result: Err(Errno::ECONNRESET),
                            flags: CompletionFlags::NONE,
                        });
                    }
                    if let Some(w) = s.wait_recv.take() {
                        out.push_comp(NetCompletion {
                            node_id: w.node_id,
                            shard_id: w.shard_id,
                            op_key: w.op_key,
                            delay_ns: 0,
                            result: Err(Errno::ECONNRESET),
                            flags: CompletionFlags::NONE,
                        });
                    }
                }
            }
            NetWireEvent::UdpDatagram {
                dst_node,
                dst_port,
                pkt_idx,
            } => {
                let Some(u_idx) = self.find_udp_socket(dst_node, dst_port) else {
                    self.free_packet(pkt_idx);
                    return out;
                };
                let queued = if let Some(s) = self.sockets.get_mut(u_idx) {
                    if s.udp_len < UDP_QUEUE_CAP {
                        let pos = (s.udp_head + s.udp_len) % UDP_QUEUE_CAP;
                        if let Some(q_slot) = s.udp_q.get_mut(pos) {
                            *q_slot = pkt_idx;
                            s.udp_len += 1;
                        }
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !queued {
                    self.free_packet(pkt_idx);
                    return out;
                }
                if let Some(w) = self.sockets.get_mut(u_idx).and_then(|s| s.wait_recv.take()) {
                    #[allow(clippy::cast_possible_truncation)]
                    out.push_rx_fill(NetRxFill {
                        node_id: w.node_id,
                        shard_id: w.shard_id,
                        op_key: w.op_key,
                        sock_idx: u_idx as u16,
                        max_len: w.req_len,
                        is_udp: true,
                    });
                }
            }
        }
        out
    }

    /// Drains bytes from `fill.sock_idx` into the caller's pinned `dma_out` slice, applying
    /// hostile normal-case TCP stream slicing (`1 B`, `7 B`, etc. — `M4`!).
    #[allow(clippy::cast_possible_truncation)]
    pub fn fulfill_rx_fill(
        &mut self,
        at_ns: u64,
        fill: NetRxFill,
        dma_out: &mut [u8],
        faults: &mut FaultController<'_>,
    ) -> Result<u32, Errno> {
        let s_idx = fill.sock_idx as usize;
        if fill.is_udp {
            let pkt_idx = self.sockets.get_mut(s_idx).and_then(|s| {
                if s.udp_len == 0 {
                    return None;
                }
                let p = s.udp_q.get(s.udp_head).copied()?;
                s.udp_head = (s.udp_head + 1) % UDP_QUEUE_CAP;
                s.udp_len -= 1;
                Some(p)
            });
            let Some(p_idx) = pkt_idx else {
                return Ok(0);
            };
            let copied = self.packets.get(p_idx as usize).map_or(0, |pkt| {
                let n = (pkt.len as usize)
                    .min(fill.max_len as usize)
                    .min(dma_out.len());
                if let Some(p_buf) = self.pkt_buffers.get(p_idx as usize)
                    && let Some(src) = p_buf.get(..n)
                    && let Some(dst) = dma_out.get_mut(..n)
                {
                    dst.copy_from_slice(src);
                }
                n
            });
            self.free_packet(p_idx);
            return Ok(copied as u32);
        }

        let (avail, node_id, peer_eof, rst) =
            self.sockets.get(s_idx).map_or((0, 0, true, None), |s| {
                (s.rx_len, s.node_id, s.peer_eof, s.rst_err)
            });
        if let Some(err) = rst {
            return Err(err);
        }
        if avail == 0 {
            return if peer_eof { Ok(0) } else { Err(Errno::EAGAIN) };
        }
        let cap = avail.min(fill.max_len as usize).min(dma_out.len());
        let split_ppm = faults.profile().tcp_split_ppm;
        let take_n = if cap > 1
            && faults.decide_ppm(
                FaultKind::NetTcpSplit,
                split_ppm,
                at_ns,
                node_id,
                cap as u64,
            ) {
            match faults.rng_mut().range_u64(4).unwrap_or(0) {
                0 => 1,
                1 => 7.min(cap - 1).max(1),
                _ => 1 + (faults.rng_mut().range_u64((cap - 1) as u64).unwrap_or(0) as usize),
            }
        } else {
            cap
        };
        let n = self.pop_rx_bytes(s_idx, dma_out.get_mut(..take_n).unwrap_or(&mut []));
        Ok(n as u32)
    }

    /// Cancels a parked network `op_key` on `(node_id, shard_id)` if still awaiting wire arrival.
    pub fn cancel_waiter(&mut self, node_id: u16, shard_id: u16, op_key: SlotKey) -> bool {
        for s in self.sockets.iter_mut() {
            if s.kind == SockKind::Free || s.node_id != node_id {
                continue;
            }
            if s.wait_accept
                .is_some_and(|w| w.shard_id == shard_id && w.op_key == op_key)
            {
                s.wait_accept = None;
                return true;
            }
            if s.wait_connect
                .is_some_and(|w| w.shard_id == shard_id && w.op_key == op_key)
            {
                s.wait_connect = None;
                return true;
            }
            if s.wait_recv
                .is_some_and(|w| w.shard_id == shard_id && w.op_key == op_key)
            {
                s.wait_recv = None;
                return true;
            }
        }
        false
    }

    /// Hard power-loss crash of `node_id`: closes all sockets on `node_id` and emits TCP `RST`s to live peers.
    pub fn crash_node(
        &mut self,
        node_id: u16,
        at_ns: u64,
        faults: &mut FaultController<'_>,
        rst_out: &mut [(u64, NetWireEvent)],
    ) -> usize {
        if let Some(used) = self.ephemeral_in_use.get_mut(node_id as usize) {
            *used = 0;
        }
        let mut rst_cnt = 0usize;
        let sock_len = self.sockets.len();
        for idx in 0..sock_len {
            let (
                should_crash,
                peer_sock,
                peer_gen,
                peer_node,
                mut blk_cur,
                udp_snap,
                udp_head,
                udp_len,
            ) = if let Some(s) = self.sockets.get_mut(idx)
                && s.kind != SockKind::Free
                && s.node_id == node_id
            {
                let ps = s.peer_sock;
                let pg = s.peer_gen;
                let pn = s.peer_node;
                let bh = s.blocked_tx_head;
                let uq = s.udp_q;
                let uh = s.udp_head;
                let ul = s.udp_len;
                let gen_keep = s.generation;
                *s = SocketEntry::empty();
                s.generation = gen_keep;
                (true, ps, pg, pn, bh, uq, uh, ul)
            } else {
                (
                    false,
                    NONE_SOCK,
                    0,
                    0,
                    NONE_PKT,
                    [NONE_PKT; UDP_QUEUE_CAP],
                    0,
                    0,
                )
            };

            if !should_crash {
                continue;
            }
            while blk_cur != NONE_PKT {
                let next = self
                    .packets
                    .get(blk_cur as usize)
                    .map_or(NONE_PKT, |p| p.next);
                self.free_packet(blk_cur);
                blk_cur = next;
            }
            for k in 0..udp_len {
                let pos = (udp_head + k) % UDP_QUEUE_CAP;
                if let Some(&p_id) = udp_snap.get(pos) {
                    self.free_packet(p_id);
                }
            }
            if peer_sock != NONE_SOCK
                && self.link_state(node_id, peer_node) == LinkState::Up
                && let Some(dst) = rst_out.get_mut(rst_cnt)
            {
                let lat = self.sample_wire_latency(node_id, peer_node, faults);
                *dst = (
                    at_ns.saturating_add(lat),
                    NetWireEvent::TcpRst {
                        dst_sock: peer_sock,
                        dst_gen: peer_gen,
                    },
                );
                rst_cnt += 1;
            }
        }
        rst_cnt
    }

    fn submit_accept(
        &mut self,
        node_id: u16,
        shard_id: u16,
        op_key: SlotKey,
        listener: RawIoHandle,
        multishot: bool,
        out: &mut NetStepOutput,
    ) {
        let Ok(l_idx) = self.lookup_sock_index(node_id, listener) else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EBADF),
                flags: CompletionFlags::NONE,
            });
            return;
        };
        let is_listener = self
            .sockets
            .get(l_idx)
            .is_some_and(|s| s.kind == SockKind::TcpListener);
        if !is_listener {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EINVAL),
                flags: CompletionFlags::NONE,
            });
            return;
        }

        if multishot {
            // Drain up to 3 backlog sockets immediately with `CompletionFlags::MORE`, then keep armed!
            while out.comp_len < 3 {
                let popped = self.sockets.get_mut(l_idx).and_then(|l| {
                    if l.accept_len == 0 {
                        return None;
                    }
                    let s_id = l.accept_q.get(l.accept_head).copied()?;
                    l.accept_head = (l.accept_head + 1) % ACCEPT_BACKLOG_CAP;
                    l.accept_len -= 1;
                    Some(s_id)
                });
                let Some(srv_idx) = popped else {
                    break;
                };
                let srv_gen = self
                    .sockets
                    .get(srv_idx as usize)
                    .map_or(1, |s| s.generation);
                let packed = RawIoHandle::pack_virtual_u32(srv_idx | NET_HANDLE_TAG, srv_gen);
                out.push_comp(NetCompletion {
                    node_id,
                    shard_id,
                    op_key,
                    delay_ns: 1,
                    result: Ok(packed),
                    flags: CompletionFlags::MORE,
                });
            }
        } else {
            let popped = self.sockets.get_mut(l_idx).and_then(|l| {
                if l.accept_len == 0 {
                    return None;
                }
                let s_id = l.accept_q.get(l.accept_head).copied()?;
                l.accept_head = (l.accept_head + 1) % ACCEPT_BACKLOG_CAP;
                l.accept_len -= 1;
                Some(s_id)
            });
            if let Some(srv_idx) = popped {
                let srv_gen = self
                    .sockets
                    .get(srv_idx as usize)
                    .map_or(1, |s| s.generation);
                let packed = RawIoHandle::pack_virtual_u32(srv_idx | NET_HANDLE_TAG, srv_gen);
                out.push_comp(NetCompletion {
                    node_id,
                    shard_id,
                    op_key,
                    delay_ns: 1,
                    result: Ok(packed),
                    flags: CompletionFlags::NONE,
                });
                return;
            }
        }

        if let Some(l) = self.sockets.get_mut(l_idx) {
            l.wait_accept = Some(PendingWaiter {
                node_id,
                shard_id,
                op_key,
                req_len: 0,
                multishot,
            });
        }
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cast_possible_truncation
    )]
    fn submit_connect(
        &mut self,
        node_id: u16,
        shard_id: u16,
        at_ns: u64,
        op_key: SlotKey,
        sock: RawIoHandle,
        peer: SocketAddr,
        faults: &mut FaultController<'_>,
        out: &mut NetStepOutput,
    ) {
        let Ok(s_idx) = self.lookup_sock_index(node_id, sock) else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EBADF),
                flags: CompletionFlags::NONE,
            });
            return;
        };
        let Some(dst_node) = self.resolve_ip_to_node(node_id, peer.ip()) else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::ENETUNREACH),
                flags: CompletionFlags::NONE,
            });
            return;
        };

        let cur_kind = self.sockets.get(s_idx).map_or(SockKind::Free, |s| s.kind);
        if cur_kind == SockKind::TcpEstablished {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EISCONN),
                flags: CompletionFlags::NONE,
            });
            return;
        }
        if cur_kind != SockKind::TcpUnbound {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EALREADY),
                flags: CompletionFlags::NONE,
            });
            return;
        }

        let has_port = self.sockets.get(s_idx).is_some_and(|s| s.local_port != 0);
        if !has_port {
            let Ok(eph) = self.alloc_ephemeral_port(node_id, true) else {
                out.push_comp(NetCompletion {
                    node_id,
                    shard_id,
                    op_key,
                    delay_ns: 1,
                    result: Err(Errno::EADDRNOTAVAIL),
                    flags: CompletionFlags::NONE,
                });
                return;
            };
            if let Some(s) = self.sockets.get_mut(s_idx) {
                s.local_port = eph;
            }
        }

        let link_st = self.link_state(node_id, dst_node);
        if link_st == LinkState::Reject {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::ECONNREFUSED),
                flags: CompletionFlags::NONE,
            });
            return;
        }

        let c_gen = if let Some(s) = self.sockets.get_mut(s_idx) {
            s.kind = SockKind::TcpConnecting;
            s.peer_node = dst_node;
            s.wait_connect = Some(PendingWaiter {
                node_id,
                shard_id,
                op_key,
                req_len: 0,
                multishot: false,
            });
            s.generation
        } else {
            return;
        };

        if link_st == LinkState::Blackhole {
            // SYN lost in blackhole partition — Connect hangs until caller's Deadline fires!
            return;
        }

        let drop_ppm = faults.profile().net_drop_ppm;
        let dropped = faults.decide_ppm(
            FaultKind::NetPacketDrop,
            drop_ppm,
            at_ns,
            node_id,
            u64::from(peer.port()),
        );
        let base_lat = self.sample_wire_latency(node_id, dst_node, faults);
        let syn_lat = if dropped {
            // Simulated TCP SYN retransmission backoff (`+ 4 * rtt`).
            base_lat.saturating_mul(5).max(1_000_000)
        } else {
            base_lat
        };
        out.push_wire(
            at_ns.saturating_add(syn_lat),
            NetWireEvent::TcpSyn {
                client_sock: s_idx as u16,
                client_gen: c_gen,
                dst_node,
                dst_port: peer.port(),
            },
        );
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cast_possible_truncation
    )]
    fn submit_send(
        &mut self,
        node_id: u16,
        shard_id: u16,
        at_ns: u64,
        op_key: SlotKey,
        sock: RawIoHandle,
        len: u32,
        zero_copy: bool,
        dma_in: &[u8],
        faults: &mut FaultController<'_>,
        out: &mut NetStepOutput,
    ) {
        let Ok(s_idx) = self.lookup_sock_index(node_id, sock) else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EBADF),
                flags: CompletionFlags::NONE,
            });
            return;
        };
        let Some((kind, shut_wr, rst_err, peer_sock, peer_gen, peer_node)) =
            self.sockets.get(s_idx).map(|s| {
                (
                    s.kind,
                    s.shutdown_wr,
                    s.rst_err,
                    s.peer_sock,
                    s.peer_gen,
                    s.peer_node,
                )
            })
        else {
            return;
        };
        if let Some(err) = rst_err {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(err),
                flags: CompletionFlags::NONE,
            });
            return;
        }
        if kind != SockKind::TcpEstablished {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::ENOTCONN),
                flags: CompletionFlags::NONE,
            });
            return;
        }
        if shut_wr {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EPIPE),
                flags: CompletionFlags::NONE,
            });
            return;
        }

        // Optional hostile RST injection on live socket.
        let rst_ppm = faults.profile().net_rst_ppm;
        if faults.decide_ppm(FaultKind::NetReset, rst_ppm, at_ns, node_id, s_idx as u64) {
            if let Some(s) = self.sockets.get_mut(s_idx) {
                s.rst_err = Some(Errno::ECONNRESET);
            }
            if peer_sock != NONE_SOCK {
                out.push_wire(
                    at_ns + 1,
                    NetWireEvent::TcpRst {
                        dst_sock: peer_sock,
                        dst_gen: peer_gen,
                    },
                );
            }
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::ECONNRESET),
                flags: CompletionFlags::NONE,
            });
            return;
        }

        let link_st = self.link_state(node_id, peer_node);
        if link_st == LinkState::Reject {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::ECONNRESET),
                flags: CompletionFlags::NONE,
            });
            return;
        }

        let max_bytes = (len as usize).min(dma_in.len()).min(MAX_PACKET_BYTES);
        if max_bytes == 0 {
            if zero_copy {
                out.push_comp(NetCompletion {
                    node_id,
                    shard_id,
                    op_key,
                    delay_ns: 1,
                    result: Ok(0),
                    flags: CompletionFlags::MORE,
                });
                out.push_comp(NetCompletion {
                    node_id,
                    shard_id,
                    op_key,
                    delay_ns: 2,
                    result: Ok(0),
                    flags: CompletionFlags::NOTIF,
                });
            } else {
                out.push_comp(NetCompletion {
                    node_id,
                    shard_id,
                    op_key,
                    delay_ns: 1,
                    result: Ok(0),
                    flags: CompletionFlags::NONE,
                });
            }
            return;
        }

        // Legal partial short socket send (`M5`: Unchecked Short Write!).
        let short_ppm = faults.profile().net_short_write_ppm;
        let xfer = if max_bytes > 1
            && faults.decide_ppm(
                FaultKind::NetShortWrite,
                short_ppm,
                at_ns,
                node_id,
                max_bytes as u64,
            ) {
            1 + (faults
                .rng_mut()
                .range_u64((max_bytes - 1) as u64)
                .unwrap_or(0) as usize)
        } else {
            max_bytes
        };

        let Some(pkt_idx) =
            self.alloc_packet(peer_sock, peer_gen, dma_in.get(..xfer).unwrap_or(&[]))
        else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::ENOBUFS),
                flags: CompletionFlags::NONE,
            });
            return;
        };

        let mut notif_delay_ns = 10u64;
        if link_st == LinkState::Blackhole {
            // Buffer into socket's unacked TX queue while link is Blackholed (delivers in-order if healed!).
            if let Some(s) = self.sockets.get_mut(s_idx) {
                let old_t = s.blocked_tx_tail;
                if old_t == NONE_PKT {
                    s.blocked_tx_head = pkt_idx;
                } else if let Some(tp) = self.packets.get_mut(old_t as usize) {
                    tp.next = pkt_idx;
                }
                s.blocked_tx_tail = pkt_idx;
            }
        } else {
            let drop_ppm = faults.profile().net_drop_ppm;
            let dropped = faults.decide_ppm(
                FaultKind::NetPacketDrop,
                drop_ppm,
                at_ns,
                node_id,
                xfer as u64,
            );
            let raw_lat = self.sample_wire_latency(node_id, peer_node, faults);
            let eff_lat = if dropped {
                raw_lat.saturating_mul(4).max(500_000)
            } else {
                raw_lat
            };
            let deliver_ns = if let Some(s) = self.sockets.get_mut(s_idx) {
                let d = at_ns
                    .saturating_add(eff_lat)
                    .max(s.last_tx_deliver_ns.saturating_add(1));
                s.last_tx_deliver_ns = d;
                d
            } else {
                at_ns.saturating_add(eff_lat)
            };
            notif_delay_ns = deliver_ns.saturating_sub(at_ns).max(2);
            out.push_wire(
                deliver_ns,
                NetWireEvent::TcpData {
                    dst_sock: peer_sock,
                    dst_gen: peer_gen,
                    pkt_idx,
                },
            );
        }

        if zero_copy {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Ok(xfer as u32),
                flags: CompletionFlags::MORE,
            });
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: notif_delay_ns,
                result: Ok(0),
                flags: CompletionFlags::NOTIF,
            });
        } else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Ok(xfer as u32),
                flags: CompletionFlags::NONE,
            });
        }
    }

    #[allow(clippy::too_many_arguments, clippy::cast_possible_truncation)]
    fn submit_recv(
        &mut self,
        node_id: u16,
        shard_id: u16,
        at_ns: u64,
        op_key: SlotKey,
        sock: RawIoHandle,
        len: u32,
        multishot: bool,
        dma_out: &mut [u8],
        faults: &mut FaultController<'_>,
        out: &mut NetStepOutput,
    ) {
        if multishot {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EOPNOTSUPP),
                flags: CompletionFlags::NONE,
            });
            return;
        }
        let Ok(s_idx) = self.lookup_sock_index(node_id, sock) else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EBADF),
                flags: CompletionFlags::NONE,
            });
            return;
        };
        let Some((kind, shut_rd, rx_len, peer_eof, rst_err)) = self
            .sockets
            .get(s_idx)
            .map(|s| (s.kind, s.shutdown_rd, s.rx_len, s.peer_eof, s.rst_err))
        else {
            return;
        };
        if let Some(err) = rst_err {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(err),
                flags: CompletionFlags::NONE,
            });
            return;
        }
        if kind != SockKind::TcpEstablished {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::ENOTCONN),
                flags: CompletionFlags::NONE,
            });
            return;
        }
        if shut_rd {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Ok(0),
                flags: CompletionFlags::NONE,
            });
            return;
        }

        if rx_len > 0 || peer_eof {
            let res = self.fulfill_rx_fill(
                at_ns,
                NetRxFill {
                    node_id,
                    shard_id,
                    op_key,
                    sock_idx: s_idx as u16,
                    max_len: len,
                    is_udp: false,
                },
                dma_out,
                faults,
            );
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: res,
                flags: CompletionFlags::NONE,
            });
            return;
        }

        if let Some(s) = self.sockets.get_mut(s_idx) {
            s.wait_recv = Some(PendingWaiter {
                node_id,
                shard_id,
                op_key,
                req_len: len,
                multishot: false,
            });
        }
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cast_possible_truncation
    )]
    fn submit_send_to(
        &mut self,
        node_id: u16,
        shard_id: u16,
        at_ns: u64,
        op_key: SlotKey,
        sock: RawIoHandle,
        peer: SocketAddr,
        len: u32,
        dma_in: &[u8],
        faults: &mut FaultController<'_>,
        out: &mut NetStepOutput,
    ) {
        let Ok(s_idx) = self.lookup_sock_index(node_id, sock) else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EBADF),
                flags: CompletionFlags::NONE,
            });
            return;
        };
        if self
            .sockets
            .get(s_idx)
            .is_none_or(|s| s.kind != SockKind::Udp)
        {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EINVAL),
                flags: CompletionFlags::NONE,
            });
            return;
        }
        let Some(dst_node) = self.resolve_ip_to_node(node_id, peer.ip()) else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::ENETUNREACH),
                flags: CompletionFlags::NONE,
            });
            return;
        };

        let xfer = (len as usize).min(dma_in.len()).min(MAX_PACKET_BYTES);
        let link_st = self.link_state(node_id, dst_node);
        if link_st == LinkState::Reject {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::ENETUNREACH),
                flags: CompletionFlags::NONE,
            });
            return;
        }

        // UDP drop or blackhole silently discards datagram while `send_to` returns `Ok(xfer)`!
        let drop_ppm = faults.profile().net_drop_ppm;
        let drop_it = link_st == LinkState::Blackhole
            || faults.decide_ppm(
                FaultKind::NetPacketDrop,
                drop_ppm,
                at_ns,
                node_id,
                xfer as u64,
            );
        if !drop_it
            && let Some(pkt_idx) =
                self.alloc_packet(NONE_SOCK, 0, dma_in.get(..xfer).unwrap_or(&[]))
        {
            let mut lat = self.sample_wire_latency(node_id, dst_node, faults);
            let reord_ppm = faults.profile().net_reorder_ppm;
            if faults.decide_ppm(
                FaultKind::NetPacketReorder,
                reord_ppm,
                at_ns,
                node_id,
                xfer as u64,
            ) {
                lat = lat.saturating_add(500_000);
            }
            out.push_wire(
                at_ns.saturating_add(lat),
                NetWireEvent::UdpDatagram {
                    dst_node,
                    dst_port: peer.port(),
                    pkt_idx,
                },
            );

            // Optional UDP packet duplication.
            let dup_ppm = faults.profile().net_duplicate_ppm;
            if faults.decide_ppm(
                FaultKind::NetPacketDuplicate,
                dup_ppm,
                at_ns,
                node_id,
                xfer as u64,
            ) && let Some(dup_pkt) =
                self.alloc_packet(NONE_SOCK, 0, dma_in.get(..xfer).unwrap_or(&[]))
            {
                out.push_wire(
                    at_ns.saturating_add(lat + 25_000),
                    NetWireEvent::UdpDatagram {
                        dst_node,
                        dst_port: peer.port(),
                        pkt_idx: dup_pkt,
                    },
                );
            }
        }

        out.push_comp(NetCompletion {
            node_id,
            shard_id,
            op_key,
            delay_ns: 1,
            result: Ok(xfer as u32),
            flags: CompletionFlags::NONE,
        });
    }

    #[allow(clippy::too_many_arguments, clippy::cast_possible_truncation)]
    fn submit_recv_from(
        &mut self,
        node_id: u16,
        shard_id: u16,
        op_key: SlotKey,
        sock: RawIoHandle,
        len: u32,
        dma_out: &mut [u8],
        out: &mut NetStepOutput,
    ) {
        let Ok(s_idx) = self.lookup_sock_index(node_id, sock) else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EBADF),
                flags: CompletionFlags::NONE,
            });
            return;
        };
        let has_udp = self
            .sockets
            .get(s_idx)
            .filter(|s| s.kind == SockKind::Udp)
            .map(|s| s.udp_len > 0);
        let Some(ready) = has_udp else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EINVAL),
                flags: CompletionFlags::NONE,
            });
            return;
        };

        if ready {
            let p_opt = self.sockets.get_mut(s_idx).and_then(|s| {
                let p = s.udp_q.get(s.udp_head).copied()?;
                s.udp_head = (s.udp_head + 1) % UDP_QUEUE_CAP;
                s.udp_len -= 1;
                Some(p)
            });
            let mut copied = 0usize;
            if let Some(p_idx) = p_opt {
                if let Some(pkt) = self.packets.get(p_idx as usize) {
                    copied = (pkt.len as usize).min(len as usize).min(dma_out.len());
                    if let Some(p_buf) = self.pkt_buffers.get(p_idx as usize)
                        && let Some(src) = p_buf.get(..copied)
                        && let Some(dst) = dma_out.get_mut(..copied)
                    {
                        dst.copy_from_slice(src);
                    }
                }
                self.free_packet(p_idx);
            }
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Ok(copied as u32),
                flags: CompletionFlags::NONE,
            });
            return;
        }

        if let Some(s) = self.sockets.get_mut(s_idx) {
            s.wait_recv = Some(PendingWaiter {
                node_id,
                shard_id,
                op_key,
                req_len: len,
                multishot: false,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_shutdown(
        &mut self,
        node_id: u16,
        shard_id: u16,
        at_ns: u64,
        op_key: SlotKey,
        sock: RawIoHandle,
        how: ShutdownHow,
        faults: &mut FaultController<'_>,
        out: &mut NetStepOutput,
    ) {
        let Ok(s_idx) = self.lookup_sock_index(node_id, sock) else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(Errno::EBADF),
                flags: CompletionFlags::NONE,
            });
            return;
        };
        let send_fin = if let Some(s) = self.sockets.get_mut(s_idx) {
            if s.kind != SockKind::TcpEstablished {
                out.push_comp(NetCompletion {
                    node_id,
                    shard_id,
                    op_key,
                    delay_ns: 1,
                    result: Err(Errno::ENOTCONN),
                    flags: CompletionFlags::NONE,
                });
                return;
            }
            let prev_wr = s.shutdown_wr;
            match how {
                ShutdownHow::Read => s.shutdown_rd = true,
                ShutdownHow::Write => s.shutdown_wr = true,
                ShutdownHow::Both => {
                    s.shutdown_rd = true;
                    s.shutdown_wr = true;
                }
            }
            if !prev_wr && s.shutdown_wr && s.peer_sock != NONE_SOCK {
                Some((s.peer_sock, s.peer_gen, s.peer_node, s.last_tx_deliver_ns))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((p_sock, p_gen, p_node, last_ns)) = send_fin
            && self.link_state(node_id, p_node) == LinkState::Up
        {
            let lat = self.sample_wire_latency(node_id, p_node, faults);
            let deliver_ns = at_ns.saturating_add(lat).max(last_ns.saturating_add(1));
            out.push_wire(
                deliver_ns,
                NetWireEvent::TcpFin {
                    dst_sock: p_sock,
                    dst_gen: p_gen,
                },
            );
        }

        out.push_comp(NetCompletion {
            node_id,
            shard_id,
            op_key,
            delay_ns: 1,
            result: Ok(0),
            flags: CompletionFlags::NONE,
        });
    }

    fn close_socket_handle(
        &mut self,
        node_id: u16,
        at_ns: u64,
        handle: RawIoHandle,
        faults: &mut FaultController<'_>,
        out: &mut NetStepOutput,
    ) -> Result<u32, Errno> {
        let s_idx = self.lookup_sock_index(node_id, handle)?;
        let (peer_info, unread_data, was_eph, mut blk_cur, udp_snap, udp_head, udp_len) =
            if let Some(s) = self.sockets.get_mut(s_idx) {
                let p_info = if s.kind == SockKind::TcpEstablished && s.peer_sock != NONE_SOCK {
                    Some((
                        s.peer_sock,
                        s.peer_gen,
                        s.peer_node,
                        s.shutdown_wr,
                        s.last_tx_deliver_ns,
                    ))
                } else {
                    None
                };
                let unread = s.rx_len > 0;
                let eph = s.local_port >= 49_152;
                let bh = s.blocked_tx_head;
                let uq = s.udp_q;
                let uh = s.udp_head;
                let ul = s.udp_len;
                let gen_keep = s.generation;
                *s = SocketEntry::empty();
                s.generation = gen_keep;
                (p_info, unread, eph, bh, uq, uh, ul)
            } else {
                return Err(Errno::EBADF);
            };

        if was_eph && let Some(used) = self.ephemeral_in_use.get_mut(node_id as usize) {
            *used = used.saturating_sub(1);
        }
        while blk_cur != NONE_PKT {
            let next = self
                .packets
                .get(blk_cur as usize)
                .map_or(NONE_PKT, |p| p.next);
            self.free_packet(blk_cur);
            blk_cur = next;
        }
        for k in 0..udp_len {
            let pos = (udp_head + k) % UDP_QUEUE_CAP;
            if let Some(&p_id) = udp_snap.get(pos) {
                self.free_packet(p_id);
            }
        }

        if let Some((p_sock, p_gen, p_node, already_fin, last_ns)) = peer_info
            && self.link_state(node_id, p_node) == LinkState::Up
        {
            let lat = self.sample_wire_latency(node_id, p_node, faults);
            let deliver_ns = at_ns.saturating_add(lat).max(last_ns.saturating_add(1));
            if unread_data {
                // Closing a TCP socket with unread data sends RST (exact POSIX/Linux behavior!).
                out.push_wire(
                    deliver_ns,
                    NetWireEvent::TcpRst {
                        dst_sock: p_sock,
                        dst_gen: p_gen,
                    },
                );
            } else if !already_fin {
                out.push_wire(
                    deliver_ns,
                    NetWireEvent::TcpFin {
                        dst_sock: p_sock,
                        dst_gen: p_gen,
                    },
                );
            }
        }
        Ok(0)
    }

    #[allow(clippy::too_many_arguments)]
    fn schedule_syn_ack_reply(
        &self,
        at_ns: u64,
        srv_node: u16,
        cli_node: u16,
        client_sock: u16,
        client_gen: u16,
        server_sock: u16,
        server_gen: u16,
        accepted: bool,
        faults: &mut FaultController<'_>,
        out: &mut NetStepOutput,
    ) {
        let rev_state = self.link_state(srv_node, cli_node);
        if rev_state == LinkState::Blackhole {
            // Asymmetric partition (`srv -> cli` blackholed): client never receives SYN-ACK!
            return;
        }
        let lat = self.sample_wire_latency(srv_node, cli_node, faults);
        out.push_wire(
            at_ns.saturating_add(lat),
            NetWireEvent::TcpSynAck {
                client_sock,
                client_gen,
                server_sock,
                server_gen,
                accepted: accepted && rev_state == LinkState::Up,
            },
        );
    }

    fn append_rx_bytes(&mut self, sock_idx: usize, src: &[u8]) -> usize {
        let Some((head, cur_len)) = self.sockets.get(sock_idx).map(|s| (s.rx_head, s.rx_len))
        else {
            return 0;
        };
        let space = SOCK_RX_BUF_BYTES.saturating_sub(cur_len);
        let n = src.len().min(space);
        if let Some(ring) = self.rx_buffers.get_mut(sock_idx) {
            for (k, &b) in src.iter().take(n).enumerate() {
                let pos = (head + cur_len + k) % SOCK_RX_BUF_BYTES;
                if let Some(dst) = ring.get_mut(pos) {
                    *dst = b;
                }
            }
        }
        if let Some(s) = self.sockets.get_mut(sock_idx) {
            s.rx_len = cur_len + n;
        }
        n
    }

    fn pop_rx_bytes(&mut self, sock_idx: usize, dst: &mut [u8]) -> usize {
        let Some((head, cur_len)) = self.sockets.get(sock_idx).map(|s| (s.rx_head, s.rx_len))
        else {
            return 0;
        };
        let n = dst.len().min(cur_len);
        if let Some(ring) = self.rx_buffers.get(sock_idx) {
            for (k, out_b) in dst.iter_mut().take(n).enumerate() {
                let pos = (head + k) % SOCK_RX_BUF_BYTES;
                *out_b = ring.get(pos).copied().unwrap_or(0);
            }
        }
        if let Some(s) = self.sockets.get_mut(sock_idx) {
            s.rx_head = (head + n) % SOCK_RX_BUF_BYTES;
            s.rx_len = cur_len - n;
        }
        n
    }

    fn sample_wire_latency(
        &self,
        src_node: u16,
        dst_node: u16,
        faults: &mut FaultController<'_>,
    ) -> u64 {
        let extra = self
            .link(src_node, dst_node)
            .map_or(0, |l| l.extra_latency_ns);
        if src_node == dst_node {
            let j = faults.rng_mut().range_u64(2_000).unwrap_or(0);
            return (500u64 + j).saturating_add(extra);
        }
        let base = faults.profile().net_base_latency_ns;
        let jmax = faults.profile().net_jitter_max_ns;
        let jitter = if jmax > 0 {
            // Two-draw heavy-tail log-normal-like jitter using pure integer arithmetic.
            let u1 = faults.rng_mut().range_u64(jmax).unwrap_or(0);
            let u2 = faults.rng_mut().range_u64(4).unwrap_or(0);
            if u2 == 3 { u1.saturating_mul(3) } else { u1 }
        } else {
            0
        };
        base.saturating_add(jitter).saturating_add(extra).max(1)
    }

    fn resolve_ip_to_node(&self, caller_node: u16, ip: IpAddr) -> Option<u16> {
        match ip {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                if oct == [127, 0, 0, 1] {
                    return Some(caller_node);
                }
                if oct[0] == 10 && oct[1] == 0 {
                    let raw = (u16::from(oct[2]) << 8) | u16::from(oct[3]);
                    if raw >= 1 {
                        let node_id = raw - 1;
                        if node_id < self.cfg.num_nodes {
                            return Some(node_id);
                        }
                    }
                }
                None
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() {
                    Some(caller_node)
                } else {
                    None
                }
            }
        }
    }

    fn link(&self, src_node: u16, dst_node: u16) -> Option<&LinkPolicy> {
        if src_node >= self.cfg.num_nodes || dst_node >= self.cfg.num_nodes {
            return None;
        }
        let n = self.cfg.num_nodes as usize;
        self.links
            .get((src_node as usize) * n + (dst_node as usize))
    }

    fn link_mut(&mut self, src_node: u16, dst_node: u16) -> Option<&mut LinkPolicy> {
        if src_node >= self.cfg.num_nodes || dst_node >= self.cfg.num_nodes {
            return None;
        }
        let n = self.cfg.num_nodes as usize;
        self.links
            .get_mut((src_node as usize) * n + (dst_node as usize))
    }

    fn find_listener(&self, node_id: u16, port: u16) -> Option<usize> {
        self.sockets.iter().position(|s| {
            s.kind == SockKind::TcpListener && s.node_id == node_id && s.local_port == port
        })
    }

    fn find_udp_socket(&self, node_id: u16, port: u16) -> Option<usize> {
        self.sockets
            .iter()
            .position(|s| s.kind == SockKind::Udp && s.node_id == node_id && s.local_port == port)
    }

    fn port_in_use(&self, node_id: u16, port: u16, is_tcp: bool) -> bool {
        self.sockets.iter().any(|s| {
            s.node_id == node_id
                && s.local_port == port
                && if is_tcp {
                    matches!(
                        s.kind,
                        SockKind::TcpListener | SockKind::TcpConnecting | SockKind::TcpEstablished
                    )
                } else {
                    s.kind == SockKind::Udp
                }
        })
    }

    fn alloc_ephemeral_port(&mut self, node_id: u16, is_tcp: bool) -> Result<u16, Errno> {
        let used = self
            .ephemeral_in_use
            .get(node_id as usize)
            .copied()
            .unwrap_or(0);
        if used >= self.cfg.ephemeral_port_limit {
            return Err(Errno::EADDRNOTAVAIL);
        }
        let start = self
            .next_ephemeral_offset
            .get(node_id as usize)
            .copied()
            .unwrap_or(0);
        let range = 16_384u16;
        for step in 0..range {
            let off = start.wrapping_add(step) % range;
            let cand = 49_152u16.wrapping_add(off);
            if !self.port_in_use(node_id, cand, is_tcp) {
                if let Some(n_off) = self.next_ephemeral_offset.get_mut(node_id as usize) {
                    *n_off = off.wrapping_add(1) % range;
                }
                if let Some(u_slot) = self.ephemeral_in_use.get_mut(node_id as usize) {
                    *u_slot = used.saturating_add(1);
                }
                return Ok(cand);
            }
        }
        Err(Errno::EADDRNOTAVAIL)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn alloc_socket(
        &mut self,
        node_id: u16,
        kind: SockKind,
        local_port: u16,
    ) -> Result<(u16, u16), Errno> {
        for (idx, s) in self.sockets.iter_mut().enumerate() {
            if s.kind == SockKind::Free && s.generation < u16::MAX {
                let next_gen = s.generation.wrapping_add(1).max(1);
                *s = SocketEntry::empty();
                s.kind = kind;
                s.generation = next_gen;
                s.node_id = node_id;
                s.local_port = local_port;
                return Ok((idx as u16, next_gen));
            }
        }
        Err(Errno::EMFILE)
    }

    fn lookup_sock_index(&self, node_id: u16, raw: RawIoHandle) -> Result<usize, Errno> {
        let RawIoHandle::Virtual { id, generation } = raw else {
            return Err(Errno::ENOTSOCK);
        };
        if (id & u32::from(NET_HANDLE_TAG)) == 0 {
            return Err(Errno::ENOTSOCK);
        }
        let idx = (id & !u32::from(NET_HANDLE_TAG)) as usize;
        let s = self.sockets.get(idx).ok_or(Errno::EBADF)?;
        if s.kind == SockKind::Free || s.node_id != node_id || u32::from(s.generation) != generation
        {
            return Err(Errno::EBADF);
        }
        Ok(idx)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn alloc_packet(&mut self, dst_sock: u16, dst_gen: u16, data: &[u8]) -> Option<u32> {
        if self.free_pkt_head == NONE_PKT || data.len() > MAX_PACKET_BYTES {
            return None;
        }
        let idx = self.free_pkt_head;
        let next = self.packets.get_mut(idx as usize).map_or(NONE_PKT, |p| {
            let n = p.next;
            p.in_use = true;
            p.next = NONE_PKT;
            p.dst_sock = dst_sock;
            p.dst_gen = dst_gen;
            p.len = data.len() as u16;
            n
        });
        if let Some(p_buf) = self.pkt_buffers.get_mut(idx as usize)
            && let Some(dst) = p_buf.get_mut(..data.len())
        {
            dst.copy_from_slice(data);
        }
        self.free_pkt_head = next;
        Some(idx)
    }

    fn free_packet(&mut self, pkt_idx: u32) {
        if pkt_idx == NONE_PKT {
            return;
        }
        if let Some(p) = self.packets.get_mut(pkt_idx as usize)
            && p.in_use
        {
            p.in_use = false;
            p.next = self.free_pkt_head;
            self.free_pkt_head = pkt_idx;
        }
    }
}
