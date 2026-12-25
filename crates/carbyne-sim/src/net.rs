#![forbid(unsafe_code)]

use core::cell::RefCell;

use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::SlotKey;
use carbyne_io::{
    CompletionFlags, OpDescriptor, RawIoHandle, ShutdownHow, TcpConn, TcpListenerCap, UdpSock,
};
use carbyne_net::{
    IpAddr, IpVersion, Ipv4Addr, Ipv6Addr, SockAddrStorage, SocketAddr, SocketAddrV4, SocketAddrV6,
};
use carbyne_sys::{ErrorKind, OsError};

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

    /// Nobody listens on the port that connected socket `dst_sock` sent to (ICMP port unreachable).
    UdpRefused {
        dst_sock: u16,
        dst_gen: u16,
    },
}

/// Deferred completion emitted by [`SimNet`] for `SimEngine` to deliver into `(node_id, shard_id)`.
#[derive(Debug, Clone, Copy)]
pub struct NetCompletion {
    pub node_id: u16,
    pub shard_id: u16,
    pub op_key: SlotKey,
    pub delay_ns: u64,
    pub result: Result<u32, OsError>,
    pub flags: CompletionFlags,
}

/// Result of a completed readiness wait (`Interest::READABLE`).
pub const POLL_READABLE: u32 = 1;

/// Pending DMA write into a parked receiver's pinned `IoBuf` when bytes arrive asynchronously.
#[derive(Debug, Clone, Copy)]
pub struct NetRxFill {
    pub node_id: u16,
    pub shard_id: u16,
    pub op_key: SlotKey,
    pub sock_idx: u16,
    pub max_len: u32,
    pub is_udp: bool,
    pub with_peer: bool,
    /// A readiness wait: completes without consuming bytes.
    pub poll: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SockKind {
    Free,
    TcpUnbound,
    TcpListener,
    TcpConnecting,
    TcpEstablished,
    TcpClosing,
    Udp,
}

#[derive(Clone, Copy)]
struct PendingWaiter {
    node_id: u16,
    shard_id: u16,
    op_key: SlotKey,
    req_len: u32,
    multishot: bool,
    with_peer: bool,
    poll: bool,
}

#[derive(Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
struct SocketEntry {
    kind: SockKind,
    generation: u16,
    node_id: u16,
    local_port: u16,
    peer_sock: u16,
    peer_gen: u16,
    peer_node: u16,
    /// The only address a connected UDP socket exchanges datagrams with.
    udp_peer: Option<SocketAddr>,
    ipv6_only: Option<bool>,
    peer_is_ipv6: bool,
    coalesce_next_read: bool,
    owns_ephemeral_port: bool,
    shutdown_rd: bool,
    shutdown_wr: bool,
    peer_eof: bool,
    rst_err: Option<OsError>,
    last_tx_deliver_ns: u64,
    rx_head: usize,
    rx_len: usize,
    pending_rx_head: u32,
    pending_rx_tail: u32,
    pending_rx_off: u16,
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
            udp_peer: None,
            ipv6_only: None,
            peer_is_ipv6: false,
            coalesce_next_read: false,
            owns_ephemeral_port: false,
            shutdown_rd: false,
            shutdown_wr: false,
            peer_eof: false,
            rst_err: None,
            last_tx_deliver_ns: 0,
            rx_head: 0,
            rx_len: 0,
            pending_rx_head: NONE_PKT,
            pending_rx_tail: NONE_PKT,
            pending_rx_off: 0,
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
    is_fin: bool,
    next: u32,
    src_sock: u16,
    src_gen: u16,
    dst_sock: u16,
    dst_gen: u16,
    len: u16,
    src_addr: SocketAddr,
}

/// Action step produced by `SimNet` during submission or wire-event processing.
#[derive(Debug, Clone, Copy)]
pub struct NetStepOutput {
    pub wire_events: [(u64, NetWireEvent); 36],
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
            ); 36],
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

/// Multi-node hostile TCP + UDP virtual network stack (`carbyne::sim::SimNet`).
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
            (link_bytes, carbyne_alloc::Align::of::<LinkPolicy>()),
            (u16_nodes_bytes, carbyne_alloc::Align::of::<u16>()),
            (u16_nodes_bytes, carbyne_alloc::Align::of::<u16>()),
            (sock_bytes, carbyne_alloc::Align::of::<SocketEntry>()),
            (
                rx_bytes,
                carbyne_alloc::Align::of::<[u8; SOCK_RX_BUF_BYTES]>(),
            ),
            (pkt_meta_bytes, carbyne_alloc::Align::of::<PacketSlot>()),
            (
                pkt_buf_bytes,
                carbyne_alloc::Align::of::<[u8; MAX_PACKET_BYTES]>(),
            ),
        ])?;

        let links = arena.alloc_copied(link_cap, LinkPolicy::default())?;
        let next_ephemeral_offset = arena.alloc_zeroed::<u16>(nodes)?;
        let ephemeral_in_use = arena.alloc_zeroed::<u16>(nodes)?;
        let sockets = arena.alloc_copied(sock_cap, SocketEntry::empty())?;
        let rx_buffers = arena.alloc_zeroed::<[u8; SOCK_RX_BUF_BYTES]>(sock_cap)?;

        let packets = arena.alloc_with(pkt_cap, |i| PacketSlot {
            in_use: false,
            is_fin: false,
            next: if i + 1 < pkt_cap {
                (i + 1) as u32
            } else {
                NONE_PKT
            },
            src_sock: NONE_SOCK,
            src_gen: 0,
            dst_sock: NONE_SOCK,
            dst_gen: 0,
            len: 0,
            src_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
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

    /// Canonical virtual IPv6 ULA address `fd00::(node_id + 1)` assigned to `node_id`.
    #[must_use]
    #[inline]
    pub const fn node_ipv6(node_id: u16) -> IpAddr {
        let n = node_id.saturating_add(1);
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, n))
    }

    /// Canonical virtual IPv6 [`SocketAddr`] for `(node_id, port)`.
    #[must_use]
    #[inline]
    pub const fn node_addr_v6(node_id: u16, port: u16) -> SocketAddr {
        let n = node_id.saturating_add(1);
        SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, n),
            port,
            0,
            0,
        ))
    }

    /// Configures extra directional wire latency on `(src_node -> dst_node)`.
    pub fn set_link_latency(
        &mut self,
        src_node: u16,
        dst_node: u16,
        extra_latency: carbyne_time::Duration,
    ) {
        if let Some(lp) = self.link_mut(src_node, dst_node) {
            lp.extra_latency_ns = extra_latency.as_nanos();
        }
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

    /// Flushes any TCP stream segments (and queued `FIN` markers) held behind a healed `Blackhole` partition.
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
                    matches!(s.kind, SockKind::TcpEstablished | SockKind::TcpClosing)
                        && s.blocked_tx_head != NONE_PKT,
                )
            }) else {
                continue;
            };

            if !has_blocked || self.link_state(src_node, dst_node) != LinkState::Up {
                continue;
            }

            while emitted < out.len() {
                let Some(ev_pair) = self.pop_one_blocked_tx(idx, at_ns, src_node, dst_node, faults)
                else {
                    break;
                };

                if let Some(dst) = out.get_mut(emitted) {
                    *dst = ev_pair;
                    emitted += 1;
                }
            }

            if let Some(s) = self.sockets.get_mut(idx)
                && s.kind == SockKind::TcpClosing
                && s.blocked_tx_head == NONE_PKT
            {
                let gen_keep = s.generation;
                *s = SocketEntry::empty();
                s.generation = gen_keep;
            }

            if emitted >= out.len() {
                break;
            }
        }

        emitted
    }

    fn pop_one_blocked_tx(
        &mut self,
        sock_idx: usize,
        at_ns: u64,
        src_node: u16,
        dst_node: u16,
        faults: &mut FaultController<'_>,
    ) -> Option<(u64, NetWireEvent)> {
        let pkt_idx = self
            .sockets
            .get(sock_idx)
            .map_or(NONE_PKT, |s| s.blocked_tx_head);
        if pkt_idx == NONE_PKT {
            return None;
        }

        let (next_pkt, dst_sock, dst_gen, is_fin) =
            self.packets.get_mut(pkt_idx as usize).map(|p| {
                let n = p.next;
                p.next = NONE_PKT;
                (n, p.dst_sock, p.dst_gen, p.is_fin)
            })?;

        let raw_lat = self.sample_wire_latency(src_node, dst_node, faults);
        let deliver_ns = if let Some(s) = self.sockets.get_mut(sock_idx) {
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

        if is_fin {
            self.free_packet(pkt_idx);
            Some((deliver_ns, NetWireEvent::TcpFin { dst_sock, dst_gen }))
        } else {
            Some((
                deliver_ns,
                NetWireEvent::TcpData {
                    dst_sock,
                    dst_gen,
                    pkt_idx,
                },
            ))
        }
    }

    /// Binds a dual-stack listening TCP socket on `(node_id, port)` (`port == 0` assigns an ephemeral port).
    pub fn bind_tcp_listener(
        &mut self,
        node_id: u16,
        port: u16,
    ) -> Result<(TcpListenerCap, SocketAddr), OsError> {
        self.bind_tcp_listener_inner(node_id, port, None)
    }

    /// Binds an IPv6-only (`IPV6_V6ONLY = 1`) listening TCP socket on `(node_id, port)`.
    pub fn bind_tcp_listener_v6(
        &mut self,
        node_id: u16,
        port: u16,
    ) -> Result<(TcpListenerCap, SocketAddr), OsError> {
        self.bind_tcp_listener_inner(node_id, port, Some(true))
    }

    /// Binds an address-family-isolated listening TCP socket (`IpVersion::V4` for `AF_INET`,
    /// `IpVersion::V6` for `AF_INET6` `IPV6_V6ONLY`).
    pub fn bind_tcp_listener_typed(
        &mut self,
        node_id: u16,
        port: u16,
        version: IpVersion,
    ) -> Result<(TcpListenerCap, SocketAddr), OsError> {
        self.bind_tcp_listener_inner(node_id, port, Some(version.is_v6()))
    }

    fn bind_tcp_listener_inner(
        &mut self,
        node_id: u16,
        port: u16,
        ipv6_only: Option<bool>,
    ) -> Result<(TcpListenerCap, SocketAddr), OsError> {
        let (bound_port, is_eph) = if port == 0 {
            (self.alloc_ephemeral_port(node_id, true)?, true)
        } else {
            if self.port_in_use_family(node_id, port, true, ipv6_only) {
                return Err(OsError::from_sim(ErrorKind::AddrInUse));
            }

            (port, false)
        };

        let Ok((idx, generation)) = self.alloc_socket(node_id, SockKind::TcpListener, bound_port)
        else {
            if is_eph && let Some(used) = self.ephemeral_in_use.get_mut(node_id as usize) {
                *used = used.saturating_sub(1);
            }

            return Err(OsError::from_sim(ErrorKind::TooManyOpenFiles));
        };

        if let Some(s) = self.sockets.get_mut(idx as usize) {
            s.owns_ephemeral_port = is_eph;
            s.ipv6_only = ipv6_only;
        }

        let raw = RawIoHandle::unpack_virtual_u32(RawIoHandle::pack_virtual_u32(
            idx | NET_HANDLE_TAG,
            generation,
        ));

        let addr = if ipv6_only == Some(true) {
            Self::node_addr_v6(node_id, bound_port)
        } else {
            Self::node_addr(node_id, bound_port)
        };

        Ok((TcpListenerCap::from_raw(raw), addr))
    }

    /// Creates a dual-stack unbound client TCP stream socket on `node_id` ready for `ctx.connect(...)`.
    pub fn open_tcp_socket(&mut self, node_id: u16) -> Result<TcpConn, OsError> {
        let (idx, generation) = self.alloc_socket(node_id, SockKind::TcpUnbound, 0)?;
        let raw = RawIoHandle::unpack_virtual_u32(RawIoHandle::pack_virtual_u32(
            idx | NET_HANDLE_TAG,
            generation,
        ));

        Ok(TcpConn::from_raw(raw))
    }

    /// Creates an address-family-isolated client TCP stream socket (`AF_INET` or `AF_INET6` `IPV6_V6ONLY`).
    pub fn open_tcp_socket_typed(
        &mut self,
        node_id: u16,
        version: IpVersion,
    ) -> Result<TcpConn, OsError> {
        let (idx, generation) = self.alloc_socket(node_id, SockKind::TcpUnbound, 0)?;
        if let Some(s) = self.sockets.get_mut(idx as usize) {
            s.ipv6_only = Some(version.is_v6());
        }

        let raw = RawIoHandle::unpack_virtual_u32(RawIoHandle::pack_virtual_u32(
            idx | NET_HANDLE_TAG,
            generation,
        ));

        Ok(TcpConn::from_raw(raw))
    }

    /// Binds a dual-stack UDP socket on `(node_id, port)` (`port == 0` assigns an ephemeral port).
    pub fn bind_udp_socket(
        &mut self,
        node_id: u16,
        port: u16,
    ) -> Result<(UdpSock, SocketAddr), OsError> {
        self.bind_udp_socket_inner(node_id, port, None)
    }

    /// Binds an IPv6-only (`IPV6_V6ONLY = 1`) UDP socket on `(node_id, port)`.
    pub fn bind_udp_socket_v6(
        &mut self,
        node_id: u16,
        port: u16,
    ) -> Result<(UdpSock, SocketAddr), OsError> {
        self.bind_udp_socket_inner(node_id, port, Some(true))
    }

    /// Binds an address-family-isolated UDP socket (`IpVersion::V4` for `AF_INET`,
    /// `IpVersion::V6` for `AF_INET6` `IPV6_V6ONLY`).
    pub fn bind_udp_socket_typed(
        &mut self,
        node_id: u16,
        port: u16,
        version: IpVersion,
    ) -> Result<(UdpSock, SocketAddr), OsError> {
        self.bind_udp_socket_inner(node_id, port, Some(version.is_v6()))
    }

    fn bind_udp_socket_inner(
        &mut self,
        node_id: u16,
        port: u16,
        ipv6_only: Option<bool>,
    ) -> Result<(UdpSock, SocketAddr), OsError> {
        let (bound_port, is_eph) = if port == 0 {
            (self.alloc_ephemeral_port(node_id, false)?, true)
        } else {
            if self.port_in_use_family(node_id, port, false, ipv6_only) {
                return Err(OsError::from_sim(ErrorKind::AddrInUse));
            }

            (port, false)
        };

        let Ok((idx, generation)) = self.alloc_socket(node_id, SockKind::Udp, bound_port) else {
            if is_eph && let Some(used) = self.ephemeral_in_use.get_mut(node_id as usize) {
                *used = used.saturating_sub(1);
            }

            return Err(OsError::from_sim(ErrorKind::TooManyOpenFiles));
        };

        if let Some(s) = self.sockets.get_mut(idx as usize) {
            s.owns_ephemeral_port = is_eph;
            s.ipv6_only = ipv6_only;
        }

        let raw = RawIoHandle::unpack_virtual_u32(RawIoHandle::pack_virtual_u32(
            idx | NET_HANDLE_TAG,
            generation,
        ));

        let addr = if ipv6_only == Some(true) {
            Self::node_addr_v6(node_id, bound_port)
        } else {
            Self::node_addr(node_id, bound_port)
        };

        Ok((UdpSock::from_raw(raw), addr))
    }

    /// Opens a UDP socket on an ephemeral port of `node_id`, connected to `peer`.
    pub fn connect_udp_socket(
        &mut self,
        node_id: u16,
        peer: SocketAddr,
    ) -> Result<UdpSock, OsError> {
        let (sock, _) = self.bind_udp_socket_typed(node_id, 0, peer.version())?;
        let idx = self.lookup_sock_index(node_id, sock.raw_handle())?;
        if let Some(s) = self.sockets.get_mut(idx) {
            s.udp_peer = Some(peer);
        }

        Ok(sock)
    }

    fn udp_peer(&self, node_id: u16, sock: RawIoHandle) -> Option<SocketAddr> {
        let idx = self.lookup_sock_index(node_id, sock).ok()?;
        self.sockets.get(idx)?.udp_peer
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
                if let Some(peer) = self.udp_peer(node_id, sock) {
                    self.submit_send_to(
                        node_id, shard_id, at_ns, op_key, sock, peer, len, dma_in, faults, &mut out,
                    );
                } else {
                    self.submit_send(
                        node_id, shard_id, at_ns, op_key, sock, len, zero_copy, dma_in, faults,
                        &mut out,
                    );
                }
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
            // As on Darwin. Linux allows it.
            OpDescriptor::SendTo { sock, .. } if self.udp_peer(node_id, sock).is_some() => {
                out.push_comp(NetCompletion {
                    node_id,
                    shard_id,
                    op_key,
                    delay_ns: 1,
                    result: Err(OsError::from_sim(ErrorKind::AlreadyExists)),
                    flags: CompletionFlags::NONE,
                });
            }
            OpDescriptor::SendTo {
                sock, peer, len, ..
            } => {
                self.submit_send_to(
                    node_id, shard_id, at_ns, op_key, sock, peer, len, dma_in, faults, &mut out,
                );
            }
            OpDescriptor::RecvFrom {
                sock,
                len,
                with_peer,
                ..
            } => {
                self.submit_recv_from(
                    node_id, shard_id, op_key, sock, len, with_peer, dma_out, &mut out,
                );
            }
            OpDescriptor::PollAdd { handle, .. } => {
                self.submit_poll(node_id, shard_id, op_key, handle, &mut out);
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
                    result: Err(OsError::from_sim(ErrorKind::BadHandle)),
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
                let client_info = self
                    .sockets
                    .get(client_sock as usize)
                    .filter(|s| s.generation == client_gen && s.kind == SockKind::TcpConnecting)
                    .map(|s| (s.node_id, s.peer_is_ipv6));
                let Some((c_node, is_ipv6)) = client_info else {
                    return out;
                };

                let listener_idx = self.find_listener(dst_node, dst_port, is_ipv6);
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

                if self.link_state(dst_node, c_node) == LinkState::Reject {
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
                            result: Err(OsError::from_sim(ErrorKind::ConnectionRefused)),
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
                let (src_sock, src_gen, pkt_len) = self
                    .packets
                    .get(pkt_idx as usize)
                    .map_or((NONE_SOCK, 0, 0), |p| {
                        (p.src_sock, p.src_gen, p.len as usize)
                    });

                let sock_state = self.sockets.get(dst_sock as usize).map(|s| {
                    (
                        s.generation == dst_gen && s.kind == SockKind::TcpEstablished,
                        s.shutdown_rd,
                        s.rx_len > 0,
                    )
                });

                let Some((alive_conn, shut_rd, had_rx)) = sock_state else {
                    self.free_packet(pkt_idx);
                    return out;
                };

                if !alive_conn {
                    self.free_packet(pkt_idx);
                    if src_sock != NONE_SOCK {
                        out.push_wire(
                            at_ns.saturating_add(1),
                            NetWireEvent::TcpRst {
                                dst_sock: src_sock,
                                dst_gen: src_gen,
                            },
                        );
                    }

                    return out;
                }

                if shut_rd {
                    self.free_packet(pkt_idx);
                    return out;
                }

                if pkt_len > 0 {
                    if had_rx {
                        let c_ppm = faults.profile().tcp_coalesce_ppm;
                        if faults.decide_ppm(
                            FaultKind::NetTcpCoalesce,
                            c_ppm,
                            at_ns,
                            0,
                            u64::from(dst_sock),
                        ) && let Some(s) = self.sockets.get_mut(dst_sock as usize)
                        {
                            s.coalesce_next_read = true;
                        }
                    }

                    let has_pending = self
                        .sockets
                        .get(dst_sock as usize)
                        .is_some_and(|s| s.pending_rx_head != NONE_PKT);
                    if has_pending {
                        self.enqueue_pending_rx_pkt(dst_sock as usize, pkt_idx, 0);
                    } else {
                        let written = self.append_rx_from_pkt(
                            dst_sock as usize,
                            pkt_idx as usize,
                            0,
                            pkt_len,
                        );

                        if written < pkt_len {
                            #[allow(clippy::cast_possible_truncation)]
                            self.enqueue_pending_rx_pkt(dst_sock as usize, pkt_idx, written as u16);
                        } else {
                            self.free_packet(pkt_idx);
                        }
                    }
                } else {
                    self.free_packet(pkt_idx);
                }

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
                        with_peer: false,
                        poll: w.poll,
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
                                with_peer: false,
                                poll: w.poll,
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
                    s.rst_err = Some(OsError::from_sim(ErrorKind::ConnectionReset));
                    if let Some(w) = s.wait_connect.take() {
                        out.push_comp(NetCompletion {
                            node_id: w.node_id,
                            shard_id: w.shard_id,
                            op_key: w.op_key,
                            delay_ns: 0,
                            result: Err(OsError::from_sim(ErrorKind::ConnectionReset)),
                            flags: CompletionFlags::NONE,
                        });
                    }

                    if s.rx_len == 0
                        && let Some(w) = s.wait_recv.take()
                    {
                        out.push_comp(NetCompletion {
                            node_id: w.node_id,
                            shard_id: w.shard_id,
                            op_key: w.op_key,
                            delay_ns: 0,
                            result: Err(OsError::from_sim(ErrorKind::ConnectionReset)),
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
                let Some(&PacketSlot {
                    src_addr,
                    src_sock,
                    src_gen,
                    ..
                }) = self.packets.get(pkt_idx as usize)
                else {
                    return out;
                };

                let Some(u_idx) = self.find_udp_socket(dst_node, dst_port, src_addr) else {
                    self.free_packet(pkt_idx);
                    if let Some(src_node) = self.sockets.get(src_sock as usize).map(|s| s.node_id)
                        && self.link_state(dst_node, src_node) == LinkState::Up
                    {
                        let lat = self.sample_wire_latency(dst_node, src_node, faults);
                        out.push_wire(
                            at_ns.saturating_add(lat),
                            NetWireEvent::UdpRefused {
                                dst_sock: src_sock,
                                dst_gen: src_gen,
                            },
                        );
                    }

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
                        with_peer: w.with_peer,
                        poll: w.poll,
                    });
                }
            }
            NetWireEvent::UdpRefused { dst_sock, dst_gen } => {
                if let Some(s) = self.sockets.get_mut(dst_sock as usize)
                    && s.generation == dst_gen
                    && s.udp_peer.is_some()
                {
                    let refused = OsError::from_sim(ErrorKind::ConnectionRefused);
                    if let Some(w) = s.wait_recv.take() {
                        out.push_comp(NetCompletion {
                            node_id: w.node_id,
                            shard_id: w.shard_id,
                            op_key: w.op_key,
                            delay_ns: 0,
                            result: Err(refused),
                            flags: CompletionFlags::NONE,
                        });
                    } else {
                        s.rst_err = Some(refused);
                    }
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
    ) -> Result<u32, OsError> {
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

            let copied = self.copy_udp_packet_to_dma(p_idx, fill.max_len, fill.with_peer, dma_out);
            self.free_packet(p_idx);
            return copied;
        }

        let force_coalesce = self
            .sockets
            .get_mut(s_idx)
            .is_some_and(|s| core::mem::replace(&mut s.coalesce_next_read, false));
        if force_coalesce {
            self.replenish_rx_from_pending(s_idx);
        }

        let (avail, node_id, peer_eof, rst) =
            self.sockets.get(s_idx).map_or((0, 0, true, None), |s| {
                (s.rx_len, s.node_id, s.peer_eof, s.rst_err)
            });

        if avail == 0 {
            if let Some(err) = rst {
                return Err(err);
            }

            return if peer_eof {
                Ok(0)
            } else {
                Err(OsError::from_sim(ErrorKind::WouldBlock))
            };
        }

        let cap = avail.min(fill.max_len as usize).min(dma_out.len());
        let split_ppm = faults.profile().tcp_split_ppm;
        let take_n = if !force_coalesce
            && cap > 1
            && faults.decide_ppm(
                FaultKind::NetTcpSplit,
                split_ppm,
                at_ns,
                node_id,
                cap as u64,
            ) {
            let mut aux = faults.aux_rng((s_idx as u64) ^ 0x5011_7000);
            match aux.range_u64(4).unwrap_or(0) {
                0 => 1,
                1 => 7.min(cap - 1).max(1),
                _ => 1 + (aux.range_u64((cap - 1) as u64).unwrap_or(0) as usize),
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
                mut prx_cur,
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
                let prx = s.pending_rx_head;
                let uq = s.udp_q;
                let uh = s.udp_head;
                let ul = s.udp_len;
                let gen_keep = s.generation;
                *s = SocketEntry::empty();
                s.generation = gen_keep;
                (true, ps, pg, pn, bh, prx, uq, uh, ul)
            } else {
                (
                    false,
                    NONE_SOCK,
                    0,
                    0,
                    NONE_PKT,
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

            while prx_cur != NONE_PKT {
                let next = self
                    .packets
                    .get(prx_cur as usize)
                    .map_or(NONE_PKT, |p| p.next);
                self.free_packet(prx_cur);
                prx_cur = next;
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
                result: Err(OsError::from_sim(ErrorKind::BadHandle)),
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
                result: Err(OsError::from_sim(ErrorKind::InvalidInput)),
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
                with_peer: false,
                poll: false,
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
                result: Err(OsError::from_sim(ErrorKind::BadHandle)),
                flags: CompletionFlags::NONE,
            });

            return;
        };

        if self
            .sockets
            .get(s_idx)
            .and_then(|s| s.ipv6_only)
            .is_some_and(|v6| v6 != peer.is_ipv6())
        {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(OsError::from_sim(ErrorKind::Unsupported)),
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
                result: Err(OsError::from_sim(ErrorKind::NetworkUnreachable)),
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
                result: Err(OsError::from_sim(ErrorKind::AlreadyExists)),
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
                result: Err(OsError::from_sim(ErrorKind::Busy)),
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
                    result: Err(OsError::from_sim(ErrorKind::AddrNotAvailable)),
                    flags: CompletionFlags::NONE,
                });

                return;
            };

            if let Some(s) = self.sockets.get_mut(s_idx) {
                s.local_port = eph;
                s.owns_ephemeral_port = true;
            }
        }

        let link_st = self.link_state(node_id, dst_node);
        if link_st == LinkState::Reject {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(OsError::from_sim(ErrorKind::ConnectionRefused)),
                flags: CompletionFlags::NONE,
            });

            return;
        }

        let c_gen = if let Some(s) = self.sockets.get_mut(s_idx) {
            s.kind = SockKind::TcpConnecting;
            s.peer_node = dst_node;
            s.peer_is_ipv6 = peer.is_ipv6();

            s.wait_connect = Some(PendingWaiter {
                node_id,
                shard_id,
                op_key,
                req_len: 0,
                multishot: false,
                with_peer: false,
                poll: false,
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
                result: Err(OsError::from_sim(ErrorKind::BadHandle)),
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
                result: Err(OsError::from_sim(ErrorKind::NotConnected)),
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
                result: Err(OsError::from_sim(ErrorKind::BrokenPipe)),
                flags: CompletionFlags::NONE,
            });

            return;
        }

        // Optional hostile RST injection on live socket.
        let rst_ppm = faults.profile().net_rst_ppm;
        if faults.decide_ppm(FaultKind::NetReset, rst_ppm, at_ns, node_id, s_idx as u64) {
            if let Some(s) = self.sockets.get_mut(s_idx) {
                s.rst_err = Some(OsError::from_sim(ErrorKind::ConnectionReset));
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
                result: Err(OsError::from_sim(ErrorKind::ConnectionReset)),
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
                result: Err(OsError::from_sim(ErrorKind::ConnectionReset)),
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

        let src_gen = self.sockets.get(s_idx).map_or(0, |s| s.generation);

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
            let mut aux = faults.aux_rng((s_idx as u64) ^ 0x5348_5254);
            1 + (aux.range_u64((max_bytes - 1) as u64).unwrap_or(0) as usize)
        } else {
            max_bytes
        };

        let Some(pkt_idx) = self.alloc_packet(
            s_idx as u16,
            src_gen,
            peer_sock,
            peer_gen,
            false,
            dma_in.get(..xfer).unwrap_or(&[]),
        ) else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(OsError::from_sim(ErrorKind::OutOfMemory)),
                flags: CompletionFlags::NONE,
            });

            return;
        };

        let bitflip_ppm = faults.profile().net_bitflip_ppm;
        if bitflip_ppm > 0
            && xfer > 0
            && faults.decide_ppm(
                FaultKind::NetBitFlip,
                bitflip_ppm,
                at_ns,
                node_id,
                xfer as u64,
            )
        {
            self.inject_packet_bitflip(pkt_idx, faults);
        }

        let mut notif_delay_ns = 10u64;
        if link_st == LinkState::Blackhole {
            // Buffer into socket's unacked TX queue while link is Blackholed (delivers in-order if healed!).
            self.enqueue_blocked_tx_pkt(s_idx, pkt_idx);
        } else {
            // Drain any residual `blocked_tx` segments first if link transitioned `Blackhole -> Up` directly!
            while out.wire_len + 1 < out.wire_events.len() {
                let Some((d_ns, w_ev)) =
                    self.pop_one_blocked_tx(s_idx, at_ns, node_id, peer_node, faults)
                else {
                    break;
                };

                out.push_wire(d_ns, w_ev);
            }

            if self
                .sockets
                .get(s_idx)
                .is_some_and(|s| s.blocked_tx_head != NONE_PKT)
            {
                self.enqueue_blocked_tx_pkt(s_idx, pkt_idx);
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
                result: Err(OsError::from_sim(ErrorKind::Unsupported)),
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
                result: Err(OsError::from_sim(ErrorKind::BadHandle)),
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

        if kind != SockKind::TcpEstablished {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(OsError::from_sim(ErrorKind::NotConnected)),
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

        if rx_len > 0 || peer_eof || rst_err.is_some() {
            let res = self.fulfill_rx_fill(
                at_ns,
                NetRxFill {
                    node_id,
                    shard_id,
                    op_key,
                    sock_idx: s_idx as u16,
                    max_len: len,
                    is_udp: false,
                    with_peer: false,
                    poll: false,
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
                with_peer: false,
                poll: false,
            });
        }
    }

    /// Readiness wait on an established TCP socket: completes once a `recv` would not park.
    fn submit_poll(
        &mut self,
        node_id: u16,
        shard_id: u16,
        op_key: SlotKey,
        sock: RawIoHandle,
        out: &mut NetStepOutput,
    ) {
        let state = self
            .lookup_sock_index(node_id, sock)
            .ok()
            .and_then(|s_idx| self.sockets.get_mut(s_idx))
            .filter(|s| s.kind == SockKind::TcpEstablished);
        let Some(s) = state else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(OsError::from_sim(ErrorKind::BadHandle)),
                flags: CompletionFlags::NONE,
            });

            return;
        };

        if s.shutdown_rd || s.rx_len > 0 || s.peer_eof || s.rst_err.is_some() {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Ok(POLL_READABLE),
                flags: CompletionFlags::NONE,
            });

            return;
        }

        s.wait_recv = Some(PendingWaiter {
            node_id,
            shard_id,
            op_key,
            req_len: 0,
            multishot: false,
            with_peer: false,
            poll: true,
        });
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
                result: Err(OsError::from_sim(ErrorKind::BadHandle)),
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
                result: Err(OsError::from_sim(ErrorKind::InvalidInput)),
                flags: CompletionFlags::NONE,
            });

            return;
        }

        if self.report_udp_refusal(node_id, shard_id, op_key, s_idx, out) {
            return;
        }

        if self
            .sockets
            .get(s_idx)
            .and_then(|s| s.ipv6_only)
            .is_some_and(|v6| v6 != peer.is_ipv6())
        {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(OsError::from_sim(ErrorKind::Unsupported)),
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
                result: Err(OsError::from_sim(ErrorKind::NetworkUnreachable)),
                flags: CompletionFlags::NONE,
            });

            return;
        };

        let req_xfer = (len as usize).min(dma_in.len());
        if req_xfer > MAX_PACKET_BYTES {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(OsError::from_sim(ErrorKind::MessageTooLarge)),
                flags: CompletionFlags::NONE,
            });

            return;
        }

        let xfer = req_xfer;
        let link_st = self.link_state(node_id, dst_node);
        if link_st == LinkState::Reject {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(OsError::from_sim(ErrorKind::NetworkUnreachable)),
                flags: CompletionFlags::NONE,
            });

            return;
        }

        // Only connected sockets hear back about a closed port.
        let (src_port, src_sock, src_gen) =
            self.sockets
                .get(s_idx)
                .map_or((0, NONE_SOCK, 0), |s| match s.udp_peer {
                    Some(_) => (s.local_port, s_idx as u16, s.generation),
                    None => (s.local_port, NONE_SOCK, 0),
                });
        let src_addr = match peer {
            SocketAddr::V4(v4) => {
                let ip = if v4.ip().is_loopback() {
                    Ipv4Addr::LOCALHOST
                } else {
                    match Self::node_ip(node_id) {
                        IpAddr::V4(ip4) => ip4,
                        IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
                    }
                };

                SocketAddr::V4(SocketAddrV4::new(ip, src_port))
            }
            SocketAddr::V6(v6) => {
                let ip = if v6.ip().is_loopback() {
                    Ipv6Addr::LOCALHOST
                } else {
                    match Self::node_ipv6(node_id) {
                        IpAddr::V6(ip6) => ip6,
                        IpAddr::V4(_) => Ipv6Addr::LOCALHOST,
                    }
                };

                SocketAddr::V6(SocketAddrV6::new(ip, src_port, 0, 0))
            }
        };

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
            && let Some(pkt_idx) = self.alloc_packet(
                src_sock,
                src_gen,
                NONE_SOCK,
                0,
                false,
                dma_in.get(..xfer).unwrap_or(&[]),
            )
        {
            if let Some(pkt) = self.packets.get_mut(pkt_idx as usize) {
                pkt.src_addr = src_addr;
            }

            let bitflip_ppm = faults.profile().net_bitflip_ppm;
            if bitflip_ppm > 0
                && xfer > 0
                && faults.decide_ppm(
                    FaultKind::NetBitFlip,
                    bitflip_ppm,
                    at_ns,
                    node_id,
                    xfer as u64,
                )
            {
                self.inject_packet_bitflip(pkt_idx, faults);
            }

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
            ) && let Some(dup_pkt) = self.alloc_packet(
                src_sock,
                src_gen,
                NONE_SOCK,
                0,
                false,
                dma_in.get(..xfer).unwrap_or(&[]),
            ) {
                if let Some(pkt) = self.packets.get_mut(dup_pkt as usize) {
                    pkt.src_addr = src_addr;
                }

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

    /// Fails the next operation on a connected socket whose peer refused a datagram.
    fn report_udp_refusal(
        &mut self,
        node_id: u16,
        shard_id: u16,
        op_key: SlotKey,
        s_idx: usize,
        out: &mut NetStepOutput,
    ) -> bool {
        let Some(err) = self.sockets.get_mut(s_idx).and_then(|s| s.rst_err.take()) else {
            return false;
        };

        out.push_comp(NetCompletion {
            node_id,
            shard_id,
            op_key,
            delay_ns: 1,
            result: Err(err),
            flags: CompletionFlags::NONE,
        });
        true
    }

    #[allow(clippy::too_many_arguments, clippy::cast_possible_truncation)]
    fn submit_recv_from(
        &mut self,
        node_id: u16,
        shard_id: u16,
        op_key: SlotKey,
        sock: RawIoHandle,
        len: u32,
        with_peer: bool,
        dma_out: &mut [u8],
        out: &mut NetStepOutput,
    ) {
        let Ok(s_idx) = self.lookup_sock_index(node_id, sock) else {
            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result: Err(OsError::from_sim(ErrorKind::BadHandle)),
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
                result: Err(OsError::from_sim(ErrorKind::InvalidInput)),
                flags: CompletionFlags::NONE,
            });

            return;
        };

        if self.report_udp_refusal(node_id, shard_id, op_key, s_idx, out) {
            return;
        }

        if ready {
            let p_opt = self.sockets.get_mut(s_idx).and_then(|s| {
                let p = s.udp_q.get(s.udp_head).copied()?;
                s.udp_head = (s.udp_head + 1) % UDP_QUEUE_CAP;
                s.udp_len -= 1;
                Some(p)
            });

            let result = p_opt.map_or(Ok(0), |p_idx| {
                let r = self.copy_udp_packet_to_dma(p_idx, len, with_peer, dma_out);
                self.free_packet(p_idx);
                r
            });

            out.push_comp(NetCompletion {
                node_id,
                shard_id,
                op_key,
                delay_ns: 1,
                result,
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
                with_peer,
                poll: false,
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
                result: Err(OsError::from_sim(ErrorKind::BadHandle)),
                flags: CompletionFlags::NONE,
            });

            return;
        };

        let (send_fin, wake_rd_waiter, rx_nonempty) = if let Some(s) = self.sockets.get_mut(s_idx) {
            if s.kind != SockKind::TcpEstablished {
                out.push_comp(NetCompletion {
                    node_id,
                    shard_id,
                    op_key,
                    delay_ns: 1,
                    result: Err(OsError::from_sim(ErrorKind::NotConnected)),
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

            let rd_w = if s.shutdown_rd {
                s.wait_recv.take()
            } else {
                None
            };

            let fin = if !prev_wr && s.shutdown_wr && s.peer_sock != NONE_SOCK {
                Some((s.peer_sock, s.peer_gen, s.peer_node, s.generation))
            } else {
                None
            };

            (fin, rd_w, s.rx_len > 0)
        } else {
            (None, None, false)
        };

        if let Some(w) = wake_rd_waiter {
            if rx_nonempty {
                #[allow(clippy::cast_possible_truncation)]
                out.push_rx_fill(NetRxFill {
                    node_id: w.node_id,
                    shard_id: w.shard_id,
                    op_key: w.op_key,
                    sock_idx: s_idx as u16,
                    max_len: w.req_len,
                    is_udp: false,
                    with_peer: false,
                    poll: w.poll,
                });
            } else {
                out.push_comp(NetCompletion {
                    node_id: w.node_id,
                    shard_id: w.shard_id,
                    op_key: w.op_key,
                    delay_ns: 0,
                    result: Ok(0),
                    flags: CompletionFlags::NONE,
                });
            }
        }

        if let Some((p_sock, p_gen, p_node, src_gen)) = send_fin {
            self.emit_or_queue_tcp_fin(
                s_idx, node_id, src_gen, p_sock, p_gen, p_node, at_ns, faults, out,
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

    #[allow(clippy::too_many_arguments, clippy::cast_possible_truncation)]
    fn emit_or_queue_tcp_fin(
        &mut self,
        s_idx: usize,
        src_node: u16,
        src_gen: u16,
        p_sock: u16,
        p_gen: u16,
        p_node: u16,
        at_ns: u64,
        faults: &mut FaultController<'_>,
        out: &mut NetStepOutput,
    ) {
        let link_st = self.link_state(src_node, p_node);
        if link_st == LinkState::Reject {
            return;
        }

        if link_st == LinkState::Up {
            while out.wire_len + 1 < out.wire_events.len() {
                let Some((d_ns, w_ev)) =
                    self.pop_one_blocked_tx(s_idx, at_ns, src_node, p_node, faults)
                else {
                    break;
                };

                out.push_wire(d_ns, w_ev);
            }
        }

        let still_blocked = link_st == LinkState::Blackhole
            || self
                .sockets
                .get(s_idx)
                .is_some_and(|s| s.blocked_tx_head != NONE_PKT);
        if still_blocked {
            if let Some(fin_pkt) =
                self.alloc_packet(s_idx as u16, src_gen, p_sock, p_gen, true, &[])
            {
                self.enqueue_blocked_tx_pkt(s_idx, fin_pkt);
            }
        } else {
            let lat = self.sample_wire_latency(src_node, p_node, faults);
            let deliver_ns = if let Some(s) = self.sockets.get_mut(s_idx) {
                let d = at_ns
                    .saturating_add(lat)
                    .max(s.last_tx_deliver_ns.saturating_add(1));
                s.last_tx_deliver_ns = d;
                d
            } else {
                at_ns.saturating_add(lat)
            };

            out.push_wire(
                deliver_ns,
                NetWireEvent::TcpFin {
                    dst_sock: p_sock,
                    dst_gen: p_gen,
                },
            );
        }
    }

    #[allow(clippy::too_many_lines)]
    fn close_socket_handle(
        &mut self,
        node_id: u16,
        at_ns: u64,
        handle: RawIoHandle,
        faults: &mut FaultController<'_>,
        out: &mut NetStepOutput,
    ) -> Result<u32, OsError> {
        let s_idx = self.lookup_sock_index(node_id, handle)?;
        let Some((
            kind,
            src_gen,
            peer_sock,
            peer_gen,
            peer_node,
            already_fin,
            unread_data,
            was_eph,
            accept_q_snap,
            accept_head,
            accept_len,
        )) = self.sockets.get(s_idx).map(|s| {
            (
                s.kind,
                s.generation,
                s.peer_sock,
                s.peer_gen,
                s.peer_node,
                s.shutdown_wr,
                s.rx_len > 0 || s.pending_rx_head != NONE_PKT,
                s.owns_ephemeral_port,
                s.accept_q,
                s.accept_head,
                s.accept_len,
            )
        })
        else {
            return Err(OsError::from_sim(ErrorKind::BadHandle));
        };

        if kind == SockKind::TcpClosing {
            return Err(OsError::from_sim(ErrorKind::BadHandle));
        }

        if was_eph && let Some(used) = self.ephemeral_in_use.get_mut(node_id as usize) {
            *used = used.saturating_sub(1);
        }

        // Closing a listener resets and frees every unaccepted connection queued in `accept_q`.
        if kind == SockKind::TcpListener {
            for k in 0..accept_len {
                let pos = (accept_head + k) % ACCEPT_BACKLOG_CAP;
                let Some(&q_srv) = accept_q_snap.get(pos) else {
                    continue;
                };

                if q_srv == NONE_SOCK {
                    continue;
                }

                let q_peer = self.sockets.get_mut(q_srv as usize).map(|qs| {
                    let info = (
                        qs.peer_sock,
                        qs.peer_gen,
                        qs.peer_node,
                        qs.blocked_tx_head,
                        qs.pending_rx_head,
                    );

                    let g = qs.generation;
                    *qs = SocketEntry::empty();
                    qs.generation = g;
                    info
                });

                if let Some((qp_sock, qp_gen, qp_node, mut qb, mut qprx)) = q_peer {
                    while qb != NONE_PKT {
                        let nx = self.packets.get(qb as usize).map_or(NONE_PKT, |p| p.next);
                        self.free_packet(qb);
                        qb = nx;
                    }

                    while qprx != NONE_PKT {
                        let nx = self.packets.get(qprx as usize).map_or(NONE_PKT, |p| p.next);
                        self.free_packet(qprx);
                        qprx = nx;
                    }

                    if qp_sock != NONE_SOCK && self.link_state(node_id, qp_node) == LinkState::Up {
                        let lat = self.sample_wire_latency(node_id, qp_node, faults);
                        out.push_wire(
                            at_ns.saturating_add(lat),
                            NetWireEvent::TcpRst {
                                dst_sock: qp_sock,
                                dst_gen: qp_gen,
                            },
                        );
                    }
                }
            }
        }

        // Clean TCP close with unacknowledged/blackholed outbound bytes enters `TcpClosing` (`FIN_WAIT_1`)
        // until `flush_healed_streams` drains all queued segments + `FIN`!
        if kind == SockKind::TcpEstablished && peer_sock != NONE_SOCK && !unread_data {
            if !already_fin {
                self.emit_or_queue_tcp_fin(
                    s_idx, node_id, src_gen, peer_sock, peer_gen, peer_node, at_ns, faults, out,
                );
            }

            let keep_closing = self
                .sockets
                .get(s_idx)
                .is_some_and(|s| s.blocked_tx_head != NONE_PKT);
            if keep_closing {
                if let Some(s) = self.sockets.get_mut(s_idx) {
                    s.kind = SockKind::TcpClosing;
                    s.owns_ephemeral_port = false;
                    s.shutdown_rd = true;
                    s.shutdown_wr = true;
                    s.wait_recv = None;
                }

                return Ok(0);
            }
        }

        let (mut blk_cur, mut prx_cur, udp_snap, udp_head, udp_len) =
            if let Some(s) = self.sockets.get_mut(s_idx) {
                let bh = s.blocked_tx_head;
                let prx = s.pending_rx_head;
                let uq = s.udp_q;
                let uh = s.udp_head;
                let ul = s.udp_len;
                let gen_keep = s.generation;
                *s = SocketEntry::empty();
                s.generation = gen_keep;
                (bh, prx, uq, uh, ul)
            } else {
                return Err(OsError::from_sim(ErrorKind::BadHandle));
            };

        while blk_cur != NONE_PKT {
            let next = self
                .packets
                .get(blk_cur as usize)
                .map_or(NONE_PKT, |p| p.next);
            self.free_packet(blk_cur);
            blk_cur = next;
        }

        while prx_cur != NONE_PKT {
            let next = self
                .packets
                .get(prx_cur as usize)
                .map_or(NONE_PKT, |p| p.next);
            self.free_packet(prx_cur);
            prx_cur = next;
        }

        for k in 0..udp_len {
            let pos = (udp_head + k) % UDP_QUEUE_CAP;
            if let Some(&p_id) = udp_snap.get(pos) {
                self.free_packet(p_id);
            }
        }

        if kind == SockKind::TcpEstablished
            && peer_sock != NONE_SOCK
            && unread_data
            && self.link_state(node_id, peer_node) == LinkState::Up
        {
            let lat = self.sample_wire_latency(node_id, peer_node, faults);
            out.push_wire(
                at_ns.saturating_add(lat),
                NetWireEvent::TcpRst {
                    dst_sock: peer_sock,
                    dst_gen: peer_gen,
                },
            );
        }

        Ok(0)
    }

    #[allow(clippy::too_many_arguments)]
    fn schedule_syn_ack_reply(
        &mut self,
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
        let deliver_ns = at_ns.saturating_add(lat);
        let is_accepted = accepted && rev_state == LinkState::Up;

        // Anchor server TX FIFO ordering to SYN-ACK so immediate server-first writes
        // cannot overtake SYN-ACK on jittery links before the client enters Established.
        if is_accepted
            && server_sock != NONE_SOCK
            && let Some(srv) = self.sockets.get_mut(server_sock as usize)
        {
            srv.last_tx_deliver_ns = deliver_ns;
        }

        out.push_wire(
            deliver_ns,
            NetWireEvent::TcpSynAck {
                client_sock,
                client_gen,
                server_sock,
                server_gen,
                accepted: is_accepted,
            },
        );
    }

    fn append_rx_from_pkt(
        &mut self,
        sock_idx: usize,
        pkt_idx: usize,
        pkt_off: usize,
        pkt_take: usize,
    ) -> usize {
        let Some((head, cur_len)) = self.sockets.get(sock_idx).map(|s| (s.rx_head, s.rx_len))
        else {
            return 0;
        };

        let space = SOCK_RX_BUF_BYTES.saturating_sub(cur_len);
        let n = pkt_take.min(space);
        if let (Some(p_buf), Some(ring)) = (
            self.pkt_buffers.get(pkt_idx),
            self.rx_buffers.get_mut(sock_idx),
        ) && let Some(src) = p_buf.get(pkt_off..(pkt_off + n))
        {
            for (k, &b) in src.iter().enumerate() {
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

    fn enqueue_blocked_tx_pkt(&mut self, sock_idx: usize, pkt_idx: u32) {
        if let Some(s) = self.sockets.get_mut(sock_idx) {
            let old_t = s.blocked_tx_tail;
            if old_t == NONE_PKT {
                s.blocked_tx_head = pkt_idx;
            } else if let Some(tp) = self.packets.get_mut(old_t as usize) {
                tp.next = pkt_idx;
            }

            s.blocked_tx_tail = pkt_idx;
        }
    }

    fn enqueue_pending_rx_pkt(&mut self, sock_idx: usize, pkt_idx: u32, start_off: u16) {
        if let Some(s) = self.sockets.get_mut(sock_idx) {
            let old_t = s.pending_rx_tail;
            if old_t == NONE_PKT {
                s.pending_rx_head = pkt_idx;
                s.pending_rx_off = start_off;
            } else if let Some(tp) = self.packets.get_mut(old_t as usize) {
                tp.next = pkt_idx;
            }

            s.pending_rx_tail = pkt_idx;
        }
    }

    fn replenish_rx_from_pending(&mut self, sock_idx: usize) {
        while let Some((head_pkt, off_u16, cur_len)) = self
            .sockets
            .get(sock_idx)
            .map(|s| (s.pending_rx_head, s.pending_rx_off, s.rx_len))
        {
            if head_pkt == NONE_PKT || cur_len >= SOCK_RX_BUF_BYTES {
                break;
            }

            let pkt_len = self
                .packets
                .get(head_pkt as usize)
                .map_or(0, |p| p.len as usize);
            let off = off_u16 as usize;
            let rem = pkt_len.saturating_sub(off);
            let take = rem.min(SOCK_RX_BUF_BYTES - cur_len);
            if take > 0 {
                let _ = self.append_rx_from_pkt(sock_idx, head_pkt as usize, off, take);
            }

            let new_off = off + take;
            if new_off >= pkt_len {
                let next_p = self
                    .packets
                    .get_mut(head_pkt as usize)
                    .map_or(NONE_PKT, |p| {
                        let n = p.next;
                        p.next = NONE_PKT;
                        n
                    });

                if let Some(s) = self.sockets.get_mut(sock_idx) {
                    s.pending_rx_head = next_p;
                    s.pending_rx_off = 0;
                    if next_p == NONE_PKT {
                        s.pending_rx_tail = NONE_PKT;
                    }
                }

                self.free_packet(head_pkt);
            } else {
                if let Some(s) = self.sockets.get_mut(sock_idx) {
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        s.pending_rx_off = new_off as u16;
                    }
                }

                break;
            }
        }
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

        self.replenish_rx_from_pending(sock_idx);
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
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() {
                    return Some(caller_node);
                }

                let segs = v6.segments();
                if segs[0] == 0xfd00
                    && segs[1] == 0
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0
                    && segs[5] == 0
                    && segs[6] == 0
                    && segs[7] >= 1
                {
                    let node_id = segs[7] - 1;
                    if node_id < self.cfg.num_nodes {
                        return Some(node_id);
                    }
                }
            }
        }

        None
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

    fn find_listener(&self, node_id: u16, port: u16, is_ipv6: bool) -> Option<usize> {
        self.sockets.iter().position(|s| {
            s.kind == SockKind::TcpListener
                && s.node_id == node_id
                && s.local_port == port
                && s.ipv6_only.is_none_or(|v6| v6 == is_ipv6)
        })
    }

    /// Finds the socket that takes a datagram from `src`.
    fn find_udp_socket(&self, node_id: u16, port: u16, src: SocketAddr) -> Option<usize> {
        self.sockets.iter().position(|s| {
            s.kind == SockKind::Udp
                && s.node_id == node_id
                && s.local_port == port
                && s.ipv6_only.is_none_or(|v6| v6 == src.is_ipv6())
                && s.udp_peer.is_none_or(|peer| {
                    peer.port() == src.port() && peer.ip().to_canonical() == src.ip().to_canonical()
                })
        })
    }

    fn port_in_use(&self, node_id: u16, port: u16, is_tcp: bool) -> bool {
        self.port_in_use_family(node_id, port, is_tcp, None)
    }

    fn port_in_use_family(
        &self,
        node_id: u16,
        port: u16,
        is_tcp: bool,
        req_family: Option<bool>,
    ) -> bool {
        self.sockets.iter().any(|s| {
            let family_conflict = match (s.ipv6_only, req_family) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            };

            s.node_id == node_id
                && s.local_port == port
                && family_conflict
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

    fn alloc_ephemeral_port(&mut self, node_id: u16, is_tcp: bool) -> Result<u16, OsError> {
        let used = self
            .ephemeral_in_use
            .get(node_id as usize)
            .copied()
            .unwrap_or(0);
        if used >= self.cfg.ephemeral_port_limit {
            return Err(OsError::from_sim(ErrorKind::AddrNotAvailable));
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

        Err(OsError::from_sim(ErrorKind::AddrNotAvailable))
    }

    #[allow(clippy::cast_possible_truncation)]
    fn alloc_socket(
        &mut self,
        node_id: u16,
        kind: SockKind,
        local_port: u16,
    ) -> Result<(u16, u16), OsError> {
        for (idx, s) in self.sockets.iter_mut().enumerate() {
            if s.kind == SockKind::Free {
                let next_gen = if s.generation >= RawIoHandle::MAX_VIRTUAL_GENERATION {
                    1
                } else {
                    s.generation.wrapping_add(1).max(1)
                };

                *s = SocketEntry::empty();
                s.kind = kind;
                s.generation = next_gen;
                s.node_id = node_id;
                s.local_port = local_port;
                return Ok((idx as u16, next_gen));
            }
        }

        Err(OsError::from_sim(ErrorKind::TooManyOpenFiles))
    }

    fn lookup_sock_index(&self, node_id: u16, raw: RawIoHandle) -> Result<usize, OsError> {
        let RawIoHandle::Virtual { id, generation } = raw else {
            return Err(OsError::from_sim(ErrorKind::BadHandle));
        };

        if (id & u32::from(NET_HANDLE_TAG)) == 0 {
            return Err(OsError::from_sim(ErrorKind::BadHandle));
        }

        let idx = (id & !u32::from(NET_HANDLE_TAG)) as usize;
        let s = self
            .sockets
            .get(idx)
            .ok_or(OsError::from_sim(ErrorKind::BadHandle))?;
        if s.kind == SockKind::Free || s.node_id != node_id || u32::from(s.generation) != generation
        {
            return Err(OsError::from_sim(ErrorKind::BadHandle));
        }

        Ok(idx)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn alloc_packet(
        &mut self,
        src_sock: u16,
        src_gen: u16,
        dst_sock: u16,
        dst_gen: u16,
        is_fin: bool,
        data: &[u8],
    ) -> Option<u32> {
        if self.free_pkt_head == NONE_PKT || data.len() > MAX_PACKET_BYTES {
            return None;
        }

        let idx = self.free_pkt_head;
        let next = self.packets.get_mut(idx as usize).map_or(NONE_PKT, |p| {
            let n = p.next;
            p.in_use = true;
            p.is_fin = is_fin;
            p.next = NONE_PKT;
            p.src_sock = src_sock;
            p.src_gen = src_gen;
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

    #[allow(clippy::cast_possible_truncation)]
    fn copy_udp_packet_to_dma(
        &self,
        p_idx: u32,
        max_len: u32,
        with_peer: bool,
        dma_out: &mut [u8],
    ) -> Result<u32, OsError> {
        let Some(pkt) = self.packets.get(p_idx as usize) else {
            return Ok(0);
        };

        let prefix = if with_peer {
            SockAddrStorage::SIZE as usize
        } else {
            0
        };

        if with_peer {
            if dma_out.len() < prefix {
                return Err(OsError::from_sim(ErrorKind::InvalidInput));
            }

            let (storage, _) = pkt.src_addr.to_storage();
            if let Some(dst_hdr) = dma_out.get_mut(..prefix) {
                dst_hdr.copy_from_slice(storage.as_bytes());
            }
        }

        let avail_out = dma_out.len().saturating_sub(prefix);
        let copied = (pkt.len as usize).min(max_len as usize).min(avail_out);
        if let Some(p_buf) = self.pkt_buffers.get(p_idx as usize)
            && let Some(src) = p_buf.get(..copied)
            && let Some(dst) = dma_out.get_mut(prefix..prefix + copied)
        {
            dst.copy_from_slice(src);
        }

        Ok(copied as u32)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn inject_packet_bitflip(&mut self, pkt_idx: u32, faults: &FaultController<'_>) {
        let len = self
            .packets
            .get(pkt_idx as usize)
            .map_or(0usize, |p| p.len as usize);
        if len == 0 {
            return;
        }

        let mut aux = faults.aux_rng(u64::from(pkt_idx) ^ 0x4249_5446);
        let byte_idx = aux.range_u64(len as u64).unwrap_or(0) as usize;
        let bit_idx = (aux.range_u64(8).unwrap_or(0) as u8) & 7;

        if let Some(p_buf) = self.pkt_buffers.get_mut(pkt_idx as usize)
            && let Some(byte) = p_buf.get_mut(byte_idx)
        {
            *byte ^= 1u8 << bit_idx;
        }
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

/// Opens simulated sockets on one node. Unlike [`SimNet`] itself, tasks can hold it.
#[derive(Clone, Copy)]
pub struct SimSocketFactory<'a> {
    net: &'a RefCell<SimNet<'a>>,
    node_id: u16,
}

impl core::fmt::Debug for SimSocketFactory<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SimSocketFactory")
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

impl<'a> SimSocketFactory<'a> {
    pub(crate) const fn new(net: &'a RefCell<SimNet<'a>>, node_id: u16) -> Self {
        Self { net, node_id }
    }

    pub fn open_tcp(&self, version: IpVersion) -> Result<TcpConn, OsError> {
        self.net
            .borrow_mut()
            .open_tcp_socket_typed(self.node_id, version)
    }

    pub fn connect_udp(&self, peer: SocketAddr) -> Result<UdpSock, OsError> {
        self.net.borrow_mut().connect_udp_socket(self.node_id, peer)
    }
}

#[cfg(feature = "workloads")]
impl carbyne_dns::DnsSocketFactory for SimSocketFactory<'_> {
    fn open_tcp(&self, version: IpVersion) -> Result<TcpConn, OsError> {
        self.open_tcp(version)
    }

    fn open_udp(&self, server: SocketAddr) -> Result<UdpSock, OsError> {
        self.connect_udp(server)
    }
}
