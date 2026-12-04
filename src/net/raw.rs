use core::mem::{align_of, size_of};

use super::ip::{Ipv4Addr, Ipv6Addr, byte_at, set_byte};
use super::socket::{SocketAddr, SocketAddrV4, SocketAddrV6};

/// Linux `AF_INET` address family.
pub const AF_INET: u16 = 2;
/// Linux `AF_INET6` address family.
pub const AF_INET6: u16 = 10;

/// Error returned when decoding a raw kernel `sockaddr` structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RawSockAddrError {
    /// Address family field was not `AF_INET` or `AF_INET6`.
    UnsupportedFamily(u16),
    /// Supplied `socklen` was smaller than the address family's struct size.
    LengthTooSmall,
    /// Supplied `socklen` exceeded `size_of::<SockAddrStorage>()`.
    LengthTooLarge,
}

/// Linux ABI-exact `struct sockaddr_in` (16 bytes, network byte order for port and IP).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SockAddrIn {
    pub sin_family: u16,
    pub sin_port_be: u16,
    pub sin_addr: [u8; 4],
    pub sin_zero: [u8; 8],
}

impl SockAddrIn {
    pub const SIZE: u32 = 16;

    #[must_use]
    #[inline]
    pub const fn from_socket_addr(addr: SocketAddrV4) -> Self {
        Self {
            sin_family: AF_INET,
            sin_port_be: addr.port().to_be(),
            sin_addr: addr.ip().octets(),
            sin_zero: [0; 8],
        }
    }

    #[inline]
    pub const fn to_socket_addr(self) -> Result<SocketAddrV4, RawSockAddrError> {
        if self.sin_family != AF_INET {
            return Err(RawSockAddrError::UnsupportedFamily(self.sin_family));
        }
        Ok(SocketAddrV4::new(
            Ipv4Addr::from_octets(self.sin_addr),
            u16::from_be(self.sin_port_be),
        ))
    }

    #[must_use]
    #[inline]
    pub const fn to_bytes(self) -> [u8; 16] {
        let [f0, f1] = self.sin_family.to_ne_bytes();
        let [p0, p1] = self.sin_port_be.to_ne_bytes();
        let [a0, a1, a2, a3] = self.sin_addr;
        let [z0, z1, z2, z3, z4, z5, z6, z7] = self.sin_zero;
        [
            f0, f1, p0, p1, a0, a1, a2, a3, z0, z1, z2, z3, z4, z5, z6, z7,
        ]
    }

    #[must_use]
    #[inline]
    pub const fn from_bytes(b: [u8; 16]) -> Self {
        Self {
            sin_family: u16::from_ne_bytes([b[0], b[1]]),
            sin_port_be: u16::from_ne_bytes([b[2], b[3]]),
            sin_addr: [b[4], b[5], b[6], b[7]],
            sin_zero: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
        }
    }
}

/// Linux ABI-exact `struct sockaddr_in6` (28 bytes, network byte order for port and flowinfo).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SockAddrIn6 {
    pub sin6_family: u16,
    pub sin6_port_be: u16,
    pub sin6_flowinfo_be: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

impl SockAddrIn6 {
    pub const SIZE: u32 = 28;

    #[must_use]
    #[inline]
    pub const fn from_socket_addr(addr: SocketAddrV6) -> Self {
        Self {
            sin6_family: AF_INET6,
            sin6_port_be: addr.port().to_be(),
            sin6_flowinfo_be: addr.flowinfo().to_be(),
            sin6_addr: addr.ip().octets(),
            sin6_scope_id: addr.scope_id(),
        }
    }

    #[inline]
    pub const fn to_socket_addr(self) -> Result<SocketAddrV6, RawSockAddrError> {
        if self.sin6_family != AF_INET6 {
            return Err(RawSockAddrError::UnsupportedFamily(self.sin6_family));
        }
        Ok(SocketAddrV6::new(
            Ipv6Addr::from_octets(self.sin6_addr),
            u16::from_be(self.sin6_port_be),
            u32::from_be(self.sin6_flowinfo_be),
            self.sin6_scope_id,
        ))
    }

    #[must_use]
    #[inline]
    pub const fn to_bytes(self) -> [u8; 28] {
        let [f0, f1] = self.sin6_family.to_ne_bytes();
        let [p0, p1] = self.sin6_port_be.to_ne_bytes();
        let [fl0, fl1, fl2, fl3] = self.sin6_flowinfo_be.to_ne_bytes();
        let a = self.sin6_addr;
        let [s0, s1, s2, s3] = self.sin6_scope_id.to_ne_bytes();
        [
            f0, f1, p0, p1, fl0, fl1, fl2, fl3, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7],
            a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15], s0, s1, s2, s3,
        ]
    }

    #[must_use]
    #[inline]
    pub const fn from_bytes(b: [u8; 28]) -> Self {
        Self {
            sin6_family: u16::from_ne_bytes([b[0], b[1]]),
            sin6_port_be: u16::from_ne_bytes([b[2], b[3]]),
            sin6_flowinfo_be: u32::from_ne_bytes([b[4], b[5], b[6], b[7]]),
            sin6_addr: [
                b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15], b[16], b[17], b[18], b[19],
                b[20], b[21], b[22], b[23],
            ],
            sin6_scope_id: u32::from_ne_bytes([b[24], b[25], b[26], b[27]]),
        }
    }
}

/// Linux ABI-exact `struct sockaddr_storage` (128 bytes, 8-byte aligned, fully initialized).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SockAddrStorage {
    bytes: [u8; 128],
}

impl SockAddrStorage {
    pub const SIZE: u32 = 128;

    #[must_use]
    #[inline]
    pub const fn zeroed() -> Self {
        Self { bytes: [0; 128] }
    }

    #[must_use]
    #[inline]
    pub const fn from_v4(addr: SocketAddrV4) -> (Self, u32) {
        let raw = SockAddrIn::from_socket_addr(addr).to_bytes();
        let mut storage = Self::zeroed();
        let mut i = 0usize;
        while i < 16 {
            if let Some(b) = byte_at(&raw, i) {
                set_byte(&mut storage.bytes, i, b);
            }
            i += 1;
        }
        (storage, SockAddrIn::SIZE)
    }

    #[must_use]
    #[inline]
    pub const fn from_v6(addr: SocketAddrV6) -> (Self, u32) {
        let raw = SockAddrIn6::from_socket_addr(addr).to_bytes();
        let mut storage = Self::zeroed();
        let mut i = 0usize;
        while i < 28 {
            if let Some(b) = byte_at(&raw, i) {
                set_byte(&mut storage.bytes, i, b);
            }
            i += 1;
        }
        (storage, SockAddrIn6::SIZE)
    }

    #[must_use]
    #[inline]
    pub const fn from_socket_addr(addr: SocketAddr) -> (Self, u32) {
        match addr {
            SocketAddr::V4(v4) => Self::from_v4(v4),
            SocketAddr::V6(v6) => Self::from_v6(v6),
        }
    }

    #[must_use]
    #[inline]
    pub const fn family(&self) -> u16 {
        u16::from_ne_bytes([self.bytes[0], self.bytes[1]])
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 128] {
        &self.bytes
    }

    #[must_use]
    #[inline]
    pub const fn as_mut_bytes(&mut self) -> &mut [u8; 128] {
        &mut self.bytes
    }

    /// Decodes a `SocketAddr` from this storage given the kernel-reported `socklen`.
    pub const fn to_socket_addr(&self, socklen: u32) -> Result<SocketAddr, RawSockAddrError> {
        if socklen > Self::SIZE {
            return Err(RawSockAddrError::LengthTooLarge);
        }
        if socklen < 2 {
            return Err(RawSockAddrError::LengthTooSmall);
        }
        let family = self.family();
        match family {
            AF_INET => {
                if socklen < SockAddrIn::SIZE {
                    return Err(RawSockAddrError::LengthTooSmall);
                }
                let mut raw = [0u8; 16];
                let mut i = 0usize;
                while i < 16 {
                    if let Some(b) = byte_at(&self.bytes, i) {
                        set_byte(&mut raw, i, b);
                    }
                    i += 1;
                }
                match SockAddrIn::from_bytes(raw).to_socket_addr() {
                    Ok(v4) => Ok(SocketAddr::V4(v4)),
                    Err(e) => Err(e),
                }
            }
            AF_INET6 => {
                if socklen < SockAddrIn6::SIZE {
                    return Err(RawSockAddrError::LengthTooSmall);
                }
                let mut raw = [0u8; 28];
                let mut i = 0usize;
                while i < 28 {
                    if let Some(b) = byte_at(&self.bytes, i) {
                        set_byte(&mut raw, i, b);
                    }
                    i += 1;
                }
                match SockAddrIn6::from_bytes(raw).to_socket_addr() {
                    Ok(v6) => Ok(SocketAddr::V6(v6)),
                    Err(e) => Err(e),
                }
            }
            other => Err(RawSockAddrError::UnsupportedFamily(other)),
        }
    }
}

impl SocketAddrV4 {
    #[must_use]
    #[inline]
    pub const fn to_raw(self) -> SockAddrIn {
        SockAddrIn::from_socket_addr(self)
    }

    #[inline]
    pub const fn from_raw(raw: SockAddrIn) -> Result<Self, RawSockAddrError> {
        raw.to_socket_addr()
    }
}

impl SocketAddrV6 {
    #[must_use]
    #[inline]
    pub const fn to_raw(self) -> SockAddrIn6 {
        SockAddrIn6::from_socket_addr(self)
    }

    #[inline]
    pub const fn from_raw(raw: SockAddrIn6) -> Result<Self, RawSockAddrError> {
        raw.to_socket_addr()
    }
}

impl SocketAddr {
    #[must_use]
    #[inline]
    pub const fn to_storage(self) -> (SockAddrStorage, u32) {
        SockAddrStorage::from_socket_addr(self)
    }

    #[inline]
    pub const fn from_storage(
        storage: &SockAddrStorage,
        socklen: u32,
    ) -> Result<Self, RawSockAddrError> {
        storage.to_socket_addr(socklen)
    }
}

// Compile-time Linux kernel ABI layout assertions.
const _: () = assert!(size_of::<SockAddrIn>() == 16);
const _: () = assert!(align_of::<SockAddrIn>() == 2);
const _: () = assert!(size_of::<SockAddrIn6>() == 28);
const _: () = assert!(align_of::<SockAddrIn6>() == 4);
const _: () = assert!(size_of::<SockAddrStorage>() == 128);
const _: () = assert!(align_of::<SockAddrStorage>() == 8);
