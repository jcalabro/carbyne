//! Strict RFC 1035 / 3596 / 2782 / 6891 DNS wire-format codec.
//!
//! Zero-allocation, `#[forbid(unsafe_code)]`, immune to compression-pointer loops,
//! forward/out-of-bounds pointers, label overflows, and RDATA truncation.

use core::fmt;

use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_sys::invariant;

use crate::{Ipv4Addr, Ipv6Addr};

/// Fixed 12-byte DNS message header size (RFC 1035 §4.1.1).
pub const DNS_HEADER_LEN: usize = 12;

/// Maximum RFC 1035 label length in bytes.
pub const MAX_DNS_LABEL_LEN: usize = 63;

/// Maximum RFC 1035 wire-encoded domain name length (including terminating root `0x00`).
pub const MAX_DNS_WIRE_NAME_LEN: usize = 255;

/// Maximum text representation length (without trailing root dot: `253` bytes).
pub const MAX_DNS_TEXT_NAME_LEN: usize = 253;

/// Maximum allowed compression pointer hops while decoding a single domain name.
pub const MAX_COMPRESSION_HOPS: usize = 16;

/// Standard UDP DNS payload size without EDNS0 (RFC 1035 §4.2.1).
pub const CLASSIC_UDP_PAYLOAD_SIZE: u16 = 512;

/// Recommended EDNS0 UDP payload size avoiding IPv4/IPv6 fragmentation (DNS Flag Day 2020).
pub const DEFAULT_EDNS_UDP_SIZE: u16 = 1232;

#[inline]
fn put_bytes(out: &mut ByteBuf<'_>, bytes: &[u8]) -> Result<(), DnsWireError> {
    let _ = out
        .put_slice(bytes)
        .map_err(|_| DnsWireError::BufferTooSmall)?;
    Ok(())
}

/// Error returned while parsing or encoding DNS wire messages or names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsWireError {
    Truncated,
    InvalidLabelLength,
    InvalidLabelTag,
    NameTooLong,
    EmptyLabel,
    InvalidNameChar,
    CompressionLoop,
    PointerOutOfBounds,
    InvalidRdataLength,
    InvalidOptRecord,
    TrailingBytes,
    TooManyRecords,
    BufferTooSmall,
}

impl fmt::Display for DnsWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Truncated => "truncated DNS message",
            Self::InvalidLabelLength => "DNS label exceeds 63 bytes",
            Self::InvalidLabelTag => "invalid DNS label length tag",
            Self::NameTooLong => "DNS name exceeds 255 wire bytes",
            Self::EmptyLabel => "empty DNS label",
            Self::InvalidNameChar => "invalid character in DNS name",
            Self::CompressionLoop => "DNS compression pointer loop",
            Self::PointerOutOfBounds => "DNS compression pointer out of bounds",
            Self::InvalidRdataLength => "invalid DNS RDATA length",
            Self::InvalidOptRecord => "invalid RFC 6891 EDNS0 OPT record placement or owner",
            Self::TrailingBytes => "unexpected trailing bytes in DNS record",
            Self::TooManyRecords => "DNS message exceeds record limit",
            Self::BufferTooSmall => "destination buffer too small for DNS wire encoding",
        };

        f.pad(msg)
    }
}

impl core::error::Error for DnsWireError {}

/// Validated DNS domain name stored inline with zero heap allocation.
///
/// Stored canonically as dot-separated labels without a trailing root dot (the root zone `.`
/// is stored as empty string `""`).
#[derive(Clone, Copy, Eq)]
pub struct DnsName {
    text: InlineStr<MAX_DNS_TEXT_NAME_LEN>,
}

impl fmt::Debug for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DnsName").field(&self.as_str()).finish()
    }
}

impl fmt::Display for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.text.is_empty() {
            f.write_str(".")
        } else {
            f.write_str(self.text.as_str())
        }
    }
}

impl PartialEq for DnsName {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_str().eq_ignore_ascii_case(other.as_str())
    }
}

impl DnsName {
    /// Root zone `.`.
    #[must_use]
    #[inline]
    pub const fn root() -> Self {
        Self {
            text: InlineStr::new(),
        }
    }

    /// Parses and validates a textual domain name (optional trailing `.` allowed).
    pub fn parse(input: &str) -> Result<Self, DnsWireError> {
        let trimmed = input.strip_suffix('.').unwrap_or(input);
        if trimmed.is_empty() {
            return if input == "." {
                Ok(Self::root())
            } else {
                Err(DnsWireError::EmptyLabel)
            };
        }

        if trimmed.len() > MAX_DNS_TEXT_NAME_LEN {
            return Err(DnsWireError::NameTooLong);
        }

        let mut text = InlineStr::<MAX_DNS_TEXT_NAME_LEN>::new();
        let mut wire_len = 1usize; // terminating root 0x00
        let mut first = true;

        for label in trimmed.split('.') {
            if label.is_empty() {
                return Err(DnsWireError::EmptyLabel);
            }

            if label.len() > MAX_DNS_LABEL_LEN {
                return Err(DnsWireError::InvalidLabelLength);
            }

            for &b in label.as_bytes() {
                if b <= 0x20 || b >= 0x7F {
                    return Err(DnsWireError::InvalidNameChar);
                }
            }

            wire_len = wire_len.saturating_add(1 + label.len());
            if wire_len > MAX_DNS_WIRE_NAME_LEN {
                return Err(DnsWireError::NameTooLong);
            }

            if !first {
                text.try_push_str(".")
                    .map_err(|_| DnsWireError::NameTooLong)?;
            }

            first = false;
            text.try_push_str(label)
                .map_err(|_| DnsWireError::NameTooLong)?;
        }

        Ok(Self { text })
    }

    /// Parses and validates a strict RFC 1123 / RFC 3696 LDH hostname (optional trailing `.`).
    ///
    /// Every label must contain only ASCII alphanumeric characters and `-`, must not start or end
    /// with `-`, and the rightmost label must not be all-numeric.
    pub fn parse_hostname(input: &str) -> Result<Self, DnsWireError> {
        let name = Self::parse(input)?;
        if !name.is_hostname() {
            return Err(DnsWireError::InvalidNameChar);
        }

        Ok(name)
    }

    /// Returns `true` if this domain name is a valid RFC 1123 / RFC 3696 LDH hostname.
    #[must_use]
    pub fn is_hostname(&self) -> bool {
        self.check_host_syntax(false)
    }

    /// Returns `true` if this domain name is a valid DNS query domain: RFC 1123 LDH labels with a
    /// non-numeric rightmost label, plus `_` anywhere but a top-level domain. A lone label is a
    /// local name, not a top-level domain, so container names such as `my_service` are valid.
    #[must_use]
    pub fn is_query_domain(&self) -> bool {
        self.check_host_syntax(true)
    }

    fn check_host_syntax(&self, allow_underscore: bool) -> bool {
        if self.is_root() {
            return false;
        }

        let mut last_label = "";
        for label in self.as_str().split('.') {
            if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
                return false;
            }

            let bytes = label.as_bytes();
            if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
                return false;
            }

            for &b in bytes {
                let ok = b.is_ascii_alphanumeric() || b == b'-' || (allow_underscore && b == b'_');
                if !ok {
                    return false;
                }
            }

            last_label = label;
        }

        let is_tld = last_label.len() < self.as_str().len();
        if is_tld && last_label.as_bytes().contains(&b'_') {
            return false;
        }

        !last_label.bytes().all(|b| b.is_ascii_digit())
    }

    #[must_use]
    #[inline]
    pub const fn as_str(&self) -> &str {
        self.text.as_str()
    }

    #[must_use]
    #[inline]
    pub const fn is_root(&self) -> bool {
        self.text.is_empty()
    }

    /// Returns `true` if this name is `zone` or lies below it. Every name is within the root.
    #[must_use]
    pub fn is_within(&self, zone: &Self) -> bool {
        let (name, zone) = (self.text.as_bytes(), zone.text.as_bytes());
        let Some((below, tail)) = name
            .len()
            .checked_sub(zone.len())
            .and_then(|at| name.split_at_checked(at))
        else {
            return false;
        };

        tail.eq_ignore_ascii_case(zone)
            && (zone.is_empty() || below.is_empty() || below.last() == Some(&b'.'))
    }

    /// Returns a lowercased canonical copy suitable for deterministic cache keys.
    #[must_use]
    #[inline]
    pub fn to_ascii_lowercase(&self) -> Self {
        if !self.text.as_bytes().iter().any(u8::is_ascii_uppercase) {
            return *self;
        }

        let mut out = *self;
        out.text.as_mut_str().make_ascii_lowercase();
        out
    }

    /// Exact uncompressed wire length in bytes (always in `1..=255`).
    #[must_use]
    #[inline]
    pub const fn wire_len(&self) -> usize {
        if self.text.is_empty() {
            1
        } else {
            self.text.len() + 2
        }
    }

    #[must_use]
    #[inline]
    pub const fn eq_ignore_ascii_case(&self, other: &Self) -> bool {
        self.as_str().eq_ignore_ascii_case(other.as_str())
    }

    /// Encodes this domain name in uncompressed RFC 1035 label format into `out`.
    pub fn encode_wire(&self, out: &mut ByteBuf<'_>) -> Result<(), DnsWireError> {
        let need = self.wire_len();
        if out.remaining() < need {
            return Err(DnsWireError::BufferTooSmall);
        }

        let start = out.len();
        let bytes = self.text.as_bytes();
        if !bytes.is_empty() {
            let mut label_start = 0usize;
            for (i, &b) in bytes.iter().enumerate() {
                if b == b'.' {
                    let len = i - label_start;
                    invariant!(len > 0 && len <= MAX_DNS_LABEL_LEN);
                    #[allow(clippy::cast_possible_truncation)]
                    out.put_u8(len as u8)
                        .map_err(|_| DnsWireError::BufferTooSmall)?;
                    if let Some(lbl) = bytes.get(label_start..i) {
                        put_bytes(out, lbl)?;
                    }

                    label_start = i + 1;
                }
            }

            let len = bytes.len() - label_start;
            invariant!(len > 0 && len <= MAX_DNS_LABEL_LEN);
            #[allow(clippy::cast_possible_truncation)]
            out.put_u8(len as u8)
                .map_err(|_| DnsWireError::BufferTooSmall)?;
            if let Some(lbl) = bytes.get(label_start..) {
                put_bytes(out, lbl)?;
            }
        }

        out.put_u8(0).map_err(|_| DnsWireError::BufferTooSmall)?;
        invariant!(out.len().saturating_sub(start) == need);
        Ok(())
    }

    /// Decodes a (possibly compressed) RFC 1035 domain name from `packet` starting at `offset`.
    ///
    /// Returns `(name, next_offset)` where `next_offset` is the byte immediately following the
    /// name or its first compression pointer in the original stream.
    #[inline]
    pub fn decode_wire(packet: &[u8], offset: usize) -> Result<(Self, usize), DnsWireError> {
        Self::decode_wire_inner(packet, offset, false)
    }

    fn decode_wire_inner(
        packet: &[u8],
        offset: usize,
        allow_rname_dot: bool,
    ) -> Result<(Self, usize), DnsWireError> {
        if offset >= packet.len() {
            return Err(DnsWireError::Truncated);
        }

        let mut text = InlineStr::<MAX_DNS_TEXT_NAME_LEN>::new();
        let mut cur = offset;
        let mut end_offset = 0usize;
        let mut jumped = false;
        let mut hops = 0usize;
        let mut min_jump_target = offset;
        let mut total_wire = 0usize;

        loop {
            let Some(&len_byte) = packet.get(cur) else {
                return Err(DnsWireError::Truncated);
            };

            match len_byte & 0xC0 {
                0x00 => {
                    let label_len = len_byte as usize;
                    if label_len == 0 {
                        total_wire = total_wire.saturating_add(1);
                        if total_wire > MAX_DNS_WIRE_NAME_LEN {
                            return Err(DnsWireError::NameTooLong);
                        }

                        let next_off = if jumped { end_offset } else { cur + 1 };
                        return Ok((Self { text }, next_off));
                    }

                    total_wire = total_wire.saturating_add(1 + label_len);
                    if total_wire > MAX_DNS_WIRE_NAME_LEN {
                        return Err(DnsWireError::NameTooLong);
                    }

                    let label_start = cur + 1;
                    let label_end = label_start
                        .checked_add(label_len)
                        .ok_or(DnsWireError::Truncated)?;
                    let label_bytes = packet
                        .get(label_start..label_end)
                        .ok_or(DnsWireError::Truncated)?;

                    if !text.is_empty() {
                        text.try_push_ascii(b".")
                            .map_err(|_| DnsWireError::NameTooLong)?;
                    }

                    if allow_rname_dot {
                        let mut prev = 0u8;
                        for (idx, &b) in label_bytes.iter().enumerate() {
                            if b <= 0x20 || b >= 0x7F {
                                return Err(DnsWireError::InvalidNameChar);
                            }

                            if b == b'.'
                                && (idx == 0 || idx + 1 >= label_bytes.len() || prev == b'.')
                            {
                                return Err(DnsWireError::InvalidNameChar);
                            }

                            prev = b;
                        }
                    } else {
                        for &b in label_bytes {
                            if b <= 0x20 || b >= 0x7F || b == b'.' {
                                return Err(DnsWireError::InvalidNameChar);
                            }
                        }
                    }

                    text.try_push_ascii(label_bytes)
                        .map_err(|_| DnsWireError::NameTooLong)?;
                    cur = label_end;
                }
                0xC0 => {
                    let Some(&low) = packet.get(cur + 1) else {
                        return Err(DnsWireError::Truncated);
                    };

                    let ptr = (usize::from(len_byte & 0x3F) << 8) | usize::from(low);
                    if ptr < DNS_HEADER_LEN || ptr >= packet.len() {
                        return Err(DnsWireError::PointerOutOfBounds);
                    }

                    if ptr >= min_jump_target {
                        return Err(DnsWireError::CompressionLoop);
                    }

                    hops += 1;
                    if hops > MAX_COMPRESSION_HOPS {
                        return Err(DnsWireError::CompressionLoop);
                    }

                    if !jumped {
                        end_offset = cur + 2;
                        jumped = true;
                    }

                    min_jump_target = ptr;
                    cur = ptr;
                }
                _ => return Err(DnsWireError::InvalidLabelTag),
            }
        }
    }
}

/// DNS resource record type (`QTYPE` / `TYPE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsRecordType {
    A,
    Ns,
    Cname,
    Soa,
    Ptr,
    Mx,
    Txt,
    Aaaa,
    Srv,
    Opt,
    Caa,
    Other(u16),
}

impl DnsRecordType {
    #[must_use]
    #[inline]
    pub const fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::A,
            2 => Self::Ns,
            5 => Self::Cname,
            6 => Self::Soa,
            12 => Self::Ptr,
            15 => Self::Mx,
            16 => Self::Txt,
            28 => Self::Aaaa,
            33 => Self::Srv,
            41 => Self::Opt,
            257 => Self::Caa,
            other => Self::Other(other),
        }
    }

    #[must_use]
    #[inline]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Opt => 41,
            Self::Caa => 257,
            Self::Other(v) => v,
        }
    }
}

/// DNS record class (`QCLASS` / `CLASS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsClass {
    In,
    Cs,
    Ch,
    Hs,
    Any,
    Other(u16),
}

impl DnsClass {
    #[must_use]
    #[inline]
    pub const fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::In,
            2 => Self::Cs,
            3 => Self::Ch,
            4 => Self::Hs,
            255 => Self::Any,
            other => Self::Other(other),
        }
    }

    #[must_use]
    #[inline]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::In => 1,
            Self::Cs => 2,
            Self::Ch => 3,
            Self::Hs => 4,
            Self::Any => 255,
            Self::Other(v) => v,
        }
    }
}

/// DNS header OPCODE (4 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsOpcode {
    Query,
    IQuery,
    Status,
    Notify,
    Update,
    Other(u8),
}

impl DnsOpcode {
    #[must_use]
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v & 0x0F {
            0 => Self::Query,
            1 => Self::IQuery,
            2 => Self::Status,
            4 => Self::Notify,
            5 => Self::Update,
            other => Self::Other(other),
        }
    }

    #[must_use]
    #[inline]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Query => 0,
            Self::IQuery => 1,
            Self::Status => 2,
            Self::Notify => 4,
            Self::Update => 5,
            Self::Other(v) => v & 0x0F,
        }
    }
}

/// DNS response code (`RCODE`, 4 bits in base header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsRcode {
    NoError,
    FormErr,
    ServFail,
    NxDomain,
    NotImp,
    Refused,
    Other(u8),
}

impl DnsRcode {
    #[must_use]
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v & 0x0F {
            0 => Self::NoError,
            1 => Self::FormErr,
            2 => Self::ServFail,
            3 => Self::NxDomain,
            4 => Self::NotImp,
            5 => Self::Refused,
            other => Self::Other(other),
        }
    }

    #[must_use]
    #[inline]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::NoError => 0,
            Self::FormErr => 1,
            Self::ServFail => 2,
            Self::NxDomain => 3,
            Self::NotImp => 4,
            Self::Refused => 5,
            Self::Other(v) => v & 0x0F,
        }
    }
}

/// Decoded 12-byte RFC 1035 DNS message header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(clippy::struct_excessive_bools)]
pub struct DnsHeader {
    pub id: u16,
    pub is_response: bool,
    pub opcode: DnsOpcode,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub authentic_data: bool,
    pub checking_disabled: bool,
    pub rcode: DnsRcode,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl DnsHeader {
    /// Decodes a 12-byte DNS header from the start of `packet`.
    pub const fn decode(packet: &[u8]) -> Result<Self, DnsWireError> {
        let Some(hdr) = packet.first_chunk::<DNS_HEADER_LEN>() else {
            return Err(DnsWireError::Truncated);
        };

        let id = u16::from_be_bytes([hdr[0], hdr[1]]);
        let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
        Ok(Self {
            id,
            is_response: (flags & 0x8000) != 0,
            opcode: DnsOpcode::from_u8(((flags >> 11) & 0x0F) as u8),
            authoritative: (flags & 0x0400) != 0,
            truncated: (flags & 0x0200) != 0,
            recursion_desired: (flags & 0x0100) != 0,
            recursion_available: (flags & 0x0080) != 0,
            authentic_data: (flags & 0x0020) != 0,
            checking_disabled: (flags & 0x0010) != 0,
            rcode: DnsRcode::from_u8((flags & 0x000F) as u8),
            qdcount: u16::from_be_bytes([hdr[4], hdr[5]]),
            ancount: u16::from_be_bytes([hdr[6], hdr[7]]),
            nscount: u16::from_be_bytes([hdr[8], hdr[9]]),
            arcount: u16::from_be_bytes([hdr[10], hdr[11]]),
        })
    }

    /// Encodes this 12-byte DNS header into `out`.
    pub fn encode(&self, out: &mut ByteBuf<'_>) -> Result<(), DnsWireError> {
        let mut flags = 0u16;
        if self.is_response {
            flags |= 0x8000;
        }

        flags |= u16::from(self.opcode.to_u8()) << 11;
        if self.authoritative {
            flags |= 0x0400;
        }

        if self.truncated {
            flags |= 0x0200;
        }

        if self.recursion_desired {
            flags |= 0x0100;
        }

        if self.recursion_available {
            flags |= 0x0080;
        }

        if self.authentic_data {
            flags |= 0x0020;
        }

        if self.checking_disabled {
            flags |= 0x0010;
        }

        flags |= u16::from(self.rcode.to_u8());

        let id_bytes = self.id.to_be_bytes();
        let flags_bytes = flags.to_be_bytes();
        let qd_bytes = self.qdcount.to_be_bytes();
        let an_bytes = self.ancount.to_be_bytes();
        let ns_bytes = self.nscount.to_be_bytes();
        let additional_bytes = self.arcount.to_be_bytes();

        let raw = [
            id_bytes[0],
            id_bytes[1],
            flags_bytes[0],
            flags_bytes[1],
            qd_bytes[0],
            qd_bytes[1],
            an_bytes[0],
            an_bytes[1],
            ns_bytes[0],
            ns_bytes[1],
            additional_bytes[0],
            additional_bytes[1],
        ];

        put_bytes(out, &raw)
    }
}

/// DNS question entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: DnsName,
    pub qtype: DnsRecordType,
    pub qclass: DnsClass,
}

impl DnsQuestion {
    pub fn encode(&self, out: &mut ByteBuf<'_>) -> Result<(), DnsWireError> {
        self.name.encode_wire(out)?;
        put_bytes(out, &self.qtype.to_u16().to_be_bytes())?;
        put_bytes(out, &self.qclass.to_u16().to_be_bytes())
    }

    pub fn decode(packet: &[u8], offset: usize) -> Result<(Self, usize), DnsWireError> {
        let (name, off) = DnsName::decode_wire(packet, offset)?;
        let Some(tail) = packet.get(off..).and_then(|s| s.first_chunk::<4>()) else {
            return Err(DnsWireError::Truncated);
        };

        let qtype = DnsRecordType::from_u16(u16::from_be_bytes([tail[0], tail[1]]));
        let qclass = DnsClass::from_u16(u16::from_be_bytes([tail[2], tail[3]]));
        Ok((
            Self {
                name,
                qtype,
                qclass,
            },
            off + 4,
        ))
    }
}

/// Decoded DNS RDATA payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum DnsRdata<'a> {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(DnsName),
    Ns(DnsName),
    Ptr(DnsName),

    Mx {
        preference: u16,
        exchange: DnsName,
    },

    Txt(&'a [u8]),

    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: DnsName,
    },

    Soa {
        mname: DnsName,
        rname: DnsName,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },

    Opt {
        udp_payload_size: u16,
        extended_rcode: u8,
        version: u8,
        dnssec_ok: bool,
        data: &'a [u8],
    },

    Unknown {
        rtype: u16,
        data: &'a [u8],
    },
}

/// Iterator over character-string segments inside a DNS `TXT` RDATA slice.
#[derive(Debug, Clone)]
pub struct TxtIter<'a> {
    rem: &'a [u8],
}

impl<'a> TxtIter<'a> {
    #[must_use]
    #[inline]
    pub const fn new(rdata: &'a [u8]) -> Self {
        Self { rem: rdata }
    }
}

impl<'a> Iterator for TxtIter<'a> {
    type Item = Result<&'a [u8], DnsWireError>;

    fn next(&mut self) -> Option<Self::Item> {
        let (&len_b, rest) = self.rem.split_first()?;
        let len = len_b as usize;
        let Some((chunk, tail)) = rest.split_at_checked(len) else {
            self.rem = &[];
            return Some(Err(DnsWireError::InvalidRdataLength));
        };

        self.rem = tail;
        Some(Ok(chunk))
    }
}

/// Decoded DNS resource record (`ANSWER`, `AUTHORITY`, or `ADDITIONAL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsRecord<'a> {
    pub name: DnsName,
    pub rtype: DnsRecordType,
    pub class: DnsClass,
    pub ttl: u32,
    pub rdata: DnsRdata<'a>,
}

impl<'a> DnsRecord<'a> {
    /// Decodes a single resource record from `packet` starting at `offset`.
    #[allow(clippy::too_many_lines)]
    pub fn decode(packet: &'a [u8], offset: usize) -> Result<(Self, usize), DnsWireError> {
        let (name, off) = DnsName::decode_wire(packet, offset)?;
        let Some(hdr) = packet.get(off..).and_then(|s| s.first_chunk::<10>()) else {
            return Err(DnsWireError::Truncated);
        };

        let rtype_raw = u16::from_be_bytes([hdr[0], hdr[1]]);
        let class_raw = u16::from_be_bytes([hdr[2], hdr[3]]);
        let ttl = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let rdlen = usize::from(u16::from_be_bytes([hdr[8], hdr[9]]));
        let rdata_start = off + 10;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .ok_or(DnsWireError::Truncated)?;
        let rdata_bytes = packet
            .get(rdata_start..rdata_end)
            .ok_or(DnsWireError::Truncated)?;
        let rtype = DnsRecordType::from_u16(rtype_raw);
        let class = DnsClass::from_u16(class_raw);

        let rdata = match rtype {
            DnsRecordType::A => {
                let Some(oct) = rdata_bytes.first_chunk::<4>() else {
                    return Err(DnsWireError::InvalidRdataLength);
                };

                if rdata_bytes.len() != 4 {
                    return Err(DnsWireError::InvalidRdataLength);
                }

                DnsRdata::A(Ipv4Addr::from_octets(*oct))
            }
            DnsRecordType::Aaaa => {
                let Some(oct) = rdata_bytes.first_chunk::<16>() else {
                    return Err(DnsWireError::InvalidRdataLength);
                };

                if rdata_bytes.len() != 16 {
                    return Err(DnsWireError::InvalidRdataLength);
                }

                DnsRdata::Aaaa(Ipv6Addr::from_octets(*oct))
            }
            DnsRecordType::Cname => {
                let (target, end) = DnsName::decode_wire(packet, rdata_start)?;
                if end != rdata_end {
                    return Err(DnsWireError::InvalidRdataLength);
                }

                DnsRdata::Cname(target)
            }
            DnsRecordType::Ns => {
                let (target, end) = DnsName::decode_wire(packet, rdata_start)?;
                if end != rdata_end {
                    return Err(DnsWireError::InvalidRdataLength);
                }

                DnsRdata::Ns(target)
            }
            DnsRecordType::Ptr => {
                let (target, end) = DnsName::decode_wire(packet, rdata_start)?;
                if end != rdata_end {
                    return Err(DnsWireError::InvalidRdataLength);
                }

                DnsRdata::Ptr(target)
            }
            DnsRecordType::Mx => {
                let Some(pref) = rdata_bytes.first_chunk::<2>() else {
                    return Err(DnsWireError::InvalidRdataLength);
                };

                let preference = u16::from_be_bytes(*pref);
                let (exchange, end) = DnsName::decode_wire(packet, rdata_start + 2)?;
                if end != rdata_end {
                    return Err(DnsWireError::InvalidRdataLength);
                }

                DnsRdata::Mx {
                    preference,
                    exchange,
                }
            }
            DnsRecordType::Txt => {
                let mut pos = 0usize;
                while let Some(&len_b) = rdata_bytes.get(pos) {
                    let seg_len = usize::from(len_b);
                    pos = pos
                        .checked_add(1 + seg_len)
                        .ok_or(DnsWireError::InvalidRdataLength)?;
                    if pos > rdata_bytes.len() {
                        return Err(DnsWireError::InvalidRdataLength);
                    }
                }

                DnsRdata::Txt(rdata_bytes)
            }
            DnsRecordType::Srv => {
                let Some(prefix) = rdata_bytes.first_chunk::<6>() else {
                    return Err(DnsWireError::InvalidRdataLength);
                };

                let priority = u16::from_be_bytes([prefix[0], prefix[1]]);
                let weight = u16::from_be_bytes([prefix[2], prefix[3]]);
                let port = u16::from_be_bytes([prefix[4], prefix[5]]);
                let (target, end) = DnsName::decode_wire(packet, rdata_start + 6)?;
                if end != rdata_end {
                    return Err(DnsWireError::InvalidRdataLength);
                }

                DnsRdata::Srv {
                    priority,
                    weight,
                    port,
                    target,
                }
            }
            DnsRecordType::Soa => {
                let (mname, o1) = DnsName::decode_wire(packet, rdata_start)?;
                let (rname, o2) = DnsName::decode_wire_inner(packet, o1, true)?;
                if o2.checked_add(20) != Some(rdata_end) {
                    return Err(DnsWireError::InvalidRdataLength);
                }

                let Some(nums) = packet
                    .get(o2..rdata_end)
                    .and_then(|s| s.first_chunk::<20>())
                else {
                    return Err(DnsWireError::InvalidRdataLength);
                };

                DnsRdata::Soa {
                    mname,
                    rname,
                    serial: u32::from_be_bytes([nums[0], nums[1], nums[2], nums[3]]),
                    refresh: u32::from_be_bytes([nums[4], nums[5], nums[6], nums[7]]),
                    retry: u32::from_be_bytes([nums[8], nums[9], nums[10], nums[11]]),
                    expire: u32::from_be_bytes([nums[12], nums[13], nums[14], nums[15]]),
                    minimum: u32::from_be_bytes([nums[16], nums[17], nums[18], nums[19]]),
                }
            }
            DnsRecordType::Opt => {
                #[allow(clippy::cast_possible_truncation)]
                let extended_rcode = (ttl >> 24) as u8;
                #[allow(clippy::cast_possible_truncation)]
                let version = ((ttl >> 16) & 0xFF) as u8;
                let dnssec_ok = (ttl & 0x8000) != 0;

                DnsRdata::Opt {
                    udp_payload_size: class_raw,
                    extended_rcode,
                    version,
                    dnssec_ok,
                    data: rdata_bytes,
                }
            }
            DnsRecordType::Caa | DnsRecordType::Other(_) => DnsRdata::Unknown {
                rtype: rtype_raw,
                data: rdata_bytes,
            },
        };

        Ok((
            Self {
                name,
                rtype,
                class,
                ttl,
                rdata,
            },
            rdata_end,
        ))
    }

    /// Encodes this resource record into `out`.
    pub fn encode(&self, out: &mut ByteBuf<'_>) -> Result<(), DnsWireError> {
        self.name.encode_wire(out)?;
        let (rtype_u16, class_u16, ttl_u32) = match self.rdata {
            DnsRdata::Opt {
                udp_payload_size,
                extended_rcode,
                version,
                dnssec_ok,
                ..
            } => {
                let ttl = (u32::from(extended_rcode) << 24)
                    | (u32::from(version) << 16)
                    | if dnssec_ok { 0x8000 } else { 0 };
                (DnsRecordType::Opt.to_u16(), udp_payload_size, ttl)
            }
            _ => (self.rtype.to_u16(), self.class.to_u16(), self.ttl),
        };

        put_bytes(out, &rtype_u16.to_be_bytes())?;
        put_bytes(out, &class_u16.to_be_bytes())?;
        put_bytes(out, &ttl_u32.to_be_bytes())?;

        let rdlen_pos = out.len();
        put_bytes(out, &[0u8; 2])?;
        let rdata_start = out.len();

        match self.rdata {
            DnsRdata::A(v4) => put_bytes(out, &v4.octets())?,
            DnsRdata::Aaaa(v6) => put_bytes(out, &v6.octets())?,
            DnsRdata::Cname(n) | DnsRdata::Ns(n) | DnsRdata::Ptr(n) => n.encode_wire(out)?,
            DnsRdata::Mx {
                preference,
                exchange,
            } => {
                put_bytes(out, &preference.to_be_bytes())?;
                exchange.encode_wire(out)?;
            }
            DnsRdata::Txt(raw)
            | DnsRdata::Opt { data: raw, .. }
            | DnsRdata::Unknown { data: raw, .. } => put_bytes(out, raw)?,
            DnsRdata::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                put_bytes(out, &priority.to_be_bytes())?;
                put_bytes(out, &weight.to_be_bytes())?;
                put_bytes(out, &port.to_be_bytes())?;
                target.encode_wire(out)?;
            }
            DnsRdata::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                mname.encode_wire(out)?;
                rname.encode_wire(out)?;
                put_bytes(out, &serial.to_be_bytes())?;
                put_bytes(out, &refresh.to_be_bytes())?;
                put_bytes(out, &retry.to_be_bytes())?;
                put_bytes(out, &expire.to_be_bytes())?;
                put_bytes(out, &minimum.to_be_bytes())?;
            }
        }

        let rdlen = out.len().saturating_sub(rdata_start);
        let Ok(rdlen_u16) = u16::try_from(rdlen) else {
            return Err(DnsWireError::InvalidRdataLength);
        };

        let bytes = rdlen_u16.to_be_bytes();
        if let Some(slot) = out.as_mut_bytes().get_mut(rdlen_pos..rdlen_pos + 2) {
            slot.copy_from_slice(&bytes);
        }

        Ok(())
    }
}

/// Validated zero-allocation view over a complete RFC 1035 DNS wire message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsMessage<'a> {
    packet: &'a [u8],
    header: DnsHeader,
    an_offset: usize,
    ns_offset: usize,
    ar_offset: usize,
    end_offset: usize,
}

impl<'a> DnsMessage<'a> {
    /// Parses and validates an entire DNS wire message.
    pub fn parse(packet: &'a [u8]) -> Result<Self, DnsWireError> {
        let header = DnsHeader::decode(packet)?;
        let total_rrs = usize::from(header.qdcount)
            .saturating_add(usize::from(header.ancount))
            .saturating_add(usize::from(header.nscount))
            .saturating_add(usize::from(header.arcount));
        if total_rrs > 1024 {
            return Err(DnsWireError::TooManyRecords);
        }

        let mut off = DNS_HEADER_LEN;
        for _ in 0..header.qdcount {
            let (_, next) = DnsQuestion::decode(packet, off)?;
            off = next;
        }

        let an_offset = off;
        for _ in 0..header.ancount {
            let (rr, next) = DnsRecord::decode(packet, off)?;
            if rr.rtype == DnsRecordType::Opt {
                return Err(DnsWireError::InvalidOptRecord);
            }

            off = next;
        }

        let ns_offset = off;
        for _ in 0..header.nscount {
            let (rr, next) = DnsRecord::decode(packet, off)?;
            if rr.rtype == DnsRecordType::Opt {
                return Err(DnsWireError::InvalidOptRecord);
            }

            off = next;
        }

        let ar_offset = off;
        let mut seen_opt = false;
        for _ in 0..header.arcount {
            let (rr, next) = DnsRecord::decode(packet, off)?;
            if rr.rtype == DnsRecordType::Opt {
                if seen_opt || !rr.name.is_root() {
                    return Err(DnsWireError::InvalidOptRecord);
                }

                seen_opt = true;
            }

            off = next;
        }

        let end_offset = off;

        invariant!(DNS_HEADER_LEN <= an_offset);
        invariant!(an_offset <= ns_offset);
        invariant!(ns_offset <= ar_offset);
        invariant!(ar_offset <= end_offset);
        invariant!(end_offset <= packet.len());

        Ok(Self {
            packet,
            header,
            an_offset,
            ns_offset,
            ar_offset,
            end_offset,
        })
    }

    #[must_use]
    #[inline]
    pub const fn header(&self) -> DnsHeader {
        self.header
    }

    #[must_use]
    #[inline]
    pub const fn wire_len(&self) -> usize {
        self.end_offset
    }

    #[must_use]
    #[inline]
    pub const fn questions(&self) -> QuestionIter<'a> {
        QuestionIter {
            packet: self.packet,
            offset: DNS_HEADER_LEN,
            remaining: self.header.qdcount,
        }
    }

    #[must_use]
    #[inline]
    pub const fn answers(&self) -> RecordIter<'a> {
        RecordIter {
            packet: self.packet,
            offset: self.an_offset,
            remaining: self.header.ancount,
        }
    }

    #[must_use]
    #[inline]
    pub const fn authorities(&self) -> RecordIter<'a> {
        RecordIter {
            packet: self.packet,
            offset: self.ns_offset,
            remaining: self.header.nscount,
        }
    }

    #[must_use]
    #[inline]
    pub const fn additionals(&self) -> RecordIter<'a> {
        RecordIter {
            packet: self.packet,
            offset: self.ar_offset,
            remaining: self.header.arcount,
        }
    }

    /// Returns the single validated RFC 6891 EDNS0 `OPT` pseudo-record, if present.
    #[must_use]
    pub fn opt(&self) -> Option<DnsRecord<'a>> {
        self.additionals().find(|rr| rr.rtype == DnsRecordType::Opt)
    }

    /// Returns the 12-bit EDNS0-extended RCODE (`(opt.extended_rcode << 4) | header.rcode`).
    #[must_use]
    pub fn extended_rcode(&self) -> u16 {
        let base = u16::from(self.header.rcode.to_u8());
        match self.opt() {
            Some(DnsRecord {
                rdata: DnsRdata::Opt { extended_rcode, .. },
                ..
            }) => (u16::from(extended_rcode) << 4) | base,
            _ => base,
        }
    }
}

/// Zero-allocation iterator over a validated [`DnsMessage`]'s question section.
#[derive(Debug, Clone)]
pub struct QuestionIter<'a> {
    packet: &'a [u8],
    offset: usize,
    remaining: u16,
}

impl Iterator for QuestionIter<'_> {
    type Item = DnsQuestion;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }

        let Ok((q, next)) = DnsQuestion::decode(self.packet, self.offset) else {
            self.remaining = 0;
            return None;
        };

        self.offset = next;
        self.remaining -= 1;
        Some(q)
    }
}

/// Zero-allocation iterator over a validated [`DnsMessage`]'s resource record section.
#[derive(Debug, Clone)]
pub struct RecordIter<'a> {
    packet: &'a [u8],
    offset: usize,
    remaining: u16,
}

impl<'a> Iterator for RecordIter<'a> {
    type Item = DnsRecord<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }

        let Ok((rr, next)) = DnsRecord::decode(self.packet, self.offset) else {
            self.remaining = 0;
            return None;
        };

        self.offset = next;
        self.remaining -= 1;
        Some(rr)
    }
}

/// Encodes a standard single-question DNS query (with optional EDNS0 OPT record) into `out`.
pub fn encode_dns_query(
    id: u16,
    name: &DnsName,
    qtype: DnsRecordType,
    recursion_desired: bool,
    edns_udp_size: Option<u16>,
    out: &mut ByteBuf<'_>,
) -> Result<usize, DnsWireError> {
    let start = out.len();
    let header = DnsHeader {
        id,
        is_response: false,
        opcode: DnsOpcode::Query,
        authoritative: false,
        truncated: false,
        recursion_desired,
        recursion_available: false,
        authentic_data: false,
        checking_disabled: false,
        rcode: DnsRcode::NoError,
        qdcount: 1,
        ancount: 0,
        nscount: 0,
        arcount: u16::from(edns_udp_size.is_some()),
    };

    header.encode(out)?;
    DnsQuestion {
        name: *name,
        qtype,
        qclass: DnsClass::In,
    }
    .encode(out)?;
    if let Some(udp_size) = edns_udp_size {
        DnsRecord {
            name: DnsName::root(),
            rtype: DnsRecordType::Opt,
            class: DnsClass::Other(udp_size),
            ttl: 0,
            rdata: DnsRdata::Opt {
                udp_payload_size: udp_size,
                extended_rcode: 0,
                version: 0,
                dnssec_ok: false,
                data: &[],
            },
        }
        .encode(out)?;
    }

    Ok(out.len().saturating_sub(start))
}

/// Encodes a full DNS message (header + questions + answers + authorities + additionals) into `out`.
pub fn encode_dns_message(
    mut header: DnsHeader,
    questions: &[DnsQuestion],
    answers: &[DnsRecord<'_>],
    authorities: &[DnsRecord<'_>],
    additionals: &[DnsRecord<'_>],
    out: &mut ByteBuf<'_>,
) -> Result<usize, DnsWireError> {
    let start = out.len();
    header.qdcount = u16::try_from(questions.len()).map_err(|_| DnsWireError::TooManyRecords)?;
    header.ancount = u16::try_from(answers.len()).map_err(|_| DnsWireError::TooManyRecords)?;
    header.nscount = u16::try_from(authorities.len()).map_err(|_| DnsWireError::TooManyRecords)?;
    header.arcount = u16::try_from(additionals.len()).map_err(|_| DnsWireError::TooManyRecords)?;
    header.encode(out)?;
    for q in questions {
        q.encode(out)?;
    }

    for rr in answers {
        rr.encode(out)?;
    }

    for rr in authorities {
        rr.encode(out)?;
    }

    for rr in additionals {
        rr.encode(out)?;
    }

    Ok(out.len().saturating_sub(start))
}

/// Encodes a DNS message prefixed with its 2-byte big-endian TCP length (RFC 1035 §4.2.2).
pub fn encode_dns_tcp_frame(payload: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, DnsWireError> {
    let Ok(len_u16) = u16::try_from(payload.len()) else {
        return Err(DnsWireError::InvalidRdataLength);
    };

    let start = out.len();
    put_bytes(out, &len_u16.to_be_bytes())?;
    put_bytes(out, payload)?;
    Ok(out.len().saturating_sub(start))
}

/// Decodes a 2-byte big-endian TCP DNS frame prefix. Returns `Ok(Some((frame, total_consumed)))`
/// when complete, `Ok(None)` if more bytes are needed.
pub fn decode_dns_tcp_frame(buf: &[u8]) -> Result<Option<(&[u8], usize)>, DnsWireError> {
    let Some(hdr) = buf.first_chunk::<2>() else {
        return Ok(None);
    };

    let len = usize::from(u16::from_be_bytes(*hdr));
    if len < DNS_HEADER_LEN {
        return Err(DnsWireError::Truncated);
    }

    let total = 2 + len;
    if buf.len() < total {
        return Ok(None);
    }

    let Some(payload) = buf.get(2..total) else {
        return Err(DnsWireError::Truncated);
    };

    Ok(Some((payload, total)))
}
