//! Strict zero-copy, zero-allocation ASN.1 DER reader and writer (ITU-T X.690 §10–11).
//!
//! Rejects all non-canonical BER encodings: indefinite lengths, non-minimal long lengths,
//! non-minimal integers, non-zero trailing unused bits in `BIT STRING`, non-minimal OID
//! subidentifiers, multi-octet high-tag-number forms, and unconsumed trailing bytes.
//!
//! 100% `#![forbid(unsafe_code)]`.

use core::fmt;

use carbyne_bytes::ByteBuf;
use carbyne_sys::invariant;

/// Common ASN.1 universal tag numbers.
pub mod tag {
    use carbyne_sys::invariant;

    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const NULL: u8 = 0x05;
    pub const OID: u8 = 0x06;
    pub const UTF8_STRING: u8 = 0x0C;
    pub const PRINTABLE_STRING: u8 = 0x13;
    pub const IA5_STRING: u8 = 0x16;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;

    /// Constructs a context-specific primitive tag `[n]` (`0..=30`).
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn context_primitive(n: u8) -> u8 {
        invariant!(n < 31, "DER single-octet context tag number must be < 31");
        0x80 | n
    }

    /// Constructs a context-specific constructed tag `[n]` (`0..=30`).
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn context_constructed(n: u8) -> u8 {
        invariant!(n < 31, "DER single-octet context tag number must be < 31");
        0xA0 | n
    }
}

/// Well-known DER-encoded OID value bytes (without tag/length prefix) for TLS, X.509, and PQC.
pub mod oid {
    /// `1.2.840.113549.1.1.1` (`rsaEncryption`)
    pub const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

    /// `1.2.840.113549.1.1.8` (`id-mgf1`)
    pub const MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];

    /// `1.2.840.113549.1.1.10` (`id-RSASSA-PSS`)
    pub const RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];

    /// `1.2.840.113549.1.1.11` (`sha256WithRSAEncryption`)
    pub const SHA256_WITH_RSA_ENCRYPTION: &[u8] =
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];

    /// `1.2.840.113549.1.1.12` (`sha384WithRSAEncryption`)
    pub const SHA384_WITH_RSA_ENCRYPTION: &[u8] =
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];

    /// `1.2.840.113549.1.1.13` (`sha512WithRSAEncryption`)
    pub const SHA512_WITH_RSA_ENCRYPTION: &[u8] =
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];

    /// `1.2.840.10045.2.1` (`id-ecPublicKey`)
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

    /// `1.2.840.10045.3.1.7` (`prime256v1` / P-256)
    pub const SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

    /// `1.2.840.10045.4.3.2` (`ecdsa-with-SHA256`)
    pub const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

    /// `1.2.840.10045.4.3.3` (`ecdsa-with-SHA384`)
    pub const ECDSA_WITH_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

    /// `1.2.840.10045.4.3.4` (`ecdsa-with-SHA512`)
    pub const ECDSA_WITH_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];

    /// `1.3.132.0.34` (`secp384r1` / P-384)
    pub const SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

    /// `1.3.101.110` (`id-X25519`)
    pub const X25519: &[u8] = &[0x2b, 0x65, 0x6e];

    /// `1.3.101.112` (`id-Ed25519`)
    pub const ED25519: &[u8] = &[0x2b, 0x65, 0x70];

    /// `2.16.840.1.101.3.4.2.1` (`id-sha256`)
    pub const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

    /// `2.16.840.1.101.3.4.2.2` (`id-sha384`)
    pub const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];

    /// `2.16.840.1.101.3.4.2.3` (`id-sha512`)
    pub const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

    /// `2.16.840.1.101.3.4.4.1` (`id-alg-ml-kem-512`)
    pub const ML_KEM_512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01];

    /// `2.16.840.1.101.3.4.4.2` (`id-alg-ml-kem-768`)
    pub const ML_KEM_768: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];

    /// `2.16.840.1.101.3.4.4.3` (`id-alg-ml-kem-1024`)
    pub const ML_KEM_1024: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];

    /// `2.16.840.1.101.3.4.3.17` (`id-ml-dsa-44`)
    pub const ML_DSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];

    /// `2.16.840.1.101.3.4.3.18` (`id-ml-dsa-65`)
    pub const ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

    /// `2.16.840.1.101.3.4.3.19` (`id-ml-dsa-87`)
    pub const ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
}

/// Strict ASN.1 DER parsing or encoding error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DerError {
    Truncated,
    UnexpectedTag { expected: u8, actual: u8 },
    UnsupportedTag,
    IndefiniteLength,
    NonCanonicalLength,
    LengthOverflow,
    NonCanonicalInteger,
    NegativeInteger,
    InvalidBoolean,
    InvalidNull,
    InvalidBitString,
    InvalidOid,
    TrailingBytes,
    BufferTooSmall,
}

impl fmt::Display for DerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated ASN.1 DER input"),
            Self::UnexpectedTag { expected, actual } => {
                write!(
                    f,
                    "unexpected DER tag: expected 0x{expected:02x}, got 0x{actual:02x}"
                )
            }
            Self::UnsupportedTag => f.write_str("multi-octet ASN.1 high-tag-number form rejected"),
            Self::IndefiniteLength => f.write_str("indefinite BER length forbidden in DER"),
            Self::NonCanonicalLength => f.write_str("non-canonical DER length encoding"),
            Self::LengthOverflow => f.write_str("DER length exceeds platform bounds"),
            Self::NonCanonicalInteger => f.write_str("non-canonical DER integer encoding"),
            Self::NegativeInteger => f.write_str("expected non-negative DER integer"),
            Self::InvalidBoolean => f.write_str("DER boolean must be 0x00 or 0xFF"),
            Self::InvalidNull => f.write_str("DER NULL must have zero length"),
            Self::InvalidBitString => f.write_str("invalid DER BIT STRING encoding"),
            Self::InvalidOid => f.write_str("invalid DER OBJECT IDENTIFIER encoding"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes in DER element"),
            Self::BufferTooSmall => f.write_str("destination buffer too small for DER output"),
        }
    }
}

impl core::error::Error for DerError {}

/// Zero-copy strict ASN.1 DER cursor over `&'a [u8]`.
#[derive(Debug, Clone)]
pub struct DerReader<'a> {
    bytes: &'a [u8],
}

impl<'a> DerReader<'a> {
    /// Creates a new DER reader over `bytes`.
    #[must_use]
    #[inline]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Returns `true` when all bytes have been consumed.
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Returns the remaining unparsed bytes.
    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> &'a [u8] {
        self.bytes
    }

    /// Peeks at the next tag byte without advancing.
    #[must_use]
    #[inline]
    pub const fn peek_tag(&self) -> Option<u8> {
        match self.bytes.first() {
            Some(&b) => Some(b),
            None => None,
        }
    }

    /// Asserts that no trailing bytes remain.
    #[inline]
    pub const fn finish(self) -> Result<(), DerError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(DerError::TrailingBytes)
        }
    }

    /// Reads any single-byte TLV element, returning `(tag, value_slice)`.
    pub fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), DerError> {
        let (&tag_byte, rest) = self.bytes.split_first().ok_or(DerError::Truncated)?;
        // Reject multi-octet high-tag-number form (low 5 bits == 0x1F) in X.509/TLS DER.
        if (tag_byte & 0x1F) == 0x1F {
            return Err(DerError::UnsupportedTag);
        }

        let (&first_len, mut rest) = rest.split_first().ok_or(DerError::Truncated)?;
        let len = if (first_len & 0x80) == 0 {
            usize::from(first_len)
        } else {
            let n_octets = usize::from(first_len & 0x7F);
            if n_octets == 0 {
                return Err(DerError::IndefiniteLength);
            }

            if n_octets > size_of::<usize>() || n_octets > 4 {
                return Err(DerError::LengthOverflow);
            }

            let (len_bytes, after) = rest.split_at_checked(n_octets).ok_or(DerError::Truncated)?;
            // Leading zero byte in long-form length is forbidden in DER.
            if len_bytes.first().copied() == Some(0) {
                return Err(DerError::NonCanonicalLength);
            }

            let mut value = 0usize;
            for &b in len_bytes {
                value = (value << 8) | usize::from(b);
            }

            // Long form must only be used for lengths >= 128.
            if value < 128 {
                return Err(DerError::NonCanonicalLength);
            }

            rest = after;
            value
        };

        let (val, after) = rest.split_at_checked(len).ok_or(DerError::Truncated)?;
        self.bytes = after;
        Ok((tag_byte, val))
    }

    /// Reads a TLV requiring `tag_byte == expected_tag`, returning its value bytes.
    pub fn read_tagged(&mut self, expected_tag: u8) -> Result<&'a [u8], DerError> {
        let (actual, val) = self.read_tlv()?;
        if actual != expected_tag {
            return Err(DerError::UnexpectedTag {
                expected: expected_tag,
                actual,
            });
        }

        Ok(val)
    }

    /// Reads a `SEQUENCE` and executes `f` on a nested [`DerReader`], requiring all bytes inside
    /// the sequence to be consumed.
    pub fn read_sequence<T, F>(&mut self, f: F) -> Result<T, DerError>
    where
        F: FnOnce(&mut Self) -> Result<T, DerError>,
    {
        self.read_nested(tag::SEQUENCE, f)
    }

    /// Reads a constructed/explicitly-tagged TLV matching `expected_tag` and executes `f` on a
    /// nested [`DerReader`], requiring all inner bytes to be consumed.
    pub fn read_nested<T, F>(&mut self, expected_tag: u8, f: F) -> Result<T, DerError>
    where
        F: FnOnce(&mut Self) -> Result<T, DerError>,
    {
        let body = self.read_tagged(expected_tag)?;
        let mut inner = Self::new(body);
        let res = f(&mut inner)?;
        inner.finish()?;
        Ok(res)
    }

    /// Reads a `BOOLEAN` (`0x00` or `0xFF` strictly per DER).
    pub fn read_bool(&mut self) -> Result<bool, DerError> {
        let v = self.read_tagged(tag::BOOLEAN)?;
        match v {
            [0x00] => Ok(false),
            [0xFF] => Ok(true),
            _ => Err(DerError::InvalidBoolean),
        }
    }

    /// Reads a `NULL` (must have length 0).
    pub fn read_null(&mut self) -> Result<(), DerError> {
        let v = self.read_tagged(tag::NULL)?;
        if v.is_empty() {
            Ok(())
        } else {
            Err(DerError::InvalidNull)
        }
    }

    /// Reads a canonical signed `INTEGER` (raw big-endian two's-complement bytes).
    pub fn read_integer_bytes(&mut self) -> Result<&'a [u8], DerError> {
        let v = self.read_tagged(tag::INTEGER)?;
        validate_der_integer(v)?;
        Ok(v)
    }

    /// Reads a canonical non-negative `INTEGER`, stripping any single leading sign-guard `0x00`
    /// byte and returning the minimal big-endian magnitude bytes (`0` returns `&[0]`).
    pub fn read_positive_integer(&mut self) -> Result<&'a [u8], DerError> {
        let v = self.read_integer_bytes()?;
        let first = v.first().copied().ok_or(DerError::NonCanonicalInteger)?;
        if (first & 0x80) != 0 {
            return Err(DerError::NegativeInteger);
        }

        if first == 0 && v.len() > 1 {
            Ok(v.get(1..).unwrap_or(v))
        } else {
            Ok(v)
        }
    }

    /// Reads a canonical `BIT STRING`, returning `(unused_bits, payload_bytes)`.
    pub fn read_bit_string(&mut self) -> Result<(u8, &'a [u8]), DerError> {
        let v = self.read_tagged(tag::BIT_STRING)?;
        let (&unused, payload) = v.split_first().ok_or(DerError::InvalidBitString)?;
        if unused > 7 {
            return Err(DerError::InvalidBitString);
        }

        if payload.is_empty() {
            if unused != 0 {
                return Err(DerError::InvalidBitString);
            }

            return Ok((0, payload));
        }

        if unused > 0 {
            let last = payload.last().copied().unwrap_or(0);
            let mask = (1u8 << unused) - 1;
            if (last & mask) != 0 {
                return Err(DerError::InvalidBitString);
            }
        }

        Ok((unused, payload))
    }

    /// Reads a byte-aligned `BIT STRING` (requiring `unused_bits == 0`).
    pub fn read_bit_string_bytes(&mut self) -> Result<&'a [u8], DerError> {
        let (unused, payload) = self.read_bit_string()?;
        if unused != 0 {
            return Err(DerError::InvalidBitString);
        }

        Ok(payload)
    }

    /// Reads an `OCTET STRING`.
    pub fn read_octet_string(&mut self) -> Result<&'a [u8], DerError> {
        self.read_tagged(tag::OCTET_STRING)
    }

    /// Reads and validates an `OBJECT IDENTIFIER`, returning its raw DER value bytes.
    pub fn read_oid(&mut self) -> Result<&'a [u8], DerError> {
        let v = self.read_tagged(tag::OID)?;
        validate_der_oid(v)?;
        Ok(v)
    }
}

fn validate_der_integer(v: &[u8]) -> Result<(), DerError> {
    let Some(&first) = v.first() else {
        return Err(DerError::NonCanonicalInteger);
    };

    if let Some(&second) = v.get(1) {
        // Leading 9 bits must not be all-zeros or all-ones (ITU-T X.690 §8.3.2).
        if (first == 0x00 && (second & 0x80) == 0) || (first == 0xFF && (second & 0x80) != 0) {
            return Err(DerError::NonCanonicalInteger);
        }
    }

    Ok(())
}

fn validate_der_oid(v: &[u8]) -> Result<(), DerError> {
    if v.is_empty() {
        return Err(DerError::InvalidOid);
    }

    // Each subidentifier uses base-128 VLQ; 0x80 as the leading byte of a subidentifier is
    // non-canonical, and the last byte must have its continuation bit (0x80) clear.
    let mut start_of_subid = true;
    for &b in v {
        if start_of_subid && b == 0x80 {
            return Err(DerError::InvalidOid);
        }

        start_of_subid = (b & 0x80) == 0;
    }

    if !start_of_subid {
        return Err(DerError::InvalidOid);
    }

    Ok(())
}

/// Returns the encoded byte length of `write_der_len(len)`.
#[must_use]
pub const fn der_len_size(len: usize) -> usize {
    if len < 128 {
        1
    } else {
        let n = (usize::BITS as usize - len.leading_zeros() as usize).div_ceil(8);
        1 + n
    }
}

/// Returns the encoded byte length of a TLV with single-byte tag and payload length `value_len`.
#[must_use]
pub const fn der_tlv_size(value_len: usize) -> usize {
    1 + der_len_size(value_len) + value_len
}

/// Encodes a DER length into `buf`.
pub fn write_der_len(buf: &mut ByteBuf<'_>, len: usize) -> Result<(), DerError> {
    if len < 128 {
        #[allow(clippy::cast_possible_truncation)]
        return buf.put_u8(len as u8).map_err(|_| DerError::BufferTooSmall);
    }

    let bytes = len.to_be_bytes();
    let first_nz = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let n = bytes.len() - first_nz;
    #[allow(clippy::cast_possible_truncation)]
    buf.put_u8(0x80 | (n as u8))
        .map_err(|_| DerError::BufferTooSmall)?;
    if let Some(slice) = bytes.get(first_nz..) {
        let _ = buf.put_slice(slice).map_err(|_| DerError::BufferTooSmall)?;
    }

    Ok(())
}

/// Encodes a complete DER TLV `(tag_byte, value)` into `buf`.
pub fn write_der_tlv(buf: &mut ByteBuf<'_>, tag_byte: u8, value: &[u8]) -> Result<(), DerError> {
    invariant!(
        (tag_byte & 0x1F) != 0x1F,
        "write_der_tlv requires single-octet DER tag"
    );

    buf.put_u8(tag_byte).map_err(|_| DerError::BufferTooSmall)?;
    write_der_len(buf, value.len())?;
    let _ = buf.put_slice(value).map_err(|_| DerError::BufferTooSmall)?;
    Ok(())
}

/// Encodes a DER `NULL` (`05 00`) into `buf`.
pub fn write_der_null(buf: &mut ByteBuf<'_>) -> Result<(), DerError> {
    let _ = buf
        .put_slice(&[tag::NULL, 0x00])
        .map_err(|_| DerError::BufferTooSmall)?;
    Ok(())
}

/// Validates and encodes a DER `OBJECT IDENTIFIER` into `buf`.
pub fn write_der_oid(buf: &mut ByteBuf<'_>, oid_bytes: &[u8]) -> Result<(), DerError> {
    validate_der_oid(oid_bytes)?;
    write_der_tlv(buf, tag::OID, oid_bytes)
}

/// Validates and encodes a canonical DER `BIT STRING` into `buf`.
pub fn write_der_bit_string(
    buf: &mut ByteBuf<'_>,
    unused_bits: u8,
    payload: &[u8],
) -> Result<(), DerError> {
    if unused_bits > 7 || (payload.is_empty() && unused_bits != 0) {
        return Err(DerError::InvalidBitString);
    }

    if unused_bits > 0 {
        let last = payload.last().copied().unwrap_or(0);
        if (last & ((1u8 << unused_bits) - 1)) != 0 {
            return Err(DerError::InvalidBitString);
        }
    }

    let body_len = 1usize
        .checked_add(payload.len())
        .ok_or(DerError::LengthOverflow)?;
    buf.put_u8(tag::BIT_STRING)
        .map_err(|_| DerError::BufferTooSmall)?;
    write_der_len(buf, body_len)?;
    buf.put_u8(unused_bits)
        .map_err(|_| DerError::BufferTooSmall)?;
    let _ = buf
        .put_slice(payload)
        .map_err(|_| DerError::BufferTooSmall)?;
    Ok(())
}

/// Encodes an unsigned big-endian integer magnitude as a canonical DER `INTEGER`.
pub fn write_der_positive_integer(buf: &mut ByteBuf<'_>, mag_be: &[u8]) -> Result<(), DerError> {
    // Strip leading zeros while keeping at least one byte.
    let first_nz = mag_be.iter().position(|&b| b != 0);
    let trimmed = match first_nz {
        Some(idx) => mag_be.get(idx..).unwrap_or(&[0]),
        None => &[0u8],
    };

    let need_pad = trimmed.first().copied().unwrap_or(0) & 0x80 != 0;
    buf.put_u8(tag::INTEGER)
        .map_err(|_| DerError::BufferTooSmall)?;
    write_der_len(buf, trimmed.len() + usize::from(need_pad))?;
    if need_pad {
        buf.put_u8(0x00).map_err(|_| DerError::BufferTooSmall)?;
    }

    let _ = buf
        .put_slice(trimmed)
        .map_err(|_| DerError::BufferTooSmall)?;
    Ok(())
}

/// Encodes an X.509 `SubjectPublicKeyInfo` DER with absent `AlgorithmIdentifier` parameters
/// (RFC 8410 for `X25519` / `Ed25519`, RFC 9881 for `ML-DSA`, and pure `ML-KEM`).
pub fn write_spki_no_params(
    buf: &mut ByteBuf<'_>,
    oid_bytes: &[u8],
    key_bytes: &[u8],
) -> Result<(), DerError> {
    validate_der_oid(oid_bytes)?;
    let oid_tlv_len = der_tlv_size(oid_bytes.len());
    let alg_tlv_len = der_tlv_size(oid_tlv_len);
    let bit_string_body_len = 1usize
        .checked_add(key_bytes.len())
        .ok_or(DerError::LengthOverflow)?;
    let bit_string_tlv_len = der_tlv_size(bit_string_body_len);
    let spki_body_len = alg_tlv_len
        .checked_add(bit_string_tlv_len)
        .ok_or(DerError::LengthOverflow)?;

    buf.put_u8(tag::SEQUENCE)
        .map_err(|_| DerError::BufferTooSmall)?;
    write_der_len(buf, spki_body_len)?;
    buf.put_u8(tag::SEQUENCE)
        .map_err(|_| DerError::BufferTooSmall)?;
    write_der_len(buf, oid_tlv_len)?;
    write_der_oid(buf, oid_bytes)?;
    write_der_bit_string(buf, 0, key_bytes)
}

/// Encodes an X.509 `SubjectPublicKeyInfo` DER whose `AlgorithmIdentifier` carries an OID parameter
/// (RFC 5480 `id-ecPublicKey` with `namedCurve` `secp256r1` or `secp384r1`).
pub fn write_spki_oid_param(
    buf: &mut ByteBuf<'_>,
    alg_oid: &[u8],
    param_oid: &[u8],
    key_bytes: &[u8],
) -> Result<(), DerError> {
    validate_der_oid(alg_oid)?;
    validate_der_oid(param_oid)?;
    let alg_inner_len = der_tlv_size(alg_oid.len())
        .checked_add(der_tlv_size(param_oid.len()))
        .ok_or(DerError::LengthOverflow)?;
    let alg_tlv_len = der_tlv_size(alg_inner_len);
    let bit_string_body_len = 1usize
        .checked_add(key_bytes.len())
        .ok_or(DerError::LengthOverflow)?;
    let bit_string_tlv_len = der_tlv_size(bit_string_body_len);
    let spki_body_len = alg_tlv_len
        .checked_add(bit_string_tlv_len)
        .ok_or(DerError::LengthOverflow)?;

    buf.put_u8(tag::SEQUENCE)
        .map_err(|_| DerError::BufferTooSmall)?;
    write_der_len(buf, spki_body_len)?;
    buf.put_u8(tag::SEQUENCE)
        .map_err(|_| DerError::BufferTooSmall)?;
    write_der_len(buf, alg_inner_len)?;
    write_der_oid(buf, alg_oid)?;
    write_der_oid(buf, param_oid)?;
    write_der_bit_string(buf, 0, key_bytes)
}

/// Parses an X.509 `SubjectPublicKeyInfo` DER whose `AlgorithmIdentifier` MUST carry
/// `expected_oid` with **absent** parameters (RFC 8410 for Ed25519/X25519, RFC 9881 for ML-DSA),
/// returning the raw `subjectPublicKey` `BIT STRING` bytes.
#[cfg(feature = "native")]
pub(crate) fn parse_spki_no_params<'a>(
    spki_der: &'a [u8],
    expected_oid: &[u8],
) -> Result<&'a [u8], DerError> {
    let mut root = DerReader::new(spki_der);
    let key_bytes = root.read_sequence(|spki| {
        // RFC 8410 §3 & RFC 9881 §2: `AlgorithmIdentifier` parameters MUST be absent.
        spki.read_sequence(|alg| {
            let oid = alg.read_oid()?;
            if oid != expected_oid {
                return Err(DerError::InvalidOid);
            }

            Ok(())
        })?;

        spki.read_bit_string_bytes()
    })?;

    root.finish()?;
    Ok(key_bytes)
}
