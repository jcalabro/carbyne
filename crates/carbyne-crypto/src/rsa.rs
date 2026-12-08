//! Verification-only RSA-PSS and RSA-PKCS1-v1.5 (RFC 8017) for X.509 and TLS 1.3.
//!
//! > **Post-Quantum Notice:** RSA is verification-only here for legacy X.509 certificate chains
//! > and TLS 1.3 server authentication. For new protocols, prefer [`crate::mldsa::MlDsa65`] /
//! > [`crate::mldsa::MlDsa87`] or [`crate::pq::Ed25519MlDsa65`].
//!
//! Zero heap allocation (fixed-capacity 8192-bit Montgomery modular exponentiation),
//! strict Bleichenbacher-resistant canonical `DigestInfo` validation, and 100% `#![forbid(unsafe_code)]`.

use core::fmt;

use crate::asn1::{DerError, DerReader, oid, tag};
use crate::sha2::{Sha256, Sha384, Sha512, sha256, sha384, sha512};
use crate::subtle::ct_eq;

/// Maximum supported RSA modulus size in bytes (8192 bits, covering root CAs).
pub const MAX_RSA_MODULUS_BYTES: usize = 1024;

const MAX_LIMBS: usize = MAX_RSA_MODULUS_BYTES / 8; // 128 x u64 = 8192 bits

/// Minimum secure RSA modulus size in bits (2048 bits).
pub const MIN_RSA_MODULUS_BITS: usize = 2048;

/// Hash algorithm selector for RSA signature verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RsaHash {
    Sha256,
    Sha384,
    Sha512,
}

impl RsaHash {
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// IANA TLS 1.3 `SignatureScheme` codepoint for `rsa_pss_rsae_*` (RFC 8446 §4.2.3).
    #[must_use]
    pub const fn tls_pss_rsae_scheme(self) -> u16 {
        match self {
            Self::Sha256 => 0x0804,
            Self::Sha384 => 0x0805,
            Self::Sha512 => 0x0806,
        }
    }

    /// IANA TLS 1.3 `SignatureScheme` codepoint for `rsa_pss_pss_*` (RFC 8446 §4.2.3).
    #[must_use]
    pub const fn tls_pss_pss_scheme(self) -> u16 {
        match self {
            Self::Sha256 => 0x0809,
            Self::Sha384 => 0x080A,
            Self::Sha512 => 0x080B,
        }
    }

    /// IANA TLS 1.3 `SignatureScheme` codepoint for legacy X.509 `rsa_pkcs1_*` (RFC 8446 §4.2.3).
    #[must_use]
    pub const fn tls_pkcs1_scheme(self) -> u16 {
        match self {
            Self::Sha256 => 0x0401,
            Self::Sha384 => 0x0501,
            Self::Sha512 => 0x0601,
        }
    }

    /// Canonical RFC 8017 §9.2 DER `DigestInfo` prefix (with explicit `NULL` parameters).
    #[must_use]
    const fn pkcs1_digest_info_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }

    fn hash_into(self, data: &[u8], out: &mut [u8; 64]) -> usize {
        match self {
            Self::Sha256 => {
                out[..32].copy_from_slice(&sha256(data));
                32
            }
            Self::Sha384 => {
                out[..48].copy_from_slice(&sha384(data));
                48
            }
            Self::Sha512 => {
                out[..64].copy_from_slice(&sha512(data));
                64
            }
        }
    }
}

/// X.509 SPKI algorithm restriction recorded when parsing an RSA public key (RFC 4055 / RFC 8446 §4.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RsaKeyRestriction {
    /// `rsaEncryption` (`1.2.840.113549.1.1.1`) or raw PKCS#1 components: usable with PKCS#1 v1.5
    /// and TLS 1.3 `rsa_pss_rsae_*`.
    RsaEncryption,

    /// `id-RSASSA-PSS` (`1.2.840.113549.1.1.10`): usable ONLY with RSASSA-PSS (never PKCS#1 v1.5).
    /// When `RSASSA-PSS-params` are present on the SPKI, `hash` and `min_salt_len` constrain all
    /// signature verifications performed with this key (RFC 4055 §3.1).
    PssOnly {
        hash: Option<RsaHash>,
        min_salt_len: Option<usize>,
    },
}

/// Error returned by RSA key parsing or signature verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RsaError {
    ModulusTooSmall,
    ModulusTooLarge,
    InvalidModulus,
    InvalidExponent,
    Der(DerError),
    InvalidSignatureLength,
    SignatureOutOfRange,
    KeyRestrictionMismatch,
    VerificationFailed,
}

impl fmt::Display for RsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ModulusTooSmall => f.write_str("RSA modulus is smaller than minimum bit length"),
            Self::ModulusTooLarge => f.write_str("RSA modulus exceeds 8192 bits"),
            Self::InvalidModulus => f.write_str("RSA modulus must be odd and >= 3"),
            Self::InvalidExponent => {
                f.write_str("RSA public exponent must be odd and in 3..=2^32-1")
            }
            Self::Der(e) => write!(f, "invalid DER RSA key: {e}"),
            Self::InvalidSignatureLength => {
                f.write_str("RSA signature length does not match modulus")
            }
            Self::SignatureOutOfRange => f.write_str("RSA signature integer >= modulus"),
            Self::KeyRestrictionMismatch => {
                f.write_str("RSA signature algorithm violates SubjectPublicKeyInfo key restriction")
            }
            Self::VerificationFailed => f.write_str("RSA signature verification failed"),
        }
    }
}

impl core::error::Error for RsaError {}

/// Validated RSA public key (`2048..=8192` bits) with precomputed Montgomery parameters.
#[derive(Clone)]
pub struct RsaPublicKey {
    n: [u64; MAX_LIMBS],
    r2: [u64; MAX_LIMBS],
    n_limbs: usize,
    n_bytes: usize,
    n_bits: usize,
    n0_inv: u64,
    e: u32,
    restriction: RsaKeyRestriction,
}

impl fmt::Debug for RsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaPublicKey")
            .field("bits", &self.n_bits)
            .field("e", &self.e)
            .finish_non_exhaustive()
    }
}

impl RsaPublicKey {
    /// Constructs a validated RSA public key (`2048..=8192` bits) from big-endian unsigned `(n, e)`.
    pub fn from_components(n_be: &[u8], e_be: &[u8]) -> Result<Self, RsaError> {
        Self::from_components_with_min_bits(n_be, e_be, MIN_RSA_MODULUS_BITS)
    }

    /// Constructs an RSA public key with a custom minimum bit length (e.g. `1024` for legacy test vectors).
    pub fn from_components_with_min_bits(
        n_be: &[u8],
        e_be: &[u8],
        min_bits: usize,
    ) -> Result<Self, RsaError> {
        // Strip leading zeros on modulus.
        let n_start = n_be
            .iter()
            .position(|&b| b != 0)
            .ok_or(RsaError::InvalidModulus)?;
        let n_trim = n_be.get(n_start..).ok_or(RsaError::InvalidModulus)?;
        if n_trim.len() > MAX_RSA_MODULUS_BYTES {
            return Err(RsaError::ModulusTooLarge);
        }

        let top = n_trim.first().copied().unwrap_or(0);
        let n_bits = (n_trim.len() - 1) * 8 + (8 - top.leading_zeros() as usize);
        if n_bits < min_bits {
            return Err(RsaError::ModulusTooSmall);
        }

        if n_bits < 2 || (n_trim.last().copied().unwrap_or(0) & 1) == 0 {
            return Err(RsaError::InvalidModulus);
        }

        // Parse public exponent `e`: must be odd, >= 3, and <= u32::MAX (prevents DoS exponents).
        let e_start = e_be
            .iter()
            .position(|&b| b != 0)
            .ok_or(RsaError::InvalidExponent)?;
        let e_trim = e_be.get(e_start..).ok_or(RsaError::InvalidExponent)?;
        if e_trim.len() > 4 {
            return Err(RsaError::InvalidExponent);
        }

        let mut e = 0u32;
        for &b in e_trim {
            e = (e << 8) | u32::from(b);
        }

        if e < 3 || (e & 1) == 0 {
            return Err(RsaError::InvalidExponent);
        }

        let n_bytes = n_trim.len();
        let n_limbs = n_bytes.div_ceil(8);
        let mut n = [0u64; MAX_LIMBS];
        if let Some(dst) = n.get_mut(..n_limbs) {
            be_bytes_to_limbs(n_trim, dst);
        }

        let n0_inv = neg_mod_inv64(n[0]);
        let r2 = compute_r2(&n, n_limbs, n_bits, n0_inv);

        Ok(Self {
            n,
            r2,
            n_limbs,
            n_bytes,
            n_bits,
            n0_inv,
            e,
            restriction: RsaKeyRestriction::RsaEncryption,
        })
    }

    /// Parses a DER-encoded PKCS#1 `RSAPublicKey` (`SEQUENCE { INTEGER n, INTEGER e }`).
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, RsaError> {
        let mut reader = DerReader::new(der);
        let (n, e) = reader
            .read_sequence(|seq| {
                let n = seq.read_positive_integer()?;
                let e = seq.read_positive_integer()?;
                Ok((n, e))
            })
            .map_err(RsaError::Der)?;
        reader.finish().map_err(RsaError::Der)?;
        Self::from_components(n, e)
    }

    /// Parses a DER-encoded X.509 `SubjectPublicKeyInfo` containing an `rsaEncryption`
    /// (`1.2.840.113549.1.1.1`) or `id-RSASSA-PSS` (`1.2.840.113549.1.1.10`, RFC 4055) public key,
    /// recording the SPKI [`RsaKeyRestriction`] on the returned key.
    pub fn from_spki_der(spki_der: &[u8]) -> Result<Self, RsaError> {
        let mut reader = DerReader::new(spki_der);
        let (restriction, pkcs1) = reader
            .read_sequence(|seq| {
                let restriction = seq.read_sequence(|alg| {
                    let alg_oid = alg.read_oid()?;
                    if alg_oid == oid::RSA_ENCRYPTION {
                        alg.read_null()?;
                        Ok(RsaKeyRestriction::RsaEncryption)
                    } else if alg_oid == oid::RSASSA_PSS {
                        if alg.is_empty() {
                            Ok(RsaKeyRestriction::PssOnly {
                                hash: None,
                                min_salt_len: None,
                            })
                        } else {
                            let (h, salt_len) = parse_rsassa_pss_params(alg)?;
                            Ok(RsaKeyRestriction::PssOnly {
                                hash: Some(h),
                                min_salt_len: Some(salt_len),
                            })
                        }
                    } else {
                        Err(DerError::InvalidOid)
                    }
                })?;

                let pkcs1 = seq.read_bit_string_bytes()?;
                Ok((restriction, pkcs1))
            })
            .map_err(RsaError::Der)?;
        reader.finish().map_err(RsaError::Der)?;
        let mut key = Self::from_pkcs1_der(pkcs1)?;
        key.restriction = restriction;
        Ok(key)
    }

    /// Returns the X.509 SPKI algorithm restriction associated with this key.
    #[must_use]
    #[inline]
    pub const fn restriction(&self) -> RsaKeyRestriction {
        self.restriction
    }

    /// Returns a copy of this key with an explicit [`RsaKeyRestriction`].
    #[must_use]
    #[inline]
    pub const fn with_restriction(mut self, restriction: RsaKeyRestriction) -> Self {
        self.restriction = restriction;
        self
    }

    /// Modulus length in bits.
    #[must_use]
    #[inline]
    pub const fn modulus_bits(&self) -> usize {
        self.n_bits
    }

    /// Modulus length in bytes (`ceil(n_bits / 8)`).
    #[must_use]
    #[inline]
    pub const fn modulus_bytes(&self) -> usize {
        self.n_bytes
    }

    /// Public exponent `e`.
    #[must_use]
    #[inline]
    pub const fn public_exponent(&self) -> u32 {
        self.e
    }

    /// Verifies an RSASSA-PKCS1-v1.5 signature (RFC 8017 §8.2.2) with strict canonical `DigestInfo`.
    pub fn verify_pkcs1v15(
        &self,
        hash: RsaHash,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), RsaError> {
        let mut digest_buf = [0u8; 64];
        let dlen = hash.hash_into(message, &mut digest_buf);
        let digest = digest_buf.get(..dlen).unwrap_or(&[]);
        self.verify_pkcs1v15_prehash(hash, digest, signature)
    }

    /// Verifies an RSASSA-PKCS1-v1.5 signature over a pre-computed digest.
    ///
    /// Rejects keys restricted to `id-RSASSA-PSS` with [`RsaError::KeyRestrictionMismatch`].
    pub fn verify_pkcs1v15_prehash(
        &self,
        hash: RsaHash,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), RsaError> {
        if matches!(self.restriction, RsaKeyRestriction::PssOnly { .. }) {
            return Err(RsaError::KeyRestrictionMismatch);
        }

        if digest.len() != hash.digest_len() {
            return Err(RsaError::VerificationFailed);
        }

        let mut em = [0u8; MAX_RSA_MODULUS_BYTES];
        self.rsavp1(signature, &mut em)?;
        let em_slice = em.get(..self.n_bytes).ok_or(RsaError::VerificationFailed)?;

        // Construct the exact expected EMSA-PKCS1-v1_5 block:
        // 0x00 || 0x01 || 0xFF * ps_len || 0x00 || DigestInfoPrefix || digest
        let prefix = hash.pkcs1_digest_info_prefix();
        let t_len = prefix.len() + digest.len();
        if self.n_bytes < t_len + 11 {
            return Err(RsaError::VerificationFailed);
        }

        let ps_len = self.n_bytes - t_len - 3;

        let mut expected = [0u8; MAX_RSA_MODULUS_BYTES];
        let Some(exp_slice) = expected.get_mut(..self.n_bytes) else {
            return Err(RsaError::VerificationFailed);
        };

        if let Some(slot) = exp_slice.get_mut(0) {
            *slot = 0x00;
        }

        if let Some(slot) = exp_slice.get_mut(1) {
            *slot = 0x01;
        }

        if let Some(ps) = exp_slice.get_mut(2..2 + ps_len) {
            ps.fill(0xFF);
        }

        if let Some(sep) = exp_slice.get_mut(2 + ps_len) {
            *sep = 0x00;
        }

        if let Some(p_dst) = exp_slice.get_mut(3 + ps_len..3 + ps_len + prefix.len()) {
            p_dst.copy_from_slice(prefix);
        }

        if let Some(d_dst) = exp_slice.get_mut(3 + ps_len + prefix.len()..self.n_bytes) {
            d_dst.copy_from_slice(digest);
        }

        if ct_eq(em_slice, exp_slice).to_bool() {
            Ok(())
        } else {
            Err(RsaError::VerificationFailed)
        }
    }

    /// Verifies an RSASSA-PSS signature (RFC 8017 §8.1.2) using MGF1 with the same `hash` and
    /// `salt_len = hash.digest_len()` (standard TLS 1.3 RFC 8446 §4.2.3 setting).
    pub fn verify_pss(
        &self,
        hash: RsaHash,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), RsaError> {
        self.verify_pss_with_salt_len(hash, message, signature, Some(hash.digest_len()))
    }

    /// Verifies an RSASSA-PSS signature over a pre-computed message digest (`salt_len = hash.digest_len()`).
    pub fn verify_pss_prehash(
        &self,
        hash: RsaHash,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), RsaError> {
        self.verify_pss_prehash_with_salt_len(hash, digest, signature, Some(hash.digest_len()))
    }

    /// Verifies an RSASSA-PSS signature with either an exact expected `salt_len` (`Some(s)`) or
    /// auto-detected salt length (`None`, accepting any valid RFC 8017 salt length).
    pub fn verify_pss_with_salt_len(
        &self,
        hash: RsaHash,
        message: &[u8],
        signature: &[u8],
        expected_salt_len: Option<usize>,
    ) -> Result<(), RsaError> {
        let mut m_hash = [0u8; 64];
        let h_len = hash.hash_into(message, &mut m_hash);
        let digest = m_hash.get(..h_len).unwrap_or(&[]);
        self.verify_pss_prehash_with_salt_len(hash, digest, signature, expected_salt_len)
    }

    /// Verifies an RSASSA-PSS signature over a pre-computed message digest (`mHash`) with
    /// explicit (`Some(s)`) or auto-detected (`None`) salt length.
    #[allow(clippy::indexing_slicing)]
    pub fn verify_pss_prehash_with_salt_len(
        &self,
        hash: RsaHash,
        digest: &[u8],
        signature: &[u8],
        expected_salt_len: Option<usize>,
    ) -> Result<(), RsaError> {
        if let RsaKeyRestriction::PssOnly {
            hash: Some(req_hash),
            ..
        } = self.restriction
            && req_hash != hash
        {
            return Err(RsaError::KeyRestrictionMismatch);
        }

        let h_len = hash.digest_len();
        if digest.len() != h_len {
            return Err(RsaError::VerificationFailed);
        }

        let mut em_full = [0u8; MAX_RSA_MODULUS_BYTES];
        self.rsavp1(signature, &mut em_full)?;

        // RFC 8017 §8.1.2: emBits = modBits - 1, emLen = ceil(emBits / 8).
        let em_bits = self.n_bits - 1;
        let em_len = em_bits.div_ceil(8);
        // If `em_len < self.n_bytes` (when `n_bits % 8 == 1`), leading byte must be 0x00.
        let em_offset = self.n_bytes - em_len;
        if em_offset > 0 && em_full[0] != 0x00 {
            return Err(RsaError::VerificationFailed);
        }

        let em = &em_full[em_offset..em_offset + em_len];

        let min_s = expected_salt_len.unwrap_or(0);
        if em_len < h_len + min_s + 2 {
            return Err(RsaError::VerificationFailed);
        }

        if em[em_len - 1] != 0xBC {
            return Err(RsaError::VerificationFailed);
        }

        let db_len = em_len - h_len - 1;
        let masked_db = &em[..db_len];
        let h_sig = &em[db_len..db_len + h_len];

        // Check that leftmost `8 * em_len - em_bits` bits of `masked_db[0]` are zero.
        let unused_bits = 8 * em_len - em_bits;
        if unused_bits > 0 {
            let high_mask = 0xFFu8 << (8 - unused_bits);
            if (masked_db[0] & high_mask) != 0 {
                return Err(RsaError::VerificationFailed);
            }
        }

        let mut db = [0u8; MAX_RSA_MODULUS_BYTES];
        mgf1(hash, h_sig, &mut db[..db_len]);
        for (d, &m) in db[..db_len].iter_mut().zip(masked_db.iter()) {
            *d ^= m;
        }

        if unused_bits > 0 {
            db[0] &= 0xFFu8 >> unused_bits;
        }

        // Parse PS (all 0x00) || 0x01 || salt.
        let sep_idx = db[..db_len]
            .iter()
            .position(|&b| b != 0x00)
            .ok_or(RsaError::VerificationFailed)?;
        if db[sep_idx] != 0x01 {
            return Err(RsaError::VerificationFailed);
        }

        let salt = &db[sep_idx + 1..db_len];
        if let RsaKeyRestriction::PssOnly {
            min_salt_len: Some(min_s),
            ..
        } = self.restriction
            && salt.len() < min_s
        {
            return Err(RsaError::KeyRestrictionMismatch);
        }

        if let Some(want_s) = expected_salt_len
            && salt.len() != want_s
        {
            return Err(RsaError::VerificationFailed);
        }

        // H' = Hash(0x00 * 8 || mHash || salt)
        let h_prime = hash_pss_m_prime(hash, digest, salt);
        if ct_eq(&h_prime[..h_len], h_sig).to_bool() {
            Ok(())
        } else {
            Err(RsaError::VerificationFailed)
        }
    }

    /// Raw public-key RSA verification primitive `m = s^e mod n` (RFC 8017 §5.2.2).
    fn rsavp1(
        &self,
        signature: &[u8],
        out_em: &mut [u8; MAX_RSA_MODULUS_BYTES],
    ) -> Result<(), RsaError> {
        if signature.len() != self.n_bytes {
            return Err(RsaError::InvalidSignatureLength);
        }

        let mut s = [0u64; MAX_LIMBS];
        if let Some(dst) = s.get_mut(..self.n_limbs) {
            be_bytes_to_limbs(signature, dst);
        }

        // Reject `s >= n` strictly per RFC 8017 §5.2.2.
        if !limbs_lt(&s, &self.n, self.n_limbs) {
            return Err(RsaError::SignatureOutOfRange);
        }

        let m = self.mod_pow_e(&s);
        if let (Some(src), Some(dst)) = (m.get(..self.n_limbs), out_em.get_mut(..self.n_bytes)) {
            limbs_to_be_bytes(src, dst);
        }

        Ok(())
    }

    /// Computes `base^e mod n` using Montgomery multiplication, starting directly at the MSB of `e`.
    fn mod_pow_e(&self, base: &[u64; MAX_LIMBS]) -> [u64; MAX_LIMBS] {
        let base_mont = self.mont_mul(base, &self.r2);
        let mut acc = base_mont;
        let e_bits = 32 - self.e.leading_zeros();

        for bit in (0..e_bits - 1).rev() {
            acc = self.mont_mul(&acc, &acc);
            if ((self.e >> bit) & 1) != 0 {
                acc = self.mont_mul(&acc, &base_mont);
            }
        }

        let mut one = [0u64; MAX_LIMBS];
        one[0] = 1;
        self.mont_mul(&acc, &one)
    }

    #[inline]
    fn mont_mul(&self, a: &[u64; MAX_LIMBS], b: &[u64; MAX_LIMBS]) -> [u64; MAX_LIMBS] {
        mont_mul_raw(a, b, &self.n, self.n_limbs, self.n0_inv)
    }
}

/// Parses and validates strict DER RFC 4055 §3.1 `RSASSA-PSS-params` (`SEQUENCE`), enforcing:
/// - `[0] hashAlgorithm` must be present and one of SHA-256/384/512 (omitted defaults to SHA-1, rejected).
/// - `[1] maskGenAlgorithm` must be `id-mgf1` with the same SHA-256/384/512 hash (omitted defaults to `mgf1SHA1`, rejected).
/// - `[2] saltLength` defaults to `20` when omitted; explicit encoding of `DEFAULT` `20` is rejected per ITU-T X.690 §11.5.
/// - `[3] trailerField` defaults to `1` (`0xBC`) and must be omitted in canonical DER per ITU-T X.690 §11.5.
pub fn parse_rsassa_pss_params(alg: &mut DerReader<'_>) -> Result<(RsaHash, usize), DerError> {
    let map_hash_oid = |h_oid: &[u8]| -> Result<RsaHash, DerError> {
        if h_oid == oid::SHA256 {
            Ok(RsaHash::Sha256)
        } else if h_oid == oid::SHA384 {
            Ok(RsaHash::Sha384)
        } else if h_oid == oid::SHA512 {
            Ok(RsaHash::Sha512)
        } else {
            Err(DerError::InvalidOid)
        }
    };

    alg.read_sequence(|params| {
        if params.peek_tag() != Some(tag::context_constructed(0)) {
            // Omitted `hashAlgorithm` defaults to SHA-1 per RFC 4055 §3.1.
            return Err(DerError::InvalidOid);
        }

        let hash = params.read_nested(tag::context_constructed(0), |inner| {
            inner.read_sequence(|hash_alg| {
                let h = map_hash_oid(hash_alg.read_oid()?)?;
                if !hash_alg.is_empty() {
                    hash_alg.read_null()?;
                }

                Ok(h)
            })
        })?;

        if params.peek_tag() != Some(tag::context_constructed(1)) {
            // Omitted `maskGenAlgorithm` defaults to `mgf1SHA1` per RFC 4055 §3.1.
            return Err(DerError::InvalidOid);
        }

        let mgf_hash = params.read_nested(tag::context_constructed(1), |inner| {
            inner.read_sequence(|mgf_alg| {
                let mgf_oid = mgf_alg.read_oid()?;
                if mgf_oid != oid::MGF1 {
                    return Err(DerError::InvalidOid);
                }

                mgf_alg.read_sequence(|mgf_h| {
                    let h = map_hash_oid(mgf_h.read_oid()?)?;
                    if !mgf_h.is_empty() {
                        mgf_h.read_null()?;
                    }

                    Ok(h)
                })
            })
        })?;

        if mgf_hash != hash {
            return Err(DerError::InvalidOid);
        }

        let salt_len = if params.peek_tag() == Some(tag::context_constructed(2)) {
            params.read_nested(tag::context_constructed(2), |inner| {
                let raw = inner.read_positive_integer()?;
                if raw.len() > 2 {
                    return Err(DerError::NonCanonicalInteger);
                }

                let mut val = 0usize;
                for &b in raw {
                    val = (val << 8) | usize::from(b);
                }

                // ITU-T X.690 §11.5: `DEFAULT 20` MUST NOT be explicitly encoded in DER.
                if val == 20 {
                    return Err(DerError::NonCanonicalInteger);
                }

                Ok(val)
            })?
        } else {
            20usize
        };

        // ITU-T X.690 §11.5 & RFC 4055 §3.1: `trailerField` only defines value `1`, which is the
        // `DEFAULT` and therefore MUST be omitted in canonical DER.
        if params.peek_tag() == Some(tag::context_constructed(3)) {
            return Err(DerError::NonCanonicalInteger);
        }

        Ok((hash, salt_len))
    })
}

/// CIOS Montgomery multiplication `a * b * R^-1 mod n` over `k` limbs.
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names
)]
fn mont_mul_raw(
    a: &[u64; MAX_LIMBS],
    b: &[u64; MAX_LIMBS],
    n: &[u64; MAX_LIMBS],
    k: usize,
    n0_inv: u64,
) -> [u64; MAX_LIMBS] {
    let mut t = [0u64; MAX_LIMBS + 2];

    for &a_word in &a[..k] {
        let ai = u128::from(a_word);
        let mut carry = 0u128;
        for j in 0..k {
            let v = u128::from(t[j]) + ai * u128::from(b[j]) + carry;
            t[j] = v as u64;
            carry = v >> 64;
        }

        let sum_k = u128::from(t[k]) + carry;
        t[k] = sum_k as u64;
        t[k + 1] = (sum_k >> 64) as u64;

        let m = u128::from(t[0].wrapping_mul(n0_inv));
        let mut c2 = (u128::from(t[0]) + m * u128::from(n[0])) >> 64;
        for j in 1..k {
            let v = u128::from(t[j]) + m * u128::from(n[j]) + c2;
            t[j - 1] = v as u64;
            c2 = v >> 64;
        }

        let v_k = u128::from(t[k]) + c2;
        t[k - 1] = v_k as u64;
        t[k] = t[k + 1].wrapping_add((v_k >> 64) as u64);
        t[k + 1] = 0;
    }

    let mut out = [0u64; MAX_LIMBS];
    out[..k].copy_from_slice(&t[..k]);
    if t[k] != 0 || !limbs_lt(&out, n, k) {
        let mut borrow = 0u128;
        for j in 0..k {
            let d = u128::from(out[j])
                .wrapping_sub(u128::from(n[j]))
                .wrapping_sub(borrow);
            out[j] = d as u64;
            borrow = (d >> 127) & 1;
        }
    }

    out
}

/// Computes `-n0^-1 mod 2^64` via Newton-Raphson iteration (for odd `n0`).
const fn neg_mod_inv64(n0: u64) -> u64 {
    let mut inv = 1u64;
    let mut i = 0;
    while i < 6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(inv)));
        i += 1;
    }

    inv.wrapping_neg()
}

/// Computes `R^2 mod n` (`R = 2^(64 * k)`) in `<= 65` shifts + `<= 12` Montgomery multiplications
/// by computing `Mont(2) = (2 * R) mod n` from `2^(n_bits - 1)` and exponentiating `Mont(2)^(64 * k)`.
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
fn compute_r2(n: &[u64; MAX_LIMBS], k: usize, n_bits: usize, n0_inv: u64) -> [u64; MAX_LIMBS] {
    let mut mont_two = [0u64; MAX_LIMBS];
    let bit_pos = n_bits - 1;
    mont_two[bit_pos / 64] = 1u64 << (bit_pos % 64);

    let shifts = (64 * k + 1) - bit_pos;
    for _ in 0..shifts {
        let mut carry = 0u64;
        for slot in &mut mont_two[..k] {
            let next_carry = *slot >> 63;
            *slot = (*slot << 1) | carry;
            carry = next_carry;
        }

        if carry != 0 || !limbs_lt(&mont_two, n, k) {
            let mut borrow = 0u128;
            for j in 0..k {
                let d = u128::from(mont_two[j])
                    .wrapping_sub(u128::from(n[j]))
                    .wrapping_sub(borrow);
                mont_two[j] = d as u64;
                borrow = (d >> 127) & 1;
            }
        }
    }

    let exp = (64 * k) as u32;
    let exp_bits = 32 - exp.leading_zeros();
    let mut acc = mont_two;

    for bit in (0..exp_bits - 1).rev() {
        acc = mont_mul_raw(&acc, &acc, n, k, n0_inv);
        if ((exp >> bit) & 1) != 0 {
            acc = mont_mul_raw(&acc, &mont_two, n, k, n0_inv);
        }
    }

    acc
}

fn limbs_lt(a: &[u64; MAX_LIMBS], b: &[u64; MAX_LIMBS], k: usize) -> bool {
    for i in (0..k).rev() {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        if av != bv {
            return av < bv;
        }
    }

    false
}

fn be_bytes_to_limbs(bytes: &[u8], limbs: &mut [u64]) {
    limbs.fill(0);
    let len = bytes.len();
    for (idx, &b) in bytes.iter().enumerate() {
        let rev = len - 1 - idx;
        if let Some(slot) = limbs.get_mut(rev / 8) {
            *slot |= u64::from(b) << ((rev % 8) * 8);
        }
    }
}

#[allow(clippy::cast_possible_truncation)]
fn limbs_to_be_bytes(limbs: &[u64], out: &mut [u8]) {
    let len = out.len();
    for (idx, slot) in out.iter_mut().enumerate() {
        let rev = len - 1 - idx;
        let word = limbs.get(rev / 8).copied().unwrap_or(0);
        *slot = (word >> ((rev % 8) * 8)) as u8;
    }
}

/// RFC 8017 Appendix B.2.1 MGF1 mask generation function.
fn mgf1(hash: RsaHash, seed: &[u8], out: &mut [u8]) {
    let mut counter = 0u32;
    let mut pos = 0usize;
    let h_len = hash.digest_len();

    while pos < out.len() {
        let c_bytes = counter.to_be_bytes();
        let mut block = [0u8; 64];
        match hash {
            RsaHash::Sha256 => {
                let mut h = Sha256::new();
                h.update(seed);
                h.update(&c_bytes);
                block[..32].copy_from_slice(&h.finalize());
            }
            RsaHash::Sha384 => {
                let mut h = Sha384::new();
                h.update(seed);
                h.update(&c_bytes);
                block[..48].copy_from_slice(&h.finalize());
            }
            RsaHash::Sha512 => {
                let mut h = Sha512::new();
                h.update(seed);
                h.update(&c_bytes);
                block[..64].copy_from_slice(&h.finalize());
            }
        }

        let take = h_len.min(out.len() - pos);
        if let (Some(dst), Some(src)) = (out.get_mut(pos..pos + take), block.get(..take)) {
            dst.copy_from_slice(src);
        }

        pos += take;
        counter = counter.wrapping_add(1);
    }
}

fn hash_pss_m_prime(hash: RsaHash, m_hash: &[u8], salt: &[u8]) -> [u8; 64] {
    let zeros = [0u8; 8];
    let mut out = [0u8; 64];
    match hash {
        RsaHash::Sha256 => {
            let mut h = Sha256::new();
            h.update(&zeros);
            h.update(m_hash);
            h.update(salt);
            out[..32].copy_from_slice(&h.finalize());
        }
        RsaHash::Sha384 => {
            let mut h = Sha384::new();
            h.update(&zeros);
            h.update(m_hash);
            h.update(salt);
            out[..48].copy_from_slice(&h.finalize());
        }
        RsaHash::Sha512 => {
            let mut h = Sha512::new();
            h.update(&zeros);
            h.update(m_hash);
            h.update(salt);
            out[..64].copy_from_slice(&h.finalize());
        }
    }

    out
}
