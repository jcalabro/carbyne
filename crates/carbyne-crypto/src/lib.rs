#![no_std]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

//! Zero-dependency, hardware-accelerated, constant-time classical and post-quantum cryptography.
//!
//! ## Security Notice
//!
//! This crate is thoroughly tested, but it has **not** been audited by a third party. Use it at
//! your own risk. If you need audited cryptography, disable the `native` feature and supply an
//! external backend via [`CryptoProvider`].
//!
//! ## Post-Quantum Cryptography First
//!
//! New protocols and applications should default to [`recommended`] (or [`pq`]) to protect against
//! Harvest-Now-Decrypt-Later (HNDL) quantum threats:
//! - Key Exchange: [`pq::X25519MlKem768`] (hybrid PQ+classical) or [`mlkem::MlKem768`] / [`mlkem::MlKem1024`]
//! - Signatures: [`pq::Ed25519MlDsa65`] (hybrid) or [`mldsa::MlDsa65`] / [`mldsa::MlDsa87`]
//! - AEAD: [`aes_gcm::Aes256Gcm`] or [`chacha20poly1305::XChaCha20Poly1305`] (256-bit keys)
//! - Hashes & KDFs: [`blake3::Blake3`], [`sha2::Sha256`]/[`sha2::Sha512`], [`sha3::Sha3_256`], [`argon2`]
//!
//! Every portable algorithm module is `#[forbid(unsafe_code)]`; hardware-accelerated SIMD/ISA
//! kernels (`SHA-NI`, `AES-NI`, `PCLMULQDQ`, `AVX2`, `ARMv8 AES/PMULL/SHA2/NEON`) live strictly
//! inside runtime-dispatched `.carbyne_isa` routines verified bit-identical to the portable code.

#[cfg(feature = "native")]
pub mod aes;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod aes_gcm;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod argon2;
#[forbid(unsafe_code)]
pub mod asn1;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod blake2;
#[cfg(feature = "native")]
pub mod blake3;
#[cfg(feature = "native")]
pub mod chacha20;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod chacha20poly1305;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
mod curve25519;
pub mod dit;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod ed25519;
#[cfg(feature = "native")]
pub mod ghash;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod hkdf;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod hmac;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod mldsa;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod mlkem;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod p256;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod p384;
#[cfg(feature = "native")]
pub mod poly1305;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod pq;
#[cfg(feature = "native")]
mod pq_simd;
#[forbid(unsafe_code)]
pub mod provider;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod rsa;
#[forbid(unsafe_code)]
pub mod secret;
#[cfg(feature = "native")]
pub mod sha2;
#[cfg(feature = "native")]
pub mod sha3;
#[forbid(unsafe_code)]
pub mod subtle;
#[cfg(feature = "native")]
#[forbid(unsafe_code)]
pub mod x25519;

#[cfg(feature = "native")]
pub use aes::{Aes128, Aes256};
#[cfg(feature = "native")]
pub use aes_gcm::{Aes128Gcm, Aes256Gcm};
#[cfg(feature = "native")]
pub use argon2::{
    ARGON2_VERSION, Argon2Block, Argon2Error, Argon2Params, Argon2Variant, argon2_in,
    argon2_with_workspace, argon2id_in, argon2id_verify_in,
};
pub use asn1::{
    DerError, DerReader, der_len_size, der_tlv_size, write_der_bit_string, write_der_len,
    write_der_null, write_der_oid, write_der_positive_integer, write_der_tlv, write_spki_no_params,
    write_spki_oid_param,
};
#[cfg(feature = "native")]
pub use blake2::{
    Blake2b, blake2b_256, blake2b_512, blake2b_keyed, blake2b_var, blake2b_verify_keyed,
    blake2b_verify_mac, try_blake2b_var,
};
#[cfg(feature = "native")]
pub use blake3::{
    Blake3, MAX_MERKLE_CHUNKS, MAX_MERKLE_DEPTH, MAX_XOF_BYTES, MerkleProof, MerkleTree,
    OutputReader, blake3, blake3_derive_key, blake3_derive_secret, blake3_keyed,
    blake3_verify_keyed, blake3_verify_mac, blake3_with_features,
};
#[cfg(feature = "native")]
pub use chacha20::{
    chacha20_block, chacha20_xor_in_place, chacha20_xor_in_place_with_features, hchacha20,
};
#[cfg(feature = "native")]
pub use chacha20poly1305::{
    AeadError, AeadKey128, AeadKey256, AeadTag, ChaCha20Poly1305, CounterNonce96, Nonce96,
    Nonce192, XChaCha20Poly1305,
};
pub use dit::{DitGuard, is_dit_active};
#[cfg(feature = "native")]
pub use ed25519::{Ed25519Error, Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey};
#[cfg(feature = "native")]
pub use ghash::Ghash;
#[cfg(feature = "native")]
pub use hkdf::{Hkdf, HkdfLengthError, HkdfSha256, HkdfSha384, HkdfSha512};
#[cfg(feature = "native")]
pub use hmac::{
    Hmac, HmacSha3_256, HmacSha3_512, HmacSha256, HmacSha384, HmacSha512, MacError, hmac_sha3_256,
    hmac_sha3_512, hmac_sha256, hmac_sha384, hmac_sha512,
};

// SAFETY: `Argon2Block` is `#[repr(C, align(64))]` wrapping `[u64; 128]` with no padding or
// validity invariants beyond all-zero bit patterns.
#[cfg(feature = "native")]
#[allow(unsafe_code)]
unsafe impl carbyne_alloc::Zeroable for Argon2Block {}

#[cfg(feature = "native")]
pub use mldsa::{
    MlDsa44, MlDsa44Signature, MlDsa44SigningKey, MlDsa44VerifyingKey, MlDsa65, MlDsa65Signature,
    MlDsa65SigningKey, MlDsa65VerifyingKey, MlDsa87, MlDsa87Signature, MlDsa87SigningKey,
    MlDsa87VerifyingKey, MlDsaError,
};
#[cfg(feature = "native")]
pub use mlkem::{
    MlKem512, MlKem512Ciphertext, MlKem512DecapsulationKey, MlKem512EncapsulationKey, MlKem768,
    MlKem768Ciphertext, MlKem768DecapsulationKey, MlKem768EncapsulationKey, MlKem1024,
    MlKem1024Ciphertext, MlKem1024DecapsulationKey, MlKem1024EncapsulationKey, MlKemError,
    MlKemSharedSecret,
};
#[cfg(feature = "native")]
pub use p256::{
    EcdsaP256Error, EcdsaP256Signature, EcdsaP256SigningKey, EcdsaP256VerifyingKey, P256PublicKey,
    P256SecretKey,
};
#[cfg(feature = "native")]
pub use p384::{
    EcdsaP384Error, EcdsaP384Signature, EcdsaP384SigningKey, EcdsaP384VerifyingKey, P384PublicKey,
    P384SecretKey,
};
#[cfg(feature = "native")]
pub use poly1305::{Poly1305, poly1305};
#[cfg(feature = "native")]
pub use pq::{
    Ed25519MlDsa65, Ed25519MlDsa65Signature, Ed25519MlDsa65SigningKey, Ed25519MlDsa65VerifyingKey,
    HybridKemError, HybridSigError, X25519MlKem768, X25519MlKem768Ciphertext,
    X25519MlKem768PublicKey, X25519MlKem768SecretKey, X25519MlKem768SharedSecret, recommended,
};
pub use provider::{
    AeadCipher, CryptoProvider, KexGroup, ProviderError, ProviderRsaHash, StreamingHash, TlsSigner,
    TlsVerifyScheme, X509VerifyAlg,
};
#[cfg(feature = "native")]
pub use provider::{NativeCrypto, NativeEphemeralKx, NativeVerifyingKey};
#[cfg(feature = "native")]
pub use rsa::{
    MAX_RSA_MODULUS_BYTES, MIN_RSA_MODULUS_BITS, RsaError, RsaHash, RsaKeyRestriction,
    RsaPublicKey, parse_rsassa_pss_params,
};
pub use secret::{Secret, SecretBytes, Zeroize, Zeroizing, zeroize_bytes};
#[cfg(feature = "native")]
pub use sha2::{
    Digest, Sha256, Sha384, Sha512, sha256, sha256_with_features, sha384, sha384_with_features,
    sha512, sha512_with_features,
};
#[cfg(feature = "native")]
pub use sha3::{
    Sha3_256, Sha3_512, Shake128, Shake128Reader, Shake256, Shake256Reader, keccak_f1600,
    keccak_f1600_with_features, keccak_f1600_x4, keccak_f1600_x4_with_features, sha3_256,
    sha3_256_with_features, sha3_512, shake128, shake128_with_features, shake256,
    shake256_with_features,
};
pub use subtle::{
    Choice, ConditionallySelectable, ConstantTimeEq, CtOption, ct_cmov_bytes, ct_eq, ct_eq_fixed,
    ct_lookup, ct_select, ct_select_bytes,
};
#[cfg(feature = "native")]
pub use x25519::{
    LowOrderPointError, X25519PublicKey, X25519SecretKey, X25519SharedSecret, x25519_raw,
};
