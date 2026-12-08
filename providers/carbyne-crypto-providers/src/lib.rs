//! External vetted [`carbyne_crypto::CryptoProvider`] and [`carbyne_crypto::TlsSigner`] adapters
//! for `carbyne-tls` and `carbyne`.
//!
//! Enable only the backend(s) you want via Cargo features:
//! - `aws-lc`: [`aws_lc::AwsLcCrypto`] & [`aws_lc::AwsLcSigner`] (`aws-lc-rs`)
//! - `boring`: [`boring::BoringCrypto`] & [`boring::BoringSigner`] (`boring` / BoringSSL)
//! - `rustcrypto`: [`rustcrypto::RustCryptoProvider`] & [`rustcrypto::RustCryptoSigner`]
//! - `openssl`: [`openssl::OpenSslCrypto`] & [`openssl::OpenSslSigner`] (`openssl` / OpenSSL 3.5+)

#[cfg(feature = "aws-lc")]
pub mod aws_lc;

#[cfg(feature = "boring")]
pub mod boring;

#[cfg(feature = "openssl")]
pub mod openssl;

#[cfg(feature = "rustcrypto")]
pub mod rustcrypto;

#[cfg(feature = "aws-lc")]
pub use aws_lc::{AwsLcCrypto, AwsLcSigner};

#[cfg(feature = "boring")]
pub use boring::{BoringCrypto, BoringSigner};

#[cfg(feature = "openssl")]
pub use openssl::{OpenSslCrypto, OpenSslSigner};

#[cfg(feature = "rustcrypto")]
pub use rustcrypto::{RustCryptoProvider, RustCryptoSigner};

/// `(alg_oid, optional_param_oid_or_raw, key_bit_string_bytes)` borrowed from SPKI DER.
#[cfg(any(
    feature = "aws-lc",
    feature = "boring",
    feature = "openssl",
    feature = "rustcrypto"
))]
type SpkiParts<'a> = (&'a [u8], Option<&'a [u8]>, &'a [u8]);

/// Helper for parsing SPKI DER into [`SpkiParts`] using `carbyne_crypto::asn1::DerReader`.
#[cfg(any(
    feature = "aws-lc",
    feature = "boring",
    feature = "openssl",
    feature = "rustcrypto"
))]
pub(crate) fn split_spki_der(spki: &[u8]) -> Result<SpkiParts<'_>, carbyne_crypto::ProviderError> {
    use carbyne_crypto::ProviderError;
    use carbyne_crypto::asn1::DerReader;

    let mut r = DerReader::new(spki);
    let parsed = r
        .read_sequence(|seq| {
            let (alg_oid, param_raw) = seq.read_sequence(|alg| {
                let o = alg.read_oid()?;
                let p = if !alg.is_empty() {
                    let rem = alg.remaining();
                    let _ = alg.read_tlv()?;
                    let consumed = rem.len().saturating_sub(alg.remaining().len());
                    Some(rem.get(..consumed).unwrap_or(&[]))
                } else {
                    None
                };

                Ok((o, p))
            })?;

            let key_bytes = seq.read_bit_string_bytes()?;
            Ok((alg_oid, param_raw, key_bytes))
        })
        .map_err(|_| ProviderError::InvalidKey)?;
    r.finish().map_err(|_| ProviderError::InvalidKey)?;
    Ok(parsed)
}
