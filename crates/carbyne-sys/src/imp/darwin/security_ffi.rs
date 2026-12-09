//! Isolated `Security.framework` & `CoreFoundation.framework` FFI for Apple `TrustPolicy::System`.
//!
//! All foreign declarations are confined to this module so `carbyne-tls` keeps
//! `#![forbid(unsafe_code)]`, and `-Wl,-dead_strip,-dead_strip_dylibs` strips both frameworks
//! completely from any binary that does not reference `TrustPolicy::System` (E33).

#![allow(unsafe_code)]
#![deny(clashing_extern_declarations)]

use core::ffi::c_void;
use core::ptr::NonNull;

/// CoreFoundation UTF-8 string encoding (`kCFStringEncodingUTF8`).
const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

/// Seconds between Unix epoch (`1970-01-01`) and Apple CoreFoundation epoch (`2001-01-01`).
const CF_EPOCH_OFFSET_SECS: f64 = 978_307_200.0;

/// Maximum certificate chain depth accepted by system trust evaluation.
const MAX_SYSTEM_CHAIN_DEPTH: usize = 16;

/// Outcome of Apple `SecTrustEvaluateWithError` certificate verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum SystemTrustError {
    /// Wire payload or DER encoding is malformed or empty.
    BadEncoding = 1,
    /// Certificate chain failed system trust evaluation (untrusted root, expired, or SAN mismatch).
    Untrusted = 2,
    /// Apple framework object construction failed (e.g. out of memory or invalid server name).
    Internal = 3,
}

impl SystemTrustError {
    /// Decodes a status code returned by [`eval_system_tls_chain_buf`].
    #[inline]
    pub const fn from_status_code(code: u32) -> Result<(), Self> {
        match code {
            0 => Ok(()),
            1 => Err(Self::BadEncoding),
            2 => Err(Self::Untrusted),
            _ => Err(Self::Internal),
        }
    }
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeArrayCallBacks: c_void;
    fn CFDataCreate(allocator: *const c_void, bytes: *const u8, length: isize) -> *const c_void;
    fn CFStringCreateWithBytes(
        allocator: *const c_void,
        bytes: *const u8,
        num_bytes: isize,
        encoding: u32,
        is_external_representation: u8,
    ) -> *const c_void;
    fn CFArrayCreate(
        allocator: *const c_void,
        values: *const *const c_void,
        num_values: isize,
        callbacks: *const c_void,
    ) -> *const c_void;
    fn CFDateCreate(allocator: *const c_void, at: f64) -> *const c_void;
    fn CFRelease(cf: *const c_void);
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecCertificateCreateWithData(allocator: *const c_void, data: *const c_void)
    -> *const c_void;
    fn SecPolicyCreateSSL(server: u8, hostname: *const c_void) -> *const c_void;
    fn SecTrustCreateWithCertificates(
        certificates: *const c_void,
        policies: *const c_void,
        trust: *mut *mut c_void,
    ) -> i32;
    fn SecTrustSetVerifyDate(trust: *mut c_void, verify_date: *const c_void) -> i32;
    fn SecTrustEvaluateWithError(trust: *mut c_void, error: *mut *const c_void) -> u8;
}

/// RAII owner for an Apple CoreFoundation object (`CFRelease` on `Drop`).
struct CfRef(NonNull<c_void>);

impl CfRef {
    #[inline]
    fn from_ptr(ptr: *const c_void) -> Option<Self> {
        NonNull::new(ptr.cast_mut()).map(Self)
    }

    #[inline]
    const fn as_ptr(&self) -> *const c_void {
        self.0.as_ptr().cast_const()
    }

    #[inline]
    const fn as_mut_ptr(&self) -> *mut c_void {
        self.0.as_ptr()
    }
}

impl Drop for CfRef {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an owned CoreFoundation reference with retain count >= 1.
        unsafe {
            CFRelease(self.0.as_ptr().cast_const());
        }
    }
}

/// Verifies a DER certificate chain `[leaf, intermediates...]` against the Apple system trust
/// store (`SecTrustEvaluateWithError`) for TLS server `server_name` at `now_unix_secs`.
///
/// Every CoreFoundation and Security handle is released before returning on all paths.
pub(crate) fn verify_system_tls_chain(
    chain_ders: &[&[u8]],
    server_name: &str,
    now_unix_secs: i64,
) -> Result<(), SystemTrustError> {
    if chain_ders.is_empty() || chain_ders.len() > MAX_SYSTEM_CHAIN_DEPTH || server_name.is_empty()
    {
        return Err(SystemTrustError::BadEncoding);
    }

    let mut cert_refs: [Option<CfRef>; MAX_SYSTEM_CHAIN_DEPTH] =
        [const { None }; MAX_SYSTEM_CHAIN_DEPTH];
    let mut cert_ptrs: [*const c_void; MAX_SYSTEM_CHAIN_DEPTH] =
        [core::ptr::null(); MAX_SYSTEM_CHAIN_DEPTH];

    for (idx, der) in chain_ders.iter().enumerate() {
        let len = isize::try_from(der.len()).map_err(|_| SystemTrustError::BadEncoding)?;
        // SAFETY: `der` is valid for `len` bytes; `CFDataCreate` copies the bytes.
        let data_ptr = unsafe { CFDataCreate(core::ptr::null(), der.as_ptr(), len) };
        let data = CfRef::from_ptr(data_ptr).ok_or(SystemTrustError::Internal)?;

        // SAFETY: `data.as_ptr()` is a valid `CFDataRef`; returned `SecCertificateRef` is owned.
        let cert_ptr = unsafe { SecCertificateCreateWithData(core::ptr::null(), data.as_ptr()) };
        let cert = CfRef::from_ptr(cert_ptr).ok_or(SystemTrustError::BadEncoding)?;

        if let Some(p) = cert_ptrs.get_mut(idx) {
            *p = cert.as_ptr();
        }
        if let Some(slot) = cert_refs.get_mut(idx) {
            *slot = Some(cert);
        }
    }

    let count = isize::try_from(chain_ders.len()).map_err(|_| SystemTrustError::BadEncoding)?;
    // SAFETY: `cert_ptrs[..count]` holds valid `SecCertificateRef`s retained by `cert_refs`.
    let cert_array_ptr = unsafe {
        CFArrayCreate(
            core::ptr::null(),
            cert_ptrs.as_ptr(),
            count,
            &raw const kCFTypeArrayCallBacks,
        )
    };
    let cert_array = CfRef::from_ptr(cert_array_ptr).ok_or(SystemTrustError::Internal)?;

    let name_bytes = server_name.as_bytes();
    let name_len = isize::try_from(name_bytes.len()).map_err(|_| SystemTrustError::BadEncoding)?;
    // SAFETY: `name_bytes` is valid UTF-8 for `name_len` bytes.
    let host_ptr = unsafe {
        CFStringCreateWithBytes(
            core::ptr::null(),
            name_bytes.as_ptr(),
            name_len,
            CF_STRING_ENCODING_UTF8,
            0,
        )
    };
    let host_cf = CfRef::from_ptr(host_ptr).ok_or(SystemTrustError::Internal)?;

    // SAFETY: `server = 1` selects TLS server validation against `host_cf`.
    let policy_ptr = unsafe { SecPolicyCreateSSL(1, host_cf.as_ptr()) };
    let policy = CfRef::from_ptr(policy_ptr).ok_or(SystemTrustError::Internal)?;

    let mut trust_raw: *mut c_void = core::ptr::null_mut();
    // SAFETY: `cert_array` and `policy` are valid CF objects; `trust_raw` receives an owned `SecTrustRef`.
    let create_rc = unsafe {
        SecTrustCreateWithCertificates(cert_array.as_ptr(), policy.as_ptr(), &raw mut trust_raw)
    };
    let trust = CfRef::from_ptr(trust_raw.cast_const()).ok_or(SystemTrustError::Internal)?;
    if create_rc != 0 {
        return Err(SystemTrustError::Internal);
    }

    #[allow(clippy::cast_precision_loss)]
    let cf_time = (now_unix_secs as f64) - CF_EPOCH_OFFSET_SECS;
    // SAFETY: `CFDateCreate` takes a finite `CFAbsoluteTime` scalar.
    let date_ptr = unsafe { CFDateCreate(core::ptr::null(), cf_time) };
    let date = CfRef::from_ptr(date_ptr).ok_or(SystemTrustError::Internal)?;

    // SAFETY: `trust` and `date` are valid owned CF objects.
    let date_rc = unsafe { SecTrustSetVerifyDate(trust.as_mut_ptr(), date.as_ptr()) };
    if date_rc != 0 {
        return Err(SystemTrustError::Internal);
    }

    let mut err_raw: *const c_void = core::ptr::null();
    // SAFETY: `trust` is a valid `SecTrustRef`; `err_raw` receives an optional owned `CFErrorRef`.
    let trusted = unsafe { SecTrustEvaluateWithError(trust.as_mut_ptr(), &raw mut err_raw) };
    let _err_guard = CfRef::from_ptr(err_raw);

    if trusted != 0 {
        Ok(())
    } else {
        Err(SystemTrustError::Untrusted)
    }
}

/// Encodes a system TLS trust verification request into `dst` for worker-pool offloading.
///
/// Format: `[now_unix_secs: i64 LE][name_len: u16 LE][cert_count: u16 LE][name bytes]`
/// followed by `cert_count` entries of `[der_len: u32 LE][der bytes]`.
pub(crate) fn encode_system_trust_request(
    chain_ders: &[&[u8]],
    server_name: &str,
    now_unix_secs: i64,
    dst: &mut [u8],
) -> Option<usize> {
    let name_bytes = server_name.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).ok()?;
    let cert_count = u16::try_from(chain_ders.len()).ok()?;
    if chain_ders.is_empty() || chain_ders.len() > MAX_SYSTEM_CHAIN_DEPTH || name_bytes.is_empty() {
        return None;
    }

    let mut pos = 0usize;
    let put = |buf: &mut [u8], off: &mut usize, src: &[u8]| -> Option<()> {
        let end = off.checked_add(src.len())?;
        buf.get_mut(*off..end)?.copy_from_slice(src);
        *off = end;
        Some(())
    };

    put(dst, &mut pos, &now_unix_secs.to_le_bytes())?;
    put(dst, &mut pos, &name_len.to_le_bytes())?;
    put(dst, &mut pos, &cert_count.to_le_bytes())?;
    put(dst, &mut pos, name_bytes)?;

    for der in chain_ders {
        let dlen = u32::try_from(der.len()).ok()?;
        put(dst, &mut pos, &dlen.to_le_bytes())?;
        put(dst, &mut pos, der)?;
    }

    Some(pos)
}

/// Worker-pool entry point decoding a buffer produced by [`encode_system_trust_request`] and
/// running [`verify_system_tls_chain`]. Returns `0` on trust success or a non-zero
/// [`SystemTrustError`] code.
pub(crate) fn eval_system_tls_chain_buf(payload: &[u8]) -> u32 {
    if payload.len() < 12 {
        return SystemTrustError::BadEncoding as u32;
    }

    let now_bytes: [u8; 8] = match payload.get(0..8).and_then(|s| s.try_into().ok()) {
        Some(b) => b,
        None => return SystemTrustError::BadEncoding as u32,
    };
    let name_len_bytes: [u8; 2] = match payload.get(8..10).and_then(|s| s.try_into().ok()) {
        Some(b) => b,
        None => return SystemTrustError::BadEncoding as u32,
    };
    let cert_cnt_bytes: [u8; 2] = match payload.get(10..12).and_then(|s| s.try_into().ok()) {
        Some(b) => b,
        None => return SystemTrustError::BadEncoding as u32,
    };

    let now_unix_secs = i64::from_le_bytes(now_bytes);
    let name_len = usize::from(u16::from_le_bytes(name_len_bytes));
    let cert_count = usize::from(u16::from_le_bytes(cert_cnt_bytes));
    if cert_count == 0 || cert_count > MAX_SYSTEM_CHAIN_DEPTH || name_len == 0 {
        return SystemTrustError::BadEncoding as u32;
    }

    let mut pos = 12usize;
    let Some(name_end) = pos.checked_add(name_len) else {
        return SystemTrustError::BadEncoding as u32;
    };
    let Some(name_slice) = payload.get(pos..name_end) else {
        return SystemTrustError::BadEncoding as u32;
    };
    let Ok(server_name) = core::str::from_utf8(name_slice) else {
        return SystemTrustError::BadEncoding as u32;
    };
    pos = name_end;

    let mut chain: [&[u8]; MAX_SYSTEM_CHAIN_DEPTH] = [&[]; MAX_SYSTEM_CHAIN_DEPTH];
    for slot in chain.iter_mut().take(cert_count) {
        let Some(len_end) = pos.checked_add(4) else {
            return SystemTrustError::BadEncoding as u32;
        };
        let Some(len_arr) = payload
            .get(pos..len_end)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
        else {
            return SystemTrustError::BadEncoding as u32;
        };
        pos = len_end;
        let dlen = u32::from_le_bytes(len_arr) as usize;
        let Some(der_end) = pos.checked_add(dlen) else {
            return SystemTrustError::BadEncoding as u32;
        };
        let Some(der) = payload.get(pos..der_end) else {
            return SystemTrustError::BadEncoding as u32;
        };
        *slot = der;
        pos = der_end;
    }

    match verify_system_tls_chain(
        chain.get(..cert_count).unwrap_or(&[]),
        server_name,
        now_unix_secs,
    ) {
        Ok(()) => 0,
        Err(e) => e as u32,
    }
}
