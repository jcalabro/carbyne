#[cfg(target_os = "linux")]
#[allow(unreachable_pub, dead_code)]
pub(crate) mod linux;

#[cfg(target_vendor = "apple")]
pub(crate) mod darwin;

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
pub(crate) mod stub;

#[cfg(target_os = "linux")]
pub(crate) use linux as active;

#[cfg(target_vendor = "apple")]
pub(crate) use darwin as active;

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
pub(crate) use stub as active;
