#[cfg(target_vendor = "apple")]
pub(crate) mod darwin;

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
pub(crate) mod stub;
