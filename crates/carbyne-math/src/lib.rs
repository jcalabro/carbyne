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

//! Pure `#![no_std]` mathematics, fixed-width arithmetic, exact decimals, GUI geometry/color,
//! and zero-heap sorting & graph algorithms.
//!
//! All submodules enforce `#[forbid(unsafe_code)]`; `lib.rs` only declares marker
//! [`carbyne_alloc::Zeroable`] impls for `#[repr(C)]` POD types. All floating-point transcendental
//! functions in [`libm`] are bit-reproducible across `x86_64`, `aarch64`, and Miri.

#[forbid(unsafe_code)]
pub mod algo;
#[forbid(unsafe_code)]
pub mod color;
#[forbid(unsafe_code)]
pub mod decimal;
#[forbid(unsafe_code)]
pub mod geom;
#[forbid(unsafe_code)]
pub mod libm;
#[forbid(unsafe_code)]
pub mod uint;

pub use algo::{
    TopoError, pdqsort, pdqsort_by, pdqsort_by_key, quickselect, quickselect_by,
    radix_sort_by_key_u64_in, radix_sort_u32_in, radix_sort_u64_in, stable_sort_by_in,
    stable_sort_in, topo_sort_in,
};
pub use color::{ColorError, Hsl, LinearRgba, Oklab, Oklch, Rgba8};
pub use decimal::{Decimal, DecimalError, RoundingStrategy};
pub use geom::{Insets, Mat3, Mat4, Point, Rect, Size, Transform2D, Vec2, Vec3, Vec4};
pub use uint::{U256, U512, UintParseError};

#[allow(unsafe_code)]
mod zeroable_impls {
    use super::{
        Decimal, Hsl, Insets, LinearRgba, Mat3, Mat4, Oklab, Oklch, Point, Rect, Rgba8, Size,
        Transform2D, U256, U512, Vec2, Vec3, Vec4,
    };
    use carbyne_alloc::Zeroable;

    // SAFETY: `#[repr(C)]` over `[u64; 4]`; all-zeros is `U256::ZERO`.
    unsafe impl Zeroable for U256 {}
    // SAFETY: `#[repr(C)]` over `[u64; 8]`; all-zeros is `U512::ZERO`.
    unsafe impl Zeroable for U512 {}
    // SAFETY: `#[repr(C)]` over `{ lo: u64, hi: u32, flags: u32 }`; all-zeros is `Decimal::ZERO`.
    unsafe impl Zeroable for Decimal {}
    // SAFETY: `#[repr(C)]` over four `u8` channels; all-zeros is transparent black.
    unsafe impl Zeroable for Rgba8 {}
    // SAFETY: `#[repr(C)]` over four `f32` channels; all-zeros is `0.0`.
    unsafe impl Zeroable for LinearRgba {}
    // SAFETY: `#[repr(C)]` over four `f32` channels; all-zeros is `0.0`.
    unsafe impl Zeroable for Hsl {}
    // SAFETY: `#[repr(C)]` over four `f32` channels; all-zeros is `0.0`.
    unsafe impl Zeroable for Oklab {}
    // SAFETY: `#[repr(C)]` over four `f32` channels; all-zeros is `0.0`.
    unsafe impl Zeroable for Oklch {}
    // SAFETY: `#[repr(C)]` over two `f32` fields; all-zeros is `Vec2::ZERO`.
    unsafe impl Zeroable for Vec2 {}
    // SAFETY: `#[repr(C)]` over three `f32` fields; all-zeros is `Vec3::ZERO`.
    unsafe impl Zeroable for Vec3 {}
    // SAFETY: `#[repr(C)]` over four `f32` fields; all-zeros is `Vec4::ZERO`.
    unsafe impl Zeroable for Vec4 {}
    // SAFETY: `#[repr(C)]` over three `Vec3` columns; all-zeros is zero matrix.
    unsafe impl Zeroable for Mat3 {}
    // SAFETY: `#[repr(C)]` over four `Vec4` columns; all-zeros is zero matrix.
    unsafe impl Zeroable for Mat4 {}
    // SAFETY: `#[repr(C)]` over two `f32` coordinates; all-zeros is origin.
    unsafe impl Zeroable for Point {}
    // SAFETY: `#[repr(C)]` over two `f32` dimensions; all-zeros is empty size.
    unsafe impl Zeroable for Size {}
    // SAFETY: `#[repr(C)]` over four `f32` insets; all-zeros is zero insets.
    unsafe impl Zeroable for Insets {}
    // SAFETY: `#[repr(C)]` over four `f32` bounds; all-zeros is empty rect.
    unsafe impl Zeroable for Rect {}
    // SAFETY: `#[repr(C)]` over six `f32` affine coefficients; all-zeros is valid.
    unsafe impl Zeroable for Transform2D {}
}
