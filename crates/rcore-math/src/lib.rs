#![no_std]
#![forbid(unsafe_code)]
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
//! 100% OS-independent and `#![forbid(unsafe_code)]`. All floating-point transcendental functions
//! in [`libm`] are bit-reproducible across `x86_64`, `aarch64`, and Miri.

pub mod algo;
pub mod color;
pub mod decimal;
pub mod geom;
pub mod libm;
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
