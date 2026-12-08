//! Color space representations (`Rgba8`, `LinearRgba`, `Hsl`, `Oklab`, `Oklch`), exact
//! IEC 61966-2-1 sRGB transfer functions, Porter-Duff compositing, WCAG contrast, and `#RRGGBB` codecs.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::excessive_precision,
    clippy::float_cmp,
    clippy::many_single_char_names,
    clippy::suboptimal_flops,
    clippy::unreadable_literal
)]

use core::fmt;

use crate::libm::{atan2f, cbrt, cosf, powf, roundf, sinf, sqrtf};

/// Error returned when parsing a hex color string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColorError {
    InvalidLength,
    InvalidHexDigit,
}

impl fmt::Display for ColorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("expected #RGB, #RGBA, #RRGGBB, or #RRGGBBAA"),
            Self::InvalidHexDigit => f.write_str("invalid hex digit in color"),
        }
    }
}

impl core::error::Error for ColorError {}

impl core::str::FromStr for Rgba8 {
    type Err = ColorError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

/// 8-bit sRGB color with straight alpha (`[r, g, b, a]`, 4 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Rgba8 {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

/// Linear-light floating-point RGBA color (`0.0..=1.0`, straight alpha, 16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct LinearRgba {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

/// Cylindrical HSL color (`h` in `[0, 360)` degrees, `s`, `l`, `a` in `[0, 1]`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Hsl {
    pub h: f32,
    pub s: f32,
    pub l: f32,
    pub a: f32,
}

/// Perceptually uniform Oklab color (Bjorn Ottosson, 2020).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Oklab {
    pub l: f32,
    pub a: f32,
    pub b: f32,
    pub alpha: f32,
}

/// Polar form of [`Oklab`] (`h` in radians).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Oklch {
    pub l: f32,
    pub c: f32,
    pub h: f32,
    pub alpha: f32,
}

const _: () = assert!(size_of::<Rgba8>() == 4);
const _: () = assert!(size_of::<LinearRgba>() == 16);
const _: () = assert!(size_of::<Hsl>() == 16);
const _: () = assert!(size_of::<Oklab>() == 16);
const _: () = assert!(size_of::<Oklch>() == 16);

// Exact IEC 61966-2-1 sRGB u8 -> linear f32 bit LUT (zero powf on decode).
const SRGB_TO_LINEAR_BITS: [u32; 256] = [
    0x00000000, 0x399f22b4, 0x3a1f22b4, 0x3a6eb40e, 0x3a9f22b4, 0x3ac6eb61, 0x3aeeb40e, 0x3b0b3e5d,
    0x3b1f22b4, 0x3b33070a, 0x3b46eb61, 0x3b5b518e, 0x3b70f18f, 0x3b83e1c6, 0x3b8fe616, 0x3b9c87fd,
    0x3ba9c9b6, 0x3bb7ad6f, 0x3bc6354a, 0x3bd56360, 0x3be539c1, 0x3bf5ba71, 0x3c0373b6, 0x3c0c6153,
    0x3c15a705, 0x3c1f45be, 0x3c293e6b, 0x3c3391f7, 0x3c3e4149, 0x3c494d44, 0x3c54b6c9, 0x3c607eb4,
    0x3c6ca5df, 0x3c792d22, 0x3c830aa9, 0x3c89af9f, 0x3c9085dc, 0x3c978dc6, 0x3c9ec7c2, 0x3ca63433,
    0x3cadd37d, 0x3cb5a602, 0x3cbdac21, 0x3cc5e63a, 0x3cce54ac, 0x3cd6f7d5, 0x3cdfd010, 0x3ce8ddba,
    0x3cf2212d, 0x3cfb9ac3, 0x3d02a56a, 0x3d0798dd, 0x3d0ca7e6, 0x3d11d2af, 0x3d171964, 0x3d1c7c30,
    0x3d21fb3c, 0x3d2796b2, 0x3d2d4ebb, 0x3d332381, 0x3d39152b, 0x3d3f23e4, 0x3d454fd2, 0x3d4b991d,
    0x3d51ffec, 0x3d588468, 0x3d5f26b6, 0x3d65e6fd, 0x3d6cc563, 0x3d73c20e, 0x3d7add24, 0x3d810b65,
    0x3d84b793, 0x3d88732e, 0x3d8c3e48, 0x3d9018f4, 0x3d940344, 0x3d97fd49, 0x3d9c0715, 0x3da020ba,
    0x3da44a4a, 0x3da883d6, 0x3daccd6f, 0x3db12727, 0x3db5910f, 0x3dba0b38, 0x3dbe95b3, 0x3dc33090,
    0x3dc7dbe0, 0x3dcc97b4, 0x3dd1641d, 0x3dd6412b, 0x3ddb2eee, 0x3de02d76, 0x3de53cd4, 0x3dea5d18,
    0x3def8e51, 0x3df4d090, 0x3dfa23e5, 0x3dff885e, 0x3e027f06, 0x3e05427f, 0x3e080ea2, 0x3e0ae377,
    0x3e0dc104, 0x3e10a753, 0x3e13966a, 0x3e168e51, 0x3e198f0f, 0x3e1c98ac, 0x3e1fab30, 0x3e22c6a1,
    0x3e25eb07, 0x3e29186a, 0x3e2c4ed0, 0x3e2f8e42, 0x3e32d6c5, 0x3e362862, 0x3e39831f, 0x3e3ce703,
    0x3e405417, 0x3e43ca60, 0x3e4749e6, 0x3e4ad2af, 0x3e4e64c3, 0x3e520029, 0x3e55a4e7, 0x3e595305,
    0x3e5d0a89, 0x3e60cb7a, 0x3e6495df, 0x3e6869be, 0x3e6c471f, 0x3e702e07, 0x3e741e7e, 0x3e78188b,
    0x3e7c1c33, 0x3e8014bf, 0x3e822039, 0x3e84308b, 0x3e8645b8, 0x3e885fc3, 0x3e8a7eb0, 0x3e8ca281,
    0x3e8ecb3b, 0x3e90f8df, 0x3e932b72, 0x3e9562f6, 0x3e979f6f, 0x3e99e0e0, 0x3e9c274c, 0x3e9e72b6,
    0x3ea0c321, 0x3ea31890, 0x3ea57307, 0x3ea7d288, 0x3eaa3716, 0x3eaca0b6, 0x3eaf0f68, 0x3eb18332,
    0x3eb3fc15, 0x3eb67a14, 0x3eb8fd34, 0x3ebb8576, 0x3ebe12de, 0x3ec0a56e, 0x3ec33d2a, 0x3ec5da14,
    0x3ec87c30, 0x3ecb2380, 0x3ecdd008, 0x3ed081ca, 0x3ed338c9, 0x3ed5f508, 0x3ed8b68a, 0x3edb7d52,
    0x3ede4963, 0x3ee11abf, 0x3ee3f169, 0x3ee6cd65, 0x3ee9aeb5, 0x3eec955b, 0x3eef815c, 0x3ef272b8,
    0x3ef56974, 0x3ef86593, 0x3efb6716, 0x3efe6e00, 0x3f00bd2b, 0x3f02460c, 0x3f03d1a5, 0x3f055ff7,
    0x3f06f104, 0x3f0884cd, 0x3f0a1b54, 0x3f0bb499, 0x3f0d509f, 0x3f0eef65, 0x3f1090ef, 0x3f12353d,
    0x3f13dc50, 0x3f15862a, 0x3f1732cc, 0x3f18e237, 0x3f1a946e, 0x3f1c4970, 0x3f1e0140, 0x3f1fbbde,
    0x3f21794d, 0x3f23398c, 0x3f24fc9f, 0x3f26c285, 0x3f288b41, 0x3f2a56d2, 0x3f2c253c, 0x3f2df67f,
    0x3f2fca9c, 0x3f31a194, 0x3f337b6a, 0x3f35581d, 0x3f3737b0, 0x3f391a24, 0x3f3aff7a, 0x3f3ce7b2,
    0x3f3ed2cf, 0x3f40c0d2, 0x3f42b1bc, 0x3f44a58e, 0x3f469c49, 0x3f4895ef, 0x3f4a9280, 0x3f4c91ff,
    0x3f4e946c, 0x3f5099c9, 0x3f52a216, 0x3f54ad56, 0x3f56bb88, 0x3f58ccaf, 0x3f5ae0cc, 0x3f5cf7df,
    0x3f5f11ea, 0x3f612eef, 0x3f634eee, 0x3f6571e9, 0x3f6797e0, 0x3f69c0d5, 0x3f6becca, 0x3f6e1bbf,
    0x3f704db5, 0x3f7282ae, 0x3f74baab, 0x3f76f5ae, 0x3f7933b6, 0x3f7b74c6, 0x3f7db8de, 0x3f800000,
];

#[must_use]
#[inline]
pub fn srgb_u8_to_linear(v: u8) -> f32 {
    let bits = SRGB_TO_LINEAR_BITS
        .get(usize::from(v))
        .copied()
        .unwrap_or(0);
    f32::from_bits(bits)
}

#[must_use]
#[inline]
pub fn linear_to_srgb_f32(c: f32) -> f32 {
    let clamped = c.clamp(0.0, 1.0);
    if clamped <= 0.003_130_8 {
        clamped * 12.92
    } else {
        1.055 * powf(clamped, 1.0 / 2.4) - 0.055
    }
}

#[must_use]
#[inline]
pub fn linear_to_srgb_u8(c: f32) -> u8 {
    roundf(linear_to_srgb_f32(c) * 255.0).clamp(0.0, 255.0) as u8
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
const fn hex_byte(hi: u8, lo: u8) -> Option<u8> {
    match (hex_nibble(hi), hex_nibble(lo)) {
        (Some(h), Some(l)) => Some((h << 4) | l),
        _ => None,
    }
}

impl Rgba8 {
    pub const TRANSPARENT: Self = Self::rgba(0, 0, 0, 0);
    pub const BLACK: Self = Self::rgb(0, 0, 0);
    pub const WHITE: Self = Self::rgb(255, 255, 255);
    pub const RED: Self = Self::rgb(255, 0, 0);
    pub const GREEN: Self = Self::rgb(0, 255, 0);
    pub const BLUE: Self = Self::rgb(0, 0, 255);

    #[must_use]
    #[inline]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    #[must_use]
    #[inline]
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    #[must_use]
    #[inline]
    pub const fn to_u32_be(self) -> u32 {
        u32::from_be_bytes([self.r, self.g, self.b, self.a])
    }

    /// Parses `#RGB`, `#RGBA`, `#RRGGBB`, or `#RRGGBBAA` (leading `#` optional).
    pub const fn from_hex(s: &str) -> Result<Self, ColorError> {
        let raw = s.as_bytes();
        let hex = match raw {
            [b'#', rest @ ..] => rest,
            _ => raw,
        };

        match *hex {
            [r, g, b] => {
                let (Some(r), Some(g), Some(b)) = (hex_nibble(r), hex_nibble(g), hex_nibble(b))
                else {
                    return Err(ColorError::InvalidHexDigit);
                };

                Ok(Self::rgb(r * 17, g * 17, b * 17))
            }
            [r, g, b, a] => {
                let (Some(r), Some(g), Some(b), Some(a)) =
                    (hex_nibble(r), hex_nibble(g), hex_nibble(b), hex_nibble(a))
                else {
                    return Err(ColorError::InvalidHexDigit);
                };

                Ok(Self::rgba(r * 17, g * 17, b * 17, a * 17))
            }
            [r0, r1, g0, g1, b0, b1] => {
                let (Some(r), Some(g), Some(b)) =
                    (hex_byte(r0, r1), hex_byte(g0, g1), hex_byte(b0, b1))
                else {
                    return Err(ColorError::InvalidHexDigit);
                };

                Ok(Self::rgb(r, g, b))
            }
            [r0, r1, g0, g1, b0, b1, a0, a1] => {
                let (Some(r), Some(g), Some(b), Some(a)) = (
                    hex_byte(r0, r1),
                    hex_byte(g0, g1),
                    hex_byte(b0, b1),
                    hex_byte(a0, a1),
                ) else {
                    return Err(ColorError::InvalidHexDigit);
                };

                Ok(Self::rgba(r, g, b, a))
            }
            _ => Err(ColorError::InvalidLength),
        }
    }

    /// Formats `#RRGGBB` (when opaque) or `#RRGGBBAA` into `out`, returning the written slice.
    #[must_use]
    pub fn format_hex(self, out: &mut [u8; 9]) -> &str {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let hex = |n: u8| HEX.get(usize::from(n & 0xf)).copied().unwrap_or(b'0');
        out[0] = b'#';
        out[1] = hex(self.r >> 4);
        out[2] = hex(self.r);
        out[3] = hex(self.g >> 4);
        out[4] = hex(self.g);
        out[5] = hex(self.b >> 4);
        out[6] = hex(self.b);

        let len = if self.a == 255 {
            7
        } else {
            out[7] = hex(self.a >> 4);
            out[8] = hex(self.a);
            9
        };

        core::str::from_utf8(out.get(..len).unwrap_or(b"#000000")).unwrap_or("#000000")
    }

    #[must_use]
    #[inline]
    pub fn to_linear(self) -> LinearRgba {
        LinearRgba {
            r: srgb_u8_to_linear(self.r),
            g: srgb_u8_to_linear(self.g),
            b: srgb_u8_to_linear(self.b),
            a: f32::from(self.a) / 255.0,
        }
    }

    /// Fast sRGB Porter-Duff `self over dst` alpha compositing.
    #[must_use]
    #[inline]
    pub fn blend_over(self, dst: Self) -> Self {
        if self.a == 255 {
            return self;
        }

        if self.a == 0 {
            return dst;
        }

        self.to_linear().over(dst.to_linear()).to_srgb8()
    }
}

impl fmt::Display for Rgba8 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 9];
        f.write_str(self.format_hex(&mut buf))
    }
}

impl LinearRgba {
    #[must_use]
    #[inline]
    pub const fn new(r: f32, g: f32, b: f32, a: f32) -> Self {
        Self { r, g, b, a }
    }

    #[must_use]
    #[inline]
    pub fn to_srgb8(self) -> Rgba8 {
        Rgba8 {
            r: linear_to_srgb_u8(self.r),
            g: linear_to_srgb_u8(self.g),
            b: linear_to_srgb_u8(self.b),
            a: roundf(self.a.clamp(0.0, 1.0) * 255.0) as u8,
        }
    }

    /// Porter-Duff Source-Over (`self` over `dst`) in physically linear light.
    #[must_use]
    #[inline]
    pub fn over(self, dst: Self) -> Self {
        let inv_sa = 1.0 - self.a;
        let out_a = self.a + dst.a * inv_sa;
        if out_a <= 0.0 {
            return Self::new(0.0, 0.0, 0.0, 0.0);
        }

        let inv_out = 1.0 / out_a;
        Self {
            r: (self.r * self.a + dst.r * dst.a * inv_sa) * inv_out,
            g: (self.g * self.a + dst.g * dst.a * inv_sa) * inv_out,
            b: (self.b * self.a + dst.b * dst.a * inv_sa) * inv_out,
            a: out_a,
        }
    }

    #[must_use]
    #[inline]
    pub fn lerp(self, other: Self, t: f32) -> Self {
        Self {
            r: self.r + (other.r - self.r) * t,
            g: self.g + (other.g - self.g) * t,
            b: self.b + (other.b - self.b) * t,
            a: self.a + (other.a - self.a) * t,
        }
    }

    /// WCAG 2.x relative luminance (`0.0` black .. `1.0` white).
    #[must_use]
    #[inline]
    pub fn relative_luminance(self) -> f32 {
        0.2126 * self.r + 0.7152 * self.g + 0.0722 * self.b
    }

    /// WCAG 2.x contrast ratio (`1.0` .. `21.0`).
    #[must_use]
    #[inline]
    pub fn contrast_ratio(self, other: Self) -> f32 {
        let l1 = self.relative_luminance();
        let l2 = other.relative_luminance();
        let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// Converts linear sRGB to perceptually uniform [`Oklab`].
    #[must_use]
    pub fn to_oklab(self) -> Oklab {
        let l = 0.4122214708 * self.r + 0.5363325363 * self.g + 0.0514459929 * self.b;
        let m = 0.2119034982 * self.r + 0.6806995451 * self.g + 0.1073969566 * self.b;
        let s = 0.0883024619 * self.r + 0.2817188376 * self.g + 0.6299787005 * self.b;

        let l_ = cbrt(f64::from(l)) as f32;
        let m_ = cbrt(f64::from(m)) as f32;
        let s_ = cbrt(f64::from(s)) as f32;

        Oklab {
            l: 0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_,
            a: 1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_,
            b: 0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_,
            alpha: self.a,
        }
    }
}

impl Oklab {
    #[must_use]
    pub fn to_linear_rgba(self) -> LinearRgba {
        let l_ = self.l + 0.3963377774 * self.a + 0.2158037573 * self.b;
        let m_ = self.l - 0.1055613458 * self.a - 0.0638541728 * self.b;
        let s_ = self.l - 0.0894841775 * self.a - 1.2914855480 * self.b;

        let l = l_ * l_ * l_;
        let m = m_ * m_ * m_;
        let s = s_ * s_ * s_;

        LinearRgba {
            r: 4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
            g: -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
            b: -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s,
            a: self.alpha,
        }
    }

    #[must_use]
    #[inline]
    pub fn lerp(self, other: Self, t: f32) -> Self {
        Self {
            l: self.l + (other.l - self.l) * t,
            a: self.a + (other.a - self.a) * t,
            b: self.b + (other.b - self.b) * t,
            alpha: self.alpha + (other.alpha - self.alpha) * t,
        }
    }

    #[must_use]
    #[inline]
    pub fn to_oklch(self) -> Oklch {
        Oklch {
            l: self.l,
            c: sqrtf(self.a * self.a + self.b * self.b),
            h: atan2f(self.b, self.a),
            alpha: self.alpha,
        }
    }
}

impl Oklch {
    #[must_use]
    #[inline]
    pub fn to_oklab(self) -> Oklab {
        Oklab {
            l: self.l,
            a: self.c * cosf(self.h),
            b: self.c * sinf(self.h),
            alpha: self.alpha,
        }
    }
}

impl Hsl {
    #[must_use]
    #[inline]
    pub const fn new(h: f32, s: f32, l: f32, a: f32) -> Self {
        Self { h, s, l, a }
    }

    #[must_use]
    pub fn from_rgba8(c: Rgba8) -> Self {
        let r = f32::from(c.r) / 255.0;
        let g = f32::from(c.g) / 255.0;
        let b = f32::from(c.b) / 255.0;
        let max = r.max(g).max(b);
        let min = r.min(g).min(b);
        let l = f32::midpoint(max, min);
        let d = max - min;
        if d == 0.0 {
            return Self::new(0.0, 0.0, l, f32::from(c.a) / 255.0);
        }

        let s = if l > 0.5 {
            d / (2.0 - max - min)
        } else {
            d / (max + min)
        };

        let mut h = if max == r {
            (g - b) / d + if g < b { 6.0 } else { 0.0 }
        } else if max == g {
            (b - r) / d + 2.0
        } else {
            (r - g) / d + 4.0
        };

        h *= 60.0;
        Self::new(h, s, l, f32::from(c.a) / 255.0)
    }

    #[must_use]
    pub fn to_rgba8(self) -> Rgba8 {
        let h = ((self.h % 360.0) + 360.0) % 360.0;
        let s = self.s.clamp(0.0, 1.0);
        let l = self.l.clamp(0.0, 1.0);
        let c = (1.0 - crate::libm::fabsf(2.0 * l - 1.0)) * s;
        let x = c * (1.0 - crate::libm::fabsf((h / 60.0) % 2.0 - 1.0));
        let m = l - 0.5 * c;

        let (r1, g1, b1) = if h < 60.0 {
            (c, x, 0.0)
        } else if h < 120.0 {
            (x, c, 0.0)
        } else if h < 180.0 {
            (0.0, c, x)
        } else if h < 240.0 {
            (0.0, x, c)
        } else if h < 300.0 {
            (x, 0.0, c)
        } else {
            (c, 0.0, x)
        };

        Rgba8 {
            r: roundf((r1 + m) * 255.0).clamp(0.0, 255.0) as u8,
            g: roundf((g1 + m) * 255.0).clamp(0.0, 255.0) as u8,
            b: roundf((b1 + m) * 255.0).clamp(0.0, 255.0) as u8,
            a: roundf(self.a.clamp(0.0, 1.0) * 255.0) as u8,
        }
    }
}
