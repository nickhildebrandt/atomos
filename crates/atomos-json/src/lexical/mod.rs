// SPDX-License-Identifier: Apache-2.0
//
// From serde_json 1.0.157's `src/lexical/mod.rs` by Alexander Huszagh, who
// condensed it from his rust-lexical for serde_json, under the MIT or
// Apache-2.0 licence; adopted and changed for atomos as roadmap M3.104
// records.

//! The float parser: a decimal's digits and exponent read into the nearest
//! `f64` or `f32`. It is rust-lexical's algorithm condensed to the
//! round trip JSON needs -- every float written reads back to itself --
//! rather than every long string of digits read with perfect accuracy,
//! which would cost compile time and speed.

/// The fast, moderate and fallback paths a float is computed by.
pub(crate) mod algorithm;
mod bhcomp;
mod bignum;
mod cached;
mod cached_float80;
mod digit;
mod errors;
/// A decimal's exponents, computed without overflow.
pub(crate) mod exponent;
/// The extended-precision float.
pub(crate) mod float;
/// Arithmetic on big integers of 64-bit limbs.
pub(crate) mod math;
/// The machine scalars the parser computes in, as traits.
pub(crate) mod num;
/// The parser's entry points.
pub(crate) mod parse;
/// The rounding of an extended-precision float to a native one.
pub(crate) mod rounding;
mod shift;
mod small_powers;

// API
pub(crate) use self::parse::{parse_concise_float, parse_truncated_float};
