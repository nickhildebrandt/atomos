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
//!
//! It stays beside Rust's own parser, `str::parse::<f64>`, correctly
//! rounded since Rust 1.55, because it is faster here: it takes the
//! significand and the exponent the reader counted as it scanned the
//! digits, where Rust's parses the number's text a second time, even
//! handed the number's own bytes from a `&str` or a `&[u8]`, its fraction
//! and exponent only scanned before. Measured (measurement 0444,
//! 2026-12-28, one build VM, ten rounds of each in turn): reading the
//! float-dense input, 100,000 numbers of 17 digits, through this parser
//! at 0.984 of `serde_json`'s speed from a `&str` and 1.008 from a
//! `&[u8]`, through Rust's at 0.831 and 0.833.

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
