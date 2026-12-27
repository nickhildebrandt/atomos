// SPDX-License-Identifier: Apache-2.0
//
// From serde_json 1.0.157's `src/lexical/parse.rs` by Alexander Huszagh, who
// condensed it from his rust-lexical for serde_json, under the MIT or
// Apache-2.0 licence; adopted and changed for atomos as roadmap M3.104
// records.

//! The float parser's entry points: a decimal whose digits fit 64 bits, and
//! one whose digits are given as text.

use super::algorithm::{fallback_path, fast_path, moderate_path};
use super::bhcomp::bhcomp;
use super::digit::{add_digit, to_digit};
use super::exponent::mantissa_exponent;
use super::num::Float;

// PARSERS
// -------

/// Parse float for which the entire integer and fraction parts fit into a 64
/// bit mantissa.
pub(crate) fn parse_concise_float<F>(mantissa: u64, mant_exp: i32) -> F
where
    F: Float,
{
    if let Some(float) = fast_path(mantissa, mant_exp) {
        return float;
    }

    // Moderate path (use an extended 80-bit representation).
    let truncated = false;
    let (fp, valid) = moderate_path::<F>(mantissa, mant_exp, truncated);
    if valid {
        return fp.into_float::<F>();
    }

    let b = fp.into_downward_float::<F>();
    if b.is_special() {
        // We have a non-finite number, we get to leave early.
        return b;
    }

    // Slow path, fast path didn't work.
    let mut buffer = itoa::Buffer::new();
    let integer = buffer.format(mantissa).as_bytes();
    let fraction = &[];
    bhcomp(b, integer, fraction, mant_exp)
}

/// Parse float from extracted float components.
///
/// * `integer`     - Slice containing the integer digits.
/// * `fraction`    - Slice containing the fraction digits.
/// * `exponent`    - Parsed, 32-bit exponent.
///
/// Precondition: The integer must not have leading zeros.
pub(crate) fn parse_truncated_float<F>(integer: &[u8], mut fraction: &[u8], exponent: i32) -> F
where
    F: Float,
{
    // Trim trailing zeroes from the fraction part.
    while fraction.last() == Some(&b'0') {
        fraction = &fraction[..fraction.len() - 1];
    }

    // Calculate the number of truncated digits.
    let mut truncated = 0;
    let mut mantissa: u64 = 0;
    let mut iter = integer.iter().chain(fraction);
    for &c in &mut iter {
        if let Some(v) = add_digit(mantissa, to_digit(c)) {
            mantissa = v;
        } else {
            truncated = 1 + iter.count();
            break;
        }
    }

    let mant_exp = mantissa_exponent(exponent, fraction.len(), truncated);
    let is_truncated = true;

    fallback_path(
        integer,
        fraction,
        mantissa,
        exponent,
        mant_exp,
        is_truncated,
    )
}

#[cfg(test)]
#[expect(
    clippy::excessive_precision,
    clippy::unreadable_literal,
    reason = "upstream's tests write IEEE 754's boundary values digit for digit, as they are published and compared, beyond the digits a float keeps"
)]
mod tests;
