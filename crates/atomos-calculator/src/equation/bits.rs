// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/buttons-programming.vala`; ported to Rust, computed in the
//! equation the view binds to rather than in the panel.
//!
//! The display's number bit by bit, and in the bases it is not shown in:
//! what the programming mode's bit keys and status line show (GNOME
//! Calculator's `update_bit_panel`, `src/buttons-programming.vala`),
//! computed in the equation that the view binds to.

use atomos_calculator_model::number::Number;

/// A number's bits in a word, and whether they are a float's: a float's
/// IEEE 754 bits at 64 or 32 bits, nothing at another size; an integer's
/// two's complement.
pub(super) fn bits_of(number: &Number, size: u32) -> Option<(u64, bool)> {
    if number.is_float() {
        return match size {
            64 => Some((number.to_double().to_bits(), true)),
            32 => Some((u64::from(number.to_single().to_bits()), true)),
            _ => None,
        };
    }
    let bits = if number.is_negative() {
        number.to_integer().cast_unsigned()
    } else {
        number.to_unsigned()
    };
    Some((bits, false))
}

/// The number in the bases the display is not in: octal, decimal and
/// hexadecimal, each with its base as a subscript, as upstream.
pub(super) fn base_label(bits: u64, negative: bool, base: u32) -> String {
    let (sign, magnitude) = if negative {
        ("\u{2212}", (!bits).wrapping_add(1))
    } else {
        ("", bits)
    };
    let mut parts = Vec::new();
    if base != 8 {
        parts.push(format!("{sign}{magnitude:o}\u{2088}"));
    }
    if base != 10 {
        parts.push(format!("{sign}{magnitude}\u{2081}\u{2080}"));
    }
    if base != 16 {
        parts.push(format!("{sign}{magnitude:X}\u{2081}\u{2086}"));
    }
    format!("\u{200e}{}", parts.join(" "))
}
