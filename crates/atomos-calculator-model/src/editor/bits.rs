// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/math-equation.vala`; ported to Rust, what upstream asserted
//! leaving the display as it is.
//!
//! The programming mode's bits: lib/math-equation.vala's `word_size`
//! property, `apply_word_size` and `toggle_bit`.
//!
//! An integer is its two's complement in 64 bits, a value with a fraction
//! or a radix the bits of an IEEE 754 double at a word size of 64 and of a
//! single at 32. Upstream asserted what the bit panel never asks -- no
//! number, a complex one, a float at another word size -- and stopped the
//! program; here those leave the display as it is.

use super::Editor;
use crate::number::Number;

/// The bits of a word: all of them.
const ALL: u64 = u64::MAX;

impl Editor {
    /// Sets the word size of the bitwise operations (`word_size`), and
    /// masks an integer the display shows to it; a setting, which the bound
    /// does not judge (the editor's bound).
    pub fn set_word_size(&mut self, word_size: u32) {
        self.setting(|editor| {
            if editor.settings.word_size == word_size {
                return;
            }
            editor.settings.word_size = word_size;
            editor.apply_word_size(word_size);
        });
    }

    /// Flips a bit of the number the display shows (`toggle_bit`), the
    /// bits counted from the most significant of 64: bit 63 is the least
    /// significant. The result is shown as the answer.
    pub fn toggle_bit(&mut self, bit: u32) {
        self.command(|editor| editor.toggle_bit_command(bit));
    }

    /// Masks an integer to the word size (`apply_word_size`): a negative
    /// one whose sign bit is set within the word stays negative, any other
    /// keeps the word's bits alone.
    fn apply_word_size(&mut self, size: u32) {
        let Some(value) = self.number() else {
            return;
        };
        if size == 0
            || size >= 64
            || self.is_empty()
            || self.is_sign_radix()
            || value.is_float()
            || value.is_complex()
        {
            return;
        }
        let negative = value.is_negative();
        let mut bits = if negative {
            value.to_integer().cast_unsigned()
        } else {
            value.to_unsigned()
        };
        let precision = self.settings.precision;
        let masked = if negative && (bits >> (size - 1)) & 1 == 1 {
            bits |= ALL << size;
            Number::integer(precision, bits.cast_signed())
        } else {
            bits &= ALL >> (64 - size);
            Number::unsigned(precision, bits)
        };
        if self.is_result() {
            self.set_number(&masked);
        } else {
            self.set_number_as_input(&masked);
        }
    }

    /// Toggle-bit's body.
    fn toggle_bit_command(&mut self, bit: u32) {
        let Some(value) = self.number() else {
            return;
        };
        if bit >= 64 || value.is_complex() {
            return;
        }
        let word_size = self.settings.word_size;
        let is_float = value.is_float();
        let mut bits = if is_float {
            match word_size {
                64 => value.to_double().to_bits(),
                32 => u64::from(value.to_single().to_bits()),
                _ => return,
            }
        } else if value.is_negative() {
            let mut bits = value.to_integer().cast_unsigned();
            if (1..=64).contains(&word_size)
                && bit == 64 - word_size
                && bits >= (i64::MIN >> (64 - word_size)).cast_unsigned()
            {
                bits &= ALL >> (64 - word_size);
            }
            bits
        } else {
            value.to_unsigned()
        };
        bits ^= 1 << (63 - bit);
        let precision = self.settings.precision;
        let toggled = if is_float {
            let float = if word_size == 64 {
                Number::double(precision, f64::from_bits(bits))
            } else {
                let [first, second, third, fourth, ..] = bits.to_le_bytes();
                Number::single(
                    precision,
                    f32::from_bits(u32::from_le_bytes([first, second, third, fourth])),
                )
            };
            float.with_force_float(true)
        } else if value.is_negative() {
            Number::integer(precision, bits.cast_signed())
        } else {
            Number::unsigned(precision, bits)
        };
        self.set_number(&toggled);
    }
}
