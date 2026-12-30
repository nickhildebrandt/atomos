// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/object/number.rs`; one grammar for
//! reading and skipping, checked accumulation, and every real converted by the
//! standard library's correctly rounded conversion instead of a table of powers
//! are atomos's own.
//!
//! Numbers (ISO 32000-2 section 7.3.3).
//!
//! PDF has two kinds of number. An *integer* is one or more decimal
//! digits, optionally preceded by a sign: `123`, `+17`, `-98`, `0`. A
//! *real* is one or more digits with a period leading, trailing or inside
//! them, optionally signed: `34.5`, `-3.62`, `+123.6`, `4.`, `-.002`.
//! There is no exponent form. Either ends where a byte that is not a
//! regular character follows (section 7.2.3), so `12abc` is no number.
//!
//! An integer is read as an `i64`; one beyond that range is read as the
//! nearest real, as the clause allows a reader to do with an integer past
//! its limits. A real is read as the `f64` nearest to its decimal value,
//! by the standard library's correctly rounded conversion.
//!
//! Two departures from the grammar are read, as pdf.js reads them: a sign
//! or a period without any digit (`-`, `+`, `.`, `-.`) is zero
//! (pdf.js issue 9252 (<https://github.com/mozilla/pdf.js/issues/9252>),
//! Mozilla bug 1753983
//! (<https://bugzilla.mozilla.org/show_bug.cgi?id=1753983>) and
//! Mozilla bug 1953099
//! (<https://bugzilla.mozilla.org/show_bug.cgi?id=1953099>)), and a `-`
//! after at least one digit ends the number, it and the digits and minus
//! signs after it ignored (`0.00-50` is zero, written so by some
//! producers).

use core::fmt::{Display, Formatter};

use crate::reader::SyntaxReader;
use crate::trivia::is_regular_character;

/// An integer or a real.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Number(Value);

impl Number {
    /// The integer zero.
    pub const ZERO: Self = Self(Value::Integer(0));
    /// The integer one.
    pub const ONE: Self = Self(Value::Integer(1));

    /// The integer `value`.
    #[must_use]
    pub fn from_i32(value: i32) -> Self {
        Self(Value::Integer(i64::from(value)))
    }

    /// The real `value`.
    #[must_use]
    pub fn from_f32(value: f32) -> Self {
        Self(Value::Real(f64::from(value)))
    }

    /// The number as the nearest `f64`.
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        reason = "a number is asked for as the nearest value of the type, which the cast rounds to"
    )]
    pub fn as_f64(&self) -> f64 {
        match self.0 {
            Value::Real(value) => value,
            Value::Integer(value) => value as f64,
        }
    }

    /// The number as the nearest `f32`.
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        reason = "a number is asked for as the nearest value of the type, which the cast rounds to"
    )]
    pub fn as_f32(&self) -> f32 {
        match self.0 {
            Value::Real(value) => value as f32,
            Value::Integer(value) => value as f32,
        }
    }

    /// The number as an `i64`: a real truncated towards zero, saturated
    /// at the type's bounds.
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a real is asked for as an integer, which the cast truncates and saturates to"
    )]
    pub fn as_i64(&self) -> i64 {
        match self.0 {
            Value::Real(value) => value as i64,
            Value::Integer(value) => value,
        }
    }

    /// Whether the number was written as an integer.
    #[must_use]
    pub fn is_integer(&self) -> bool {
        matches!(self.0, Value::Integer(_))
    }

    /// The number at `reader`.
    pub(crate) fn read(reader: &mut SyntaxReader<'_>) -> Option<Self> {
        reader.attempt(|reader| {
            let start = reader.offset();
            let negative = reader.peek_byte() == Some(b'-');
            let _ = reader.forward_if(|byte| matches!(byte, b'+' | b'-'));
            let mut integer = Some(0_u64);
            let mut digits = 0_usize;
            let mut period = false;
            let mut end = None;
            loop {
                match reader.peek_byte() {
                    Some(digit @ b'0'..=b'9') => {
                        reader.forward();
                        digits = digits.saturating_add(1);
                        integer = integer.and_then(|value| {
                            value.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
                        });
                    }
                    Some(b'.') if !period => {
                        reader.forward();
                        period = true;
                    }
                    Some(b'-') if digits > 0 => {
                        end = Some(reader.offset());
                        reader.forward_while(|byte| byte.is_ascii_digit() || byte == b'-');
                        break;
                    }
                    _ => break,
                }
            }
            if reader.peek_byte().is_some_and(is_regular_character) {
                return None;
            }
            if digits == 0 {
                return Some(Self::ZERO);
            }
            if !period && let Some(value) = integer.and_then(|value| signed(negative, value)) {
                return Some(Self(Value::Integer(value)));
            }
            let text = reader.range(start..end.unwrap_or(reader.offset()))?;
            let value = core::str::from_utf8(text).ok()?.parse().ok()?;
            Some(Self(Value::Real(value)))
        })
    }
}

/// An integer as its digits; a real as the shortest text that reads back
/// as the same `f64`, the standard library's `{:?}` of it (`34.5`,
/// `10.0`).
impl Display for Number {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Value::Real(value) => write!(f, "{value:?}"),
            Value::Integer(value) => write!(f, "{value}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Value {
    Integer(i64),
    Real(f64),
}

/// `magnitude` with its sign, where it fits an `i64`.
fn signed(negative: bool, magnitude: u64) -> Option<i64> {
    if negative {
        0_i64.checked_sub_unsigned(magnitude)
    } else {
        i64::try_from(magnitude).ok()
    }
}
