// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/parser-arg.hh), by Christian Persch, under the
// LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as section 2 of the
// LGPL lets; the notice is in this crate's ATTRIBUTION.md; changed for atomos
// as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/parser-arg.hh`; translated into Rust, packed as VTE
//! packs it.
//!
//! One parameter of a control sequence, packed as VTE packs it.
//!
//! A parameter has a value or the default (it was left empty), and is final
//! or not: a parameter followed by a colon has subparameters after it
//! (ITU-T T.416), which makes it nonfinal. Its value is a number of at most
//! 16 bits; a longer one saturates at 65535, which VT510 allows up to 32767
//! and VTE widened, so no computation with it overflows.

/// The bit that says a parameter has a value.
const HAS_VALUE: u32 = 1 << 16;
/// The bit that says subparameters follow a parameter.
const NONFINAL: u32 = 1 << 17;
/// The bits of the value.
const VALUE: u32 = 0xffff;

/// The largest value a parameter holds: the 16-bit limit VTE keeps.
pub const ARGUMENT_MAX: u16 = u16::MAX;

/// One parameter of a CSI or DCS sequence (VTE's `vte_seq_arg_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Argument(u32);

impl Argument {
    /// A parameter left empty, which takes the default of its function.
    pub const DEFAULT: Self = Self(0);

    /// A parameter of `value`.
    #[must_use]
    pub const fn new(value: u16) -> Self {
        Self(value as u32 | HAS_VALUE)
    }

    /// A parameter of `value`, or the default for `None`.
    #[must_use]
    pub const fn of(value: Option<u16>) -> Self {
        match value {
            Some(value) => Self::new(value),
            None => Self::DEFAULT,
        }
    }

    /// The parameter with the decimal digit `digit` appended: its value
    /// times ten plus the digit, saturating at [`ARGUMENT_MAX`].
    pub(crate) fn push(&mut self, digit: u32) {
        let value = ((self.0 & VALUE) * 10 + digit).min(VALUE);
        self.0 = (self.0 & NONFINAL) | value | HAS_VALUE;
    }

    /// Marks the parameter as followed by subparameters, or not.
    pub(crate) fn finish(&mut self, nonfinal: bool) {
        if nonfinal {
            self.0 |= NONFINAL;
        }
    }

    /// Whether the parameter has a value, rather than the default.
    #[must_use]
    pub const fn has_value(self) -> bool {
        self.0 & HAS_VALUE != 0
    }

    /// Whether the parameter was left empty.
    #[must_use]
    pub const fn is_default(self) -> bool {
        !self.has_value()
    }

    /// Whether subparameters follow the parameter.
    #[must_use]
    pub const fn is_nonfinal(self) -> bool {
        self.0 & NONFINAL != 0
    }

    /// The parameter's value, or `default` for a parameter left empty.
    #[must_use]
    pub const fn value(self, default: i32) -> i32 {
        if self.has_value() {
            (self.0 & VALUE).cast_signed()
        } else {
            default
        }
    }

    /// The parameter's value, or `default` for a parameter left empty or
    /// one followed by subparameters.
    #[must_use]
    pub const fn final_value(self, default: i32) -> i32 {
        if self.0 & (HAS_VALUE | NONFINAL) == HAS_VALUE {
            (self.0 & VALUE).cast_signed()
        } else {
            default
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ARGUMENT_MAX, Argument};

    /// Verifies: REQ-TERMINAL-1. Technique: boundary. Oracle: VTE 0.80.1's
    /// parser-test (`test_seq_arg`).
    #[test]
    fn digits_make_a_value_that_saturates_at_sixteen_bits() {
        let mut argument = Argument::DEFAULT;
        assert!(argument.is_default());
        assert_eq!(argument.value(-1), -1);
        argument.push(1);
        assert!(argument.has_value());
        assert_eq!(argument.value(-1), 1);
        argument.push(2);
        argument.push(3);
        argument.finish(false);
        assert_eq!(argument.value(-1), 123);
        assert!(!argument.is_nonfinal());
        let mut long = Argument::DEFAULT;
        for _ in 0..10 {
            long.push(9);
        }
        assert_eq!(long.value(-1), i32::from(ARGUMENT_MAX));
        assert_eq!(Argument::new(7), Argument::of(Some(7)));
        assert_eq!(Argument::DEFAULT, Argument::of(None));
    }

    /// Verifies: REQ-TERMINAL-1. Technique: partition. Oracle: VTE 0.80.1's
    /// parser-arg.hh (`vte_seq_arg_value_final`).
    #[test]
    fn a_nonfinal_parameter_has_no_final_value() {
        let mut argument = Argument::new(5);
        assert_eq!(argument.final_value(-1), 5);
        argument.finish(true);
        assert!(argument.is_nonfinal());
        assert_eq!(argument.value(-1), 5);
        assert_eq!(argument.final_value(-1), -1);
        assert_eq!(Argument::DEFAULT.final_value(9), 9);
    }
}
