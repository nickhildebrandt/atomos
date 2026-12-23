// SPDX-License-Identifier: Apache-2.0

//! Whether a run compares with its golden files or writes them: the one
//! reading of `ATOMOS_BLESS` (CONTRIBUTING §5d rule 32), which every test
//! that holds an output to a golden file takes as a [`Mode`]. A golden is
//! blessed only by `ATOMOS_BLESS=1`; any other value, an empty one among
//! them, and none at all compare.

use std::ffi::OsStr;

/// The variable a person sets to bless: `ATOMOS_BLESS`.
pub const VARIABLE: &str = "ATOMOS_BLESS";

/// What a run does with its golden files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Each output is held to its golden file, which is only read.
    Compare,
    /// Each output is written as its golden file where it differs from it:
    /// `ATOMOS_BLESS=1`.
    Bless,
}

impl Mode {
    /// The mode this run was asked for, by [`VARIABLE`] in its environment.
    #[must_use]
    pub fn asked() -> Self {
        Self::of(std::env::var_os(VARIABLE).as_deref())
    }

    /// The mode a value of [`VARIABLE`] asks for: [`Mode::Bless`] for `1`
    /// alone, [`Mode::Compare`] for every other value and for none.
    #[must_use]
    pub fn of(value: Option<&OsStr>) -> Self {
        if value == Some(OsStr::new("1")) {
            Self::Bless
        } else {
            Self::Compare
        }
    }

    /// Whether the run writes its golden files.
    #[must_use]
    pub const fn blesses(self) -> bool {
        matches!(self, Self::Bless)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::Mode;

    #[test]
    fn only_the_value_one_blesses() {
        // Partitions of the variable's values: `1`, another value, the
        // empty value and none (rule 32's specification).
        assert_eq!(Mode::of(Some(OsStr::new("1"))), Mode::Bless);
        assert!(Mode::of(Some(OsStr::new("1"))).blesses());
        for other in ["0", "", "yes", "11", " 1"] {
            let mode = Mode::of(Some(OsStr::new(other)));
            assert_eq!(mode, Mode::Compare, "{other:?}");
            assert!(!mode.blesses(), "{other:?}");
        }
        assert_eq!(Mode::of(None), Mode::Compare);
    }
}
