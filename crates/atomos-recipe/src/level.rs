// SPDX-License-Identifier: Apache-2.0

//! The microarchitecture levels of the x86-64 psABI, and the one every
//! recipe of the base line is compiled for, [`BASELINE`] (the owner,
//! 2026-12-23 04:01: one value; decided x86-64-v3 for all of atomos at
//! 04:39, D-20261223-0439).
//!
//! A stand-in, with the names and words of `atomos_hardware::level`, which
//! the block isabaseline brings with the workspace's `.cargo` flag, its
//! installer check and its QEMU model: whichever of the two lands second
//! deletes this file and has the recipes read `atomos_hardware::level`
//! instead, so that one value is said in one place. A recipe reads the
//! level only through [`Level::word`], the name both compilers take.

/// A microarchitecture level of the x86-64 psABI (System V ABI, AMD64
/// supplement, section 3.1.1) atomos builds for: one, as decided
/// (D-20261223-0439), and as `atomos_hardware::level` has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// x86-64-v3: AVX, AVX2, BMI1, BMI2, F16C, FMA, LZCNT, MOVBE and XSAVE
    /// over v2's.
    V3,
}

/// The level everything the base line compiles assumes.
pub const BASELINE: Level = Level::V3;

impl Level {
    /// Its name, as the psABI, GCC's and Clang's `-march` and rustc's `-C
    /// target-cpu` write it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::V3 => "x86-64-v3",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Level;

    /// Requirement: the baseline's name is the one the compilers take
    /// (GCC's `-march`, rustc's `target-cpu`). Technique: specification
    /// table. Oracle: the psABI's names of the levels.
    #[test]
    fn the_level_is_named_as_the_psabi_and_the_compilers_name_it() {
        assert_eq!(Level::V3.word(), "x86-64-v3");
    }
}
