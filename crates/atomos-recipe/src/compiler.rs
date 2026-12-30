// SPDX-License-Identifier: Apache-2.0

//! Which C and C++ compiler builds a recipe (the owner, D-20261224-0014
//! and D-20261224-0016): Clang, by default; GCC only where the project
//! prefers it, and the recipe says why -- glibc, until its release
//! supports Clang, and the few projects whose own words ask GCC. Neither is
//! built (D-20261227-0946): Clang and LLVM are taken finished from their
//! release, and GCC is Debian stable's, a package of the build environment
//! (the toolchain's `environment`, [`super::toolchain::Environment::gcc`]),
//! at the version the environment's lock pins.
//!
//! The default is not written: a recipe that says nothing is built by
//! Clang, and the one form a recipe has is `compiler: {gcc: <reason>}`,
//! with a [`Reason`] of the kinds a switch has -- so every recipe built by
//! GCC is found by that one key, and each says why.
//!
//! The compiler is part of the plan -- `CC` and `CXX` in its environment,
//! the command that links a cargo recipe's C library, the kernel's own
//! `LLVM=1` or `CC=gcc` on each of its make lines -- and
//! so of the recipe's key: a changed compiler rebuilds, and a changed GCC
//! is a changed environment. Why GCC is chosen
//! is text for the review, like a switch's reason, and is in neither.

use serde::Deserialize;

use super::reason::Reason;

/// The compiler of a recipe's C and C++.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(try_from = "Written")]
pub enum Compiler {
    /// Clang, the line's default.
    #[default]
    Clang,
    /// GCC, which the project prefers, and why: the build environment's,
    /// Debian stable's GCC at the version its lock pins -- a package of the
    /// environment, keyed with it, never built.
    Gcc(Reason),
}

/// The one form a recipe writes: `gcc` and its reason.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    gcc: Reason,
}

impl From<Written> for Compiler {
    fn from(written: Written) -> Self {
        Self::Gcc(written.gcc)
    }
}

impl Compiler {
    /// Its C compiler's command: `clang`, `gcc`.
    #[must_use]
    pub fn c(&self) -> &'static str {
        match self {
            Self::Clang => "clang",
            Self::Gcc(_) => "gcc",
        }
    }

    /// Its C++ compiler's command: `clang++`, `g++`.
    #[must_use]
    pub fn cxx(&self) -> &'static str {
        match self {
            Self::Clang => "clang++",
            Self::Gcc(_) => "g++",
        }
    }

    /// What the kernel's make is told: `LLVM=1`, its whole LLVM toolchain
    /// (the kernel's `Documentation/kbuild/llvm.rst`), or `CC=gcc`. Its
    /// Makefile sets `CC` itself, so the environment's would not reach it.
    #[must_use]
    pub fn kernel(&self) -> &'static str {
        match self {
            Self::Clang => "LLVM=1",
            Self::Gcc(_) => "CC=gcc",
        }
    }

    /// Why it is not the default, where it is not.
    #[must_use]
    pub fn reason(&self) -> Option<&Reason> {
        match self {
            Self::Clang => None,
            Self::Gcc(reason) => Some(reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Compiler;
    use crate::reason::Reason;

    fn compiler(text: &str) -> Result<Compiler, atomos_yaml::Error> {
        atomos_yaml::read(text)
    }

    /// Requirement: D-20261224-0016 (GCC only with why). Technique:
    /// equivalence partitioning over the written forms. Oracle: the one
    /// form `{gcc: <reason>}` reads, every other is refused.
    #[test]
    fn gcc_is_written_with_its_reason_and_clang_is_never_written() {
        let gcc = compiler("gcc: {decision: D-20261224-0016}\n").expect("gcc with its reason");
        let Compiler::Gcc(Reason::Decision(decision)) = &gcc else {
            panic!("not gcc for a decision: {gcc:?}");
        };
        assert_eq!(decision.as_str(), "D-20261224-0016");
        assert_eq!((gcc.c(), gcc.cxx(), gcc.kernel()), ("gcc", "g++", "CC=gcc"));
        assert!(gcc.reason().is_some());
        for refused in ["gcc: {}\n", "clang: {}\n", "clang\n", "gcc\n", "{}\n"] {
            assert!(compiler(refused).is_err(), "{refused:?} read");
        }
    }

    /// Requirement: D-20261224-0016 (Clang by default). Technique:
    /// specification table. Oracle: Clang's commands, LLVM's whole
    /// toolchain for the kernel, no reason.
    #[test]
    fn clang_is_the_default_and_needs_no_reason() {
        let clang = Compiler::default();
        assert_eq!(clang, Compiler::Clang);
        assert_eq!(
            (clang.c(), clang.cxx(), clang.kernel()),
            ("clang", "clang++", "LLVM=1")
        );
        assert!(clang.reason().is_none());
    }
}
