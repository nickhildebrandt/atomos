// SPDX-License-Identifier: Apache-2.0

//! The protections against exploitation a program or a library is built
//! with, each by its name, and which of them a file lacks: the one
//! judgement of a binary's hardening against what is asked of it, for the
//! CI's job over every program a release ships and for a person asking of
//! one program. Six the loader reads ([`Hardening`]); the seventh, the
//! stack protector, is read from the dynamic symbols the binary takes, so
//! a reader asking only what the loader enforces reads no symbol table.

use crate::{Error, Hardening, Symbols, hardening, symbols};

/// The function code built with the stack protector calls where a canary
/// was overwritten (the Linux Standard Base Core Specification,
/// "Interfaces for libc"): glibc's, which ends the program.
pub const STACK_GUARD_FAILURE: &str = "__stack_chk_fail";

/// One protection a binary is built with or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protection {
    /// Loaded at an address chosen at random (`-pie`).
    PositionIndependent,
    /// What the loader relocates made read-only (`-z relro`).
    Relro,
    /// Every symbol bound before the program runs (`-z now`).
    BindNow,
    /// A stack that is not executable (`-z noexecstack`).
    StackNotExecutable,
    /// CET's indirect branch tracking (`-fcf-protection=branch`).
    IndirectBranchTracking,
    /// CET's shadow stack (`-fcf-protection=return`).
    ShadowStack,
    /// The stack protector's canaries (`-fstack-protector-strong`).
    StackProtector,
}

impl Protection {
    /// Every protection, in the order [`Protections`] declares them.
    pub const ALL: [Self; 7] = [
        Self::PositionIndependent,
        Self::Relro,
        Self::BindNow,
        Self::StackNotExecutable,
        Self::IndirectBranchTracking,
        Self::ShadowStack,
        Self::StackProtector,
    ];

    /// Its name, as a list and a message write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::PositionIndependent => "position-independent",
            Self::Relro => "relro",
            Self::BindNow => "bind-now",
            Self::StackNotExecutable => "stack-not-executable",
            Self::IndirectBranchTracking => "indirect-branch-tracking",
            Self::ShadowStack => "shadow-stack",
            Self::StackProtector => "stack-protector",
        }
    }

    /// The protection named `word`, none where it names none.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|each| each.word() == word)
    }
}

impl std::fmt::Display for Protection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.word())
    }
}

/// Every protection a binary is built with: what the loader reads of it,
/// and whether it was built with the stack protector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protections {
    /// What its program headers, dynamic section and property note say.
    pub linked: Hardening,
    /// Built with the stack protector (`-fstack-protector-strong`): it
    /// takes the C library's [`STACK_GUARD_FAILURE`], which a function given
    /// a canary calls where it finds the canary overwritten. A compiler
    /// gives a canary only to a function that needs one, so code built
    /// with the protector whose functions need none takes nothing either.
    pub stack_protector: bool,
}

impl Symbols {
    /// Whether these are the symbols of code built with the stack
    /// protector: whether they take [`STACK_GUARD_FAILURE`], at any version.
    #[must_use]
    pub fn protect_the_stack(&self) -> bool {
        self.undefined
            .iter()
            .any(|symbol| symbol.name == STACK_GUARD_FAILURE)
    }
}

/// Every protection `binary`, a program or a library [`crate::read`]
/// reads, was built with: its [`hardening()`] and its [`symbols()`].
///
/// # Errors
///
/// The errors of [`hardening()`], and of [`symbols()`] for dynamic symbols
/// that cannot be read: a protection is never taken for absent, nor for
/// present, from a table that cannot be read.
pub fn protections(binary: &[u8]) -> Result<Protections, Error> {
    Ok(Protections {
        linked: hardening(binary)?,
        stack_protector: symbols(binary)?.protect_the_stack(),
    })
}

impl Protections {
    /// Whether `protection` is there.
    #[must_use]
    pub const fn holds(&self, protection: Protection) -> bool {
        let linked = &self.linked;
        match protection {
            Protection::PositionIndependent => linked.position_independent,
            Protection::Relro => linked.relro,
            Protection::BindNow => linked.bind_now,
            Protection::StackNotExecutable => linked.stack_not_executable,
            Protection::IndirectBranchTracking => linked.indirect_branch_tracking,
            Protection::ShadowStack => linked.shadow_stack,
            Protection::StackProtector => self.stack_protector,
        }
    }

    /// Each of `required` that is not there, in [`Protection::ALL`]'s order,
    /// each once: none where it holds every one asked of it.
    #[must_use]
    pub fn lacking(&self, required: &[Protection]) -> Vec<Protection> {
        Protection::ALL
            .into_iter()
            .filter(|each| required.contains(each) && !self.holds(*each))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Protection, Protections};
    use crate::Hardening;

    /// Protections with each there where `there` says it, in
    /// [`Protection::ALL`]'s order.
    fn with(there: [bool; 7]) -> Protections {
        Protections {
            linked: Hardening {
                position_independent: there[0],
                relro: there[1],
                bind_now: there[2],
                stack_not_executable: there[3],
                indirect_branch_tracking: there[4],
                shadow_stack: there[5],
            },
            stack_protector: there[6],
        }
    }

    /// Verifies: REQ-IMAGE-351. Technique: equivalence partitioning, one
    /// protection taken away at a time. Oracle: the field of [`Protections`]
    /// that declares each protection.
    #[test]
    fn each_protection_is_its_own_field_and_its_own_name() {
        for (index, protection) in Protection::ALL.into_iter().enumerate() {
            let mut there = [true; 7];
            there[index] = false;
            let protections = with(there);
            assert!(!protections.holds(protection), "{protection}");
            assert_eq!(protections.lacking(&Protection::ALL), [protection]);
            assert_eq!(Protection::named(protection.word()), Some(protection));
            assert_eq!(protection.to_string(), protection.word());
        }
        assert_eq!(Protection::named("nx"), None);
        assert_eq!(with([true; 7]).lacking(&Protection::ALL), []);
        // Only what is asked is lacking.
        assert_eq!(with([false; 7]).lacking(&[]), []);
        assert_eq!(
            with([false; 7]).lacking(&[Protection::ShadowStack, Protection::Relro]),
            [Protection::Relro, Protection::ShadowStack]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-IMAGE-351. Technique: property. Oracle: invariant --
        /// what is lacking is exactly what is asked and not there, each
        /// once, whatever is asked and whatever is there.
        #[test]
        fn what_is_lacking_is_what_is_asked_and_not_there(
            there in proptest::array::uniform7(any::<bool>()),
            asked in proptest::collection::vec(0..7usize, 0..14),
        ) {
            let protections = with(there);
            let required: Vec<Protection> = asked.iter().map(|index| Protection::ALL[*index]).collect();
            let lacking = protections.lacking(&required);
            for protection in Protection::ALL {
                let expected = required.contains(&protection) && !protections.holds(protection);
                prop_assert_eq!(lacking.contains(&protection), expected);
            }
            let mut sorted = lacking.clone();
            sorted.dedup();
            prop_assert_eq!(sorted, lacking);
        }
    }
}
