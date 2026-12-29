// SPDX-License-Identifier: Apache-2.0

//! What a test's machines are given, declared by the test before the first
//! of them starts (REQ-CI-641).
//!
//! A test that starts machines says first, in its own code, what they are
//! given: the memory of each and how many run at once at most
//! ([`Machines`]), built of the very values its machines are given -- a
//! constant of the harness's ([`super::MEMORY`]), a test's own, a
//! [`machine::Machine`] it describes -- never a figure copied from what an
//! earlier run measured. [`declared`] hands that to its run's broker of the
//! host's memory (`atomos_qemu::reservation::Reservation::declared_by`),
//! which admits the test's machines by it before any starts: one declared
//! at more than the run's room is refused then, naming the test, what it
//! declared and the room; and a machine whose reservation would take its
//! test past what it declared is refused before its QEMU starts. Where no
//! broker is named -- a test run by itself -- nothing is declared.

use std::num::NonZeroU64;

use atomos_qemu::machine::{self, Display};
use atomos_qemu::reservation::{Reservation, needed};

/// The machines a test starts, by what each is given: what all of them
/// that run at once are reserved at together -- the memory each is given
/// and what its QEMU and its TPM hold of their own beside it
/// (`atomos_qemu::reservation::needed`), in mebibytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct Machines {
    /// What they are reserved at together, in mebibytes.
    mebibytes: u64,
}

impl Machines {
    /// No machine: a test that starts none of its own.
    pub const NONE: Self = Self { mebibytes: 0 };

    /// `count` machines running at once, each given `memory` mebibytes and
    /// showing on `display`.
    pub fn of(count: u64, memory: NonZeroU64, display: Display) -> Self {
        Self {
            mebibytes: needed(memory, display).saturating_mul(count),
        }
    }

    /// `count` machines running at once, each given what `described` is.
    pub fn like(count: u64, described: &machine::Machine) -> Self {
        Self::of(count, described.memory, described.display)
    }

    /// Each of the machines `described`, all running at once, each given
    /// what it is described with.
    pub fn all_like(described: &[&machine::Machine]) -> Self {
        described
            .iter()
            .fold(Self::NONE, |all, one| all.and(Self::like(1, one)))
    }

    /// These and `other`, running at once.
    pub fn and(self, other: Self) -> Self {
        Self {
            mebibytes: self.mebibytes.saturating_add(other.mebibytes),
        }
    }

    /// These or `other`, the larger: machines that run one after the
    /// other, never together.
    pub fn or(self, other: Self) -> Self {
        Self {
            mebibytes: self.mebibytes.max(other.mebibytes),
        }
    }

    /// What they are reserved at together, in mebibytes.
    #[must_use]
    pub fn mebibytes(self) -> u64 {
        self.mebibytes
    }
}

/// A test's declaration of its machines at its run's broker, held until it
/// is dropped: bound by the test as its first act, `let _machines =
/// declared(...)`, and held to its end.
#[derive(Debug)]
#[must_use = "a declaration is given back as it is dropped"]
pub struct Declared {
    /// The connection the declaration is held by; none where no broker was
    /// named.
    _held: Reservation,
}

/// `machines` declared at the run's broker that the process's environment
/// names (`atomos_qemu::reservation::BROKER`), waited for until the run has
/// room for all of them; nothing declared where none is named.
///
/// # Panics
///
/// Where the broker refuses it -- more than the run's room, or a second
/// declaration -- or cannot be asked: the test fails before any machine of
/// it starts, saying why.
pub fn declared(machines: Machines) -> Declared {
    declared_in(machines, |variable| std::env::var_os(variable))
}

/// [`declared`], its run's broker named by `environment`.
fn declared_in(
    machines: Machines,
    environment: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Declared {
    let held = Reservation::declared_by(machines.mebibytes, environment).unwrap_or_else(|why| {
        panic!(
            "the test's machines, declared at {} MiB with their QEMUs' own: {}",
            machines.mebibytes,
            atomos_error::said(&why)
        )
    });
    Declared { _held: held }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use atomos_qemu::machine::{Display, mebibytes};
    use atomos_qemu::reservation::{ACCOUNT, BROKER, OWN, OWN_SHOWN};

    use super::{Machines, declared_in};

    /// The environment of a run whose broker is named at `socket`, the
    /// test's account 4.
    fn run_at(socket: &Path) -> impl Fn(&str) -> Option<OsString> {
        let socket = socket.as_os_str().to_owned();
        move |name| match name {
            BROKER => Some(socket.clone()),
            ACCOUNT => Some(OsString::from("4")),
            _ => None,
        }
    }

    /// Verifies: REQ-CI-641. Technique: partition (one machine, several at
    /// once, shown and not, beside and after one another). Oracle:
    /// specification: machines are declared at what each is given and its
    /// QEMU's own, times how many run at once.
    #[test]
    fn machines_are_declared_at_what_each_is_given_and_its_qemu_s_own_times_how_many_at_once() {
        let plane = Machines::of(1, mebibytes(16_384), Display::None);
        assert_eq!(plane.mebibytes(), 16_384 + OWN);
        let desktops = Machines::of(3, mebibytes(4096), Display::VirtioVga);
        assert_eq!(desktops.mebibytes(), 3 * (4096 + OWN + OWN_SHOWN));
        assert_eq!(
            plane.and(desktops).mebibytes(),
            16_384 + OWN + 3 * (4096 + OWN + OWN_SHOWN)
        );
        assert_eq!(plane.or(desktops), plane, "after one another, the larger");
        assert_eq!(desktops.or(plane), plane);
        assert_eq!(Machines::NONE.and(plane), plane);
        assert_eq!(
            Machines::of(0, mebibytes(4096), Display::None),
            Machines::NONE
        );
        let workspace = tempfile::tempdir().expect("a directory");
        let described = super::super::described(workspace.path());
        assert_eq!(
            Machines::like(2, &described),
            Machines::of(2, super::super::MEMORY, Display::OF_A_MACHINE),
            "a described machine declared by what it is given"
        );
        assert_eq!(
            Machines::all_like(&[&described, &described]),
            Machines::like(2, &described),
            "described machines declared each by what it is given, all at once"
        );
        assert_eq!(Machines::all_like(&[]), Machines::NONE);
        assert_eq!(
            Machines::of(u64::MAX, mebibytes(4096), Display::None).mebibytes(),
            u64::MAX,
            "never wraps to less"
        );
    }

    /// Verifies: REQ-CI-641. Technique: partition (no broker named, one
    /// named that cannot be asked). Oracle: specification: without a
    /// broker nothing is declared; a declaration that cannot be made fails
    /// the test before any machine starts, saying what it declared and why.
    /// What a broker is asked and what it answers are the reservation's
    /// own (`atomos_qemu::reservation`'s tests).
    #[test]
    fn nothing_is_declared_without_a_broker_and_a_declaration_not_made_fails_the_test_saying_why() {
        drop(declared_in(
            Machines::of(2, mebibytes(2048), Display::None),
            |_| None,
        ));
        let directory = tempfile::tempdir().expect("a directory");
        let socket = directory.path().join("broker");
        let environment = run_at(&socket);
        let failed = std::panic::catch_unwind(move || {
            drop(declared_in(
                Machines::of(1, mebibytes(512), Display::None),
                environment,
            ));
        })
        .expect_err("not declared");
        let said = failed.downcast_ref::<String>().cloned().unwrap_or_default();
        assert!(
            said.starts_with(&format!(
                "the test's machines, declared at {} MiB with their QEMUs' own: the broker of the \
                 host's memory at {} could not be asked",
                512 + OWN,
                socket.display()
            )),
            "{said}"
        );
    }
}
