// SPDX-License-Identifier: Apache-2.0

//! The oracles' pinned environment (decision 0077): Debian's packages the
//! oracle tests ask, named in `ci/oracles/packages`, pinned in
//! `ci/oracles/packages.lock` by `cargo xtask oracle update`, laid out by the
//! mechanism stage for the oracle groups of `ci/oracles.tsv` whose programs
//! say `pinned`, and named to their tests in `ATOMOS_ORACLES`. Three files
//! and the tests' code say one thing, and two rules hold them to one
//! another at stage 1, offline, where a mismatch otherwise fails a tier's
//! mechanism stage forty minutes in:
//!
//! - `PINS` (C-ORACLES-1): every package the list names is pinned in the
//!   lock (`pins`);
//! - `ASKED` (C-ORACLES-2): an oracle test that asks the environment is
//!   run by `pinned` groups alone, and a `pinned` group runs one; and every
//!   test that asks it, a QEMU test among them, is a row of
//!   `ci/oracles-asked.tsv`, which `cargo xtask build generated oracles-asked`
//!   writes ([`asked::listed`]) -- read from the crates' call graph
//!   (`calls`).
//!
//! The list of the groups is read once, for these, for C-TESTCODE-4 and for
//! the CI driver's preflight, which traces every program a group needs to
//! the package that brings it (`atomos_ci::oracle_tools`) ([`groups`]).

pub mod asked;
mod calls;
pub mod groups;
mod pins;

use crate::Rule;

/// C-ORACLES-1: every package the oracles' list names is pinned in its
/// lock list.
pub(crate) const PINS: Rule = pins::RULE;

/// C-ORACLES-2: an oracle test that asks the pinned environment is run by
/// `pinned` groups alone, and a `pinned` group runs one.
pub(crate) const ASKED: Rule = asked::RULE;
