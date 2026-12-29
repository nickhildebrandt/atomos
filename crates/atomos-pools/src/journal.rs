// SPDX-License-Identifier: Apache-2.0

//! The pools' program's messages it says from more than one place, each
//! said here once (C-WARNINGS-2, CONTRIBUTING §6a): every other line calls
//! them.

use atomos_journal::Priority;
use atomos_journal::message::pools::POOL_NOT_IMPORTED;
use atomos_pools_model::acts::Told;

/// Says in `told` that the pool was refused at its import, or is unwell,
/// `line` saying why: an error. Where the refusal fails the act, its caller
/// fails it ([`Told::failing`]).
#[track_caller]
pub(crate) fn not_imported(told: &mut Told, line: String) {
    told.say(Priority::Error, &POOL_NOT_IMPORTED, line);
}
