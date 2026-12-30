// SPDX-License-Identifier: GPL-3.0-or-later

//! The answers helper's confinement and its work, a library so that the
//! probe of its tests (`tests/confined.rs`) lays the same layers with the
//! same limits and list and does the same work (§5d rule 4). The program
//! is `src/main.rs`.
//!
//! The helper (decisions 0139 and 0262; research central-search §4.2 and
//! §5) is handed what a person typed into the shell's search, which no
//! program of the person's may trust, and answers it by the Calculator's
//! engine under the search's budget
//! ([`atomos_calculator_model::answers::answered`]). Before it reads a
//! question it has taken its channel as the desktop's helpers take it
//! (`atomos_confinement::helper`, decision 0350: descriptor 1) and
//! confined itself ([`confine`]) by its [`LIMITS`] and its list of system
//! calls, `data/system-calls`, the trace of its reference work: it creates
//! no socket, opens no path and starts no program, and its one channel is
//! the descriptor it was handed -- beside its standard error, the
//! Calculator's, where a helper that could not confine itself says why, and
//! why its work ended, as every helper of decision 0139 has it. Confined,
//! it says once that it is ready ([`ready`]), and the Calculator counts a
//! question's wait from that word, never from the helper's start. One
//! helper answers every question, one at a time, for as long as the
//! Calculator keeps it.

#![forbid(unsafe_code)]

use atomos_calculator_model::answers::answerer::Questions;
use atomos_calculator_model::answers::{self, BUDGET, question};
use atomos_confinement::channel::Serving;
use atomos_confinement::helper::{self, Ended, Given};
use atomos_confinement::layers::{self, Confinement, Limits};
use atomos_confinement::system_calls::AllowList;

/// The helper, as what it says of its work names it.
const NAME: &str = "the answers helper";

/// The helper's limits: a quarter of a gibibyte, which the engine's
/// numbers under the search's budget -- a thousand and twenty-four bits
/// of an integer, two thousand of a fraction -- stay far below; no file
/// grown; eight descriptors; and an hour of processor time, a backstop
/// only: what ends a question is its budget's work, and what ends a
/// helper that does not answer is the Calculator's wait.
pub const LIMITS: Limits = Limits {
    address_space: 256 << 20,
    file_size: 0,
    descriptors: 8,
    processor_seconds: 60 * 60,
};

/// The helper's list of system calls, compiled in: the trace of its
/// reference work (`tests/confined.rs` makes it again with
/// `ATOMOS_BLESS=1`).
pub const SYSTEM_CALLS: &str = include_str!("../data/system-calls");

/// The helper's list: [`SYSTEM_CALLS`] read. A list not made holds why,
/// and the helper's start ends with it (`AllowList::made`).
#[must_use]
pub fn system_calls() -> AllowList {
    AllowList::made(SYSTEM_CALLS, [])
}

/// The helper confined by its limits and its list, for good: first thing
/// after it took its channel, while it has one thread. A layer that cannot
/// be laid ends it (`layers::confine`).
pub fn confine() {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: &system_calls(),
        beneath: &[],
    });
}

/// The helper's work on the channel it was handed ([`work_on`]'s). The
/// channel is borrowed and never dropped: closing a descriptor is a call
/// off the helper's list.
#[must_use]
pub fn work(given: &Given) -> Ended<question::Malformed> {
    work_on(&given.channel)
}

/// The helper's work on `channel`: its word that it is ready said
/// ([`ready`]), then each question answered by the one engine under the
/// search's budget, until the Calculator closes its end, a question does
/// not read, or a word finds the channel closed: what ended it. `channel`
/// is the end its parent handed it, or -- where a test serves in its own
/// process -- a channel's end ([`Serving`]).
#[must_use]
pub fn work_on(channel: &dyn Serving) -> Ended<question::Malformed> {
    if let Err(unsent) = ready(channel) {
        return Ended::Unsent(unsent);
    }
    helper::serve::<Questions>(channel, |received| {
        let answer = answers::answered(&received.message, BUDGET);
        channel
            .answer(&answer.bytes(), &[])
            .map_err(std::io::Error::from)
    })
}

/// The helper's word that it is ready ([`answers::answer::READY`]) said on
/// `channel`, once it is confined and before it reads a question: the
/// Calculator counts a question's wait from it.
///
/// # Errors
///
/// Why it could not be said: the Calculator's end closed, say.
pub fn ready(channel: &dyn Serving) -> Result<(), std::io::Error> {
    channel
        .answer(answers::answer::READY, &[])
        .map_err(std::io::Error::from)
}

/// The helper's life after its `--version`, as every helper's
/// (`atomos_confinement::helper::main`): its channel taken, confined, its
/// word that it is ready said, its questions answered and why its work
/// ended said.
pub fn main() -> ! {
    helper::main(NAME, &[], |_| confine(), |given, ()| work(given))
}
