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
//! question it has taken its channel ([`given`]) and confined itself
//! ([`confine`]) by its [`LIMITS`] and its list of system calls,
//! `data/system-calls`, the trace of its reference work: it creates no
//! socket, opens no path and starts no program, and its one channel is
//! the descriptor it was handed -- beside its standard error, the
//! Calculator's, where a helper that could not confine itself says why, as
//! every helper of decision 0139 has it. One helper answers every question, one at
//! a time, for as long as the Calculator keeps it.

#![forbid(unsafe_code)]

use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::time::Instant;

use atomos_calculator_model::answers::answer::Answer;
use atomos_calculator_model::answers::{self, BUDGET, question};
use atomos_calculator_model::error::Kind;
use atomos_confinement::layers::{self, Confinement, Limits};
use atomos_confinement::system_calls::AllowList;
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{RecvFlags, SendFlags, recv, sendmsg};

/// The helper's limits: a quarter of a gibibyte, which the engine's
/// numbers under the search's budget -- a thousand and twenty-four bits
/// of an integer, two thousand of a fraction -- stay far below; no file
/// grown; eight descriptors; and an hour of processor time, a backstop
/// only: what ends a question is its budget's deadline, and what ends a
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

/// The helper's list: [`SYSTEM_CALLS`] read. A list that did not read
/// would be no list at all -- every call ends the helper -- and the tests
/// read it, so that none ships.
#[must_use]
pub fn system_calls() -> AllowList {
    AllowList::read(SYSTEM_CALLS).unwrap_or_else(|_| AllowList::of([]))
}

/// The channel taken, descriptor 0, while a descriptor may still be
/// copied.
///
/// # Errors
///
/// What the kernel answered where it could not be copied.
pub fn given() -> Result<OwnedFd, io::Error> {
    io::stdin().as_fd().try_clone_to_owned()
}

/// The helper confined by its limits and its list, for good: first thing
/// after [`given`], while it has one thread. A layer that cannot be laid
/// ends it (`layers::confine`).
pub fn confine() {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: &system_calls(),
    });
}

/// The helper's work on the channel it was handed: each question
/// answered, until the Calculator closes its end; nothing where it was
/// handed none. The channel is borrowed and never dropped: closing a
/// descriptor is a call off the helper's list.
pub fn work(channel: Option<&OwnedFd>) {
    channel.map_or_default(answering);
}

/// Each question on `channel` answered, until the Calculator closes its
/// end or an answer finds it closed.
fn answering(channel: &OwnedFd) {
    let mut buffer = vec![0; question::MAXIMUM_QUESTION + 1];
    let mut sent = true;
    while sent {
        let came = match retry_on_intr(|| recv(channel, &mut buffer, RecvFlags::empty())) {
            Ok((0, _)) | Err(_) => return,
            Ok((_, came)) if came > question::MAXIMUM_QUESTION => None,
            Ok((came, _)) => Some(came),
        };
        let deadline = Instant::now() + BUDGET;
        let answer = came
            .and_then(|came| question::read(&buffer[..came]).ok())
            .map_or(Answer::None(Kind::Invalid), |question| {
                answers::answered(&question, deadline)
            });
        sent =
            retry_on_intr(|| sendmsg(channel, &answer.bytes(), &[], SendFlags::NOSIGNAL)).is_ok();
    }
}
