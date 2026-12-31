// SPDX-License-Identifier: Apache-2.0

//! `atomos-resident`: the files the way to sleep and back reads, held in
//! memory until it ends (decision 0400). A service of systemd's, started
//! early in every machine that may sleep; it reads its list, holds every
//! file of it, tells systemd it is ready with what it holds, and then
//! waits for one thing: systemd's stop, `SIGTERM` (or `SIGINT` at a
//! terminal), waited for through atomos-event-loop's `Signals`, the one
//! place signals are taken (decision 0149), after which it ends of its own,
//! letting go of what it held.
//!
//! A disk may sleep where the kernel cannot see it: the test laptop's USB
//! SSD answered its first read after 45 idle minutes in about 880 ms, and a
//! lid closed while one page of the way to sleep was not in memory waited
//! that long before the machine froze (2026-12-26). So every file that way
//! reads, listed by the image's build, is held here until the program
//! ends, and it does nothing else: it reads no disk after its start, and
//! the machine's own steps to sleep are systemd's. The list and the holding
//! of a file are `atomos-resident-interface`'s, shared with the build that
//! writes the list (§5d rule 4).
//!
//! Its list is the image's, [`list::PATH`]; one word, a path, names
//! another, as a test of the program does.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_error::said;
use atomos_event_loop::Signals;
use atomos_journal::Priority;
use atomos_journal::message::resident::{
    RESIDENT_FILE_UNHELD, RESIDENT_HELD, RESIDENT_LET_GO, RESIDENT_NOT_STARTED,
    RESIDENT_STARTED_WRONGLY,
};
use atomos_journal::notify::{Supervisor, Systemd};
use atomos_quantity_notation::{Memory, Notation};
use atomos_resident_interface::held::Held;
use atomos_resident_interface::list;
use atomos_syscall_process::process::Signal;

/// Why the program did not start to hold.
#[derive(Debug, thiserror::Error)]
enum Unstarted {
    /// The signals that end it could not be taken from their default.
    #[error("the signals that end it were not taken")]
    Signals(#[from] atomos_event_loop::Error),
    /// Its list could not be read.
    #[error("{list} was not read")]
    Read {
        /// The list's path.
        list: String,
        /// Why.
        #[source]
        error: std::io::Error,
    },
    /// Its list is none the build writes.
    #[error("{list} was not read")]
    Unread {
        /// The list's path.
        list: String,
        /// Why.
        #[source]
        error: list::Unread,
    },
}

/// The signals that end it, blocked, so that their default action never
/// runs, and waited for instead. Taken before anything is held: the
/// program has one thread, and it is this one.
fn ending() -> Result<Signals, Unstarted> {
    Ok(Signals::new(&[Signal::TERM, Signal::INT])?)
}

/// The paths of the list at `list`.
fn read(list: &str) -> Result<Vec<String>, Unstarted> {
    let text = std::fs::read_to_string(list).map_err(|error| Unstarted::Read {
        list: list.to_owned(),
        error,
    })?;
    list::read(&text).map_err(|error| Unstarted::Unread {
        list: list.to_owned(),
        error,
    })
}

fn main() -> ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    if words.len() > 1 {
        atomos_journal::say(
            Priority::Error,
            &RESIDENT_STARTED_WRONGLY,
            "takes one word at most, the path of the list it holds",
        );
        return ExitCode::from(2);
    }
    let list = words.first().map_or(list::PATH, String::as_str);
    let taken = ending().and_then(|signals| read(list).map(|paths| (signals, paths)));
    let (mut signals, paths) = match taken {
        Ok(taken) => taken,
        Err(why) => {
            atomos_journal::say(Priority::Error, &RESIDENT_NOT_STARTED, said(&why));
            return ExitCode::FAILURE;
        }
    };
    let (held, unheld) = Held::of(&paths);
    for why in &unheld {
        atomos_journal::say(Priority::Error, &RESIDENT_FILE_UNHELD, said(why));
    }
    let status = format!(
        "holds {} of the {} files the way to sleep and back reads, {}, in memory",
        held.files(),
        paths.len(),
        Memory(held.bytes()).written(&Notation::ENGLISH)
    );
    atomos_journal::say(
        if unheld.is_empty() {
            Priority::Info
        } else {
            Priority::Warning
        },
        &RESIDENT_HELD,
        &status,
    );
    // Told through the one reader of systemd's variables; a word systemd
    // does not take leaves the unit starting, which its start timeout ends.
    Systemd::of_the_process().tell(&format!("READY=1\nSTATUS={status}"));
    // Held until the stop: the one thing waited for, read once.
    let ended = signals.waited().map_err(|error| said(&error));
    drop(held);
    let end = ended
        .as_ref()
        .map_or_else(String::clone, |signal| format!("ended by {signal}"));
    atomos_journal::say(
        Priority::Info,
        &RESIDENT_LET_GO,
        format_args!("let go of what it held: {end}"),
    );
    ExitCode::from(u8::from(ended.is_err()))
}
