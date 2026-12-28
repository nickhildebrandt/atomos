// SPDX-License-Identifier: Apache-2.0

//! `atomos-resident`: the files the way to sleep and back reads, held in
//! memory until it ends (decision 0400). A service of systemd's, started
//! early in every machine that may sleep; it reads its list, holds every
//! file of it, tells systemd it is ready with what it holds, and then
//! waits for one thing: systemd's stop, `SIGTERM` (or `SIGINT` at a
//! terminal), waited for through atomos-event-loop's `Signals`, the one
//! place signals are taken (decision 0149), after which it ends of its own,
//! letting go of what it held. Its wait ends at each half of its watchdog's
//! time to tell systemd it is alive (D-20261224-1434-20).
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
//! another, as a test of the program does: its command line is read by its
//! tree ([`atomos_resident::command_line`]), which answers `--help` and
//! `--version` and refuses any other in the journal.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use atomos_error::said;
use atomos_event_loop::{EventLoop, Signals};
use atomos_journal::Priority;
use atomos_journal::message::resident::{
    RESIDENT_FILE_UNHELD, RESIDENT_HELD, RESIDENT_LET_GO, RESIDENT_NOT_STARTED,
};
use atomos_journal::notify::{Supervisor, Systemd, Watch};
use atomos_quantity_notation::{Memory, Notation};
use atomos_resident::command_line::COMMAND_LINE;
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
fn read(list: &Path) -> Result<Vec<String>, Unstarted> {
    let text = std::fs::read_to_string(list).map_err(|error| Unstarted::Read {
        list: list.display().to_string(),
        error,
    })?;
    list::read(&text).map_err(|error| Unstarted::Unread {
        list: list.display().to_string(),
        error,
    })
}

/// The first of `signals` that arrives, waited for in a loop of its own
/// whose wait ends at each half of the watchdog's time, so that systemd is
/// told the program is alive ([`Watch`]).
fn stopped(signals: Signals, supervisor: &mut Systemd) -> Result<Signal, atomos_event_loop::Error> {
    let mut waiting = EventLoop::<Option<Signal>>::new()?;
    waiting
        .handle()
        .insert_source(signals, |signal, stop| *stop = Some(signal))?;
    let mut watch = Watch::of(&*supervisor, Instant::now());
    let mut stop = None;
    loop {
        watch.alive(supervisor, Instant::now());
        if let Some(signal) = stop {
            return Ok(signal);
        }
        let until = watch.until(supervisor, Instant::now(), None);
        waiting.dispatch_until(until, &mut stop)?;
    }
}

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_output::invoked_with_refusals(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::command_line_refusals(&mut atomos_journal::Process, Priority::Error),
    ) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    // The list its one operand names, or the image's: a word that is no
    // path the tree refused already.
    let list = invocation
        .operand::<PathBuf>(0)
        .ok()
        .and_then(|named| named.into_iter().next())
        .unwrap_or_else(|| PathBuf::from(list::PATH));
    let taken = ending().and_then(|signals| read(&list).map(|paths| (signals, paths)));
    let (signals, paths) = match taken {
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
    let mut supervisor = Systemd::of_the_process();
    supervisor.tell(&format!("READY=1\nSTATUS={status}"));
    // Held until the stop: the one thing waited for.
    let ended = stopped(signals, &mut supervisor).map_err(|error| said(&error));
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
