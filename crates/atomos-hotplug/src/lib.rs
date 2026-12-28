// SPDX-License-Identifier: Apache-2.0

//! `atomos-hotplug`'s parts, a library beside the program for its
//! integration tests alone (§5d rule 4): the service that decides which
//! interface of a USB device gets its driver, and when (decision 0310; the
//! owner, 2026-12-23 06:24). The decision itself is
//! [`atomos_init::peripherals`], which PID 1 makes too.
//!
//! - [`kernel`]: the kernel's announcements that make a round due;
//! - [`presence`]: whether a person is at the machine, from logind, and the
//!   latch on its `Lock`;
//! - [`service`]: the rounds that bring the bus into line;
//! - [`opening`]: every gate opened where the service cannot run;
//! - [`program`]: the run, round after round.

#![forbid(unsafe_code)]

pub mod kernel;
pub mod opening;
pub mod presence;
pub mod program;
pub mod service;

use std::fmt::Display;
use std::io::Write;

use atomos_journal::entry::Entry;
use atomos_journal::{Journal as _, Priority};

/// Says `text` to `journal` at `priority`: the one place the program writes
/// a line (§5d rule 27), as the journal's facade writes an entry on a
/// stream.
#[track_caller]
pub fn say(journal: &mut dyn Write, priority: Priority, text: impl Display) {
    journal.record(&Entry::new(priority, &format!("atomos-hotplug: {text}")));
}
