// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The bus's messages that more than one of its places says -- the launcher's,
//! the broker's or both -- each said by one function here, side by side
//! (C-WARNINGS-2): the one use of its constant, from the line that calls it, so
//! that a message's `CODE_FILE` and `CODE_LINE` stay the caller's.

use std::fmt::Display;

use atomos_journal::message::bus::{
    BUS_CONNECTION_REFUSED, BUS_CONTROLLER_FAILED, BUS_LOOP_FAILED, BUS_NOT_STARTED,
    BUS_STARTED_WRONGLY, BUS_STOPPED,
};
use atomos_journal::{Journal, Priority};

/// Says that the launcher or the broker was started otherwise than its unit
/// or its launcher starts it, an error: `text` how it is started.
#[track_caller]
pub fn started_wrongly(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &BUS_STARTED_WRONGLY, text);
}

/// Says that the bus refused a connection, or how many more it refused
/// within a window, a notice: `text` which and why.
#[track_caller]
pub fn connection_refused(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Notice, &BUS_CONNECTION_REFUSED, text);
}

/// Says that the bus could not be started, an error, `text` why.
#[track_caller]
pub fn not_started(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &BUS_NOT_STARTED, text);
}

/// Says that the bus stopped, `text` why.
#[track_caller]
pub fn stopped(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Info, &BUS_STOPPED, text);
}

/// Says that the controller between the launcher and the broker failed, an
/// error: `text` what was said or could not be.
#[track_caller]
pub fn controller_failed(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &BUS_CONTROLLER_FAILED, text);
}

/// Says that the launcher's or the broker's loop failed, or could not be
/// made, an error: `text` why.
#[track_caller]
pub fn loop_failed(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &BUS_LOOP_FAILED, text);
}
