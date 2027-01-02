// SPDX-License-Identifier: GPL-3.0-or-later

//! The program's journal messages that more than one place says, each said
//! here alone (C-WARNINGS-2, CONTRIBUTING §6a): one function a message, side
//! by side, that the places call. Each is `#[track_caller]`, so that the
//! entry's `CODE_FILE` and `CODE_LINE` stay the caller's.

use std::fmt::Display;

use atomos_journal::Priority;
use atomos_journal::message::system_monitor::SYSTEM_MONITOR_SYSTEM_UNREAD;

/// Says that the system could not be read, `text` saying what and why, at
/// `priority`: an error where nothing can be shown, a warning where a
/// sample is missed or the memory installed is said as what the system
/// can use.
#[track_caller]
pub fn system_unread(priority: Priority, text: impl Display) {
    atomos_journal::say(priority, &SYSTEM_MONITOR_SYSTEM_UNREAD, text);
}
