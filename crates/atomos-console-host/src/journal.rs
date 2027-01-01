// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The service's messages it says from more than one place, each said here
//! once, side by side (C-WARNINGS-2, CONTRIBUTING §6a): every other line
//! calls them.

use std::fmt::Display;

use atomos_journal::Priority;
use atomos_journal::message::console_host::CONSOLE_HOST_ENDED;

/// Says in the process's journal that the service ended for the reason
/// `text`: no session bus named, or its serving failed.
#[track_caller]
pub fn ended(text: impl Display) {
    atomos_journal::say(Priority::Error, &CONSOLE_HOST_ENDED, text);
}
