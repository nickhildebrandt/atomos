// SPDX-License-Identifier: Apache-2.0

//! The login daemon's messages that more than one of its places says, each
//! said by one function here, side by side (C-WARNINGS-2): the one use of
//! its constant, from the line that calls it, so that a message's
//! `CODE_FILE` and `CODE_LINE` stay the caller's.

use std::fmt::Display;

use atomos_journal::message::login::LOGIN_NOT_SERVING;
use atomos_journal::{Priority, say};

/// Says that the daemon serves its socket no more, an error, `text` why:
/// where serving the socket ended, and where the daemon could not start
/// serving it.
#[track_caller]
pub fn not_serving(text: impl Display) {
    say(Priority::Error, &LOGIN_NOT_SERVING, text);
}
