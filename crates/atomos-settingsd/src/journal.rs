// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The settings daemon's messages it says from more than one place, each
//! said here once, side by side (C-WARNINGS-2, CONTRIBUTING §6a): every
//! other line calls them.

use std::fmt::Display;

use atomos_journal::message::settingsd::{
    SETTINGSD_IDLENESS_UNWATCHED, SETTINGSD_POWER_SUBSCRIBED_AGAIN,
};
use atomos_journal::{Journal, Priority};

/// Says to `journal` that the power service's subscription ended and the
/// daemon subscribed again, `text` saying why: a notice.
#[track_caller]
pub(crate) fn power_subscribed_again(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Notice, &SETTINGSD_POWER_SUBSCRIBED_AGAIN, text);
}

/// Says to `journal` that idleness is not watched, `text` saying what the
/// compositor left out: a notice.
#[track_caller]
pub(crate) fn idleness_unwatched(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Notice, &SETTINGSD_IDLENESS_UNWATCHED, text);
}
