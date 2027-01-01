// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the desktop shell say in the journal at more than one place, each message said
//! by its one function here, side by side (C-WARNINGS-2, CONTRIBUTING
//! §6a, after Kea's check of its messages): the one place its catalogue
//! entry is named, which every place that says it calls, the caller's line
//! kept as the entry's own (`#[track_caller]`). Each takes the journal it
//! says to -- [`atomos_journal::Process`] for the process's, or the one a
//! test hands through the code --, the priority and the text.

use std::fmt::Display;

use atomos_journal::message::shell::{
    SHELL_APP_NOT_STARTED, SHELL_BUS_NOT_REACHED, SHELL_COMPONENT_NOT_STARTED,
    SHELL_LAUNCHER_SENDER_UNTOLD, SHELL_LAUNCHER_UPDATE_REFUSED, SHELL_NAME_NOT_OWNED,
    SHELL_PROVIDER_ACTION_FAILED, SHELL_PROVIDER_NOT_ANSWERED, SHELL_QUICK_SETTING_NOT_ANSWERED,
};
use atomos_journal::{Journal, Priority};

/// Says to `journal`, at `priority`, that a component of the shell could not start: `text`.
#[track_caller]
pub fn component_not_started(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SHELL_COMPONENT_NOT_STARTED, text);
}

/// Says to `journal`, at `priority`, that a component of the shell could not reach a bus: `text`.
#[track_caller]
pub fn bus_not_reached(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SHELL_BUS_NOT_REACHED, text);
}

/// Says to `journal`, at `priority`, that an update of an app's launcher entry was refused: `text`.
#[track_caller]
pub fn launcher_update_refused(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SHELL_LAUNCHER_UPDATE_REFUSED, text);
}

/// Says to `journal`, at `priority`, that who sent a launcher entry's update could not be told: `text`.
#[track_caller]
pub fn launcher_sender_untold(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SHELL_LAUNCHER_SENDER_UNTOLD, text);
}

/// Says to `journal`, at `priority`, that an app the person asked for could not be started: `text`.
#[track_caller]
pub fn app_not_started(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SHELL_APP_NOT_STARTED, text);
}

/// Says to `journal`, at `priority`, that a provider of the shell did not answer: `text`.
#[track_caller]
pub fn provider_not_answered(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SHELL_PROVIDER_NOT_ANSWERED, text);
}

/// Says to `journal`, at `priority`, that what the person chose of a provider could not be done: `text`.
#[track_caller]
pub fn provider_action_failed(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SHELL_PROVIDER_ACTION_FAILED, text);
}

/// Says to `journal`, at `priority`, that the shell does not own its name on the session bus: `text`.
#[track_caller]
pub fn name_not_owned(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &SHELL_NAME_NOT_OWNED, text);
}

/// Says to `journal`, at `priority`, that an owner of a quick setting refused or did not answer: `text`.
#[track_caller]
pub fn quick_setting_not_answered(
    journal: &mut dyn Journal,
    priority: Priority,
    text: impl Display,
) {
    journal.say(priority, &SHELL_QUICK_SETTING_NOT_ANSWERED, text);
}
