// SPDX-License-Identifier: Apache-2.0

//! The messages the updater says from more than one place, each said by
//! its one function here (C-WARNINGS-2, CONTRIBUTING §6a: every message of
//! the journal is raised at exactly one place): the place that names the
//! catalogue's entry, its priority where only it fixes one, and the text
//! each caller gives. Each is `#[track_caller]`, so that the entry's
//! `CODE_FILE` and `CODE_LINE` stay the caller's.

use std::fmt::Display;

use atomos_journal::message::update;
use atomos_journal::{Journal, Priority, say};

/// The answer a command asked for could not be written to it: `text` says
/// which, at `priority` -- an error where the command waits for it, less
/// where the work was done and only its telling failed.
#[track_caller]
pub(crate) fn answer_not_written(priority: Priority, text: impl Display) {
    say(priority, &update::ANSWER_NOT_WRITTEN, text);
}

/// The machine's hardware was not recorded for the update's judgement:
/// critical, as the requirements are then judged on nothing.
#[track_caller]
pub(crate) fn hardware_unrecorded(text: impl Display) {
    say(Priority::Critical, &update::HARDWARE_UNRECORDED, text);
}

/// A part of the machine's hardware recorded.
#[track_caller]
pub(crate) fn hardware_recorded(text: impl Display) {
    say(Priority::Info, &update::HARDWARE_RECORDED, text);
}

/// The reasons kept for the next restart could not be cleared.
#[track_caller]
pub(crate) fn restart_reasons_not_cleared(text: impl Display) {
    say(Priority::Error, &update::RESTART_REASONS_NOT_CLEARED, text);
}

/// The reason of a restart could not be left for the next start.
#[track_caller]
pub(crate) fn restart_not_left(text: impl Display) {
    say(Priority::Error, &update::RESTART_NOT_LEFT, text);
}

/// The clock's state could not be read, at `priority`: a warning where
/// what is judged by the clock is then judged without it, an alert where a
/// push is refused or fails for it.
#[track_caller]
pub(crate) fn clock_state_unread(priority: Priority, text: impl Display) {
    say(priority, &update::CLOCK_STATE_UNREAD, text);
}

/// The minimum version the TPM holds could not be read.
#[track_caller]
pub(crate) fn minimum_unread(text: impl Display) {
    say(Priority::Error, &update::MINIMUM_UNREAD, text);
}

/// The minimum version was not raised to the version that runs.
#[track_caller]
pub(crate) fn minimum_not_raised(text: impl Display) {
    say(Priority::Error, &update::MINIMUM_NOT_RAISED, text);
}

/// The check of the minimum could not take away an earlier pass or leave
/// its own: the boot is not marked good on it.
#[track_caller]
pub(crate) fn minimum_pass_not_kept(text: impl Display) {
    say(Priority::Error, &update::MINIMUM_PASS_NOT_KEPT, text);
}

/// The record of the last version marked good could not be read: at
/// `priority`, critical where the version that runs is refused for want of
/// it.
#[track_caller]
pub(crate) fn marked_good_record_unread(priority: Priority, text: impl Display) {
    say(priority, &update::MARKED_GOOD_RECORD_UNREAD, text);
}

/// The version marked good could not be recorded.
#[track_caller]
pub(crate) fn marked_good_not_recorded(text: impl Display) {
    say(Priority::Warning, &update::MARKED_GOOD_NOT_RECORDED, text);
}

/// The velocity brake's ledger could not be read: at `priority`, an error
/// where the brake's word is asked for, a debug line where only its count
/// is.
#[track_caller]
pub(crate) fn brake_unread(priority: Priority, text: impl Display) {
    say(priority, &update::BRAKE_UNREAD, text);
}

/// The velocity brake's ledger put aside, said to `journal` at `priority`.
#[track_caller]
pub(crate) fn brake_ledger_put_aside(
    journal: &mut dyn Journal,
    priority: Priority,
    text: impl Display,
) {
    journal.say(priority, &update::BRAKE_LEDGER_PUT_ASIDE, text);
}

/// What was read of the velocity brake's anchor could not be handed to
/// the writer's pass, or what an earlier run left of it taken away.
#[track_caller]
pub(crate) fn brake_anchor_not_left(text: impl Display) {
    say(Priority::Error, &update::BRAKE_ANCHOR_NOT_LEFT, text);
}

/// What was read of the boot and the TPM's clock could not be handed to
/// the writer's pass: the unit was handed no boot's identifier, or what it
/// read could not be left.
#[track_caller]
pub(crate) fn brake_clock_not_left(text: impl Display) {
    say(Priority::Error, &update::BRAKE_CLOCK_NOT_LEFT, text);
}

/// The boot the velocity brake counts by could not be sensed, said to
/// `journal`.
#[track_caller]
pub(crate) fn brake_unsensed(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Warning, &update::BRAKE_UNSENSED, text);
}

/// The velocity brake's ledger kept though it is not authenticated.
#[track_caller]
pub(crate) fn brake_ledger_unauthenticated_kept(text: impl Display) {
    say(
        Priority::Warning,
        &update::BRAKE_LEDGER_UNAUTHENTICATED_KEPT,
        text,
    );
}

/// The receiver of pushed versions failed.
#[track_caller]
pub(crate) fn receiver_failed(text: impl Display) {
    say(Priority::Error, &update::RECEIVER_FAILED, text);
}

/// The receiver refused a connection.
#[track_caller]
pub(crate) fn receiver_refused(text: impl Display) {
    say(Priority::Warning, &update::RECEIVER_REFUSED, text);
}

/// A push ended, well or not.
#[track_caller]
pub(crate) fn push_ended(text: impl Display) {
    say(Priority::Notice, &update::PUSH_ENDED, text);
}

/// What the updater's unit held at most could not be read, said to
/// `journal`.
#[track_caller]
pub(crate) fn unit_memory_peak_unread(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Warning, &update::UNIT_MEMORY_PEAK_UNREAD, text);
}

/// The restart into a version written was not admitted by the cluster,
/// said to `journal` at `priority`.
#[track_caller]
pub(crate) fn restart_not_admitted(
    journal: &mut dyn Journal,
    priority: Priority,
    text: impl Display,
) {
    journal.say(priority, &update::RESTART_NOT_ADMITTED, text);
}

/// The cluster's turn was not renewed, said at `priority`.
#[track_caller]
pub(crate) fn turn_not_renewed(priority: Priority, text: impl Display) {
    say(priority, &update::TURN_NOT_RENEWED, text);
}

/// A member started again could not give the cluster's turn back whole,
/// said at `priority`.
#[track_caller]
pub(crate) fn rejoin_short(priority: Priority, text: impl Display) {
    say(priority, &update::REJOIN_SHORT, text);
}

/// The administrator's word on the cluster's quorum could not be read.
#[track_caller]
pub(crate) fn on_quorum_word_unread(text: impl Display) {
    say(Priority::Warning, &update::ON_QUORUM_WORD_UNREAD, text);
}

/// The velocity brake's ledger could not be kept, at `priority`: an error,
/// or an alert where the ESP has no room for it or the clock is not
/// believed.
#[track_caller]
pub(crate) fn brake_ledger_not_kept(priority: Priority, text: impl Display) {
    say(priority, &update::BRAKE_LEDGER_NOT_KEPT, text);
}

/// How the updater's question to the time service for the clock ended, at
/// `priority`.
#[track_caller]
pub(crate) fn clock_waited(priority: Priority, text: impl Display) {
    say(priority, &update::CLOCK_WAITED, text);
}
