// SPDX-License-Identifier: Apache-2.0

//! The policy's messages it says from more than one place, each said here
//! once, side by side (C-WARNINGS-2, CONTRIBUTING §6a): every other line
//! calls them, and the entry names that line.

use std::fmt::Display;

use atomos_journal::Priority;
use atomos_journal::message::media_policy::{
    MEDIA_POLICY_CAPTURE_CLOSED, MEDIA_POLICY_CARD_LEFT, MEDIA_POLICY_CARD_NOT_TAKEN,
    MEDIA_POLICY_CHOICES_NOT_KEPT, MEDIA_POLICY_REFUSED,
};

/// Says that the daemon or a card refused what the policy asked, or said
/// what could not be read, `text` saying which: a warning.
#[track_caller]
pub(crate) fn refused(text: impl Display) {
    atomos_journal::say(Priority::Warning, &MEDIA_POLICY_REFUSED, text);
}

/// Says that a card, or one of its nodes, was not taken, `text` saying
/// which and why: a warning.
#[track_caller]
pub(crate) fn card_not_taken(text: impl Display) {
    atomos_journal::say(Priority::Warning, &MEDIA_POLICY_CARD_NOT_TAKEN, text);
}

/// Says that a card's node, or a card, was let go of, `text` saying which
/// and why: information.
#[track_caller]
pub(crate) fn card_left(text: impl Display) {
    atomos_journal::say(Priority::Info, &MEDIA_POLICY_CARD_LEFT, text);
}

/// Says that a node that records was taken away while the person's
/// session is away from its seat's screen, `text` saying which.
#[track_caller]
pub(crate) fn capture_closed(text: impl Display) {
    atomos_journal::say(Priority::Info, &MEDIA_POLICY_CAPTURE_CLOSED, text);
}

/// Says that the person's choices could not be read or written, `text`
/// saying which and why: a warning.
#[track_caller]
pub(crate) fn choices_not_kept(text: impl Display) {
    atomos_journal::say(Priority::Warning, &MEDIA_POLICY_CHOICES_NOT_KEPT, text);
}
