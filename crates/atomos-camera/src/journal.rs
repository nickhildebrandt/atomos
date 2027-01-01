// SPDX-License-Identifier: GPL-3.0-or-later

//! The program's journal messages that more than one place says, each said
//! here alone (C-WARNINGS-2, CONTRIBUTING §6a): one function a message, side
//! by side, that the places call. Each is `#[track_caller]`, so that the
//! entry's `CODE_FILE` and `CODE_LINE` stay the caller's.

use std::fmt::Display;

use atomos_journal::message::camera::{
    CAMERA_CAMERAS_NOT_LISTED, CAMERA_FAILED, CAMERA_FRAMES_COUNTED, CAMERA_KERNEL_CLOCK_REFUSED,
    CAMERA_NOT_HANDED_ON, CAMERA_WINDOW_STATE, Counted, said_frames,
};
use atomos_journal::{Journal, Priority};

/// Says that the cameras could not be listed or followed, `text` saying
/// why: an error.
#[track_caller]
pub fn cameras_not_listed(text: impl Display) {
    atomos_journal::say(Priority::Error, &CAMERA_CAMERAS_NOT_LISTED, text);
}

/// Says that the camera could not be shown or its stream failed, `text`
/// saying why: an error.
#[track_caller]
pub fn failed(text: impl Display) {
    atomos_journal::say(Priority::Error, &CAMERA_FAILED, text);
}

/// Says that what the camera made -- a capture, a link read -- could not
/// be handed on to the program that opens it, `text` saying which and why:
/// an error.
#[track_caller]
pub fn not_handed_on(text: impl Display) {
    atomos_journal::say(Priority::Error, &CAMERA_NOT_HANDED_ON, text);
}

/// Says the window's state, `said` as its state says itself: information.
#[track_caller]
pub fn window_state(said: impl Display) {
    atomos_journal::say(Priority::Info, &CAMERA_WINDOW_STATE, said);
}

/// Says the frames the camera sent and those handed on, `counted`:
/// information.
#[track_caller]
pub fn frames_counted(counted: Counted) {
    atomos_journal::say(Priority::Info, &CAMERA_FRAMES_COUNTED, said_frames(counted));
}

/// Says to `journal`, at `priority`, that the kernel refused the Camera a
/// clock or a timer: `text`.
#[track_caller]
pub fn kernel_clock_refused(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &CAMERA_KERNEL_CLOCK_REFUSED, text);
}
