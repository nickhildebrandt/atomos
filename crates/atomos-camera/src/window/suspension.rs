// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/widgets/window.rs`; ported to Rust, a recording kept until it is
//! finished.
//!
//! The camera at rest while the window is suspended -- minimised, or
//! hidden on the compositor's word -- as upstream stops its stream: no
//! camera light, no power spent and no code read while nobody sees the
//! viewfinder (decision 0266; the coordinator, 2026-12-22). The camera
//! opens again as the window returns. A countdown is cancelled as the
//! window is suspended; a video being recorded, or a picture being
//! written, keeps the camera until it is finished, and the camera rests
//! then.

use adw::subclass::prelude::*;
use atomos_camera_model::capture::{self as states, Command, Event, State};

use super::Window;

impl Window {
    /// The compositor said the window is `suspended`, or back: the camera
    /// rests or opens again.
    pub fn suspension_changed(&self, suspended: bool) {
        self.imp().suspended.set(suspended);
        self.rested();
        self.shown();
    }

    /// Whether the camera shown was stopped for the window's suspension.
    #[must_use]
    pub fn is_resting(&self) -> bool {
        self.imp().resting.get()
    }

    /// Stops the camera shown while the window is suspended, where nothing
    /// is being captured -- a countdown cancelled first -- and opens it
    /// again once the window is back; after every event of capture, so
    /// that a capture finished, or a camera opened, while the window is
    /// suspended rests too. The state moves without being shown: its
    /// caller shows it.
    pub(super) fn rested(&self) {
        let imp = self.imp();
        if !imp.suspended.get() {
            if imp.resting.replace(false) {
                self.woken();
            }
            return;
        }
        let mode = self.mode();
        if self.state() == State::Counting {
            self.stop_counting();
            let cancelled = states::after(State::Counting, mode, Event::Command(Command::Cancel));
            imp.state.set(cancelled);
        }
        let state = self.state();
        if self.pipeline().is_some() && states::allows(state, mode, Command::SwitchCamera) {
            imp.resting.set(true);
            self.stop_camera();
            let opening = states::after(state, mode, Event::Command(Command::SwitchCamera));
            imp.state.set(opening);
        }
    }

    /// The window is back: the camera that rested opens again, where it is
    /// still connected.
    fn woken(&self) {
        if let Some(listed) = self.current_listed() {
            self.show_camera(&listed);
        }
    }
}
