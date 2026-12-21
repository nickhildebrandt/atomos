// SPDX-License-Identifier: Apache-2.0

//! One piece of work an app runs that can outlast a second -- loading,
//! saving, extracting, printing -- as the operations indicator shows it
//! (the desktop's rulebook, R23.5): what it is, how far it is, and how it
//! ended. The app says each of these; the person may cancel it, which the
//! work learns from its [`gio::Cancellable`].

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

/// Whether an operation runs, or how it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosKitOperationState")]
pub enum State {
    /// It runs.
    #[default]
    Running,
    /// It did what it was for.
    Finished,
    /// It could not.
    Failed,
    /// It stopped because it was cancelled.
    Cancelled,
}

impl State {
    /// The symbolic icon the indicator shows it by once the work has
    /// ended: none while it runs.
    #[must_use]
    pub const fn icon_name(self) -> &'static str {
        match self {
            Self::Running => "",
            Self::Finished => "object-select-symbolic",
            Self::Failed => "dialog-warning-symbolic",
            Self::Cancelled => "process-stop-symbolic",
        }
    }
}

/// What an operation's work is to the window that started it: whether it
/// ends with the window (the desktop's rulebook, R23.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosKitOperationScope")]
pub enum Scope {
    /// A look for the window's view -- reading, testing, opening something
    /// to show it -- which the app stops as the window closes: nobody is
    /// left to see it.
    #[default]
    View,
    /// A change written -- extracting, adding, deleting, renaming, saving
    /// -- which runs on after its window closed, the application held until
    /// it ends; while it runs the session's end and the machine's sleep are
    /// held off, and closing the app's last window asks first.
    Write,
}

glib::wrapper! {
    /// One piece of work an app runs.
    pub struct Operation(ObjectSubclass<imp::Operation>);
}

impl Operation {
    /// An operation that runs, named `title`, of `scope`.
    pub(super) fn new(title: &str, scope: Scope) -> Self {
        glib::Object::builder()
            .property("title", title)
            .property("scope", scope)
            .build()
    }

    /// Says how far it is, from 0 to 1; a value outside is taken as the
    /// nearer end. Nothing once it has ended.
    pub fn progress(&self, fraction: f64) {
        if !self.running() {
            return;
        }
        let imp = self.imp();
        let fraction = if fraction.is_nan() {
            0.0
        } else {
            fraction.clamp(0.0, 1.0)
        };
        if !imp.determinate.replace(true) {
            self.notify_determinate();
        }
        if imp.fraction.replace(fraction).to_bits() != fraction.to_bits() {
            self.notify_fraction();
        }
    }

    /// Says how far it is in bytes: `done` of `total`, the total being what
    /// it weighs in the progress of all the app's work together, the dock's
    /// and the indicator's (the owner, 2026-12-20, Q-629: "weighted by
    /// bytes"). A total of zero says nothing; `done` beyond it is all done.
    /// Nothing once it has ended.
    pub fn progress_in_bytes(&self, done: u64, total: u64) {
        if total == 0 || !self.running() {
            return;
        }
        let imp = self.imp();
        if imp.size.replace(total) != total {
            self.notify_size();
        }
        self.progress(fraction(done.min(total), total));
    }

    /// Says what it does now, in a short line: `12 MB of 40 MB`. Nothing
    /// once it has ended.
    pub fn say(&self, status: &str) {
        if self.running() {
            self.said(status);
        }
    }

    /// Asks the work to stop: its cancellable is cancelled, and it ends as
    /// [`State::Cancelled`] when the work says it stopped
    /// ([`Operation::cancelled`]).
    pub fn cancel(&self) {
        self.cancellable().cancel();
    }

    /// Ends it as done; the indicator says "Finished" in the app's
    /// language, and the app says the result in its own toast.
    pub fn finish(&self) {
        self.ended(State::Finished, "");
    }

    /// Ends it as failed, saying why: what the person reads in the
    /// indicator, as the toast or the alert the app shows says it.
    pub fn fail(&self, why: &str) {
        self.ended(State::Failed, why);
    }

    /// Ends it as stopped, the person having cancelled it; the indicator
    /// says "Cancelled" in the app's language.
    pub fn cancelled(&self) {
        self.ended(State::Cancelled, "");
    }

    /// Ends it, once: an operation that has ended stays as it ended.
    fn ended(&self, state: State, status: &str) {
        if !self.running() {
            return;
        }
        self.said(status);
        self.imp().state.set(state);
        self.notify_running();
        self.notify_icon_name();
        self.notify_state();
    }

    /// Whether its work writes.
    #[must_use]
    pub fn writes(&self) -> bool {
        self.scope() == Scope::Write
    }

    /// Writes its status line, whether it runs or not.
    pub(super) fn said(&self, status: &str) {
        let imp = self.imp();
        if *imp.status.borrow() != status {
            imp.status.replace(status.to_owned());
            self.notify_status();
        }
    }
}

/// `part` of `whole` as a fraction, `whole` not zero.
#[expect(
    clippy::cast_precision_loss,
    reason = "a fraction for a progress bar: precision beyond 2^53 bytes is not shown"
)]
pub(super) fn fraction(part: u64, whole: u64) -> f64 {
    part as f64 / whole as f64
}
