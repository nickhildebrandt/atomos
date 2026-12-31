// SPDX-License-Identifier: Apache-2.0

//! The microphones' subclass: the sources read, the server followed and
//! its signal.

use std::cell::{Cell, RefCell};
use std::sync::LazyLock;

use glib::subclass::Signal;
use glib::subclass::prelude::*;

use crate::found::Found;

/// The microphones' subclass.
#[derive(Debug, Default)]
pub struct Microphones {
    /// The sources, as the server last listed them; none until it did.
    pub(super) found: RefCell<Option<Vec<Found>>>,
    /// Whether the server could not be followed, so that no source can be
    /// read, until the microphones are started anew.
    pub(super) unlistable: Cell<bool>,
    /// Whether the server's last reading could not be read -- a device it
    /// lists cannot be -- so that the sources are those read before it,
    /// until a reading is read again.
    pub(super) unread: Cell<bool>,
    /// Whether they were started, and not stopped since.
    pub(super) started: Cell<bool>,
    /// What follows the server, while it does.
    pub(super) follower: RefCell<Option<glib::JoinHandle<()>>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Microphones {
    const NAME: &'static str = "AtomosMicrophones";
    type Type = super::Microphones;
}

impl ObjectImpl for Microphones {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> =
            LazyLock::new(|| vec![Signal::builder("changed").build()]);
        SIGNALS.as_ref()
    }

    /// Stops following the server when the microphones go, so that its
    /// connection closes.
    fn dispose(&self) {
        self.started.set(false);
        ended(self.follower.take());
    }
}

/// Ends `follower`, where there is one: its connection closed as it is
/// dropped.
pub(super) fn ended(follower: Option<glib::JoinHandle<()>>) {
    if let Some(follower) = follower {
        follower.abort();
    }
}
