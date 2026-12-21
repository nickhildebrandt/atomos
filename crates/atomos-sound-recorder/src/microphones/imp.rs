// SPDX-License-Identifier: GPL-3.0-or-later

//! The microphones' subclass: the sources read, the provider followed and
//! its signal.

use std::cell::{Cell, RefCell};
use std::sync::LazyLock;

use glib::subclass::Signal;
use glib::subclass::prelude::*;
use gstreamer::prelude::*;

use super::Found;

/// The microphones' subclass.
#[derive(Debug, Default)]
pub struct Microphones {
    /// The sources, as the provider last listed them; none until it did.
    pub(super) found: RefCell<Option<Vec<Found>>>,
    /// Whether the provider could not start, so that no source can be
    /// read, until it starts -- asked again, or started anew.
    pub(super) unlistable: Cell<bool>,
    /// The provider, started, while it is followed.
    pub(super) provider: RefCell<Option<gstreamer::DeviceProvider>>,
    /// Whether it was started, and not stopped since.
    pub(super) started: Cell<bool>,
    /// The stops so far: a start that comes back after one is not
    /// followed.
    pub(super) stops: Cell<u64>,
    /// The provider's bus and the handler of its messages, while it is
    /// followed.
    pub(super) watch: RefCell<Option<(gstreamer::Bus, glib::SignalHandlerId)>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Microphones {
    const NAME: &'static str = "AtomosSoundRecorderMicrophones";
    type Type = super::Microphones;
}

impl ObjectImpl for Microphones {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> =
            LazyLock::new(|| vec![Signal::builder("changed").build()]);
        SIGNALS.as_ref()
    }

    /// Stops the provider still followed when the microphones go, so that
    /// its connection to the sound server closes.
    fn dispose(&self) {
        self.started.set(false);
        self.stops.set(self.stops.get().wrapping_add(1));
        unwatched(self.watch.take());
        if let Some(provider) = self.provider.take() {
            provider.stop();
        }
    }
}

/// Stops following a bus: its handler disconnected, and its signal watch
/// given back.
pub(super) fn unwatched(watch: Option<(gstreamer::Bus, glib::SignalHandlerId)>) {
    if let Some((bus, handler)) = watch {
        bus.disconnect(handler);
        bus.remove_signal_watch();
    }
}
