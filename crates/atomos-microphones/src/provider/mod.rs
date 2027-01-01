// SPDX-License-Identifier: Apache-2.0

//! The sound server's sources, followed: the view model a window and its
//! preferences share, which a recording asks what it captures from.
//!
//! The sources come from a `GStreamer` device provider -- the `PulseAudio`
//! protocol's, whose names `pulsesrc` records from -- started on a worker
//! thread, since it connects to the sound server (the rulebook, R12.4),
//! and followed by its bus: a microphone plugged in or out, or a new
//! default, changes the list and is said by the `changed` signal. A
//! provider that is not there, or cannot reach a sound server, leaves the
//! list empty, says why in the journal, and makes the microphones
//! unlistable, said by the same signal ([`Microphones::unavailable`]),
//! until they are started anew.
//!
//! The start is made once. The sound server's socket is there before any
//! app runs -- the person's manager listens on it from `sockets.target`,
//! which every app's unit is ordered after, and starts the server on the
//! first connection (systemd.socket(5)) -- so a provider started then is
//! answered once the server is up, and a refusal is the server's own
//! failure, said in the journal.
//!
//! Which of the sources a person may choose, and what a recording
//! captures from, are [`crate::choice`]'s; what each source is,
//! [`Found::of`]'s.

mod imp;

use atomos_journal::message::microphones::MICROPHONES_NOT_LISTED;
use glib::subclass::prelude::*;
use gstreamer::prelude::*;

use crate::choice::{self, Capture, Listing, Unavailable};
use crate::found::{Captured, Found};

glib::wrapper! {
    /// The sound server's sources.
    pub struct Microphones(ObjectSubclass<imp::Microphones>);
}

impl Default for Microphones {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl Microphones {
    /// No sources, until it is [`started`](Self::start).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The sources, in the order the provider lists them: none before it
    /// listed them.
    #[must_use]
    pub fn found(&self) -> Vec<Found> {
        self.imp().found.borrow().clone().unwrap_or_default()
    }

    /// Whether the provider listed the sources: until it did, none is
    /// known to be missing.
    #[must_use]
    pub fn listed(&self) -> bool {
        self.imp().found.borrow().is_some()
    }

    /// Why no recording can be made, where none can: the sources are
    /// read and none is a microphone, or the provider could not start.
    #[must_use]
    pub fn unavailable(&self) -> Option<Unavailable> {
        let imp = self.imp();
        let found = imp.found.borrow();
        let sources: Vec<choice::Source<'_>> = found.iter().flatten().map(Found::source).collect();
        choice::unavailable(match (imp.unlistable.get(), found.is_some()) {
            (true, _) => Listing::Unlistable,
            (false, true) => Listing::Listed(&sources),
            (false, false) => Listing::Pending,
        })
    }

    /// The sources a person may choose, in the model's order.
    #[must_use]
    pub fn offered(&self) -> Vec<Found> {
        let found = self.found();
        let sources: Vec<choice::Source<'_>> = found.iter().map(Found::source).collect();
        choice::offered(&sources)
            .into_iter()
            .filter_map(|offered| found.iter().find(|one| one.name == offered.name).cloned())
            .collect()
    }

    /// What a recording captures from where the microphone named `chosen`
    /// -- empty for the default -- was chosen.
    #[must_use]
    pub fn capture(&self, chosen: &str) -> Captured {
        let found = self.found();
        let sources: Vec<choice::Source<'_>> = found.iter().map(Found::source).collect();
        let Capture {
            device,
            channels,
            missing,
        } = choice::capture(chosen, self.listed().then_some(&sources));
        Captured {
            device: device.map(str::to_owned),
            channels,
            missing,
        }
    }

    /// Replaces the sources by `found`, and says so where they changed.
    pub fn set_found(&self, found: Vec<Found>) {
        if self.imp().found.borrow().as_ref() == Some(&found) {
            return;
        }
        self.imp().found.replace(Some(found));
        self.emit_by_name::<()>("changed", &[]);
    }

    /// Calls `handler` each time the sources changed.
    pub fn connect_changed<F: Fn(&Self) + 'static>(&self, handler: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "changed",
            false,
            glib::closure_local!(move |microphones: &Self| handler(microphones)),
        )
    }

    /// Starts the device provider of the factory `provider` on a worker
    /// thread, reads its sources and follows them; a provider that cannot
    /// start is said in the journal, leaves the list as it is and makes the
    /// microphones unlistable.
    pub fn start(&self, provider: &'static str) {
        let imp = self.imp();
        if imp.started.replace(true) {
            return;
        }
        self.set_unlistable(false);
        let stops = imp.stops.get();
        // Held until the start comes back, so that a provider started for
        // microphones stopped meanwhile -- their window closed, or started
        // again -- is stopped again rather than left running.
        let microphones = self.clone();
        glib::spawn_future_local(async move {
            let started = gio::spawn_blocking(move || started(provider)).await;
            // A worker's panic is an error (the rulebook, R12.2).
            match started.unwrap_or(Err(Error::Panicked)) {
                // Stopped meanwhile: the provider stops again.
                Ok(started) if microphones.imp().stops.get() != stops => started.stop(),
                Ok(started) => microphones.follow(started),
                Err(error) => microphones.refused(stops, &error),
            }
        });
    }

    /// The provider could not start, for the start that came after
    /// `stops` stops: said in the journal, and the microphones unlistable
    /// -- unless they were stopped meanwhile, whose start this no longer
    /// is.
    fn refused(&self, stops: u64, error: &Error) {
        if self.imp().stops.get() != stops {
            return;
        }
        atomos_journal::say(
            atomos_journal::Priority::Notice,
            &MICROPHONES_NOT_LISTED,
            format_args!(
                "the microphones cannot be listed: {}",
                atomos_gstreamer::said(error)
            ),
        );
        self.set_unlistable(true);
    }

    /// Makes the microphones unlistable or not, and says so where that
    /// changed.
    fn set_unlistable(&self, unlistable: bool) {
        if self.imp().unlistable.replace(unlistable) != unlistable {
            self.emit_by_name::<()>("changed", &[]);
        }
    }

    /// Follows `provider`, started: its sources now, and each change its
    /// bus says.
    fn follow(&self, provider: gstreamer::DeviceProvider) {
        // A signal watch, which counts its users: a bus has one watch of
        // the other kind, and two windows' microphones follow one
        // provider.
        let bus = provider.bus();
        bus.add_signal_watch();
        // The signal watch says each message on this thread's main
        // context, where the microphones live.
        let microphones = self.downgrade();
        let handler = bus.connect_local("message", false, move |values| {
            let message = values
                .get(1)
                .and_then(|value| value.get::<gstreamer::Message>().ok());
            if let (Some(microphones), Some(message)) = (microphones.upgrade(), message)
                && matches!(
                    message.view(),
                    gstreamer::MessageView::DeviceAdded(_)
                        | gstreamer::MessageView::DeviceRemoved(_)
                        | gstreamer::MessageView::DeviceChanged(_)
                )
            {
                microphones.read();
            }
            None
        });
        let imp = self.imp();
        imp.watch.replace(Some((bus, handler)));
        imp.provider.replace(Some(provider));
        self.read();
    }

    /// Reads the provider's sources anew.
    fn read(&self) {
        let found: Vec<Found> = self
            .imp()
            .provider
            .borrow()
            .iter()
            .flat_map(gstreamer::prelude::DeviceProviderExtManual::devices)
            .filter_map(|device| Found::of(&device))
            .collect();
        self.set_found(found);
    }

    /// Stops following the provider, and the provider; a start still on
    /// its way stops it as it comes.
    pub fn stop(&self) {
        let imp = self.imp();
        imp.started.set(false);
        imp.stops.set(imp.stops.get().wrapping_add(1));
        imp::unwatched(imp.watch.take());
        if let Some(provider) = imp.provider.take() {
            provider.stop();
        }
    }
}

atomos_error::error! {
    /// Why the microphones cannot be listed.
    #[derive(Debug)]
    pub enum Error {
        /// `GStreamer` could not start.
        #[error("GStreamer could not start")]
        Started(#[source] glib::Error),
        /// No plugin has the provider.
        #[error("GStreamer has no device provider {0}")]
        Missing(&'static str),
        /// The worker thread that started it panicked.
        #[error("the thread that started the device provider panicked")]
        Panicked,
        /// The provider would not start: no sound server answered.
        #[error("the device provider {provider} did not start")]
        Refused {
            /// The provider's factory.
            provider: &'static str,
            /// What `GStreamer` said.
            #[source]
            source: glib::BoolError,
        },
    }
}

/// The device provider of the factory `provider`, started.
fn started(provider: &'static str) -> Result<gstreamer::DeviceProvider, Error> {
    atomos_gstreamer::started().map_err(Error::Started)?;
    let made =
        gstreamer::DeviceProviderFactory::by_name(provider).ok_or(Error::Missing(provider))?;
    made.start()
        .map_err(|source| Error::Refused { provider, source })?;
    Ok(made)
}
