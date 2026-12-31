// SPDX-License-Identifier: Apache-2.0

//! The sound server's sources, followed: the view model a window and its
//! preferences share, which a recording asks what it captures from.
//!
//! The sources are read over the `PulseAudio` protocol on the main loop
//! ([`crate::server`]): the sources now, and again on each change the
//! server says -- a microphone plugged in or out, a new default, a port
//! that changes -- which the `changed` signal says. A server that cannot
//! be reached, refuses the client, does not answer or ends the connection
//! leaves the list as it is, says why in the journal, and makes the
//! microphones unlistable, said by the same signal
//! ([`Microphones::unavailable`]), until they are stopped and started
//! anew.
//!
//! A reading that cannot be read -- a device the server lists, of any
//! program, described with bytes that are no UTF-8 -- ends nothing (the
//! norms round 26, finding 1): it is said in the journal once, with its
//! cause, the list stays as it was last read, and the server is followed
//! on, so that the next reading after the device has gone lists the
//! sources again. While it cannot be read, a recording can be made where
//! the list last read holds a microphone; where it holds none, the reason
//! is the device that cannot be read.
//!
//! The start is made once. The sound server's socket is there before any
//! app runs -- the person's manager listens on it from `sockets.target`,
//! which every app's unit is ordered after, and starts the server on the
//! first connection (systemd.socket(5)) -- so a connection made then is
//! answered once the server is up, and a refusal is the server's own
//! failure, said in the journal.
//!
//! Which of the sources a person may choose, and what a recording
//! captures from, are [`crate::choice`]'s; what each source is,
//! [`Found::of`]'s.

mod imp;

use std::path::PathBuf;

use atomos_gettext::Message;
use atomos_journal::message::microphones::{MICROPHONES_NOT_LISTED, MICROPHONES_UNREADABLE};
use glib::prelude::*;
use glib::subclass::prelude::*;

use crate::choice::{self, Capture, Listing, Unavailable};
use crate::found::{Captured, Found};
use crate::server;

/// An item of the preferences' choice of microphone.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Listed {
    /// The name it chooses: empty for the default.
    pub name: String,
    /// The description it is chosen by: empty for the default.
    pub description: String,
    /// What a person reads.
    pub label: String,
}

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

    /// The sources, in the order the server lists them: none before it
    /// listed them.
    #[must_use]
    pub fn found(&self) -> Vec<Found> {
        self.imp().found.borrow().clone().unwrap_or_default()
    }

    /// Whether the server listed the sources: until it did, none is known
    /// to be missing.
    #[must_use]
    pub fn listed(&self) -> bool {
        self.imp().found.borrow().is_some()
    }

    /// Why no recording can be made, where none can: the sources are
    /// read and none is a microphone, the server could not be followed, or
    /// a device it lists cannot be read and none read before is a
    /// microphone.
    #[must_use]
    pub fn unavailable(&self) -> Option<Unavailable> {
        let imp = self.imp();
        let found = imp.found.borrow();
        let sources: Vec<choice::Source<'_>> = found.iter().flatten().map(Found::source).collect();
        choice::unavailable(
            match (imp.unlistable.get(), imp.unread.get(), found.is_some()) {
                (true, _, _) => Listing::Unlistable,
                (false, true, _) => Listing::Unreadable(&sources),
                (false, false, true) => Listing::Listed(&sources),
                (false, false, false) => Listing::Pending,
            },
        )
    }

    /// The preferences' choice of microphone where the one named `chosen`
    /// -- empty for the default -- was chosen by its description
    /// `described`: each item, the default first and the chosen one where
    /// it is not connected last, with what a person reads of it in the
    /// app's language by `translated` ([`choice::items`],
    /// [`choice::labels`]); and the chosen one's place.
    #[must_use]
    pub fn items(
        &self,
        chosen: &str,
        described: &str,
        translated: impl Fn(Message) -> String,
    ) -> (Vec<Listed>, usize) {
        let found = self.found();
        let sources: Vec<choice::Source<'_>> = found.iter().map(Found::source).collect();
        let (items, place) = choice::items(chosen, described, &sources);
        let labels = choice::labels(&items, translated);
        let listed = items
            .iter()
            .zip(labels)
            .map(|(item, label)| Listed {
                name: item.name().to_owned(),
                description: item.description().to_owned(),
                label,
            })
            .collect();
        (listed, place)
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

    /// Follows the sound server listening at `socket`: its sources read,
    /// and read again as they change; a server that cannot be followed is
    /// said in the journal, leaves the list as it is and makes the
    /// microphones unlistable; a reading that cannot be read is said in
    /// the journal and leaves the list as it is, the server followed on.
    pub fn start(&self, socket: PathBuf) {
        let imp = self.imp();
        if imp.started.replace(true) {
            return;
        }
        self.set_unlistable(false);
        let read = glib::clone!(
            #[weak(rename_to = microphones)]
            self,
            move |reading: Result<server::Reading, server::Unreadable>| match reading {
                Ok(reading) => microphones.read_anew(Found::of(&reading)),
                Err(unreadable) => microphones.unread(&unreadable),
            }
        );
        let refused = glib::clone!(
            #[weak(rename_to = microphones)]
            self,
            move |error: server::Error| microphones.refused(&error)
        );
        let follower = glib::spawn_future_local(async move {
            refused(server::followed(&socket, read).await);
        });
        imp.follower.replace(Some(follower));
    }

    /// The sources read anew, `found`: the list replaced, readable again,
    /// and said so where either changed.
    fn read_anew(&self, found: Vec<Found>) {
        let imp = self.imp();
        if !imp.unread.replace(false) {
            self.set_found(found);
            return;
        }
        imp.found.replace(Some(found));
        self.emit_by_name::<()>("changed", &[]);
    }

    /// A reading of the server's could not be read, for `unreadable`: said
    /// in the journal once until one is read again, and the list kept as
    /// it was read last, said so as it may leave no microphone to record
    /// from.
    fn unread(&self, unreadable: &server::Unreadable) {
        if self.imp().unread.replace(true) {
            return;
        }
        atomos_journal::say(
            atomos_journal::Priority::Warning,
            &MICROPHONES_UNREADABLE,
            format_args!(
                "the microphones cannot be read anew, those read last kept: {}",
                said(unreadable)
            ),
        );
        self.emit_by_name::<()>("changed", &[]);
    }

    /// The server could not be followed: said in the journal, and the
    /// microphones unlistable.
    fn refused(&self, error: &server::Error) {
        atomos_journal::say(
            atomos_journal::Priority::Notice,
            &MICROPHONES_NOT_LISTED,
            format_args!("the microphones cannot be listed: {}", said(error)),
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

    /// Stops following the server: its connection closed as the main loop
    /// next runs, and the sources forgotten, unsaid, so that a start anew
    /// lists them as the server has them then.
    pub fn stop(&self) {
        let imp = self.imp();
        imp.started.set(false);
        imp::ended(imp.follower.take());
        imp.found.replace(None);
        imp.unread.set(false);
    }
}

/// `error` as the journal says it: a socket's error of GIO's by its code,
/// its text withheld (CONTRIBUTING §12d), any other cause whole.
fn said(error: &(dyn std::error::Error + 'static)) -> String {
    atomos_journal::foreign::said(error, |cause| {
        cause.downcast_ref::<glib::Error>().map(|error| {
            atomos_journal::foreign::Coded::new(error.domain().as_str().as_str(), error.code())
        })
    })
}
