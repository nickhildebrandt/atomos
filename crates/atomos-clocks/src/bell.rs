// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/utils.vala`; ported to Rust, made only when something rings
//! and its state read off its stream.
//!
//! A bell: a sound of the Clocks' resource, rung once or until it is
//! stopped (GNOME Clocks' `Utils.Bell`, `src/utils.vala`), through
//! GTK's media stream, as upstream.
//!
//! Upstream made a bell for every alarm when its name was set, also while it
//! was only being edited (F19), and a timer's bell could outlive its timer
//! and ring again (F23). Here a bell is made when something rings, and
//! whoever rang it stops it: a stopped, reset or deleted alarm or timer
//! stops its own.
//!
//! A bell keeps no state of its own beside its stream: whether it rings is
//! read off the stream, so that a stream that failed is never taken for
//! one that rings. GTK's `gtk_media_stream_gerror` pauses a stream that
//! fails and leaves it not ended, so a bell that asked only whether its
//! sound had ended took a failed one for ringing (R31-10). Whoever rings a
//! bell is told once when its stream fails, as it fails, and the journal
//! says why.

use std::cell::RefCell;

use atomos_journal::Priority;
use atomos_journal::message::clocks::CLOCKS_BELL_NOT_RUNG;
use gtk::prelude::*;

use crate::resources;

/// A bell, ringing or not.
#[derive(Debug, Default)]
pub struct Bell {
    /// The stream rung last and not stopped since, and the handler that
    /// says its failure.
    stream: RefCell<Option<(gtk::MediaFile, glib::SignalHandlerId)>>,
}

impl Bell {
    /// A bell that does not ring.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Rings the resource's sound `file`, again and again where `repeat`,
    /// after stopping what rang before; calls `then` once should the
    /// stream fail, when it does, until the bell is stopped.
    pub fn ring(&self, file: &str, repeat: bool, then: impl Fn() + 'static) {
        self.stop();
        // Connected before the sound is opened, so that a failure to open
        // it is said as well as one while it plays.
        let stream = gtk::MediaFile::new();
        let handler =
            stream.connect_error_notify(move |stream| said(stream.error().as_ref(), &then));
        self.stream.replace(Some((stream.clone(), handler)));
        stream.set_loop(repeat);
        stream.set_resource(Some(&resources::sound(file)));
        stream.play();
    }

    /// Stops ringing; the stream let go says nothing more.
    pub fn stop(&self) {
        if let Some((stream, handler)) = self.stream.take() {
            stream.disconnect(handler);
            stream.set_playing(false);
            stream.clear();
        }
    }

    /// Whether it rings: rung, not stopped since, its stream not failed,
    /// and -- a sound rung once -- not played to its end.
    #[must_use]
    pub fn is_ringing(&self) -> bool {
        self.stream
            .borrow()
            .as_ref()
            .is_some_and(|(stream, _)| stream.error().is_none() && !stream.is_ended())
    }

    /// The stream rung last and not stopped since, failed or not.
    #[must_use]
    pub fn stream(&self) -> Option<gtk::MediaStream> {
        self.stream
            .borrow()
            .as_ref()
            .map(|(stream, _)| stream.clone().upcast())
    }
}

/// Says in the journal the error a stream that could not ring holds, and
/// tells its ringer; nothing for a stream without one, as one is again once
/// GTK resets it (`gtk_media_stream_stream_unprepared`).
fn said(error: Option<&glib::Error>, ringer: &dyn Fn()) {
    if let Some(error) = error {
        atomos_journal::say(
            Priority::Warning,
            &CLOCKS_BELL_NOT_RUNG,
            format_args!(
                "a sound could not be played: {}",
                atomos_desktop_kit::journal::said(error)
            ),
        );
        ringer();
    }
}

impl Drop for Bell {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::said;

    #[test]
    fn a_stream_without_an_error_says_nothing_and_one_with_tells_its_ringer() {
        // Requirement: a bell whose stream fails tells its ringer, once per
        // failure GTK says (archreview-r31 R31-10). Technique: partition of
        // the error GTK notifies: none, one. Oracle: the ringer told for the
        // one alone.
        let told = Cell::new(0);
        let ringer = || told.set(told.get() + 1);
        said(None, &ringer);
        assert_eq!(told.get(), 0);
        said(
            Some(&glib::Error::new(glib::FileError::Noent, "no such sound")),
            &ringer,
        );
        assert_eq!(told.get(), 1);
    }
}
