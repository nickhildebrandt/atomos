// SPDX-License-Identifier: GPL-3.0-or-later

//! A bell: a sound of the Clocks' resource, rung once or until it is
//! stopped (GNOME Clocks 51.0's `Utils.Bell`, `src/utils.vala`), through
//! GTK's media stream, as upstream.
//!
//! Upstream made a bell for every alarm when its name was set, also while it
//! was only being edited (F19), and a timer's bell could outlive its timer
//! and ring again (F23). Here a bell is made when something rings, and
//! whoever rang it stops it: a stopped, reset or deleted alarm or timer
//! stops its own.

use std::cell::RefCell;

use atomos_desktop_kit::journal;
use atomos_journal::Priority;
use gtk::prelude::*;

use crate::resources;

/// A bell, ringing or not.
#[derive(Debug, Default)]
pub struct Bell {
    /// The stream that rings, while it rings.
    stream: RefCell<Option<gtk::MediaFile>>,
}

impl Bell {
    /// A bell that does not ring.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Rings the resource's sound `file`, again and again where `repeat`,
    /// after stopping what rang before.
    pub fn ring(&self, file: &str, repeat: bool) {
        self.stop();
        let stream = gtk::MediaFile::for_resource(&resources::sound(file));
        stream.set_loop(repeat);
        stream.connect_error_notify(|stream| {
            failed(stream.error().as_ref());
        });
        stream.play();
        self.stream.replace(Some(stream));
    }

    /// Stops ringing.
    pub fn stop(&self) {
        if let Some(stream) = self.stream.take() {
            stream.set_playing(false);
            stream.clear();
        }
    }

    /// Whether it rings: rung, not stopped since, and -- a sound rung once
    /// -- not played to its end.
    #[must_use]
    pub fn is_ringing(&self) -> bool {
        self.stream
            .borrow()
            .as_ref()
            .is_some_and(|stream| !stream.is_ended())
    }
}

/// Says in the journal the error a stream that could not ring holds;
/// whether it held one.
fn failed(error: Option<&glib::Error>) -> bool {
    if let Some(error) = error {
        journal::failed(Priority::Warning, "a bell could not ring", error);
    }
    error.is_some()
}

impl Drop for Bell {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::failed;

    #[test]
    fn a_stream_without_an_error_says_nothing_and_one_with_says_it() {
        assert!(!failed(None));
        assert!(failed(Some(&glib::Error::new(
            glib::FileError::Noent,
            "no such sound",
        ))));
    }
}
