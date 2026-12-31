// SPDX-License-Identifier: GPL-3.0-or-later

//! What the window tests share: the portal and the cameras of the tests'
//! own, in the session's place.

pub(crate) mod decoder;
pub(crate) mod followed;
pub(crate) mod held;
pub(crate) mod pipewire;
pub(crate) mod portal;
pub(crate) mod provider;

use gstreamer::prelude::*;

/// The bin `description` makes in `gst-launch-1.0`'s notation, its
/// unlinked pads its own: a test's camera or microphone. A description
/// that makes nothing fails as an element that cannot be made does.
pub(crate) fn bin(description: &str) -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::parse::bin_from_description(description, true)
        .map(Cast::upcast)
        .map_err(|error| glib::BoolError::new(atomos_error::said(&error), file!(), "bin", line!()))
}
