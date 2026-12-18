// SPDX-License-Identifier: GPL-3.0-or-later

//! The `GStreamer` elements the tests put where the session's microphone
//! and speakers are: a live test tone, a sink that plays nothing in real
//! time, and an element that cannot be made.

use atomos_sound_recorder::devices::Devices;

/// The test tone and silence.
pub(crate) const TONE: Devices = Devices {
    source: tone,
    sink: silence,
};

/// A live test tone, as a microphone sends.
pub(crate) fn tone() -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::ElementFactory::make("audiotestsrc")
        .property("is-live", true)
        .build()
}

/// A sink that plays nothing, in real time.
pub(crate) fn silence() -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::ElementFactory::make("fakesink")
        .property("sync", true)
        .build()
}

/// An element `GStreamer` cannot make: no plugin has it.
pub(crate) fn missing() -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::ElementFactory::make("atomos-no-such-element").build()
}
