// SPDX-License-Identifier: GPL-3.0-or-later

//! Where sound comes from and goes to: the elements a recording captures
//! with and a recording is played on.
//!
//! The program captures from the session's default microphone through
//! `pulsesrc` -- the protocol of the `PulseAudio` sound server, which the
//! `PipeWire` one serves too -- as
//! upstream does, and plays on `autoaudiosink`, as upstream's `GstPlayer`
//! did. Upstream told the sound server who it was through the process's
//! environment (`PULSE_PROP_media.role`, `src/application.ts`), which a
//! program setting its own environment cannot do safely once it has
//! threads; here the capture carries its role and icon as `pulsesrc`'s own
//! stream properties. A test hands the window a live test tone and a sink
//! that plays nothing instead, and records and plays through the same
//! pipelines.

use crate::settings::SCHEMA;

/// Makes one element.
pub type Maker = fn() -> Result<gstreamer::Element, glib::BoolError>;

/// The elements a window records from and plays on.
#[derive(Debug, Clone, Copy)]
pub struct Devices {
    /// Makes the source a recording captures.
    pub source: Maker,
    /// Makes the sink a recording plays on.
    pub sink: Maker,
}

/// The session's own: its default microphone and speakers.
pub const SESSION: Devices = Devices {
    source: microphone,
    sink: speakers,
};

impl Default for Devices {
    /// The session's own.
    fn default() -> Self {
        SESSION
    }
}

/// The session's default microphone, named to the sound server as a
/// recording program with the app's icon.
///
/// # Errors
///
/// Where `GStreamer` has no `pulsesrc`: its plugin for the `PulseAudio` protocol is missing.
pub fn microphone() -> Result<gstreamer::Element, glib::BoolError> {
    let properties = gstreamer::Structure::builder("properties")
        .field("media.role", "production")
        .field("application.icon_name", SCHEMA)
        .build();
    gstreamer::ElementFactory::make("pulsesrc")
        .name("source")
        .property("stream-properties", properties)
        .build()
}

/// The session's default speakers.
///
/// # Errors
///
/// Where `GStreamer` has no `autoaudiosink`.
pub fn speakers() -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::ElementFactory::make("autoaudiosink")
        .name("sink")
        .build()
}
