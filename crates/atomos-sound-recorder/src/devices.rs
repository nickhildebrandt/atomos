// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/application.ts`; ported to Rust, the stream's role and icon as the
//! element's own properties, not the environment.
//!
//! Where sound comes from and goes to: the elements a recording captures
//! with and a recording is played on, and the device provider the
//! microphones are listed by.
//!
//! The program captures through `pulsesrc` -- the protocol of the
//! `PulseAudio` sound server, which the `PipeWire` one serves too -- from
//! the session's default microphone, as upstream does, or from the source
//! the preferences chose by its name (the owner, 2026-12-20, overruling
//! the port's D6). It lists the sources by the same protocol's device
//! provider, `pulsedeviceprovider`, so that a name it lists is one
//! `pulsesrc` records from; and plays on `autoaudiosink`, as upstream's
//! `GstPlayer` did. Upstream told the sound server who it was through the
//! process's environment (`PULSE_PROP_media.role`, `src/application.ts`),
//! which a program setting its own environment cannot do safely once it
//! has threads; here the capture carries its role and icon as
//! `pulsesrc`'s own stream properties. A test hands the window a live test
//! tone, a sink that plays nothing and a device provider of its own
//! instead, and records, plays and lists through the same code.

use crate::settings::SCHEMA;

/// Makes one element.
pub type Maker = fn() -> Result<gstreamer::Element, glib::BoolError>;

/// Makes the element that captures from the source of a name, or from the
/// session's default where it is given none.
pub type SourceMaker = fn(Option<&str>) -> Result<gstreamer::Element, glib::BoolError>;

/// The elements a window records from and plays on, and the provider of
/// the sources it may record from.
#[derive(Debug, Clone, Copy)]
pub struct Devices {
    /// Makes the source a recording captures.
    pub source: SourceMaker,
    /// Makes the sink a recording plays on.
    pub sink: Maker,
    /// The factory of the device provider that lists the sources.
    pub provider: &'static str,
}

/// The session's own: its microphones and speakers.
pub const SESSION: Devices = Devices {
    source: microphone,
    sink: speakers,
    provider: "pulsedeviceprovider",
};

impl Default for Devices {
    /// The session's own.
    fn default() -> Self {
        SESSION
    }
}

/// The microphone named `device` by the sound server, or the session's
/// default one where none is named, which the capture follows wherever
/// the session moves it; named to the sound server as a recording program
/// with the app's icon.
///
/// # Errors
///
/// Where `GStreamer` has no `pulsesrc`: its plugin for the `PulseAudio` protocol is missing.
pub fn microphone(device: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    let properties = gstreamer::Structure::builder("properties")
        .field("media.role", "production")
        .field("application.icon_name", SCHEMA.word())
        .build();
    gstreamer::ElementFactory::make("pulsesrc")
        .name("source")
        .property("stream-properties", properties)
        .property("device", device)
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
