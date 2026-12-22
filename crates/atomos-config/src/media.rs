// SPDX-License-Identifier: Apache-2.0

//! Where a machine plays and records media, and what it plays them with
//! (roadmap M22.21;
//! [decision 0220](../../../docs/decisions/0220-the-media-stack-is-a-module-of-its-own.md)):
//! decided here, for the module that installs the media stack and the claims
//! that hold the running machine to it, and nowhere else.
//!
//! - **Sound** wherever a person's programs make it: a desktop session, or a
//!   machine whose hardware names a sound card. There is one sound stack,
//!   PipeWire (R18.7, Q-593), with its session manager, its PulseAudio and
//!   ALSA faces.
//! - **Video and the media framework**, GStreamer, with a desktop session
//!   alone: its apps are what play and record (R22.18).
//! - **The codecs under patent pools** -- GStreamer's "bad", "ugly" and
//!   libav sets -- with the project's consent alone ([`crate::proprietary`]).

use atomos_yaml::Spanned;

use crate::error::Location;
use crate::schema::desktop::Desktop;
use crate::schema::hardware::Hardware;
use crate::schema::{Config, at};

/// What tells a machine to carry the sound stack, with its place in the
/// file: a desktop session, or else a sound card among its hardware.
#[derive(Debug, Clone, Copy)]
pub enum Brought<'a> {
    /// `desktop`: a person's programs make sound there.
    Desktop(&'a Spanned<Desktop>),
    /// `hardware: [audio]`, on a machine without a desktop session.
    Card(&'a Spanned<Hardware>),
}

impl Brought<'_> {
    /// The field, as a configuration writes it.
    #[must_use]
    pub fn field(self) -> &'static str {
        match self {
            Self::Desktop(_) => "desktop",
            Self::Card(_) => "hardware",
        }
    }

    /// Where it is written.
    #[must_use]
    pub fn at(self) -> Location {
        match self {
            Self::Desktop(desktop) => at(desktop),
            Self::Card(card) => at(card),
        }
    }
}

/// What brings the sound stack to the machine, if anything does: decided
/// here, for the module that installs it and the claims that hold the
/// machine to it, and nowhere else.
#[must_use]
pub fn sound(config: &Config) -> Option<Brought<'_>> {
    if let Some(desktop) = &config.desktop {
        return Some(Brought::Desktop(desktop));
    }
    config
        .hardware
        .iter()
        .find(|driver| driver.value == Hardware::Audio)
        .map(Brought::Card)
}

/// Whether the machine carries the media framework: a desktop session.
#[must_use]
pub fn framework(config: &Config) -> bool {
    config.desktop.is_some()
}

/// Where GStreamer's plugins are, on the one architecture atomos builds.
pub const PLUGINS: &str = "/usr/lib/x86_64-linux-gnu/gstreamer-1.0";

/// The plugins every desktop session's GStreamer has, each with what it
/// is for (R22.18): its file under [`PLUGINS`].
pub const FREE_PLUGINS: &[(&str, &str)] = &[
    (
        "libgstplayback.so",
        "playbin3 and decodebin3, which every player and the alarms play through",
    ),
    (
        "libgstpipewire.so",
        "pipewiresink and pipewiresrc, into the one sound stack",
    ),
    (
        "libgstgtk4.so",
        "gtk4paintablesink, the frames drawn by GTK on DMA-BUF",
    ),
];

/// The plugins a desktop session's GStreamer has where the project
/// consents to codecs under patent pools, each with what it is for: its
/// file under [`PLUGINS`].
pub const CONSENTED_PLUGINS: &[(&str, &str)] = &[
    (
        "libgstva.so",
        "the VA-API decoders, the graphics card's own, first among decoders",
    ),
    (
        "libgstlibav.so",
        "FFmpeg's decoders: H.264, HEVC and AAC where the card decodes none",
    ),
];

/// Whether the machine's GStreamer has the sets that carry codecs under
/// patent pools -- bad, ugly and libav: with a desktop session, where the
/// project consents (Q-521). Decided here, for the module, the claims and
/// the consent's decision, and nowhere else.
#[must_use]
pub fn consented_codecs(config: &Config) -> bool {
    framework(config) && crate::proprietary::parts(config).codecs
}

/// The sound stack's services, each a unit of the person's own service
/// manager as PipeWire's packages ship them: the server, its session
/// manager, and its PulseAudio server.
pub const SOUND_UNITS: [&str; 3] = [
    "pipewire.service",
    "wireplumber.service",
    "pipewire-pulse.service",
];

/// The socket units that start two of [`SOUND_UNITS`], PipeWire and its
/// PulseAudio server, by the services' own names: each held to the people's
/// accounts as its service is.
pub const SOUND_SOCKETS: [&str; 2] = ["pipewire.socket", "pipewire-pulse.socket"];

/// The ceiling for each of [`SOUND_UNITS`] confined, in tenths, as
/// `systemd-analyze security --offline=true --user` scores it: Debian's
/// units score 6.9 to 7.6; confined, 1.5 to 2.0 (measurement 0157).
/// 2.5 leaves the room a systemd update moving a weight needs, and is far
/// under Debian's own, so a drop-in that did not apply fails.
pub const SOUND_EXPOSURE: u32 = 25;
