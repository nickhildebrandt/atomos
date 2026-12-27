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

/// PipeWire's drop-in of the media stack: the graph's clock
/// ([`GRAPH_RATE`], [`ALLOWED_RATES`], [`DEFAULT_QUANTUM`]), merged into
/// `pipewire.conf`'s `context.properties` by the server and by
/// `pw-config` alike.
pub const CLOCK_DROP_IN: &str = "/etc/pipewire/pipewire.conf.d/61-atomos-clock.conf";

/// The rate of the sound graph, in hertz: every card is opened at it, and a
/// stream at another rate is resampled by PipeWire (measurement 0447).
pub const GRAPH_RATE: u32 = 48_000;

/// The only rates a card is opened at, `default.clock.allowed-rates`: the
/// graph's alone. A card that follows each stream's rate is stopped and set
/// up again whenever the rate changes -- between a 44.1 kHz stream and a
/// 48 kHz one, what it held to play dropped and its stream started anew
/// from silence -- and some kernels' drivers and
/// Bluetooth's links do not follow at all, which is why PipeWire leaves the
/// list at the one rate (`pipewire.conf(5)`; measurement 0447).
pub const ALLOWED_RATES: [u32; 1] = [GRAPH_RATE];

/// The graph's quantum where no client asks for another, in frames at
/// [`GRAPH_RATE`]: 1024, 21.3 ms, at most some 47 periods -- each a wakeup
/// of PipeWire's data loop -- a second. A client that asks for less is
/// given its own, down to PipeWire's floor -- 32, and 1024 on a virtual
/// machine, where PipeWire's own configuration raises it -- for as long as
/// it plays;
/// one that asks for more is given up to PipeWire's ceiling of 2048
/// (measurement 0447).
pub const DEFAULT_QUANTUM: u32 = 1024;

/// WirePlumber's drop-in of the media stack: a card's node suspended after
/// [`SUSPENDED_AFTER`] of silence.
pub const SILENCE_DROP_IN: &str = "/etc/wireplumber/wireplumber.conf.d/61-atomos-silence.conf";

/// The seconds a card's node may stay idle -- no stream playing or recording
/// through it -- before WirePlumber suspends it, `session.suspend-timeout-seconds`:
/// the card's stream is closed, and nothing of the sound stack wakes for
/// silence from then on (measurement 0447). 0 would keep every card open,
/// and PipeWire waking each quantum, for as long as the machine runs.
pub const SUSPENDED_AFTER: u32 = 5;

/// What `pw-config --name pipewire.conf merge context.properties` says of
/// each of the graph's clock settings that [`CLOCK_DROP_IN`] sets, as the
/// server reads its configuration with every drop-in merged: the key and
/// its line in `pw-config`'s JSON.
#[must_use]
pub fn clock_as_merged() -> [(&'static str, String); 3] {
    let rates: Vec<String> = ALLOWED_RATES.iter().map(u32::to_string).collect();
    [
        ("rate", format!("\"default.clock.rate\": {GRAPH_RATE}")),
        (
            "allowed_rates",
            format!("\"default.clock.allowed-rates\": [ {} ]", rates.join(", ")),
        ),
        (
            "quantum",
            format!("\"default.clock.quantum\": {DEFAULT_QUANTUM}"),
        ),
    ]
}
