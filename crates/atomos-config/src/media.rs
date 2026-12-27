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
//!   ALSA faces -- and no image carries another sound server
//!   ([`OTHER_SERVERS`]), on a machine with sound or without.
//! - **Video and the media framework**, GStreamer, with a desktop session
//!   alone: its apps are what play and record (R22.18).
//! - **The codecs under patent pools** -- GStreamer's "bad", "ugly" and
//!   libav sets -- with the project's consent alone ([`crate::proprietary`]).

use atomos_peer::unit::{PIPEWIRE, PIPEWIRE_PULSE, SessionService, WIREPLUMBER};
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

/// A sound server other than PipeWire, by the Debian package that ships it
/// or brings it, which no image carries (R18.7, Q-593).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtherServer {
    /// The package, as Debian names it.
    pub package: &'static str,
    /// What it is.
    pub is: &'static str,
    /// What serves the programs written for it instead: PipeWire's own
    /// layer for its interface, or that none does.
    pub instead: &'static str,
    /// PipeWire's layer for its interface, by its package, where a package
    /// can take that in its stead: Debian's `pulseaudio | pipewire-pulse`.
    pub layer: Option<&'static str>,
}

/// What serves the programs written for JACK: PipeWire's JACK interface,
/// which Q-593 names, while an image's packages are Debian's -- the base
/// built from upstream releases builds no JACK at all (decision 0300,
/// point 3).
const JACK_INSTEAD: &str = "pipewire-jack, PipeWire's JACK interface, serves the programs \
                            written for JACK";

/// The sound servers other than PipeWire that Debian's release ships, in
/// the order of their packages' names: a daemon other programs hand their
/// sound to, or a package that brings one, or -- `osspd` -- a sound device
/// of its own for programs, which PipeWire's layers alone are to give
/// (Q-593: "nothing more is provided"). Read from the release's index and
/// held to it by the oracle `every_other_sound_server_is_one_debian_has`:
/// each a package of the release, and every package of its `sound` section
/// that calls itself a server or a daemon either one of these or judged no
/// sound server there, with why.
///
/// An image carries one sound stack, PipeWire, and no other server beside
/// it, whatever asks for one: the machine's `packages`, a service's
/// `package` ([`crate::schema`]) or what a package needs (the build's
/// guard, `atomos_engine`). Refused, never warned of: Q-593 leaves it to
/// the risk analysis, and there is no machine on which a second server is
/// harmless -- it opens the sound card itself, where PipeWire's indicator
/// and each app's declared capture (REQ-PERM-96) do not reach, and the
/// owner's "no other sound stack shipped" leaves nothing a project could
/// acknowledge. The clients' libraries and tools -- `libpulse0`,
/// `pulseaudio-utils`, `libjack-jackd2-0` -- serve nobody and are none of
/// them.
pub const OTHER_SERVERS: &[OtherServer] = &[
    OtherServer {
        package: "bluez-alsa-utils",
        is: "BlueALSA's daemon, a Bluetooth audio server of its own beside PipeWire's",
        instead: "no Bluetooth audio is served: atomos 1.0 carries no Bluetooth (decision 0406), \
                  and PipeWire's own Bluetooth audio, libspa-0.2-bluetooth, is the one it would \
                  take",
        layer: None,
    },
    OtherServer {
        package: "jackd",
        is: "JACK's server, as Debian's default chooses it, jackd2 or jackd1",
        instead: JACK_INSTEAD,
        layer: Some("pipewire-jack"),
    },
    OtherServer {
        package: "jackd1",
        is: "JACK's first server",
        instead: JACK_INSTEAD,
        layer: Some("pipewire-jack"),
    },
    OtherServer {
        package: "jackd2",
        is: "JACK's server",
        instead: JACK_INSTEAD,
        layer: Some("pipewire-jack"),
    },
    OtherServer {
        package: "nas",
        is: "the Network Audio System's server",
        instead: "PipeWire has no layer for the Network Audio System's protocol, and a program \
                  that speaks only it is not served",
        layer: None,
    },
    OtherServer {
        package: "osspd",
        is: "the OSS Proxy Daemon, which serves OSS's `/dev/dsp` to programs through CUSE",
        instead: "PipeWire has no layer for OSS's devices, and a program that speaks only them \
                  is not served",
        layer: None,
    },
    OtherServer {
        package: "pulseaudio",
        is: "PulseAudio's daemon",
        instead: "pipewire-pulse, PipeWire's PulseAudio server, serves the programs written for \
                  PulseAudio, and every image with sound carries it",
        layer: Some("pipewire-pulse"),
    },
    OtherServer {
        package: "rplay-server",
        is: "rplay's network audio server",
        instead: "PipeWire has no layer for rplay's protocol, and a program that speaks only it \
                  is not served",
        layer: None,
    },
    OtherServer {
        package: "sndiod",
        is: "sndio's server",
        instead: "PipeWire has no layer for sndio's protocol, and a program that speaks only it \
                  is not served",
        layer: None,
    },
];

/// The sound server other than PipeWire the package `name` ships or
/// brings, where [`OTHER_SERVERS`] names it.
#[must_use]
pub fn other_server(name: &str) -> Option<&'static OtherServer> {
    OTHER_SERVERS.iter().find(|server| server.package == name)
}

/// What an image carries of sound servers, said by every refusal of one of
/// [`OTHER_SERVERS`].
pub const ONE_SOUND_STACK: &str = "no sound server but PipeWire, the one sound stack an image \
                                   carries (Q-593, rulebook R18.7)";

/// The sound stack's session services, as upstream names them: the
/// server, its session manager, and its PulseAudio server. Each runs for a
/// person as the person's instance of it, `<name>@<uid>.service`, a unit of
/// the system's service manager in the person's session slice
/// (D-20261223-0822; the media module's `sound_units`): a name each a
/// person's instance can be named of for every user, which the build
/// checks as it makes each constant ([`SessionService::named`]), the
/// realtime grant's caller judging by the same constants.
pub const SOUND_UNITS: [SessionService; 3] = [PIPEWIRE, WIREPLUMBER, PIPEWIRE_PULSE];

/// The units of the sound stack for user `uid`: the person's instance of
/// each of [`SOUND_UNITS`], `<name>@<uid>.service`, by the one writer of
/// a person's instance's name, as the media module writes them.
#[must_use]
pub fn sound_units(uid: u32) -> Vec<String> {
    SOUND_UNITS
        .iter()
        .map(|service| service.instance(uid))
        .collect()
}

/// The PulseAudio server of user `uid`, `pipewire-pulse@<uid>.service`,
/// whose socket the apps' sound libraries look for once, as they start:
/// what a session whose apps play starts after.
#[must_use]
pub fn pulse_server(uid: u32) -> String {
    PIPEWIRE_PULSE.instance(uid)
}

/// The persons the sound stack runs for on a machine of `config` that
/// carries it ([`sound`]): every account it declares that is no
/// service's, with its user ID -- its entry's own ([`crate::accounts::id`]).
#[must_use]
pub fn sound_persons(config: &Config) -> Vec<(String, u32)> {
    if sound(config).is_none() {
        return Vec::new();
    }
    config
        .users
        .iter()
        .filter(|user| !user.service.value)
        .map(|user| (user.name.value.clone(), crate::accounts::id(user)))
        .collect()
}

/// The ceiling for each of [`SOUND_UNITS`]' instances, in tenths, as
/// `systemd-analyze security --offline=true` scores the system unit: the
/// baseline every unit of atomos's carries, with the devices and the
/// person's own each is given. PipeWire and its PulseAudio server score
/// 0.8, WirePlumber 1.2 -- netlink, and its state in the home -- and
/// Debian's units of them, read as the system's, 6.9, 7.6 and 6.9
/// (systemd 257, the oracle in `hardened.rs`, 2026-12-27; measurement
/// 0157's amendment). 1.5 leaves the room a systemd update moving a weight
/// needs, as the other ceilings do.
pub const SOUND_EXPOSURE: u32 = 15;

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
