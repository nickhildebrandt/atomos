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

/// The runtime directory of user `uid`'s instance of `service`, below
/// `/run`: named without the instance's `@`, which the person's bus's
/// address below it would have to escape -- `pipewire-1000` -- and the
/// person's own runtime directory bound in below it, at `runtime`.
#[must_use]
pub fn own_runtime(service: SessionService, uid: u32) -> String {
    service.instance_stem(uid).replacen('@', "-", 1)
}

/// Where the sockets of the person's own service manager lie as user
/// `uid`'s instance of `service` would see them, below the person's
/// runtime directory bound in ([`own_runtime`]): hidden from it, as the
/// hardening of the person's manager's units hid them before -- a sound
/// service has no business with that manager, which would start a
/// program of the person's unconfined.
#[must_use]
pub fn hidden_manager(service: SessionService, uid: u32) -> String {
    format!("/run/{}/runtime/systemd", own_runtime(service, uid))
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

/// Each configuration of PipeWire's that loads its `module-rt`, with the
/// drop-in that tells it to ask for realtime scheduling rather than take it
/// ([`REALTIME_ASKED`]): the server, its PulseAudio server, and every client
/// of PipeWire's own -- an app that opens a stream through PipeWire, its
/// ALSA device or GStreamer. Each reads its drop-ins from the directory
/// beside its own file, `<name>.d`, and `module-rt` reads the section from
/// there. WirePlumber is not among them: it loads `module-rt` through its
/// own reader of its configuration, and a desktop boot with the section in
/// `wireplumber.conf.d` still showed its own attempt at `SCHED_FIFO`
/// (denialsall's second fix round, 2026-12-30) -- which its unit's
/// realtime limit of 0 has the kernel refuse, recording nothing
/// ([`REALTIME_LIMITED`]); no drop-in of WirePlumber's says otherwise.
pub const REALTIME_ASKED_BY: [(&str, &str); 3] = [
    (
        "pipewire.conf",
        "/etc/pipewire/pipewire.conf.d/62-atomos-realtime.conf",
    ),
    (
        "pipewire-pulse.conf",
        "/etc/pipewire/pipewire-pulse.conf.d/62-atomos-realtime.conf",
    ),
    (
        "client.conf",
        "/etc/pipewire/client.conf.d/62-atomos-realtime.conf",
    ),
];

/// What each drop-in of [`REALTIME_ASKED_BY`] holds: `module-rt`'s
/// arguments, which it merges over those its configuration gives it
/// (`module.rt.args`, PipeWire 1.4.2's `module-rt.c`), with
/// `rlimits.enabled` off and `nice.level` at its "do not change", 20. A unit
/// of the sound stack runs with its realtime limit at 0
/// ([`REALTIME_LIMITED`]), and realtime scheduling is granted from outside
/// alone, by `atomos-realtime` on RealtimeKit's interface (decision 0253);
/// with `rlimits.enabled` on, `module-rt` first tries to take it itself --
/// `pthread_setschedparam` to `SCHED_FIFO` -- which the limit refuses on
/// every start (the coordinator's rulings of 2026-12-29 and 2026-12-30 on
/// denialsall's review). Off, it raises no limit and tries nothing itself,
/// and asks RealtimeKit's interface from the start; where nothing answers
/// there, its threads run at an ordinary priority. A raised nice level,
/// which the configurations ask (`nice.level = -11`), `atomos-realtime`
/// never grants ("a raised nice level is not granted"): left unchanged, it
/// is not asked.
pub const REALTIME_ASKED: &str = "module.rt.args = {\n    \
     # Realtime scheduling asked of RealtimeKit's interface -- atomos-realtime's --\n    \
     # from the start, never taken: no limit raised, no thread's policy tried\n    \
     # by itself, which the unit's realtime limit of 0 refuses (decision 0253).\n    \
     rlimits.enabled = false\n    \
     # The nice level left as it is (20: do not change): atomos-realtime grants\n    \
     # no raised one, so none is asked.\n    \
     nice.level = 20\n\
     }\n";

/// What `pw-config --name <name> merge module.rt.args` says of each setting
/// [`REALTIME_ASKED`] lays, for a configuration of [`REALTIME_ASKED_BY`]:
/// the claim's word for it, and its line in `pw-config`'s JSON.
pub const REALTIME_ASKED_AS_MERGED: [(&str, &str); 2] = [
    ("realtime_asked", "\"rlimits.enabled\": false"),
    ("nice_unasked", "\"nice.level\": 20"),
];

/// The units whose threads are granted realtime scheduling from outside
/// alone, by `atomos-realtime` (decision 0253): the sound stack's, each a
/// person's instance of it ([`SOUND_UNITS`]), whose PipeWire and
/// PulseAudio servers ask it by [`REALTIME_ASKED_BY`]'s drop-ins and whose
/// WirePlumber loads `module-rt` too. Each has its realtime limit at 0,
/// `LimitRTPRIO=0`, in place of the `RestrictRealtime=yes` every other
/// confined unit has: the media module's manifest of each says so
/// (`atomos_program_manifest::Realtime::Limited`), and the compiler of a program's walls writes the
/// limit in the filter's place, with its reason
/// (`atomos_program_manifest::REALTIME_LIMITED_BECAUSE`) -- decided here
/// and nowhere else.
pub const REALTIME_LIMITED: [SessionService; 3] = SOUND_UNITS;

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
