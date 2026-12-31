// SPDX-License-Identifier: Apache-2.0

//! `media` — the machine's sound and media stack (roadmap M22.21,
//! [decision 0220](../../../docs/decisions/0220-the-media-stack-is-a-module-of-its-own.md)).
//!
//! Where it is, [`atomos_config::media`] decides, and nothing else:
//!
//! - **The one sound stack** (R18.7, Q-593) wherever a person's programs
//!   make sound -- a desktop session, or a machine whose hardware names a
//!   sound card: PipeWire, its session manager WirePlumber, and its own
//!   compatibility layers for programs written for another interface,
//!   PulseAudio's protocol (`pipewire-pulse`) and ALSA's default device
//!   (`pipewire-alsa`). atomos lays no other sound server; a project's own
//!   package list could still add one, which no check refuses or warns of
//!   yet: that is `validate`'s, as the risk analysis decides (M22.147). The
//!   bluetooth family WirePlumber will need for headsets is M22.20's to add.
//! - **Realtime scheduling granted, not taken**: Debian's `pipewire` group
//!   with a realtime priority limit of 95 would hand that limit to every
//!   program of every person in it. atomos's one realtime mechanism is the
//!   caller-checked grant (R22.47) of `atomos-realtime`, which the desktop
//!   module lays (decision 0253): PipeWire's data threads of the person in
//!   front of a seat, on RealtimeKit's interface, with no RTKit and no
//!   polkit. Without a desktop session, PipeWire's threads run at an
//!   ordinary priority, its quantum the margin.
//! - **WirePlumber told what the image has** ([`WIREPLUMBER`]): no
//!   portal's permission store, which decision 0274 replaces with the one
//!   permission service -- its module, which would ask a store no image
//!   has, and the script that needs it are off --, and no Bluetooth where
//!   the image lays no Bluetooth plugin of
//!   PipeWire's ([`crate::drivers::bluetooth_sound`]), so that its
//!   Bluetooth monitors make no node they have no plugin for.
//! - **Each sound service confined**: Debian's user units of PipeWire,
//!   WirePlumber and the PulseAudio server carry a drop-in with what a
//!   person's service manager can lay on them ([`systemd::UserDaemon`]),
//!   realtime scheduling refused, so that no service takes it for itself.
//! - **Realtime asked, never tried by itself**: every configuration of
//!   PipeWire's that loads its `module-rt` -- the server, its PulseAudio
//!   server and every client of PipeWire's own -- carries a drop-in with the
//!   module's `rlimits.enabled` off
//!   ([`REALTIME_ASKED_BY`], [`REALTIME_ASKED`]): it asks RealtimeKit's
//!   interface from the start, where `atomos-realtime` answers, instead of
//!   first trying `SCHED_FIFO` itself, which the units' filter refuses.
//! - **The graph's clock, and silence that costs nothing** (roadmap M22.86,
//!   measurement 0447): PipeWire's drop-in ([`CLOCK_DROP_IN`]) holds the graph
//!   at one rate, 48 kHz, every card opened at it alone and every other
//!   rate resampled, and its quantum at 1024 frames where no client asks
//!   for another; WirePlumber's ([`SILENCE_DROP_IN`]) suspends a card's node
//!   after 5 s with nothing playing or recording, its stream closed, so that
//!   nothing of the sound stack wakes for silence. Each value is
//!   [`atomos_config::media`]'s, which the claims read too.
//! - **GStreamer, with a desktop session** (R22.18): its base and good sets,
//!   its PipeWire elements, GTK 4's paintable sink and GTK's own media
//!   backend -- and, where the project consents to codecs under patent pools
//!   (Q-521), the bad, ugly and libav sets: the VA-API decoders of the bad
//!   set first, FFmpeg's where the card decodes nothing. Debian's bad set
//!   depends on x265, `OpenH264`, FAAD2, libde265 and `VisualOn`'s AAC encoder,
//!   so it cannot be taken without the consent; the VA-API drivers it drives
//!   are the graphics categories' (`drivers`). The decoders R22.18 never
//!   plays through, libvpx's of the good set among them, are ranked out of
//!   every player's choice ([`NEVER_PLAYED_BY`]).

use atomos_config::media::{
    ALLOWED_RATES, CLOCK_DROP_IN, DEFAULT_QUANTUM, GRAPH_RATE, REALTIME_ASKED, REALTIME_ASKED_BY,
    SILENCE_DROP_IN, SOUND_UNITS, SUSPENDED_AFTER,
};
use atomos_config::schema::Config;
use atomos_config::schema::hardware::chosen;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;
use atomos_program_manifest::AddressFamily;

use crate::apt::{self, Request};
use crate::systemd::{self, UserDaemon};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("media");

/// The one sound stack.
pub const SOUND: &[&str] = &["pipewire", "wireplumber", "pipewire-pulse", "pipewire-alsa"];

/// GStreamer's sets that are free of codecs under patent pools, its sink
/// and source into PipeWire, GTK 4's paintable sink, and GTK's media
/// backend, which `GtkMediaFile` and `GtkVideo` play through.
pub const FRAMEWORK: &[&str] = &[
    "gstreamer1.0-plugins-base",
    "gstreamer1.0-plugins-good",
    "gstreamer1.0-pipewire",
    "gstreamer1.0-gtk4",
    "libgtk-4-media-gstreamer",
];

/// GStreamer's sets that carry codecs under patent pools, or depend on
/// libraries that do: with the project's consent alone.
pub const CONSENTED: &[&str] = &[
    "gstreamer1.0-plugins-bad",
    "gstreamer1.0-plugins-ugly",
    "gstreamer1.0-libav",
];

/// The decoders R22.18 never lets play: libvpx's, `OpenH264`'s and
/// libde265's. Debian's good set carries libvpx's, its bad set the other
/// two; each is ranked NONE in the person's service manager's environment
/// ([`ENVIRONMENT`]), and `decodebin3`, which `playbin3` and `GstPlay`
/// decode through, autoplugs no element of that rank. Their encoders keep
/// theirs.
pub const NEVER_PLAYED_BY: &[&str] = &["vp8dec", "vp9dec", "openh264dec", "libde265dec"];

/// The person's service manager's environment from the media stack, with a
/// desktop session: what every app started in it reads.
pub const ENVIRONMENT: &str = "/etc/environment.d/61-atomos-media.conf";

/// The input that carries [`NEVER_PLAYED_BY`], with a desktop session alone.
const UNRANKED: &str = "unranked";

/// What [`CLOCK_DROP_IN`] holds.
#[must_use]
pub fn clock() -> String {
    let rates: Vec<String> = ALLOWED_RATES.iter().map(u32::to_string).collect();
    format!(
        "context.properties = {{\n    \
         # The graph's one rate: a stream at another is resampled (measurement 0447).\n    \
         default.clock.rate          = {GRAPH_RATE}\n    \
         # Every card opened at the graph's rate alone, never following a stream's.\n    \
         default.clock.allowed-rates = [ {} ]\n    \
         # Where no client asks for another: at most some 47 cycles a second.\n    \
         default.clock.quantum       = {DEFAULT_QUANTUM}\n\
         }}\n",
        rates.join(" ")
    )
}

/// What [`SILENCE_DROP_IN`] holds: WirePlumber's ALSA monitor's rule that
/// gives every card's node its [`SUSPENDED_AFTER`], appended to WirePlumber's
/// own rules, as its fragments' arrays are.
#[must_use]
pub fn silence() -> String {
    format!(
        "monitor.alsa.rules = [\n  {{\n    \
         # Every card's node suspended after its seconds of silence, its stream\n    \
         # closed, so that nothing wakes for silence (measurement 0447).\n    \
         matches = [ {{ node.name = \"~alsa_.*\" }} ]\n    \
         actions = {{ update-props = {{ session.suspend-timeout-seconds = {SUSPENDED_AFTER} }} }}\n  \
         }}\n]\n"
    )
}

/// WirePlumber's configuration from the media stack: the features of its
/// main profile the image turns off ([`wireplumber`]). A fragment of the
/// directory WirePlumber reads from the system's configuration, beside the
/// package's own file, which stays as it ships.
pub const WIREPLUMBER: &str = "/etc/wireplumber/wireplumber.conf.d/60-atomos-media.conf";

/// The input that carries the features [`WIREPLUMBER`] turns off.
const TURNED_OFF: &str = "wireplumber-off";

/// WirePlumber's features no image has: the portal's permission store
/// (`org.freedesktop.impl.portal.PermissionStore`), which decision 0274
/// replaces with the one permission service, so that its module would ask
/// a store no image has, and the script that sets a portal's client's
/// access from it, which needs the module. WirePlumber's own mixin for an
/// instance without a person's session bus (`mixin.systemwide-session`)
/// turns off the same two.
pub const WITHOUT_PERMISSION_STORE: [&str; 2] = [
    "support.portal-permissionstore",
    "script.client.access-portal",
];

/// WirePlumber's Bluetooth: its monitors of Bluetooth's devices and of its
/// MIDI, which make nodes of PipeWire's Bluetooth plugin.
pub const BLUETOOTH: &str = "hardware.bluetooth";

/// The features of WirePlumber's main profile an image turns off: always
/// [`WITHOUT_PERMISSION_STORE`]; [`BLUETOOTH`] too where the image lays no
/// Bluetooth plugin of PipeWire's.
#[must_use]
pub fn turned_off(bluetooth: bool) -> Vec<&'static str> {
    let mut off = WITHOUT_PERMISSION_STORE.to_vec();
    if !bluetooth {
        off.push(BLUETOOTH);
    }
    off
}

/// What [`WIREPLUMBER`] holds: each of `off` disabled in WirePlumber's main
/// profile, in its configuration's syntax (SPA-JSON), which merges a
/// fragment's profile into the package's.
#[must_use]
pub fn wireplumber(off: &[&str]) -> String {
    let mut written = String::from("wireplumber.profiles = {\n  main = {\n");
    for feature in off {
        written.push_str("    ");
        written.push_str(feature);
        written.push_str(" = disabled\n");
    }
    written.push_str("  }\n}\n");
    written
}

/// What [`ENVIRONMENT`] holds: GStreamer's ranks of its features, each of
/// [`NEVER_PLAYED_BY`] at NONE.
#[must_use]
pub fn environment() -> String {
    let ranks: Vec<String> = NEVER_PLAYED_BY
        .iter()
        .map(|element| format!("{element}:NONE"))
        .collect();
    format!("GST_PLUGIN_FEATURE_RANK={}\n", ranks.join(","))
}

/// The packages of the media stack: the sound stack always, GStreamer with
/// a desktop session, its consented sets with the consent too.
#[must_use]
pub fn packages(framework: bool, codecs: bool) -> Vec<&'static str> {
    let mut out = SOUND.to_vec();
    if framework {
        out.extend_from_slice(FRAMEWORK);
        if codecs {
            out.extend_from_slice(CONSENTED);
        }
    }
    out
}

/// PipeWire's three services, each with what it needs beside the baseline.
pub const SOUND_SERVICES: [UserDaemon<'static>; 3] = [
    UserDaemon {
        unit: SOUND_UNITS[0],
        because: &[
            "PipeWire moves every stream of sound and video between the person's programs and",
            "the devices, on unix sockets in the person's runtime directory, with no network.",
        ],
        families: &[AddressFamily::Unix],
        state: None,
        // Its sockets are its socket unit's, made by the person's manager,
        // and so are the files beside them it locks.
        writes: &[],
        locks: &["pipewire-0.lock", "pipewire-0-manager.lock"],
        socket: true,
    },
    UserDaemon {
        unit: SOUND_UNITS[1],
        because: &[
            "WirePlumber, PipeWire's session manager, finds the devices as udev announces them",
            "(AF_NETLINK) and keeps the person's choices of devices and volumes in its state.",
            "Bluetooth headsets, and the family they need, are M22.20's to add.",
        ],
        families: &[AddressFamily::Unix, AddressFamily::Netlink],
        state: Some("wireplumber"),
        // A client of PipeWire's socket alone, started with PipeWire.
        writes: &[],
        locks: &[],
        socket: false,
    },
    UserDaemon {
        unit: SOUND_UNITS[2],
        because: &[
            "PipeWire's PulseAudio server, for programs that speak PulseAudio's protocol, on a",
            "unix socket in the person's runtime directory, with no network.",
        ],
        families: &[AddressFamily::Unix],
        state: None,
        // Its server's directory, where its socket unit's socket is and it
        // writes its process's id.
        writes: &["pulse"],
        locks: &[],
        socket: true,
    },
];

/// What starts PipeWire's services in each person's session, as Debian's
/// scripts enable them for everybody -- each unit with the target or unit
/// of a person's service manager that starts it -- made by the unit
/// builder after the install, which takes Debian's own links back (Q-398):
/// both sockets with the sockets, both servers with the session,
/// WirePlumber with PipeWire. PipeWire's filter chain, which Debian enables
/// too and nothing here confines or configures, stays disabled.
pub const SOUND_ENABLED: [(&str, &str); 5] = [
    ("pipewire.socket", "sockets.target"),
    ("pipewire-pulse.socket", "sockets.target"),
    ("pipewire.service", "default.target"),
    ("pipewire-pulse.service", "default.target"),
    ("wireplumber.service", "pipewire.service"),
];

/// The units of [`SOUND_ENABLED`], for the build's word on what it left
/// disabled.
const SOUND_ENABLED_UNITS: &[&str] = &[
    "pipewire.socket",
    "pipewire-pulse.socket",
    "pipewire.service",
    "pipewire-pulse.service",
    "wireplumber.service",
];

/// The module.
#[derive(Debug)]
pub struct Media;

impl Module for Media {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The unit module lays the drop-ins this one writes through.
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    /// PipeWire's units, which this module enables itself.
    fn package_units(&self) -> &'static [&'static str] {
        SOUND_ENABLED_UNITS
    }

    fn same_machine(&self) -> &'static [ModuleId] {
        // The memory module, before it: WirePlumber, `pipewire-pulse` and
        // GStreamer's plugins depend on `libpam-systemd`, whose script puts
        // the memory module's profile into every login's session -- were
        // they installed first, that script would run before the profile is
        // there, and never again (Q-229).
        &[crate::memory::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Media {
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // The line that brings it: the desktop session, or the sound card.
        let Some(brought) = atomos_config::media::sound(config) else {
            return Ok(Vec::new());
        };
        let framework = atomos_config::media::framework(config);
        let bluetooth = crate::drivers::bluetooth_sound(&chosen(&config.hardware));
        let installed = packages(framework, atomos_config::media::consented_codecs(config));
        let step = apt::installing(
            Step::new(
                ID,
                if framework {
                    "Install the sound stack and GStreamer, and confine the sound services"
                } else {
                    "Install the sound stack, and confine the sound services"
                },
                crate::limits::INSTALLS,
            ),
            installed.iter().copied(),
        )
        .with("packages", installed.join(" "))
        .with(TURNED_OFF, turned_off(bluetooth).join(" "))
        .writes(Place::path(WIREPLUMBER))
        .declared(brought.field(), brought.at());
        let step = if framework {
            step.with(UNRANKED, NEVER_PLAYED_BY.join(","))
                .writes(Place::path(ENVIRONMENT))
        } else {
            step
        };
        Ok(vec![
            SOUND_SERVICES
                .iter()
                .flat_map(|service| [Some(service.drop_in()), service.socket_drop_in()])
                .flatten()
                .chain(
                    SOUND_ENABLED
                        .iter()
                        .map(|(unit, target)| systemd::enabled_for_people(unit, target)),
                )
                .map(Place::path)
                .fold(
                    [CLOCK_DROP_IN, SILENCE_DROP_IN]
                        .into_iter()
                        .chain(REALTIME_ASKED_BY.map(|(_, drop_in)| drop_in))
                        .map(Place::path)
                        .fold(step, Step::writes),
                    Step::writes,
                ),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(off) = step.inputs.get(TURNED_OFF) else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step without WirePlumber's features to turn off, which the planner \
                          does not produce"
                    .to_owned(),
            });
        };
        apt::install(build, &Request::declared(step)?)?;
        let off: Vec<&str> = off.split(' ').collect();
        systemfile::install(
            build.image,
            &SystemFile {
                path: WIREPLUMBER.to_owned(),
                contents: wireplumber(&off),
                because: "what WirePlumber is told of the image: no portal's permission store, \
                          and Bluetooth where PipeWire's plugin is (media)"
                    .to_owned(),
            },
        )?;
        if step.inputs.contains_key(UNRANKED) {
            systemfile::install(
                build.image,
                &SystemFile {
                    path: ENVIRONMENT.to_owned(),
                    contents: environment(),
                    because: "the decoders R22.18 never lets play, ranked below every player's \
                              choice (media)"
                        .to_owned(),
                },
            )?;
        }
        for (path, contents, because) in [
            (
                CLOCK_DROP_IN,
                clock(),
                "the sound graph's clock: one rate, the cards opened at it alone, and the \
                 quantum where no client asks (media, measurement 0447)",
            ),
            (
                SILENCE_DROP_IN,
                silence(),
                "a card's node suspended after its seconds of silence, so that nothing of the \
                 sound stack wakes for silence (media, measurement 0447)",
            ),
        ]
        .into_iter()
        .chain(REALTIME_ASKED_BY.map(|(_, drop_in)| {
            (
                drop_in,
                REALTIME_ASKED.to_owned(),
                "realtime scheduling asked of RealtimeKit's interface from the start, never \
                 tried by itself, which the sound units' RestrictRealtime= refuses (media, \
                 decision 0253)",
            )
        })) {
            systemfile::install(
                build.image,
                &SystemFile {
                    path: path.to_owned(),
                    contents,
                    because: because.to_owned(),
                },
            )?;
        }
        SOUND_SERVICES
            .iter()
            .try_for_each(|service| systemd::harden_user(build.image, service))?;
        SOUND_ENABLED
            .iter()
            .try_for_each(|(unit, target)| systemd::enable_for_people(build.image, unit, target))
    }
}
