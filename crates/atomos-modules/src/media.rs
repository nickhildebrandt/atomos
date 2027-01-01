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
//!   (`pipewire-alsa`). atomos lays no other sound server, and no image
//!   carries one ([`atomos_config::media::OTHER_SERVERS`], M22.147): a
//!   project's `packages` naming one is refused at its line, and the build
//!   refuses one a package needs. WirePlumber, which hosts Bluetooth's
//!   enumerator in its own process, opens Bluetooth's sockets where the
//!   image lays PipeWire's Bluetooth plugin, and nowhere else
//!   ([`SoundProgram::bluetooth`]).
//! - **Realtime scheduling granted, not taken**: Debian's `pipewire` group
//!   with a realtime priority limit of 95 would hand that limit to every
//!   program of every person in it. atomos's one realtime mechanism is the
//!   caller-checked grant (R22.47) of `atomos-realtime`, which the desktop
//!   module lays (decision 0253): PipeWire's data threads of the person in
//!   front of a seat, on RealtimeKit's interface, with no RTKit and no
//!   polkit. Without a desktop session, PipeWire's threads run at an
//!   ordinary priority, its quantum the margin.
//! - **WirePlumber told what the image has** ([`FEATURES_DROP_IN`]): no
//!   portal's permission store, which decision 0274 replaces with the one
//!   permission service -- its module, which would ask a store no image
//!   has, and the script that needs it are off --, and no Bluetooth where
//!   the image lays no Bluetooth plugin of
//!   PipeWire's ([`crate::drivers::bluetooth_sound`]), so that its
//!   Bluetooth monitors make no node they have no plugin for.
//! - **The sound stack a person's, as the system's manager runs it**
//!   (D-20261223-0720-3, D-20261223-0822): PipeWire, WirePlumber and the
//!   PulseAudio server, for each person the configuration declares, are
//!   each a unit of the system's service manager run as the person in the
//!   person's root-owned session slice ([`sound_units`]):
//!   `pipewire@<uid>.service`, `wireplumber@<uid>.service` and
//!   `pipewire-pulse@<uid>.service`, the person's instances of the session
//!   services (`atomos_peer::unit::person_instance`). Each is started with
//!   the person's first login of any kind and ended with the last
//!   (`user-runtime-dir@<uid>.service`, which logind starts and stops for
//!   every person, its `.wants` and `BindsTo=`), confined by the baseline
//!   every unit of atomos's carries -- realtime scheduling refused by its
//!   realtime limit at 0 in place of the baseline's filter
//!   ([`REALTIME_LIMITED`]), so that no service takes it for itself and
//!   none is refused a record --, and sees of the person's own their
//!   runtime directory -- where PipeWire makes its sockets and their locks
//!   as upstream's do, `pipewire-0` and `pulse/native` -- and WirePlumber
//!   its state. Debian's units of them for the person's own service
//!   manager are not unpacked (`apt`'s settings of dpkg): one unit for each
//!   program, and the person's manager runs none of the sound stack.
//! - **Realtime asked, never tried by itself**: every configuration of
//!   PipeWire's that loads its `module-rt` -- the server, its PulseAudio
//!   server and every client of PipeWire's own -- carries a drop-in with the
//!   module's `rlimits.enabled` off
//!   ([`REALTIME_ASKED_BY`], [`REALTIME_ASKED`]): it asks RealtimeKit's
//!   interface from the start, where `atomos-realtime` answers, instead of
//!   first trying `SCHED_FIFO` itself, which the units' realtime limit
//!   refuses.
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
//!   backend -- and the bad, ugly and libav sets, which carry codecs under
//!   patent pools, as every image carries what its hardware support needs
//!   (D-20261229-1147-10): the VA-API decoders of the bad set first,
//!   FFmpeg's where the card decodes nothing. The VA-API drivers the bad set
//!   drives are the graphics categories' (`drivers`). The decoders R22.18 never
//!   plays through, libvpx's of the good set among them, are ranked out of
//!   every player's choice ([`NEVER_PLAYED_BY`]).

use atomos_config::media::{
    ALLOWED_RATES, CLOCK_DROP_IN, DEFAULT_QUANTUM, GRAPH_RATE, REALTIME_ASKED, REALTIME_ASKED_BY,
    REALTIME_LIMITED, SILENCE_DROP_IN, SUSPENDED_AFTER,
};
use atomos_config::schema::Config;
use atomos_config::schema::hardware::chosen;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;
use atomos_peer::unit::{PIPEWIRE, PIPEWIRE_PULSE, SessionService, WIREPLUMBER};
use atomos_program_manifest::{
    BluetoothAccess, Device, Kind, Limits, Network, PersonsOwn, ProgramManifest, Realtime, Restart,
    Slice, SystemCalls, User,
};
use atomos_programs::HomePlace;

use crate::apt::{self, Request};
use crate::systemd::{self, Service};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("media");

/// The one sound stack.
pub const SOUND: &[&str] = &["pipewire", "wireplumber", "pipewire-pulse", "pipewire-alsa"];

/// GStreamer's sets, its sink and source into PipeWire, GTK 4's paintable
/// sink, and GTK's media backend, which `GtkMediaFile` and `GtkVideo` play
/// through: the bad, ugly and libav sets carry codecs under patent pools,
/// or depend on libraries that do.
pub const FRAMEWORK: &[&str] = &[
    "gstreamer1.0-plugins-base",
    "gstreamer1.0-plugins-good",
    "gstreamer1.0-pipewire",
    "gstreamer1.0-gtk4",
    "libgtk-4-media-gstreamer",
    "gstreamer1.0-plugins-bad",
    "gstreamer1.0-plugins-ugly",
    "gstreamer1.0-libav",
];

/// The decoders R22.18 never lets play: libvpx's, `OpenH264`'s and
/// libde265's. Debian's good set carries libvpx's, its bad set the other
/// two; each is ranked NONE in the desktop session's environment
/// ([`decoder_ranks`]), and `decodebin3`, which `playbin3` and `GstPlay`
/// decode through, autoplugs no element of that rank. Their encoders keep
/// theirs.
pub const NEVER_PLAYED_BY: &[&str] = &["vp8dec", "vp9dec", "openh264dec", "libde265dec"];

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
pub const FEATURES_DROP_IN: &str = "/etc/wireplumber/wireplumber.conf.d/60-atomos-media.conf";

/// The input that carries the features [`FEATURES_DROP_IN`] turns off.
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

/// What [`FEATURES_DROP_IN`] holds: each of `off` disabled in
/// WirePlumber's main profile, in its configuration's syntax (SPA-JSON),
/// which merges a fragment's profile into the package's.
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

/// GStreamer's ranks of its features, as the desktop session tells every
/// program of it (`GST_PLUGIN_FEATURE_RANK`,
/// `atomos_program_manifest::SessionEnvironment`): each of
/// [`NEVER_PLAYED_BY`] at NONE.
#[must_use]
pub fn decoder_ranks() -> String {
    NEVER_PLAYED_BY
        .iter()
        .map(|element| format!("{element}:NONE"))
        .collect::<Vec<_>>()
        .join(",")
}

/// The packages of the media stack: the sound stack always, GStreamer with
/// a desktop session.
#[must_use]
pub fn packages(framework: bool) -> Vec<&'static str> {
    let mut out = SOUND.to_vec();
    if framework {
        out.extend_from_slice(FRAMEWORK);
    }
    out
}

/// The sound stack's three programs, each run for a person
/// ([`sound_units`]): what it is, what it reaches beyond the baseline,
/// and what it is a client of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoundProgram {
    /// Its session service, named as upstream's unit for the person's
    /// own manager is: the person's instance of it is its unit
    /// ([`SessionService::instance`]).
    pub service: SessionService,
    /// What it is.
    pub description: &'static str,
    /// Its program, by its path.
    pub program: &'static str,
    /// How it is up: none of the three tells systemd (upstream's units are
    /// `Type=simple`; PipeWire 1.4.2 started as `Type=notify` sent no
    /// `READY=1` within the start's 90 seconds, QEMU, 2026-12-27), so each
    /// is up once its program was executed (`Type=exec`).
    pub kind: Kind,
    /// What it reaches: local sockets, or, for the one that hears udev's
    /// announcements, the kernel's netlink in the machine's namespace.
    pub network: Network,
    /// Whether it opens Bluetooth's sockets where the image lays
    /// PipeWire's Bluetooth plugin ([`crate::drivers::bluetooth_sound`]):
    /// the session manager, whose Bluetooth monitor makes the plugin's
    /// enumerator in its own process (WirePlumber 0.5.8's
    /// `monitors/bluez.lua`), and whose headset backend listens on a
    /// controller's audio channel (SCO) there. Neither the server nor its
    /// PulseAudio server makes the enumerator.
    pub bluetooth: bool,
    /// The devices it opens: the sound cards and the cameras for those
    /// that drive them.
    pub devices: &'static [Device],
    /// The places of the person's home it sees.
    pub places: &'static [HomePlace],
    /// The session service it is a client of, started before it and
    /// stopped with it; none for the server itself.
    pub client_of: Option<SessionService>,
}

/// The tasks of each of the person's sound services -- the server, the
/// session manager, the Pulse server: the program's threads, a data loop
/// realtime among them, one for each client it serves at once, and room --
/// as a part of the person's session is bounded (decision 0411 item 8).
/// From what they do; the claim `memory:within-bounds` reads their peaks
/// on every run.
const SOUND_TASKS: u32 = 64;

/// What the server and its session manager open: the sound cards and the
/// cameras, as the device vocabulary's `audio` and `camera` rows admit them
/// -- the one spelling of each (Q-193): libcamera opens a camera's media
/// controller beside its video device.
const SOUND_AND_CAMERAS: [Device; 2] = [
    atomos_config::schema::devices::Device::Audio.grant().admits,
    atomos_config::schema::devices::Device::Camera
        .grant()
        .admits,
];

/// The sound stack's programs, in their order of start.
pub const SOUND_PROGRAMS: [SoundProgram; 3] = [
    SoundProgram {
        service: PIPEWIRE,
        description: "PipeWire, the person's sound and video server",
        program: "/usr/bin/pipewire",
        kind: Kind::Exec,
        network: Network::Unix,
        bluetooth: false,
        devices: &SOUND_AND_CAMERAS,
        places: &[],
        client_of: None,
    },
    SoundProgram {
        service: WIREPLUMBER,
        description: "WirePlumber, the person's sound and video session manager",
        program: "/usr/bin/wireplumber",
        kind: Kind::Exec,
        network: Network::Kernel,
        bluetooth: true,
        devices: &SOUND_AND_CAMERAS,
        places: &atomos_programs::SOUND_HOME_PLACES,
        client_of: Some(PIPEWIRE),
    },
    SoundProgram {
        service: PIPEWIRE_PULSE,
        description: "PipeWire's PulseAudio server of the person",
        program: "/usr/bin/pipewire-pulse",
        kind: Kind::Exec,
        network: Network::Unix,
        bluetooth: false,
        devices: &[],
        places: &[],
        client_of: Some(PIPEWIRE),
    },
];

/// The units of the sound stack for `person`, of user `uid`: each of
/// [`SOUND_PROGRAMS`] a unit of the system's manager run as the person in
/// the person's session slice, stopped with the person's last login,
/// before the person's runtime directory goes (`BindsTo=`, `After=`); the
/// server started with the person's first login --
/// `user-runtime-dir@<uid>.service` wants it --, a client with its server,
/// after it and stopped with it; each started again whenever its process
/// ends, a clean exit too (`Restart=always`): the person's `pkill
/// pipewire`, which PipeWire answers by exiting 0, leaves no socket unit to
/// start it again at the next client, and the person may not restart a
/// unit of the system's -- a stop of the unit, the person's last login's end
/// passed on through `BindsTo=`, starts nothing again. Each starts after
/// the person's own manager, whose socket the person's bus is until the
/// bus leaves it (01-sessionunits2), as the session manager does. Each is told the
/// session's environment, as every unit of the session is
/// ([`crate::desktop::session_environment`]) -- on a machine with no
/// desktop too, where it names a display nobody serves: one list for every
/// unit of a person's session, and none of its variables is one a sound
/// program reads. Where `bluetooth` -- the image lays PipeWire's Bluetooth
/// plugin --, the one that hosts its enumerator opens Bluetooth's sockets
/// ([`SoundProgram::bluetooth`]).
#[must_use]
pub fn sound_units(person: &str, uid: u32, bluetooth: bool) -> Vec<Service> {
    let runtime = format!("user-runtime-dir@{uid}.service");
    let manager = format!("user@{uid}.service");
    SOUND_PROGRAMS
        .iter()
        .map(|sound| {
            let name = sound.service.instance_stem(uid);
            let mut program =
                ProgramManifest::new(name.clone(), sound.description).reaching(sound.network);
            if bluetooth && sound.bluetooth {
                program.bluetooth = BluetoothAccess::Sockets;
            }
            program.start = vec![sound.program.to_owned()];
            program.environment = crate::desktop::session_environment()
                .variables()
                .into_iter()
                .collect();
            program.kind = sound.kind;
            program.user = User::Fixed(person.to_owned());
            program.slice = Slice::Session(uid);
            // Its memory the person's session's, bounded with it (Q-229);
            // its tasks bounded (decision 0411 item 8).
            program.limits = Limits::persons(SOUND_TASKS);
            program.restart = Restart::Always;
            // Its own runtime directory, which the person's is bound into
            // (`atomos_config::media::own_runtime`), and the person's own
            // service manager's sockets below it hidden
            // (`atomos_config::media::hidden_manager`).
            program
                .hidden
                .push(atomos_config::media::hidden_manager(sound.service, uid));
            program
                .directories
                .runtime
                .push(atomos_config::media::own_runtime(sound.service, uid));
            program.directories.alone.runtime = true;
            program.devices.extend_from_slice(sound.devices);
            // The walls each had as a unit of the person's own manager,
            // kept beside the baseline (archreview-r129 R129-2): System V's
            // IPC of its own, and the calls that need a capability refused.
            // Not its user namespace: beside the baseline's
            // `ProtectProc=invisible`, which no unit of the person's manager
            // had, it hides every client from the server, which then holds
            // each, WirePlumber too, as a sandboxed app (docs/modules/media.md).
            program.private_ipc = true;
            program.refused_calls = vec![SystemCalls::Privileged];
            // The server passes a buffer to every client: it, and the
            // clients of it, go on passing descriptors whatever the apps
            // leave in flight on the person's count (rulebook R22.64).
            program.limits.files = Some(crate::systemd::person::SESSION_FILES);
            // Realtime scheduling granted its threads from outside alone,
            // by `atomos-realtime`: its realtime limit at 0 in place of the
            // baseline's filter, which refused, and had the kernel record,
            // `module-rt`'s first call on every start (decision 0253,
            // amended 2026-12-30).
            if REALTIME_LIMITED.contains(&sound.service) {
                program.realtime = Realtime::Limited;
            }
            program.persons_own = Some(PersonsOwn {
                uid,
                home: atomos_config::schema::home_of(person),
                places: sound.places,
                // Its runtime directory, where PipeWire makes its sockets.
                runtime: true,
            });
            // The server with the person's login; a client with its server,
            // as upstream's are wanted by it -- so that a server started
            // again after a crash, which stopped its clients bound to it,
            // starts them again with it.
            let (started_with, because) = match sound.client_of {
                None => (
                    runtime.clone(),
                    "the person's sound server runs from their first login to their last",
                ),
                Some(server) => (
                    server.instance(uid),
                    "a client of the person's sound server starts with it, after a crash too",
                ),
            };
            let mut service = Service::declared(program).with(&started_with, because);
            service.bound_to.push(runtime.clone());
            service.after.push(runtime.clone());
            service.wants.push(manager.clone());
            service.after.push(manager.clone());
            if sound.client_of.is_some() {
                service.bound_to.push(started_with.clone());
                service.after.push(started_with);
            }
            // The places of the home it sees, made by the person before it
            // starts (D-20261226-1659), as the desktop's parts want theirs:
            // wanted, never required.
            if !sound.places.is_empty() {
                let places = atomos_config::schema::desktop::places_unit(person);
                service.wants.push(places.clone());
                service.after.push(places);
            }
            service
        })
        .collect()
}

/// Orders `service`, a unit of user `uid`'s session that starts what
/// plays, after the person's PulseAudio server, which it wants
/// ([`atomos_config::media::pulse_server`]): the one order every such unit
/// takes. An app's sound library looks for the server's socket once, as it
/// starts, and a socket not there yet is refused at once (measurement
/// 0232), where a socket unit of the person's manager listened before any
/// app until 2026-12-27. The server says no readiness (`Type=exec`), so
/// the order is of its start; it binds its socket as it starts, before the
/// compositor has opened its screen. A kiosk's program needs none: its
/// account is a service's, which the sound stack runs for no one of
/// ([`atomos_config::media::sound_persons`]).
pub(crate) fn after_the_sound_server(service: &mut Service, uid: u32) {
    let pulse = atomos_config::media::pulse_server(uid);
    service.wants.push(pulse.clone());
    service.after.push(pulse);
}

/// The module.
#[derive(Debug)]
pub struct Media;

impl Module for Media {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The unit module, which the sound services are written through, and
        // the system file's, which lays the clock's and silence's fragments.
        &[systemfile::ID, systemd::ID, apt::ID]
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

/// The input that names each person the sound stack runs for, with the
/// user ID the account is planned with: `<name>:<uid>`, one a line.
const PERSONS: &str = "persons";

impl Legacy for Media {
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // The line that brings it: the desktop session, or the sound card.
        let Some(brought) = atomos_config::media::sound(config) else {
            return Ok(Vec::new());
        };
        let framework = atomos_config::media::framework(config);
        let bluetooth = crate::drivers::bluetooth_sound(&chosen(&config.hardware));
        let installed = packages(framework);
        let persons = atomos_config::media::sound_persons(config);
        let step = apt::installing(
            Step::new(
                ID,
                if framework {
                    "Install the sound stack and GStreamer, and run the sound services for each \
                     person"
                } else {
                    "Install the sound stack, and run the sound services for each person"
                },
                crate::limits::INSTALLS,
            ),
            installed.iter().copied(),
        )
        .with(TURNED_OFF, turned_off(bluetooth).join(" "))
        .writes(Place::path(FEATURES_DROP_IN))
        .with(
            PERSONS,
            persons
                .iter()
                .map(|(person, uid)| format!("{person}:{uid}"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .declared(brought.field(), brought.at());
        let mut units = Vec::new();
        for (person, uid) in &persons {
            units.extend(sound_units(person, *uid, bluetooth));
        }
        Ok(vec![
            units
                .iter()
                .flat_map(systemd::written_by)
                .chain(
                    [CLOCK_DROP_IN, SILENCE_DROP_IN]
                        .into_iter()
                        .chain(REALTIME_ASKED_BY.map(|(_, drop_in)| drop_in))
                        .map(Place::path),
                )
                .fold(step, Step::writes),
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
        // PipeWire's Bluetooth plugin is laid where WirePlumber's Bluetooth
        // is not turned off ([`turned_off`]), the one line the planner
        // writes of it.
        let bluetooth = !off.contains(&BLUETOOTH);
        systemfile::install(
            build.image,
            &SystemFile {
                path: FEATURES_DROP_IN.to_owned(),
                contents: wireplumber(&off),
                because: "what WirePlumber is told of the image: no portal's permission store, \
                          and Bluetooth where PipeWire's plugin is (media)"
                    .to_owned(),
            },
        )?;
        let persons = step.inputs.get(PERSONS).map_or_default(String::as_str);
        for line in persons.lines() {
            let (person, uid) = line
                .split_once(':')
                .and_then(|(person, uid)| Some((person, uid.parse().ok()?)))
                .ok_or_else(|| Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a person of the sound stack's written {line:?}, which the planner does \
                         not write"
                    ),
                })?;
            for unit in sound_units(person, uid, bluetooth) {
                systemd::install(build.image, ID, &unit)?;
            }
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
                 tried by itself, which the sound units' realtime limit of 0 refuses (media, \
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
        Ok(())
    }
}
