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
//! - **Each sound service confined**: Debian's user units of PipeWire,
//!   WirePlumber and the PulseAudio server carry a drop-in with what a
//!   person's service manager can lay on them ([`systemd::UserDaemon`]),
//!   realtime scheduling refused, so that no service takes it for itself.
//! - **A sound device plugged in takes the sound** (the coordinator's ruling
//!   on lane soundcontinuity's review, D-20261224-0540): WirePlumber, given
//!   no choice of the person's, makes the device of the highest
//!   `priority.session` the default and moves every stream with no target
//!   of its own there. Its ALSA monitor ranks a USB card as the machine's
//!   own (1009 both) and keeps the default it has; atomos ranks a USB or
//!   Bluetooth device's playback and capture above every card of the
//!   machine's own ([`PLUGGED_IN`]), so that a headset plugged in takes the
//!   default and the running streams, and pulled out the sound goes back.
//!   A display's sound -- HDMI, `DisplayPort`, a USB card's HDMI profile -- is
//!   not raised: a monitor plugged in is seldom meant to speak. A choice the
//!   person makes by hand (`default.configured.*`) WirePlumber ranks above
//!   every priority and remembers, as it does a device chosen before when
//!   that one goes, so it wins from then on, also when the device is
//!   plugged in again.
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

use atomos_config::media::SOUND_UNITS;
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId};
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

/// WirePlumber's drop-in of the media stack: [`plugged_in`].
pub const PLUGGED_IN: &str = "/etc/wireplumber/wireplumber.conf.d/61-atomos-plugged-in.conf";

/// The profiles of a USB card's node that are its own sound -- ALSA's card
/// profiles' names (`analog-stereo`, `iec958-stereo`, `mono-fallback`,
/// `multichannel-output`, `pro-output-0`) -- and not a display's: no
/// `hdmi-`.
pub const PLUGGED_PROFILES: [&str; 5] = ["analog", "iec958", "mono", "multichannel", "pro"];

/// The `priority.session` of a plugged-in device's playback and of its
/// capture: above WirePlumber's own for any card of the machine's (1009
/// and 2009 at most, a Bluetooth device's 1010 and 2010).
pub const PLUGGED_PRIORITY: (u32, u32) = (1500, 2500);

/// What [`PLUGGED_IN`] holds: WirePlumber's ALSA and Bluetooth monitors'
/// rules that raise a USB card's own profiles and a Bluetooth device's nodes
/// to [`PLUGGED_PRIORITY`] -- appended to WirePlumber's own rules, as its
/// fragments' arrays are.
#[must_use]
pub fn plugged_in() -> String {
    let profiles = PLUGGED_PROFILES.join("|");
    let (playback, capture) = PLUGGED_PRIORITY;
    let rule = |name: &str, priority: u32| {
        format!(
            "  {{\n    matches = [ {{ node.name = \"~{name}\" }} ]\n    \
             actions = {{ update-props = {{ priority.session = {priority} }} }}\n  }}\n"
        )
    };
    format!(
        "# A sound device a person plugs in takes the default and the running streams;\n\
         # a display's sound does not. A person's own choice ranks above these.\n\
         monitor.alsa.rules = [\n{}{}]\n\
         monitor.bluez.rules = [\n{}{}]\n",
        rule(
            &format!("^alsa_output\\\\.usb-.*\\\\.({profiles})-"),
            playback
        ),
        rule(
            &format!("^alsa_input\\\\.usb-.*\\\\.({profiles})-"),
            capture
        ),
        rule("^bluez_output\\\\.", playback),
        rule("^bluez_input\\\\.", capture),
    )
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

    fn same_machine(&self) -> &'static [ModuleId] {
        // The memory module, before it: WirePlumber, `pipewire-pulse` and
        // GStreamer's plugins depend on `libpam-systemd`, whose script puts
        // the memory module's profile into every login's session -- were
        // they installed first, that script would run before the profile is
        // there, and never again (Q-229).
        &[crate::memory::ID]
    }

    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // The line that brings it: the desktop session, or the sound card.
        let Some(brought) = atomos_config::media::sound(config) else {
            return Ok(Vec::new());
        };
        let framework = atomos_config::media::framework(config);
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
                .map(Place::path)
                .fold(step.writes(Place::path(PLUGGED_IN)), Step::writes),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        apt::install(build, &Request::declared(step)?)?;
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
        systemfile::install(
            build.image,
            &SystemFile {
                path: PLUGGED_IN.to_owned(),
                contents: plugged_in(),
                because: "a USB or Bluetooth sound device plugged in takes the default and the \
                          running streams, a display's sound does not (media)"
                    .to_owned(),
            },
        )?;
        SOUND_SERVICES
            .iter()
            .try_for_each(|service| systemd::harden_user(build.image, service))
    }
}
