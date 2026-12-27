// SPDX-License-Identifier: Apache-2.0

//! `drivers` — the hardware a machine has, in five coarse categories.
//!
//! §12c in one module: **take the minimal standard and only add.** Nothing here
//! is on by default, and a configuration that names no category gets a
//! machine with exactly what Debian ships. An image that names no category
//! has no Mesa stack in it, because nobody asked for one. What a category's
//! packages bring stays, but for the one rule and two units of alsa-utils
//! whose work `audio`'s own rule does, which dpkg leaves out
//! ([`crate::apt`], §12a).
//!
//! What a category is for is in [the schema](atomos_config::schema::hardware).
//!
//! ## The video path, and no display server
//!
//! A graphics category installs **what makes the card usable**: the firmware,
//! Mesa's drivers for OpenGL through EGL and for Vulkan, and video decoding
//! through VA-API. It installs **no display server**, and nothing that pulls
//! one in (§12c): the Xorg video drivers depend on the X server itself, so
//! they are not here, and a desktop that runs only Wayland does not arrive
//! with an X server it never asked for. Which display server a machine runs
//! is the business of whatever module provides one — an X module would bring
//! its own video driver with it. The oracle checks this against Debian's own
//! dependency graph, so a package that starts depending on the X server is
//! found rather than shipped. What is in it is here, and every package comes
//! from official Debian.
//!
//! ## Nothing that only an X client uses
//!
//! atomos runs Wayland alone, with no X11 in 1.0 (Q-301, amended
//! 2026-12-20), so a category names nothing whose only use is the X
//! protocol: not Mesa's GLX (`libglx-mesa0`), the OpenGL of X clients; not
//! VDPAU (`mesa-vdpau-drivers`, `vdpauinfo`), whose one way to make a
//! device, `vdp_device_create_x11`, takes an X display; and not Mesa's
//! demonstration programs (`mesa-utils`), whose `glxinfo` asks an X server
//! and whose `eglinfo` comes in the same binary package, `mesa-utils-bin`,
//! which depends on GLX and libX11 all the same. What answers "does this
//! work" at a console without a display server is `vulkaninfo`, and
//! `vainfo --display drm` where the project takes the video decoding. What
//! of X11 an image still carries comes with a package that needs it --
//! Mesa's own libraries, GTK's, Chromium's, the media stack's, and the two
//! console diagnostics themselves: `vulkan-tools` depends on libX11 and
//! libxcb for `vulkaninfo`'s and `vkcube`'s X11 surfaces, `vainfo` on
//! libva's X11 display, so on a machine with a card alone ten of its
//! sixteen X11 members are theirs and stay when Mesa is built without
//! X11. The oracle names each member and the packages that need it.
//! Neither does a category name libglvnd's `libEGL.so.1` (`libegl1`): it
//! names Mesa's EGL driver, and a program that draws through EGL depends on
//! the loader itself.
//!
//! ## The project's consent
//!
//! A category's free parts are installed whatever the project says; its
//! firmware -- Debian's `non-free-firmware` -- and the video decoding of a
//! graphics card, whose drivers Debian builds with codecs under patent
//! pools, only where the project writes `proprietary: true` (Q-521): each
//! as [`atomos_config::proprietary::parts`] decides it, which is the one
//! place that does. Without them a card may not start at all, which the
//! project's acknowledgement of `proprietary-left-out` says -- and what
//! stays either way is said there too: Mesa's Vulkan drivers, which every
//! graphics category installs, decode H.264 and H.265 through Vulkan Video
//! ([`atomos_config::proprietary::RESIDUE`]).
//!
//! The names are Debian stable's and nobody else's (§12c): when stable renames
//! a package, this list changes with it, and the oracle that asks a real
//! package index about every name here is what notices.
//!
//! ## What "configured" means here
//!
//! Installed, and nothing written beside it — but for `wifi`: the country
//! its radio may transmit in, and the confinement of the supplicant it
//! brings, which Debian starts as root with nothing taken from it -- and
//! which runs here as a user of its own, `atomos-wpa-supplicant`, keeping of
//! root's power the two capabilities it drives the radio with, and called on
//! the system bus by what drives the radio alone, by atomos's policy in
//! place of Debian's (decision 0243, point 9); and for `audio`: the udev rule
//! that sets each sound card to its initial state as it appears
//! ([`ALSA_INIT_TEXT`]), in place of alsa-utils' own, which ran a shell line
//! and restored a state no atomos machine keeps. The kernel's own device
//! matching loads the right driver when the hardware is there, and module
//! loading is open (§12) — so there is no list of modules to load early.
//! There used to be one, for the graphics categories, and its only reason
//! was the lock that has since gone: with loading locked after boot, a driver
//! udev had not loaded yet was a driver that never would be. With the lock
//! gone, a written-down list would only load `i915` on a machine with an AMD
//! card.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_composition::ResourceKind;
use atomos_config::country::Country;
use atomos_config::layers::Layer;
use atomos_config::proprietary::Parts;
use atomos_config::schema::hardware::{Hardware, SUPPLICANT_ACCOUNT, SUPPLICANT_BUS_NAME, chosen};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{AddressFamily, Capability};

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("drivers");

/// What the step says of a part of what is proprietary the project's
/// consent takes, and of one it does not.
const TAKEN: &str = "taken";
const LEFT_OUT: &str = "left out";

/// The step's input that is the wireless country's code, where the machine
/// has a wireless card.
const COUNTRY: &str = "country";

/// The step's input that is why the country is the one it is, as
/// [`atomos_config::country::of`] says it.
const COUNTRY_BECAUSE: &str = "country_because";

/// What separates the categories in the step's inputs. A category name is
/// `snake_case`, so a space cannot collide with one.
const SEPARATOR: char = ' ';

/// The file of `modprobe.d` a wireless card is told in which country it is
/// in.
///
/// A module option rather than a command at boot: `cfg80211` reads it when it
/// loads, which is when the first wireless card appears, and nothing has to run
/// to apply it (§14b). The database it looks the country up in is
/// `wireless-regdb`, which the category installs and the kernel checks the
/// signature of.
const REGULATORY: &str = "90-atomos-wireless";

/// What `wpa_supplicant` can live with (§12e): Debian's unit starts it as
/// root with everything root has -- `systemd-analyze security` scores it 9.6
/// -- and what it does is talk to the radio. Measured on a simulated one
/// (measurement 0064): confined like this, it scores 2.5 and joins its
/// network as before.
pub(crate) const SUPPLICANT: systemd::Daemon<'static> = systemd::Daemon {
    unit: atomos_config::schema::hardware::SUPPLICANT_UNIT,
    layer: Layer::Network,
    because: &[
        "wpa_supplicant joins the wireless network NetworkManager asks it to over the bus.",
        "It drives the radio over netlink and an interface ioctl (CAP_NET_ADMIN, AF_NETLINK,",
        "AF_INET), sends and receives the key exchange as raw frames (CAP_NET_RAW, AF_PACKET),",
        "watches /dev/rfkill for the radio being switched off, and keeps its control",
        "sockets in its runtime directory.",
    ],
    families: &[
        AddressFamily::Unix,
        AddressFamily::Inet,
        AddressFamily::Netlink,
        AddressFamily::Packet,
    ],
    capabilities: &[Capability::ManageNetwork, Capability::RawSocket],
    user: systemd::DaemonUser::Account(SUPPLICANT_ACCOUNT),
    writes: &[],
    runtime: Some("wpa_supplicant"),
    devices: &["/dev/rfkill rw"],
    system_calls: &[],
    lifted: &[],
};

/// Where the system bus is told who may hold the supplicant's name and who
/// may call it: atomos's policy for the name, the one the bus reads.
pub const SUPPLICANT_POLICY: &str = "/etc/dbus-1/system.d/atomos-wpa-supplicant.conf";

/// Debian's policy for the same name, which dpkg is told never to unpack
/// ([`crate::apt`]'s filters): it lets root hold the name, and root and every
/// member of `netdev` call it -- a group nobody on an atomos machine is a
/// member of, and so a grant nobody declared. Read beside atomos's, it would
/// widen it whatever atomos's says: the bus merges every policy file into
/// one set of rules and applies a group's or a user's after the default
/// context's, so its grant to `netdev` would override atomos's denial
/// (decision 0243, point 9).
pub(crate) const DEBIAN_S_SUPPLICANT_POLICY: &str =
    "/usr/share/dbus-1/system.d/wpa_supplicant.conf";

/// What drives the radio through the supplicant in an image, and so calls
/// it on the system bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RadioDriver {
    /// NetworkManager, which runs as root (Q-120).
    NetworkManager,
}

impl RadioDriver {
    /// The principal of the bus's policy it calls as.
    const fn principal(self) -> Principal {
        match self {
            Self::NetworkManager => Principal::User("root"),
        }
    }
}

/// Who a `<policy>` element of the bus's configuration is for, as
/// `dbus-daemon(1)` names it: the attribute and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Principal {
    /// `user="..."`: the processes of one user.
    User(&'static str),
}

impl Principal {
    /// The element's opening tag.
    fn policy(self) -> String {
        match self {
            Self::User(name) => format!("<policy user=\"{name}\">"),
        }
    }
}

/// What drives the radio in every image with one today: NetworkManager.
/// The atomos Network Manager's engine joins this list behind
/// `network-manager-preview` (M21.12), and takes NetworkManager's place at
/// the switch (M21.27).
const RADIO_DRIVERS: &[RadioDriver] = &[RadioDriver::NetworkManager];

/// The supplicant's bus policy, whole: who may hold its name, who may call
/// it, and who hears its signals (decision 0243, point 9).
///
/// - **Nobody but those named below**, in the default context: no other
///   process may hold the name, call it -- by the name or by the unique name
///   of its holder, which the bus matches alike -- nor hear its signals,
///   which tell the networks in range, a machine's whereabouts.
/// - **Its own user holds the name**, and asks the bus for nothing else: its
///   answers are the bus's to pass.
/// - **Each of `drivers`, as the principal it runs as, calls it and hears its
///   signals**: NetworkManager, as root, today.
///
/// `dbus-daemon` applies the default context before any group's or user's,
/// so each grant overrides the denial for its principal alone; atomos's own
/// broker is to compile the same files (decision 0240). No document type:
/// `dbus-daemon` reads none, and it would be a host's address in an image
/// that never fetches it.
fn supplicant_policy(drivers: &[RadioDriver]) -> String {
    let mut policy = format!(
        "<?xml version=\"1.0\"?>\n\
         <!-- Written by atomos: who holds and who calls wpa_supplicant on the system bus \
         (decision 0243, point 9). -->\n\
         <busconfig>\n  \
         <policy context=\"default\">\n    \
         <deny own=\"{SUPPLICANT_BUS_NAME}\"/>\n    \
         <deny send_destination=\"{SUPPLICANT_BUS_NAME}\"/>\n    \
         <deny receive_sender=\"{SUPPLICANT_BUS_NAME}\" receive_type=\"signal\"/>\n  \
         </policy>\n  \
         {}\n    \
         <allow own=\"{SUPPLICANT_BUS_NAME}\"/>\n  \
         </policy>\n",
        Principal::User(SUPPLICANT_ACCOUNT).policy()
    );
    for driver in drivers {
        let _ = write!(
            policy,
            "  {}\n    \
             <allow send_destination=\"{SUPPLICANT_BUS_NAME}\"/>\n    \
             <allow receive_sender=\"{SUPPLICANT_BUS_NAME}\" receive_type=\"signal\"/>\n  \
             </policy>\n",
            driver.principal().policy()
        );
    }
    policy.push_str("</busconfig>\n");
    policy
}

/// Where udev is told to set each sound card to its initial state as it
/// appears (roadmap M4.165).
pub const ALSA_INIT: &str = "/etc/udev/rules.d/90-atomos-alsa-init.rules";

/// The rule, in place of alsa-utils' `90-alsa-restore.rules`, which dpkg
/// leaves out ([`crate::apt`]'s filters) with the package's two units of
/// stored state (measurement 0405).
///
/// - **Each card, as udev adds its control device, `alsactl init`**: the
///   card's UCM profile's boot sequences where it has one -- the levels and
///   switches, and on a SOF card the DSP's equaliser and dynamic range
///   blobs, which nothing else sets: PipeWire runs no boot sequence -- and
///   otherwise ALSA's own initialisation database. alsa-utils' rule ran
///   `alsactl restore`, which on an atomos machine finds no stored state
///   (the writable layer is memory, decision 0094) and so does the same
///   after an error; the person's levels are WirePlumber's, which PipeWire
///   sets as it opens the card (decision 0220).
/// - **An AMD ACP digital microphone's card: every card.** The HD-audio
///   card's UCM profile takes the microphone into its own once the
///   microphone's card exists (alsa-ucm-conf's `HDA-Intel.conf`), so the
///   HD-audio card is initialised again. alsa-utils' rule found it by a
///   note a shell wrote as the HD-audio card appeared, and initialised that
///   card alone; a rule cannot name another device, so every card present
///   as the microphone's control device is added is initialised again --
///   an HDMI or a USB card among them, and possibly while the person's
///   sound server holds them, where the microphone's driver probes late or
///   is loaded again. A departure from the brief of M4.165, which dropped
///   the branch: without it the HD-audio card's profile would never run
///   its boot sequence with the microphone in it.
///
/// `alsactl` runs as alsa-utils' rule ran it, with the home and runtime
/// directory of a program no person runs, so that alsa-lib reads no
/// person's configuration. No match beyond the control device's addition:
/// `KERNELS!="card*"` in alsa-utils' first line holds for every control
/// device, itself among the devices udev matches a parent's key on.
pub const ALSA_INIT_TEXT: &str = concat!(
    "ACTION!=\"add\", GOTO=\"atomos_alsa_init_end\"\n",
    "SUBSYSTEM!=\"sound\", GOTO=\"atomos_alsa_init_end\"\n",
    "KERNEL!=\"controlC*\", GOTO=\"atomos_alsa_init_end\"\n",
    "TEST==\"device/device/acp3x-dmic-capture\", GOTO=\"atomos_alsa_init_every_card\"\n",
    "TEST==\"device/device/acp6x-dmic-capture\", GOTO=\"atomos_alsa_init_every_card\"\n",
    "TEST==\"device/device/acp63-dmic-capture\", GOTO=\"atomos_alsa_init_every_card\"\n",
    "TEST==\"device/device/acp-dmic-codec\", GOTO=\"atomos_alsa_init_every_card\"\n",
    "RUN+=\"/usr/sbin/alsactl -E HOME=/run/alsa -E XDG_RUNTIME_DIR=/run/alsa/runtime init $attr{device/number}\"\n",
    "GOTO=\"atomos_alsa_init_end\"\n",
    "LABEL=\"atomos_alsa_init_every_card\"\n",
    "RUN+=\"/usr/sbin/alsactl -E HOME=/run/alsa -E XDG_RUNTIME_DIR=/run/alsa/runtime init\"\n",
    "LABEL=\"atomos_alsa_init_end\"\n",
);

/// The units of the packages this module installs that start, as it runs
/// them (Q-398): the supplicant, where a radio is named.
const UNITS: &[&str] = &[SUPPLICANT.unit];

/// What every graphics category needs, whoever made the card.
///
/// The vendor decides the kernel driver and the firmware; everything above
/// those is the same stack three times over, so it is named
/// once. `libgl1-mesa-dri` carries the Gallium drivers themselves — `radeonsi`,
/// `iris`, `nouveau` — and the rest are the interfaces something draws through.
/// None of them is GLX, X's own way to OpenGL: OpenGL is reached through
/// EGL, as a Wayland client and the compositor reach it.
const GRAPHICS: &[&str] = &[
    // OpenGL's drivers.
    "libgl1-mesa-dri",
    // Mesa's EGL driver and the buffer manager, for anything drawing without
    // an X server.
    "libegl-mesa0",
    "libgbm1",
    // Vulkan: the loader, and RADV, ANV and NVK behind it.
    "libvulkan1",
    "mesa-vulkan-drivers",
    // And what answers "does any of this work" at a console, which is the same
    // argument that puts the manual pages in the image (Q-055): `vulkaninfo`,
    // which asks the drivers without a display server.
    "vulkan-tools",
];

/// Video decoding by the graphics card through VA-API and Gallium, and what
/// answers whether it works (`vainfo --display drm`) -- where the project
/// consents to codecs under patent pools (Q-521): Debian builds Mesa with
/// `-Dvideo-codecs=all`, so these drivers carry H.264, HEVC and VC-1 beside
/// AV1 and VP9, and no build of them without is Debian's.
const VIDEO: &[&str] = &["mesa-va-drivers", "vainfo"];

/// An Intel card's video decoding: Mesa's, and Intel's two VA-API drivers.
const INTEL_VIDEO: &[&str] = &[
    "mesa-va-drivers",
    "vainfo",
    "intel-media-va-driver",
    "i965-va-driver",
];

/// Install and configure what a category needs: with its firmware and its
/// video decoding where the project's consent takes them (Q-521), and
/// without where it does not; a wireless card told `country`, which it
/// needs and nothing else does.
///
/// The interface other modules call (§5a), though nothing does yet: the
/// hardware a machine has is something a configuration says, not something
/// another module works out.
///
/// # Errors
///
/// Whatever the package step, or writing a file of this module's, said; and
/// [`Error::Unsupported`] for a wireless card with no country, before
/// anything is installed.
pub fn support(
    build: &mut Build<'_>,
    hardware: &[Hardware],
    taken: Parts,
    country: Option<&Country>,
) -> Result<(), Error> {
    if hardware.is_empty() {
        return Ok(());
    }
    let country = if hardware.contains(&Hardware::Wifi) {
        Some(country.ok_or_else(|| {
            Error::Unsupported {
                module: ID,
                problem: "a wireless card with no country to be told, which the planner never \
                      leaves out of a step that has one"
                    .to_owned(),
            }
        })?)
    } else {
        None
    };
    apt::install(build, &Request::of(packages(hardware, taken))?)?;
    if hardware.contains(&Hardware::Audio) {
        audio(build)?;
    }
    if let Some(country) = country {
        wireless(build, country)?;
    }
    Ok(())
}

/// Each sound card set to its initial state as it appears.
fn audio(build: &mut Build<'_>) -> Result<(), Error> {
    systemfile::install(
        build.image,
        &SystemFile {
            path: ALSA_INIT.to_owned(),
            contents: ALSA_INIT_TEXT.to_owned(),
            because: "each sound card set to its initial state as it appears, by alsactl \
                      init, in place of alsa-utils' rule (M4.165)"
                .to_owned(),
        },
    )?;
    Ok(())
}

/// A wireless card's country, and its supplicant started and confined.
///
/// The file says why the country is the one it is in the words that
/// derived it ([`atomos_config::country::of`]), so that what the image says
/// and what the build did cannot part.
fn wireless(build: &mut Build<'_>, country: &Country) -> Result<(), Error> {
    systemfile::install_kernel(
        build.image,
        ID,
        (ResourceKind::KernelModule, REGULATORY),
        &format!(
            "the country a wireless card may transmit in -- {} (Q-067, Q-518)",
            country.because
        ),
        &[systemfile::options(
            ID,
            "cfg80211",
            &format!("ieee80211_regdom={}", country.code),
        )?],
    )?;
    // Started at every boot, a network to join or not, and by its name on
    // the bus -- `dbus-fi.w1.wpa_supplicant1.service`, its unit's `Alias=`,
    // which NetworkManager asks for -- decided here: a service runs only
    // through a module (Q-398).
    systemd::presets::enable(
        build.image,
        ID,
        SUPPLICANT.unit,
        "a wireless network is joined through it, which NetworkManager asks for as it starts",
    )?;
    systemd::harden(build.image, &SUPPLICANT)?;
    // Its own user, which its hardening runs it as with the two capabilities
    // it keeps, given the name on the bus; its group stays Debian's
    // `netdev`, its control sockets'.
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::SUPPLICANT),
    )?;
    systemfile::install_value(
        build.image,
        &SystemFile {
            path: SUPPLICANT_POLICY.to_owned(),
            contents: supplicant_policy(RADIO_DRIVERS),
            because: "the supplicant's user holds its name on the system bus, and what drives \
                      the radio alone calls it (decision 0243)"
                .to_owned(),
        },
    )
}

/// Every package these categories need, each one once: their free parts
/// always, their firmware where the project's consent takes it, and their
/// video decoding where it takes codecs under patent pools (Q-521).
///
/// A set rather than a list: the three graphics categories share most of their
/// packages.
#[must_use]
pub fn packages(hardware: &[Hardware], taken: Parts) -> Vec<String> {
    let mut packages: BTreeSet<String> = BTreeSet::new();
    let mut add = |names: &[&str]| packages.extend(names.iter().map(|name| (*name).to_owned()));
    for &driver in hardware {
        if driver.is_graphics() {
            add(GRAPHICS);
        }
        add(free_for(driver));
        if taken.firmware {
            add(firmware_for(driver));
        }
        if taken.codecs {
            add(codecs_for(driver));
        }
    }
    packages.into_iter().collect()
}

/// What one category needs that the others do not, of what is free.
fn free_for(driver: Hardware) -> &'static [&'static str] {
    match driver {
        // `amdgpu` and `radeon` are in the kernel, Mesa's `radeonsi` and RADV
        // in the shared stack; and nouveau, the open driver, the only NVIDIA
        // one (Q-072) -- in the kernel, with Mesa's OpenGL driver and NVK for
        // Vulkan. Debian builds NVIDIA's own with DKMS on the machine, and
        // the signing key and the per-machine firmware enrolment a module
        // built there needs are not worth what it buys.
        Hardware::AmdGraphics | Hardware::IntelGraphics | Hardware::NvidiaGraphics => &[],
        // `alsa-ucm-conf` and `alsa-topology-conf` are named because they are
        // *recommends* of the sound library and recommends are never installed
        // (§15.5) -- and on a modern laptop the machine has no audio routing at
        // all without them. The sound server, the one sound stack, is the
        // `media` module's, which a sound card brings as a desktop session
        // does (decision 0220).
        Hardware::Audio => &["alsa-ucm-conf", "alsa-topology-conf", "alsa-utils"],
        // The two pieces of userspace the backend needs: `wpasupplicant` is
        // what authenticates, `wireless-regdb` is what tells the kernel which
        // channels are legal here. Both are *recommends* of
        // `network-manager`, so both would otherwise be absent.
        Hardware::Wifi => &[
            "wpasupplicant",
            "wireless-regdb",
            // So that somebody at the console can see what the card thinks it
            // is doing, and unblock a card a firmware switch has blocked.
            "iw",
            "rfkill",
        ],
    }
}

/// A category's firmware -- every package of Debian's `non-free-firmware`
/// -- where the project's consent takes it.
fn firmware_for(driver: Hardware) -> &'static [&'static str] {
    match driver {
        // The firmware is what makes the difference between a card that
        // initialises and one that does not.
        Hardware::AmdGraphics => &["firmware-amd-graphics"],
        // The GuC, HuC and DMC firmware: without the GuC a current Intel
        // GPU is declared wedged, without the DMC its display never powers
        // down.
        Hardware::IntelGraphics => &["firmware-intel-graphics"],
        // The signed firmware nouveau needs on anything from Turing onwards
        // -- without it a recent card does not come up at all.
        Hardware::NvidiaGraphics => &["firmware-nvidia-graphics"],
        // Almost every machine made since Skylake needs one of these two
        // for its sound card to produce a sound: SOF's firmware and its
        // topologies, and the older SST DSPs'.
        Hardware::Audio => &["firmware-sof-signed", "firmware-intel-sound"],
        // The firmware for every wireless chipset Debian can distribute.
        Hardware::Wifi => &[
            "firmware-iwlwifi",
            "firmware-atheros",
            "firmware-realtek",
            "firmware-brcm80211",
            "firmware-mediatek",
            "firmware-ti-connectivity",
            "firmware-libertas",
        ],
    }
}

/// A category's video decoding -- drivers Debian builds with codecs under
/// patent pools in them, each of
/// [`atomos_config::proprietary::PATENT_POOL_SOURCES`] or
/// [`atomos_config::proprietary::PATENT_POOL_BINARIES`] -- where the
/// project's consent takes them.
fn codecs_for(driver: Hardware) -> &'static [&'static str] {
    match driver {
        Hardware::AmdGraphics | Hardware::NvidiaGraphics => VIDEO,
        // Intel's own besides Mesa's, because `intel-media-va-driver`
        // covers Gen8 and later and `i965-va-driver` everything before it;
        // neither is the non-free variant.
        Hardware::IntelGraphics => INTEL_VIDEO,
        Hardware::Audio | Hardware::Wifi => &[],
    }
}

/// The module.
#[derive(Debug)]
pub struct Drivers;

impl Module for Drivers {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, apt::ID, account::ID]
    }

    fn package_units(&self) -> &'static [&'static str] {
        UNITS
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Drivers {
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        let categories = chosen(&config.hardware);
        if categories.is_empty() {
            return Ok(Vec::new());
        }

        // One step for the whole block, for the reason the package module gives:
        // apt resolves a set, and installing three sets one at a time carries
        // the tree in and out of the sandbox three times.
        let names: Vec<&str> = categories.iter().map(|driver| driver.word()).collect();
        let taken = atomos_config::proprietary::parts(config);
        let step = apt::installing(
            Step::new(
                ID,
                format!("Install and configure hardware: {}", names.join(", ")),
                crate::limits::INSTALLS,
            ),
            packages(&categories, taken),
        )
        .with("categories", names.join(&SEPARATOR.to_string()))
        .with("firmware", said(taken.firmware))
        .with("codecs", said(taken.codecs))
        .declared("hardware", config.hardware.first().map(at));

        // The system bus's policies the step writes, each compiled here by
        // the bus's own compiler, so that the plan fails where the build
        // would (`bus::compiled_policy`).
        if categories.contains(&Hardware::Wifi) {
            crate::bus::compiled_policy(ID, SUPPLICANT_POLICY, &supplicant_policy(RADIO_DRIVERS))?;
        }

        // The country is an input only where it decides something, so that a
        // machine without a wireless card is not rebuilt because its timezone
        // moved (§13); and with it the reason the image's file says, which
        // names no line, so that a line moved in the project file rebuilds
        // nothing.
        if categories.contains(&Hardware::Wifi) {
            // The four account files it reads to choose the supplicant's
            // ids and writes its lines into.
            let step = account::DATABASES.iter().fold(step, |step, file| {
                step.reads(Place::path(file)).writes(Place::path(file))
            });
            let country = atomos_config::country::of(config);
            return Ok(vec![
                step.with(COUNTRY, country.code)
                    .with(COUNTRY_BECAUSE, country.because),
            ]);
        }
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(categories) = step.inputs.get("categories") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no hardware categories in it, which the planner does not \
                          produce"
                    .to_owned(),
            });
        };

        let mut drivers = Vec::new();
        for name in categories.split(SEPARATOR).filter(|name| !name.is_empty()) {
            drivers.push(from_name(name).ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!(
                    "{name:?} is not a hardware category. The configuration cannot say it, so \
                     this step was not made from one"
                ),
            })?);
        }
        // Both or neither: the planner gives a step its country with the
        // reason for it, and a step without a wireless card neither.
        let country = match (step.inputs.get(COUNTRY), step.inputs.get(COUNTRY_BECAUSE)) {
            (Some(code), Some(because)) => Some(Country {
                code: code.clone(),
                because: because.clone(),
                line: None,
            }),
            _ => None,
        };
        let input = |part: &str| step.inputs.get(part).map(String::as_str) == Some(TAKEN);
        let taken = Parts {
            microcode_and_firmware: false,
            firmware: input("firmware"),
            codecs: input("codecs"),
        };
        support(build, &drivers, taken, country.as_ref())
    }
}

/// How a step's input says whether a part is taken.
fn said(taken: bool) -> &'static str {
    if taken { TAKEN } else { LEFT_OUT }
}

/// The category a step's input names.
fn from_name(name: &str) -> Option<Hardware> {
    Hardware::ALL
        .into_iter()
        .find(|driver| driver.word() == name)
}
