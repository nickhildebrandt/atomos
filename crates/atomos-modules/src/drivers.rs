// SPDX-License-Identifier: Apache-2.0

//! `drivers` — the hardware a machine has, in five coarse categories.
//!
//! §12c in one module: **take the minimal standard and only add.** Nothing here
//! removes anything, nothing here is on by default, and a configuration that
//! names no category gets a machine with exactly what Debian ships. A server
//! image has no Mesa stack in it because nobody asked for one.
//!
//! What a category is for is in [the schema](atomos_config::schema::hardware).
//!
//! ## The video path, and no display server
//!
//! A graphics category installs **what makes the card usable**: the firmware,
//! Mesa's drivers for OpenGL and Vulkan, and both video acceleration interfaces.
//! It installs **no display server**, and nothing that pulls one in (§12c): the
//! Xorg video drivers depend on the X server itself, so they are not here, and
//! a desktop that runs only Wayland does not arrive with an X server it never
//! asked for. Which display server a machine runs is the business of whatever
//! module provides one — an X module would bring its own video driver with it.
//! The oracle checks this against Debian's own dependency graph, so a package
//! that starts depending on the X server is found rather than shipped.
//! What is in it is here, and every package comes from official Debian — the
//! four components are active on every target (§12c), which is what makes
//! `non-free-firmware` available without a decision per configuration.
//!
//! The names are Debian stable's and nobody else's (§12c): when stable renames
//! a package, this list changes with it, and the oracle that asks a real
//! package index about every name here is what notices.
//!
//! ## What "configured" means here
//!
//! Installed, and nothing written beside it — but for `wifi`: the country
//! its radio may transmit in, and the confinement of the supplicant it
//! brings, which Debian starts as root with nothing taken from it. The
//! kernel's own device matching loads the right driver when the hardware is
//! there, and module loading is open (§12) — so there is no list of modules
//! to load early. There used to be
//! one, for the graphics categories, and its only reason was the lock that has
//! since gone: with loading locked after boot, a driver udev had not loaded yet
//! was a driver that never would be. With the lock gone, a written-down list
//! would only load `i915` on a machine with an AMD card.

use std::collections::BTreeSet;

use atomos_config::schema::hardware::{Hardware, chosen};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "drivers";

/// What separates the categories in the step's inputs. A category name is
/// `snake_case`, so a space cannot collide with one.
const SEPARATOR: char = ' ';

/// Where a wireless card is told which country it is in.
///
/// A module option rather than a command at boot: `cfg80211` reads it when it
/// loads, which is when the first wireless card appears, and nothing has to run
/// to apply it (§14b). The database it looks the country up in is
/// `wireless-regdb`, which the category installs and the kernel checks the
/// signature of.
const REGULATORY: &str = "/etc/modprobe.d/90-atomos-wireless.conf";

/// What `wpa_supplicant` can live with (§12e): Debian's unit starts it as
/// root with everything root has -- `systemd-analyze security` scores it 9.6
/// -- and what it does is talk to the radio. Measured on a simulated one
/// (measurement 0064): confined like this, it scores 2.5 and joins its
/// network as before.
pub(crate) const SUPPLICANT: systemd::Daemon<'static> = systemd::Daemon {
    unit: "wpa_supplicant.service",
    because: &[
        "wpa_supplicant joins the wireless network NetworkManager asks it to over the bus.",
        "It drives the radio over netlink and an interface ioctl (CAP_NET_ADMIN, AF_NETLINK,",
        "AF_INET), sends and receives the key exchange as raw frames (CAP_NET_RAW, AF_PACKET),",
        "watches /dev/rfkill for the radio being switched off, and keeps its control",
        "sockets in its runtime directory.",
    ],
    families: &["AF_UNIX", "AF_INET", "AF_NETLINK", "AF_PACKET"],
    capabilities: &[
        systemd::Capability::ManageNetwork,
        systemd::Capability::RawSocket,
    ],
    writes: &[],
    runtime: Some("wpa_supplicant"),
    state: None,
    configuration_mode: None,
    umask: None,
    devices: &["/dev/rfkill rw"],
    system_calls: &[],
    lifted: &[],
};

/// The name the bus starts the supplicant by, which its unit's `Alias=` gives
/// it: NetworkManager asks for it there.
const SUPPLICANT_ON_THE_BUS: &str = "dbus-fi.w1.wpa_supplicant1.service";

/// The units of the packages this module installs that start, as it runs
/// them (Q-398): the supplicant, where a radio is named.
const UNITS: &[&str] = &[SUPPLICANT.unit];

/// What every graphics category needs, whoever made the card.
///
/// The vendor decides the kernel driver and the firmware; everything above
/// those is the same stack three times over, so it is named
/// once. `libgl1-mesa-dri` carries the Gallium drivers themselves — `radeonsi`,
/// `iris`, `nouveau` — and the rest are the interfaces something draws through.
const GRAPHICS: &[&str] = &[
    // OpenGL, and the drivers behind it.
    "libgl1-mesa-dri",
    "libglx-mesa0",
    // EGL and the buffer manager, for anything drawing without an X server.
    "libegl-mesa0",
    "libgbm1",
    // Vulkan: the loader, and RADV, ANV and NVK behind it.
    "libvulkan1",
    "mesa-vulkan-drivers",
    // Video decoding, both interfaces, through Gallium.
    "mesa-va-drivers",
    "mesa-vdpau-drivers",
    // And what answers "does any of this work" at a console, which is the same
    // argument that puts the manual pages in the image (Q-055).
    "mesa-utils",
    "vainfo",
    "vdpauinfo",
    "vulkan-tools",
];

/// Install and configure what a category needs.
///
/// The interface other modules call (§5a), though nothing does yet: the
/// hardware a machine has is something a configuration says, not something
/// another module works out.
///
/// # Errors
///
/// Whatever the package step said.
pub fn support(build: &mut Build<'_>, hardware: &[Hardware], country: &str) -> Result<(), Error> {
    if hardware.is_empty() {
        return Ok(());
    }
    apt::install(build, &Request::of(packages(hardware))?)?;

    if !hardware.contains(&Hardware::Wifi) {
        return Ok(());
    }
    systemfile::install(
        build.image,
        &SystemFile {
            path: REGULATORY.to_owned(),
            contents: format!("options cfg80211 ieee80211_regdom={country}"),
            because: "the country a wireless card may transmit in, derived from the timezone \
                      and the locale unless country says otherwise (Q-067)"
                .to_owned(),
        },
    )?;
    // Started at every boot, a network to join or not, and by its name on
    // the bus, as wpasupplicant's script enables it -- which the package
    // facility took back: a service runs only through a module (Q-398).
    systemd::enable(build.image, SUPPLICANT.unit, "multi-user.target")?;
    systemd::alias(build.image, SUPPLICANT.unit, SUPPLICANT_ON_THE_BUS)?;
    systemd::harden(build.image, &SUPPLICANT)
}

/// Every package these categories need, each one once.
///
/// A set rather than a list: the three graphics categories share most of their
/// packages.
#[must_use]
pub fn packages(hardware: &[Hardware]) -> Vec<String> {
    let mut packages: BTreeSet<String> = BTreeSet::new();
    for &driver in hardware {
        if driver.is_graphics() {
            packages.extend(GRAPHICS.iter().map(|name| (*name).to_owned()));
        }
        packages.extend(packages_for(driver).iter().map(|name| (*name).to_owned()));
    }
    packages.into_iter().collect()
}

/// What one category needs that the others do not.
fn packages_for(driver: Hardware) -> &'static [&'static str] {
    match driver {
        // The firmware is what makes the difference between a card that
        // initialises and one that does not. `amdgpu` and `radeon` are in the
        // kernel, and Mesa's `radeonsi` and RADV are in the shared stack.
        Hardware::AmdGraphics => &["firmware-amd-graphics"],
        // Both video acceleration hardware, because `intel-media-va-driver`
        // covers Gen8 and later and `i965-va-driver` everything before it.
        // Neither is the non-free variant.
        Hardware::IntelGraphics => &[
            "firmware-intel-graphics",
            "intel-media-va-driver",
            "i965-va-driver",
        ],
        // nouveau, the open driver, which is the default: it is in the kernel,
        // and Mesa carries its OpenGL driver and NVK for Vulkan. The firmware
        // is the signed firmware nouveau needs on anything from Turing onwards
        // -- without it a recent card does not come up at all. It is the only
        // NVIDIA driver (Q-072): Debian builds NVIDIA's own with DKMS on the
        // machine, and the signing key and the per-machine firmware enrolment a
        // module built there needs are not worth what it buys.
        Hardware::NvidiaGraphics => &["firmware-nvidia-graphics"],
        // `alsa-ucm-conf` and `alsa-topology-conf` are named because they are
        // *recommends* of the sound library and recommends are never installed
        // (§15.5) -- and on a modern laptop the machine has no audio routing at
        // all without them. The rest is the sound server Debian has settled on,
        // its ALSA and PulseAudio faces, and its session manager.
        Hardware::Audio => &[
            "pipewire",
            "pipewire-alsa",
            "pipewire-pulse",
            "wireplumber",
            "alsa-ucm-conf",
            "alsa-topology-conf",
            "alsa-utils",
            // Almost every machine made since Skylake needs one of these two
            // for its sound card to produce a sound.
            "firmware-sof-signed",
            "firmware-intel-sound",
        ],
        // The firmware for every wireless chipset Debian can distribute, and
        // the two pieces of userspace the backend needs: `wpasupplicant` is
        // what authenticates, `wireless-regdb` is what tells the kernel which
        // channels are legal here. Both are *recommends* of
        // `network-manager`, so both would otherwise be absent.
        Hardware::Wifi => &[
            "firmware-iwlwifi",
            "firmware-atheros",
            "firmware-realtek",
            "firmware-brcm80211",
            "firmware-mediatek",
            "firmware-ti-connectivity",
            "firmware-libertas",
            "wpasupplicant",
            "wireless-regdb",
            // So that somebody at the console can see what the card thinks it
            // is doing, and unblock a card a firmware switch has blocked.
            "iw",
            "rfkill",
        ],
    }
}

/// The module.
#[derive(Debug)]
pub struct Drivers;

impl Module for Drivers {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn package_units(&self) -> &'static [&'static str] {
        UNITS
    }

    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        let categories = chosen(&config.hardware);
        if categories.is_empty() {
            return Ok(Vec::new());
        }

        // One step for the whole block, for the reason the package module gives:
        // apt resolves a set, and installing three sets one at a time carries
        // the tree in and out of the sandbox three times.
        let names: Vec<&str> = categories.iter().map(|driver| driver.word()).collect();
        let step = apt::installing(
            Step::new(
                ID,
                format!("Install and configure hardware: {}", names.join(", ")),
                crate::limits::INSTALLS,
            ),
            packages(&categories),
        )
        .with("categories", names.join(&SEPARATOR.to_string()))
        .declared("hardware", config.hardware.first().map(at));

        // The country is an input only where it decides something, so that a
        // machine without a wireless card is not rebuilt because its timezone
        // moved (§13).
        if categories.contains(&Hardware::Wifi) {
            return Ok(vec![
                step.with("country", atomos_config::country::of(config).code),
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
        let country = step
            .inputs
            .get("country")
            .map_or(atomos_config::country::WORLD, String::as_str);
        support(build, &drivers, country)
    }
}

/// The category a step's input names.
fn from_name(name: &str) -> Option<Hardware> {
    [
        Hardware::AmdGraphics,
        Hardware::IntelGraphics,
        Hardware::NvidiaGraphics,
        Hardware::Audio,
        Hardware::Wifi,
    ]
    .into_iter()
    .find(|driver| driver.word() == name)
}
