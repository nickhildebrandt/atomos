// SPDX-License-Identifier: Apache-2.0

//! `drivers` — the hardware a machine has, in five coarse categories.
//!
//! §12c in one module: **take the minimal standard and only add.** Nothing here
//! removes anything, nothing here is on by default, and a configuration that
//! names no category gets a machine with exactly what Debian ships. A server
//! image has no Mesa stack in it because nobody asked for one.
//!
//! What a category is for is in [the schema](atomos_config::schema::drivers).
//! What is in it is here, and every package comes from official Debian — the
//! four components are active on every target (§12c), which is what makes
//! `non-free-firmware` available without a decision per configuration.
//!
//! ## Why the firmware is named per release
//!
//! Debian split `firmware-nonfree` into per-device packages, and the split
//! landed in trixie: `firmware-intel-graphics`, `firmware-nvidia-graphics` and
//! `firmware-mediatek` do not exist in bookworm or bullseye, where the same
//! files are inside `firmware-misc-nonfree`. Naming a package a release does not
//! have is a build that fails halfway through, so the name is chosen from the
//! release in the image — the same release the package module reads for its
//! sources, and read from the same place, so the two cannot disagree.
//!
//! ## Why the kernel modules are written down
//!
//! §12 sets `kernel.modules_disabled=1`, and once that is applied **no module
//! can be loaded for the rest of the boot**. Whether a graphics driver is loaded
//! before that happens is, without this file, a race:
//!
//! | Unit | What it says about ordering |
//! | --- | --- |
//! | `systemd-modules-load.service` | `Before=sysinit.target` |
//! | `systemd-sysctl.service` | `After=systemd-modules-load.service` |
//! | `systemd-udevd.service` | nothing about `systemd-sysctl.service` |
//!
//! So a module named in `modules-load.d` is loaded before the lock, by
//! construction, and one that udev would have loaded when it saw the device may
//! or may not be — on a machine that is quick enough, the graphics card is the
//! thing that does not work. Writing the names down is how a chosen category is
//! *configured* rather than only installed.
//!
//! Only the graphics modules are written, and
//! [Q-064](../../../docs/QUESTIONS.md) is why: the same reasoning applies to
//! every sound card and wireless chipset, the list of their module names is
//! neither short nor certain, and a name the running kernel does not have makes
//! `systemd-modules-load.service` fail on every boot. What to do about hardware
//! that appears after the lock is a decision about the lock.

use std::collections::BTreeSet;

use atomos_config::Config;
use atomos_config::schema::Driver;
use atomos_config::schema::drivers::chosen;
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "drivers";

/// What separates the categories in the step's inputs. A category name is
/// `snake_case`, so a space cannot collide with one.
const SEPARATOR: char = ' ';

/// Where the modules a category needs are named, for
/// `systemd-modules-load.service` to load before anything locks the kernel.
const MODULES_LOAD: &str = "/etc/modules-load.d/atomos-drivers.conf";

/// What every graphics category needs, whoever made the card.
///
/// The vendor decides the kernel driver, the firmware and the Xorg driver;
/// everything above those is the same stack three times over, so it is named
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

/// The releases whose firmware is not split into per-device packages.
///
/// A short list rather than a comparison, for the reason [`crate::apt`] gives:
/// Debian's codenames do not sort.
const BEFORE_THE_FIRMWARE_SPLIT: &[&str] = &["bullseye", "bookworm", "stretch", "jessie", "buster"];

/// The packages that only exist once the split has happened.
const SPLIT_FIRMWARE: &[&str] = &[
    "firmware-intel-graphics",
    "firmware-nvidia-graphics",
    "firmware-mediatek",
];

/// Where those files are before the split.
const UNSPLIT_FIRMWARE: &str = "firmware-misc-nonfree";

/// The kernel modules a graphics category needs loaded before the lock.
///
/// `xe` is Intel's newer driver and is not in every kernel this project builds
/// from, which is why it is asked for by release rather than by name alone.
const fn graphics_modules(driver: Driver) -> &'static [&'static str] {
    match driver {
        // `radeon` as well as `amdgpu`, because the two split the range of
        // cards between them and which one a given card belongs to is a
        // kernel-configuration question this project does not answer.
        Driver::AmdGraphics => &["amdgpu", "radeon"],
        Driver::IntelGraphics => &["i915"],
        Driver::NvidiaGraphics => &["nouveau"],
        _ => &[],
    }
}

/// Install and configure what a category needs.
///
/// The interface other modules call (§5a), though nothing does yet: the
/// hardware a machine has is something a configuration says, not something
/// another module works out.
///
/// # Errors
///
/// Whatever the package step said, or [`Error::Tree`] naming the file the
/// modules are listed in.
pub fn support(build: &mut Build<'_>, drivers: &[Driver]) -> Result<(), Error> {
    if drivers.is_empty() {
        return Ok(());
    }
    let suite = apt::suite_of(build.image)?;

    apt::install(
        build,
        &Request {
            packages: packages(drivers, &suite),
        },
    )?;

    let modules = modules(drivers, &suite);
    if modules.is_empty() {
        return Ok(());
    }
    systemfile::install(
        build.image,
        &SystemFile {
            path: MODULES_LOAD.to_owned(),
            contents: modules.join("\n"),
            because: "loaded before anything locks the kernel, because after that nothing can be \
                      loaded at all (§12)"
                .to_owned(),
        },
    )
}

/// Every package these categories need on this release, each one once.
///
/// A set rather than a list: the three graphics categories share most of their
/// packages, and on a release without the firmware split two of them name the
/// same firmware package.
#[must_use]
pub fn packages(drivers: &[Driver], suite: &str) -> Vec<String> {
    let mut packages: BTreeSet<String> = BTreeSet::new();
    for &driver in drivers {
        if driver.is_graphics() {
            packages.extend(GRAPHICS.iter().map(|name| (*name).to_owned()));
        }
        packages.extend(packages_for(driver, suite));
    }
    packages.into_iter().collect()
}

/// The kernel modules these categories need loaded before the lock, in the
/// order the categories were given.
///
/// Only the graphics ones, and [Q-064](../../../docs/QUESTIONS.md) is why.
#[must_use]
pub fn modules(drivers: &[Driver], suite: &str) -> Vec<&'static str> {
    let mut modules: Vec<&str> = Vec::new();
    for &driver in drivers {
        for module in graphics_modules(driver) {
            if !modules.contains(module) {
                modules.push(module);
            }
        }
        // Intel's newer driver, on a release whose kernel has it. `xe` arrived
        // well after bookworm, and a module name the running kernel does not
        // have makes `systemd-modules-load.service` fail on every boot.
        if driver == Driver::IntelGraphics && !BEFORE_THE_FIRMWARE_SPLIT.contains(&suite) {
            modules.push("xe");
        }
    }
    modules
}

/// What one category needs that the others do not.
fn packages_for(driver: Driver, suite: &str) -> Vec<String> {
    let names: &[&str] = match driver {
        // The firmware is what makes the difference between a card that
        // initialises and one that does not; the two Xorg drivers are the two
        // halves of AMD's range, and both are a few hundred kilobytes.
        Driver::AmdGraphics => &[
            "firmware-amd-graphics",
            "xserver-xorg-video-amdgpu",
            "xserver-xorg-video-radeon",
        ],
        // No `xserver-xorg-video-intel`: Debian's own documentation says to use
        // the modesetting driver in `xserver-xorg-core` for anything made since
        // 2007, and the separate driver is the older, slower path. So the core
        // is named here, where the other two vendors get it as a dependency of
        // their video driver.
        //
        // Both video acceleration drivers, because `intel-media-va-driver`
        // covers Gen8 and later and `i965-va-driver` everything before it.
        // Neither is the non-free variant.
        Driver::IntelGraphics => &[
            "firmware-intel-graphics",
            "xserver-xorg-core",
            "intel-media-va-driver",
            "i965-va-driver",
        ],
        // The open-source driver and nothing else. There is no field that could
        // ask for the proprietary one, and the firmware here is the signed
        // firmware nouveau needs on anything from Turing onwards -- without it
        // a recent card does not come up at all.
        Driver::NvidiaGraphics => &["firmware-nvidia-graphics", "xserver-xorg-video-nouveau"],
        // `alsa-ucm-conf` and `alsa-topology-conf` are named because they are
        // *recommends* of the sound library and recommends are never installed
        // (§15.5) -- and on a modern laptop the machine has no audio routing at
        // all without them. The rest is the sound server Debian has settled on,
        // its ALSA and PulseAudio faces, and its session manager.
        Driver::Audio => &[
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
        Driver::Wifi => &[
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
    };

    names
        .iter()
        .map(|name| named_in(suite, name).to_owned())
        .collect()
}

/// What a package is called on this release.
///
/// One rule, and it is the firmware split: a per-device firmware package a
/// release does not have yet is `firmware-misc-nonfree`, which is where those
/// files were.
fn named_in(suite: &str, package: &'static str) -> &'static str {
    if SPLIT_FIRMWARE.contains(&package) && BEFORE_THE_FIRMWARE_SPLIT.contains(&suite) {
        return UNSPLIT_FIRMWARE;
    }
    package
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

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        let categories = chosen(&config.drivers);
        if categories.is_empty() {
            return Ok(Vec::new());
        }

        // One step for the whole block, for the reason the package module gives:
        // apt resolves a set, and installing three sets one at a time carries
        // the tree in and out of the sandbox three times.
        let names: Vec<&str> = categories.iter().map(|driver| driver.as_str()).collect();
        Ok(vec![
            Step::new(
                ID,
                format!("install and configure the drivers for {}", names.join(", ")),
            )
            .with("categories", names.join(&SEPARATOR.to_string())),
        ])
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
        support(build, &drivers)
    }
}

/// The category a step's input names.
fn from_name(name: &str) -> Option<Driver> {
    [
        Driver::AmdGraphics,
        Driver::IntelGraphics,
        Driver::NvidiaGraphics,
        Driver::Audio,
        Driver::Wifi,
    ]
    .into_iter()
    .find(|driver| driver.as_str() == name)
}
