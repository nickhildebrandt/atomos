// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `drivers` block.
//!
//! What can honestly be claimed about hardware support on a machine that has
//! none of the hardware. The image is tested in a virtual machine with one
//! emulated display adapter, no sound card and no wireless card, so a claim that
//! a GPU works is a claim that fails for the right reason on every run — and a
//! claim that fails for the right reason is a claim nobody reads.
//!
//! So what is claimed is what is **in the image and settled about it**: dpkg
//! believes the driver is installed, the kernel module is written down where
//! `systemd-modules-load.service` will find it, the sound server starts for a
//! user who logs in, and — the one negative — no proprietary NVIDIA driver is in
//! the image at all.
//!
//! One package name per category, not all of them: the claim is that the
//! category was installed, and eleven claims that say so eleven times are eleven
//! lines in a report and one fact. The name chosen is in each case the one the
//! category would be useless without.
//!
//! Every name here exists in every release on the list, which is why the
//! firmware packages Debian split in trixie
//! ([the drivers module](../../../docs/modules/README.md)) are not claimed: the
//! claim would have to know which release the build resolved `stable` to, and an
//! expectation that is wrong about that is worse than one that is absent.

use serde_saphyr::Spanned;

use super::{Check, Expectation, Level, Origin};
use crate::schema::Driver;

/// Where the modules a category needs are written down.
const MODULES_LOAD: &str = "/etc/modules-load.d/atomos-drivers.conf";

/// What a category cannot work without, and would therefore be a lie without.
fn keystone(driver: Driver) -> &'static str {
    match driver {
        Driver::AmdGraphics => "firmware-amd-graphics",
        Driver::IntelGraphics => "intel-media-va-driver",
        Driver::NvidiaGraphics => "xserver-xorg-video-nouveau",
        Driver::Audio => "pipewire",
        Driver::Wifi => "wpasupplicant",
    }
}

/// The kernel module a graphics category has to have loaded before the lock.
fn module(driver: Driver) -> Option<&'static str> {
    match driver {
        Driver::AmdGraphics => Some("amdgpu"),
        Driver::IntelGraphics => Some("i915"),
        Driver::NvidiaGraphics => Some("nouveau"),
        Driver::Audio | Driver::Wifi => None,
    }
}

/// Two or three claims per category the configuration named.
pub(super) fn derive(drivers: &[Spanned<Driver>]) -> Vec<Expectation> {
    // Sorted by category rather than taken as written, so the same hardware in
    // two orders is the same expectation set (§13) -- and kept as the declared
    // values rather than as bare categories, because each claim points at the
    // line it came from (§6). A category twice is refused by the check step, so
    // there is nothing here to deduplicate.
    let mut declared: Vec<&Spanned<Driver>> = drivers.iter().collect();
    declared.sort_by_key(|driver| driver.value);
    let mut out = Vec::with_capacity(declared.len() * 3);

    for spanned in declared {
        let driver = spanned.value;
        let name = driver.as_str();
        let origin = Origin::declared("drivers", spanned.defined.line());

        out.push(Expectation {
            id: format!("drivers:{name}/installed"),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: vec![
                    "dpkg-query".to_owned(),
                    "-W".to_owned(),
                    "-f=${Status}".to_owned(),
                    keystone(driver).to_owned(),
                ],
                needle: "install ok installed".to_owned(),
            },
        });

        if let Some(module) = module(driver) {
            // Level one: the name is written where the boot will read it. That
            // the module then loads is a question about the machine's hardware,
            // and this machine has none of it.
            out.push(Expectation {
                id: format!("drivers:{name}/loads_before_the_lock"),
                level: Level::One,
                origin: origin.clone(),
                check: Check::FileContains {
                    path: MODULES_LOAD.to_owned(),
                    needle: module.to_owned(),
                },
            });
        }

        match driver {
            // The whole point of the category, stated as something that can
            // fail: an image with `nvidia-driver` in it is an image where
            // somebody's next change installed the proprietary driver, and the
            // configuration has no way to ask for that today.
            Driver::NvidiaGraphics => out.push(Expectation {
                id: "drivers:nvidia_graphics/nothing_proprietary".to_owned(),
                level: Level::Two,
                origin,
                check: Check::CommandOutputExcludes {
                    argv: vec![
                        "dpkg-query".to_owned(),
                        "-W".to_owned(),
                        "-f=${Package}\\n".to_owned(),
                    ],
                    needle: "nvidia-driver".to_owned(),
                },
            }),
            // Audio is the one category with something to enable, and it is
            // Debian's own packages that enable it: their maintainer scripts
            // make these links when they are installed, and §12a says that
            // decision is theirs and stands. What is claimed is that it
            // happened — a sound server nothing starts is a sound server that
            // is not there.
            Driver::Audio => out.push(Expectation {
                id: "drivers:audio/starts_for_a_user".to_owned(),
                level: Level::One,
                origin,
                check: Check::SymlinkTargetEndsWith {
                    path: "/etc/systemd/user/sockets.target.wants/pipewire.socket".to_owned(),
                    suffix: "pipewire.socket".to_owned(),
                },
            }),
            Driver::AmdGraphics | Driver::IntelGraphics | Driver::Wifi => {}
        }
    }

    out
}
