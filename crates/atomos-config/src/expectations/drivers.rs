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
//! believes the driver is installed, and the sound server starts for a user
//! who logs in.
//!
//! One package name per category, not all of them: the claim is that the
//! category was installed, and eleven claims that say so eleven times are eleven
//! lines in a report and one fact. The name chosen is in each case the one the
//! category would be useless without.

use serde_saphyr::Spanned;

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::Driver;

/// What a category cannot work without, and would therefore be a lie without.
fn keystone(driver: Driver) -> &'static str {
    match driver {
        Driver::AmdGraphics => "firmware-amd-graphics",
        Driver::IntelGraphics => "intel-media-va-driver",
        Driver::NvidiaGraphics => "firmware-nvidia-graphics",
        Driver::Audio => "pipewire",
        Driver::Wifi => "wpasupplicant",
    }
}

/// One or two claims per category the configuration named.
pub(super) fn derive(
    drivers: &[Spanned<Driver>],
    country: &str,
    overridden: Option<&Spanned<String>>,
) -> Vec<Expectation> {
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
            // Removed, as dpkg would say of it, and back.
            breaker: super::in_dpkg(keystone(driver), "deinstall ok config-files"),
            id: format!("drivers:{name}/installed"),
            level: Level::Two,
            origin: origin.clone(),
            check: super::installed(keystone(driver)),
        });

        match driver {
            // Audio is the one category with something to enable, and it is
            // Debian's own packages that enable it: their maintainer scripts
            // make these links when they are installed, and §12a says that
            // decision is theirs and stands. What is claimed is that it
            // happened — a sound server nothing starts is a sound server that
            // is not there.
            Driver::Audio => out.push(Expectation {
                breaker: Breaker::OfItsKind,
                id: "drivers:audio/starts_for_a_user".to_owned(),
                level: Level::One,
                origin,
                check: Check::SymlinkTargetEndsWith {
                    path: "/etc/systemd/user/sockets.target.wants/pipewire.socket".to_owned(),
                    suffix: "pipewire.socket".to_owned(),
                },
            }),
            // The claim is what the kernel answers, not what was written
            // (Q-067): `iw reg get` asks the regulatory core which country it
            // is using, and a database that did not load, a signature the
            // kernel refused or a card that ignored the hint all show up as a
            // different answer.
            // Its origin is the override where there is one, because that is
            // the line a wrong country is fixed on.
            // Another country asked for, as a user may, and the configured
            // one again.
            Driver::Wifi => out.push(Expectation {
                breaker: Breaker::Commands {
                    breaks: format!(
                        "iw reg set {}",
                        if country == crate::country::WORLD {
                            "US"
                        } else {
                            crate::country::WORLD
                        }
                    ),
                    mends: format!("iw reg set {country}"),
                },
                id: "drivers:wifi/country".to_owned(),
                level: Level::Three,
                origin: overridden.map_or(origin, |written| {
                    Origin::declared("system.country", written.defined.line())
                }),
                check: Check::CommandOutputContains {
                    argv: vec!["iw".to_owned(), "reg".to_owned(), "get".to_owned()],
                    needle: format!("country {country}:"),
                },
            }),
            Driver::AmdGraphics | Driver::IntelGraphics | Driver::NvidiaGraphics => {}
        }
    }

    out
}
