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

use atomos_yaml::Spanned;

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::hardware::Hardware;

/// What a category cannot work without, and would therefore be a lie
/// without -- its firmware where the project's consent for everything
/// proprietary takes it (Q-521): the `GuC` an Intel GPU is wedged without,
/// the firmware an AMD or a recent NVIDIA card does not come up without.
/// Without it a graphics card has its free drivers alone, Mesa's.
fn keystone(driver: Hardware, firmware: bool) -> &'static str {
    match (driver, firmware) {
        (Hardware::AmdGraphics, true) => "firmware-amd-graphics",
        (Hardware::IntelGraphics, true) => "firmware-intel-graphics",
        (Hardware::NvidiaGraphics, true) => "firmware-nvidia-graphics",
        (Hardware::AmdGraphics | Hardware::IntelGraphics | Hardware::NvidiaGraphics, false) => {
            "libgl1-mesa-dri"
        }
        (Hardware::Audio, _) => "pipewire",
        (Hardware::Wifi, _) => "wpasupplicant",
        (Hardware::Bluetooth, _) => "bluez",
    }
}

/// The codecs `PipeWire` speaks to a headset in, as its Bluetooth plugin's
/// modules name them (ME-14): those Debian builds, which DQ-21 accepts.
const CODECS: [&str; 5] = ["sbc", "aptx", "ldac", "lc3", "opus"];

/// The one codec a headset may offer that the plugin does not speak: AAC,
/// whose encoder Debian does not build (DQ-21).
const NOT_BUILT: &str = "aac";

/// The codec the breaker moves aside, and back.
const MOVED: &str = "ldac";

/// That the plugin's module of every codec of [`CODECS`] is there and that
/// of [`NOT_BUILT`] is not: a script, as the modules' directory is the
/// architecture's, `/usr/lib/<multiarch>/spa-0.2/bluez5`, which the image
/// knows and the configuration does not.
fn codecs() -> String {
    format!(
        "set -- /usr/lib/*/spa-0.2/bluez5\n\
         for codec in {}; do\n\
         \x20 test -f \"$1/libspa-codec-bluez5-$codec.so\" || {{ echo \"no $codec in $1\"; exit 1; }}\n\
         done\n\
         ! test -e \"$1/libspa-codec-bluez5-{NOT_BUILT}.so\"\n",
        CODECS.join(" ")
    )
}

/// The breaker of [`codecs`]: one codec's module moved aside, and back.
fn codec_moved() -> Breaker {
    let module = format!("/usr/lib/*/spa-0.2/bluez5/libspa-codec-bluez5-{MOVED}.so");
    Breaker::Commands {
        breaks: format!("for module in {module}; do mv \"$module\" \"$module.broken\"; done"),
        mends: format!(
            "for module in {module}.broken; do mv \"$module\" \"${{module%.broken}}\"; done"
        ),
    }
}

/// One or two claims per category the configuration named.
pub(super) fn derive(
    hardware: &[Spanned<Hardware>],
    firmware: bool,
    country: &str,
    overridden: Option<&Origin>,
) -> Vec<Expectation> {
    // Sorted by category rather than taken as written, so the same hardware in
    // two orders is the same expectation set (§13) -- and kept as the declared
    // values rather than as bare categories, because each claim points at the
    // line it came from (§6). A category twice is refused by the check step, so
    // there is nothing here to deduplicate.
    let audio = hardware
        .iter()
        .any(|driver| driver.value == Hardware::Audio);
    let mut declared: Vec<&Spanned<Hardware>> = hardware.iter().collect();
    declared.sort_by_key(|driver| driver.value);
    let mut out = Vec::with_capacity(declared.len() * 3);

    for spanned in declared {
        let driver = spanned.value;
        let name = driver.word();
        let origin = Origin::declared("hardware", spanned.defined.line());

        out.push(Expectation {
            // Removed, as dpkg would say of it, and back.
            breaker: super::off_the_list(keystone(driver, firmware)),
            id: format!("hardware:{name}/installed"),
            level: Level::Two,
            origin: origin.clone(),
            check: super::installed(keystone(driver, firmware)),
        });

        match driver {
            // Audio is the one category with something to enable, and it is
            // Debian's own packages that enable it: their maintainer scripts
            // make these links when they are installed, and §12a says that
            // decision is theirs and stands. What is claimed is that it
            // happened — a sound server nothing starts is a sound server that
            // is not there.
            Hardware::Audio => out.push(Expectation {
                breaker: Breaker::OfItsKind,
                id: "hardware:audio/starts_for_a_user".to_owned(),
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
            // Another country asked for, as a user may -- the world domain,
            // which a machine with a radio is never in: its site's zone or
            // its site's `country` names one (Q-518) -- and the configured
            // one again.
            Hardware::Wifi => out.push(Expectation {
                breaker: Breaker::Commands {
                    breaks: format!("iw reg set {}", crate::country::WORLD),
                    mends: format!("iw reg set {country}"),
                },
                id: "hardware:wifi/country".to_owned(),
                level: Level::Three,
                origin: overridden.cloned().unwrap_or(origin),
                check: Check::CommandOutputContains {
                    argv: vec!["iw".to_owned(), "reg".to_owned(), "get".to_owned()],
                    needle: format!("country {country}:"),
                },
            }),
            // With a sound server, a headset's codecs: PipeWire's plugin
            // and what it was built with, asked of its modules (ME-14).
            Hardware::Bluetooth if audio => out.push(Expectation {
                breaker: codec_moved(),
                id: "hardware:bluetooth/codecs".to_owned(),
                level: Level::Two,
                origin,
                check: Check::CommandSucceeds {
                    argv: vec!["sh".to_owned(), "-c".to_owned(), codecs()],
                },
            }),
            Hardware::AmdGraphics
            | Hardware::IntelGraphics
            | Hardware::NvidiaGraphics
            | Hardware::Bluetooth => {}
        }
    }

    out
}
