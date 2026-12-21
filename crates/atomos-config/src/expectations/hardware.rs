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
//! believes the driver is installed. That the sound server starts for a
//! person who logs in is the media stack's claim (decision 0220).
//!
//! One package name per category, not all of them: the claim is that the
//! category was installed, and eleven claims that say so eleven times are eleven
//! lines in a report and one fact. The name chosen is in each case the one the
//! category would be useless without.

use atomos_yaml::Spanned;

use super::{Breaker, Check, Expectation, Level, Origin, PathKind, Why};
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
        // The routing a current laptop's sound card has none without; the
        // sound server is the media stack's (decision 0220).
        (Hardware::Audio, _) => "alsa-ucm-conf",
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

/// Where the plugin's modules lie: the architecture's directory, as every
/// image is built for x86-64.
const CODEC_MODULES: &str = "/usr/lib/x86_64-linux-gnu/spa-0.2/bluez5";

/// The plugin's module of `codec`, by its file name.
fn codec_module(codec: &str) -> String {
    format!("libspa-codec-bluez5-{codec}.so")
}

/// The claims of a headset's codecs: each module of [`CODECS`] a file,
/// each broken by the daemon's own moving it aside; and no module of
/// [`NOT_BUILT`] among them, as the directory's listing says -- a claim
/// that something is not so, which nothing breaks without laying one there.
/// Asked of the filesystem and of one program, never of a shell.
fn codecs(origin: &Origin) -> Vec<Expectation> {
    let mut out: Vec<Expectation> = CODECS
        .into_iter()
        .map(|codec| Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("hardware:bluetooth/codec-{codec}"),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::PathIs {
                path: format!("{CODEC_MODULES}/{}", codec_module(codec)),
                kind: PathKind::File,
            },
        })
        .collect();
    out.push(Expectation {
        breaker: Breaker::Unbreakable(
            Why::TurnedRound,
            "that the plugin has no module of AAC, which nothing breaks without laying one there",
        ),
        id: format!("hardware:bluetooth/no-{NOT_BUILT}"),
        level: Level::Two,
        origin: origin.clone(),
        check: Check::CommandOutputExcludes {
            argv: vec!["ls".to_owned(), CODEC_MODULES.to_owned()],
            needle: codec_module(NOT_BUILT),
        },
    });
    out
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

        if driver == Hardware::Wifi {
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
            out.push(Expectation {
                breaker: Breaker::Commands {
                    breaks: format!("iw reg set {}", crate::country::WORLD),
                    mends: format!("iw reg set {country}"),
                },
                id: "hardware:wifi/country".to_owned(),
                level: Level::Three,
                origin: overridden.cloned().unwrap_or_else(|| origin.clone()),
                check: Check::CommandOutputContains {
                    argv: vec!["iw".to_owned(), "reg".to_owned(), "get".to_owned()],
                    needle: format!("country {country}:"),
                },
            });
        }

        // With a sound server, a headset's codecs: PipeWire's plugin and
        // what it was built with, asked of its modules (ME-14).
        if driver == Hardware::Bluetooth && audio {
            out.extend(codecs(&origin));
        }
    }

    out
}
