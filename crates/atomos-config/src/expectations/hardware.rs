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

use super::{Breaker, Check, Expectation, Level, Origin, Outcome, PathKind, Why};
use crate::expectations::subjects::Id;
use crate::schema::Config;
use crate::schema::hardware::{Hardware, SUPPLICANT_BUS_NAME};

/// What a category cannot work without, and would therefore be a lie
/// without: a graphics card's Mesa drivers, a current laptop's sound
/// card's routing, the supplicant, BlueZ. Its firmware is the kernel
/// step's, laid from linux-firmware for the drivers the image carries and
/// claimed by its record (`base:firmware`; roadmap M24.15).
fn keystone(driver: Hardware) -> &'static str {
    match driver {
        Hardware::AmdGraphics | Hardware::IntelGraphics => "libgl1-mesa-dri",
        // The routing a current laptop's sound card has none without; the
        // sound server is the media stack's (decision 0220).
        Hardware::Audio => "alsa-ucm-conf",
        Hardware::Wifi => "wpasupplicant",
        Hardware::Bluetooth => "bluez",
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
            id: Id::of(format!("hardware:bluetooth/codec-{codec}")),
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
        id: Id::of(format!("hardware:bluetooth/no-{NOT_BUILT}")),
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
        let origin = Origin::placed("hardware", spanned);

        out.push(Expectation {
            // Removed, as dpkg would say of it, and back.
            breaker: super::off_the_list(keystone(driver)),
            id: Id::of(format!("hardware:{name}/installed")),
            level: Level::Two,
            origin: origin.clone(),
            check: super::installed(keystone(driver)),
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
                    outcome: Outcome::Otherwise,
                },
                id: Id::of("hardware:wifi/country"),
                level: Level::Three,
                origin: overridden.cloned().unwrap_or_else(|| origin.clone()),
                check: Check::CommandOutputContains {
                    argv: vec!["iw".to_owned(), "reg".to_owned(), "get".to_owned()],
                    needle: format!("country {country}:"),
                },
            });
            out.push(supplicant_callers(origin.clone()));
        }

        // With a sound server, a headset's codecs: PipeWire's plugin and
        // what it was built with, asked of its modules (ME-14).
        if driver == Hardware::Bluetooth && audio {
            out.extend(codecs(&origin));
        }
    }

    out
}

/// The group Debian's policy let call the supplicant, and the policy
/// written back, to break the claim: atomos's own policy is the one the bus
/// reads for the name (decision 0243, point 9).
const DEBIAN_S_GROUP: &str = "netdev";

/// Where the breaker writes Debian's grant to [`DEBIAN_S_GROUP`] back: read
/// beside atomos's own, as the bus reads every file there.
const BROKEN_POLICY: &str = "/etc/dbus-1/system.d/zz-atomos-broken.conf";

/// Who may call the supplicant on the bus is atomos's policy (decision 0243,
/// point 9): what drives the radio alone, never a member of `netdev`, as
/// Debian's policy has it. Asked as a process of nobody's in that group --
/// the bus judges a caller's groups as the kernel gives them
/// (`SO_PEERGROUPS`), so its policy for the group is what is asked -- that
/// calls the supplicant for its interfaces: the bus refuses it, which
/// `busctl` says of any bus's refusal (`AccessDenied`) as `Access denied`,
/// on its standard error -- where a refusal is said, and so asked
/// ([`Check::CommandRefused`]).
/// Broken by Debian's grant to the group written back beside atomos's
/// policy, where the call is answered; mended by its removal.
fn supplicant_callers(origin: Origin) -> Expectation {
    let reloaded = "systemctl reload dbus.service";
    let in_the_group = format!("--groups={DEBIAN_S_GROUP}");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "printf '%s\\n' '<busconfig><policy group=\"{DEBIAN_S_GROUP}\"><allow \
                 send_destination=\"{SUPPLICANT_BUS_NAME}\"/></policy></busconfig>' > \
                 {BROKEN_POLICY} && {reloaded}"
            ),
            mends: format!("rm {BROKEN_POLICY} && {reloaded}"),
            outcome: Outcome::Otherwise,
        },
        id: Id::of("hardware:wifi/supplicant_callers"),
        level: Level::Three,
        origin,
        check: Check::CommandRefused {
            argv: [
                "setpriv",
                "--reuid=65534",
                "--regid=65534",
                in_the_group.as_str(),
                "busctl",
                "--system",
                "--timeout=5",
                "call",
                SUPPLICANT_BUS_NAME,
                "/fi/w1/wpa_supplicant1",
                "org.freedesktop.DBus.Properties",
                "Get",
                "ss",
                SUPPLICANT_BUS_NAME,
                "Interfaces",
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "Call failed: Access denied".to_owned(),
        },
    }
}

/// The record of the devices' firmware and the microcode the kernel step
/// laid (roadmap M24.15): a line a file, its SHA-256, two spaces and its
/// path, as `sha256sum` writes and checks them, in the order of the paths.
/// What the claims of the firmware read: the one list the step laid by.
pub const FIRMWARE_RECORD: &str = "/usr/lib/atomos/firmware";

/// Whether a machine of `config` lays any firmware, and so writes
/// [`FIRMWARE_RECORD`]: every real machine, its network's and storage's
/// and each hardware category's it names; a `vm` target none, whatever it
/// names (Q-466: "a `vm` target carries none") -- a card passed through
/// to one is the owner's to bring up.
#[must_use]
pub fn firmware_laid(config: &Config) -> bool {
    config.target.value != crate::schema::Target::Vm
}
