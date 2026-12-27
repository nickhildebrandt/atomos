// SPDX-License-Identifier: Apache-2.0

//! Which hardware this machine has to work with.
//!
//! Five coarse categories and nothing finer, because a field per chipset is a
//! field nobody can fill in without the machine in front of them — and the
//! machine in front of them is the one thing a configuration file does not have.
//! A category says "this machine has an AMD graphics card in it", and what that
//! means in packages is [the drivers module]'s to know.
//!
//! ## Why every one of them is opt-in
//!
//! §12c: take the minimal standard and only add. An image whose configuration
//! names no graphics has no Mesa stack and no X server: graphics is something a
//! configuration asks for. The other half of the same rule is that nothing is
//! ever taken away — a category that is not named simply does not add anything,
//! and the Debian kernel keeps every module it shipped either way.
//!
//! ## Why the categories are shaped like this
//!
//! Three graphics vendors, because that is how the free drivers are organised in
//! Debian: `amdgpu`, `i915`/`xe` and `nouveau` are three kernel drivers with
//! three firmware packages behind them. (Each also has an Xorg driver, which is
//! not installed: it would bring an X server with it, and which display server
//! a machine runs is not a hardware question.) Audio and wireless are one each,
//! because there the vendor is not the question — the question is whether the
//! machine has a sound card or a radio at all, and the firmware for every
//! wireless chipset Debian can distribute is a handful of packages.
//!
//! **There is no Bluetooth** ([decision 0406]): its stack is a standing risk
//! to a machine's security that atomos 1.0 does not need, so no category
//! installs BlueZ or its firmware.
//!
//! **NVIDIA means nouveau, and only nouveau** (Q-072). NVIDIA's own driver is
//! not built and not offered: Debian builds it on the machine with DKMS, and a
//! module built there loads under §12's signature enforcement only with a
//! signing key of its own and that key enrolled in each machine's firmware —
//! which the owner judged not worth it. Nothing forbids the package either: the
//! claim that failed if it was in an image is gone (Q-065).
//!
//! [the drivers module]: ../../../../docs/modules/README.md
//! [decision 0406]: ../../../../docs/decisions/0406-bluetooth-leaves-atomos-1-0.md

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Shape, Shaped, Value, Word};

/// The name on the system bus of the supplicant [`Hardware::Wifi`] brings,
/// `wpa_supplicant`: the name the drivers module's bus policy is for, and
/// the one the claims about who may call it ask (decision 0243, point 9).
pub const SUPPLICANT_BUS_NAME: &str = "fi.w1.wpa_supplicant1";

/// The account `wpa_supplicant` runs as where the machine has a wireless
/// card (decision 0243, point 9): its own, not root.
pub const SUPPLICANT_ACCOUNT: &str = "atomos-wpa-supplicant";
/// The unit of the supplicant [`Hardware::Wifi`] brings, which the bus
/// starts for [`SUPPLICANT_BUS_NAME`]: the unit the drivers module confines
/// and the claims hold to their ceiling.
pub const SUPPLICANT_UNIT: &str = "wpa_supplicant.service";

/// A coarse category of hardware support.
///
/// Ordered as the categories are declared here rather than as a file happens to
/// list them: the build sorts by this, so two configurations naming the same
/// categories in different orders are the same build (§13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hardware {
    /// An AMD or ATI graphics card: `amdgpu`, its firmware, and the Mesa stack.
    AmdGraphics,

    /// Intel integrated graphics: `i915` or `xe`, its firmware, and the Mesa
    /// stack.
    IntelGraphics,

    /// An NVIDIA card, through the **open-source** driver: `nouveau`, its
    /// firmware, and the Mesa stack.
    NvidiaGraphics,

    /// A sound card: the kernel's own drivers need firmware on most modern
    /// machines, and something has to be listening for them.
    Audio,

    /// Wireless networking: the firmware for the chipsets Debian can
    /// distribute, and what the backend needs to authenticate with them.
    Wifi,
}

/// What `hardware: [bluetooth]` is refused with: atomos 1.0 has no
/// Bluetooth (decision 0406). Said where the word is written; nothing takes
/// its place.
pub const BLUETOOTH_REMOVED: &str = "bluetooth is no hardware category: atomos 1.0 has no \
     Bluetooth (decision 0406) -- its stack is a standing risk to a machine's security, so no \
     image carries it and every image refuses the kernel's Bluetooth modules. Delete the word; \
     a combined Wi-Fi and Bluetooth card keeps its Wi-Fi under `wifi`";

impl Shaped for Hardware {
    const SHAPE: Shape = {
        let (Some(
            Self::AmdGraphics
            | Self::IntelGraphics
            | Self::NvidiaGraphics
            | Self::Audio
            | Self::Wifi,
        )
        | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::AmdGraphics.word(),
                help: "An AMD or ATI graphics card: `amdgpu`, its firmware, and the Mesa stack.",
            },
            Word {
                word: Self::IntelGraphics.word(),
                help: "Intel integrated graphics: `i915` or `xe`, its firmware, and the Mesa \
                    stack.",
            },
            Word {
                word: Self::NvidiaGraphics.word(),
                help: "An NVIDIA card, through the open-source driver: `nouveau`, its firmware, \
                    and the Mesa stack.",
            },
            Word {
                word: Self::Audio.word(),
                help: "A sound card: the kernel's own drivers need firmware on most modern \
                    machines, and something has to be listening for them.",
            },
            Word {
                word: Self::Wifi.word(),
                help: "Wireless networking: the firmware for the chipsets Debian can distribute, \
                    and what the backend needs to authenticate with them.",
            },
        ]))
    };
}

impl Hardware {
    /// Every category, in their order.
    pub const ALL: [Self; 5] = [
        Self::AmdGraphics,
        Self::IntelGraphics,
        Self::NvidiaGraphics,
        Self::Audio,
        Self::Wifi,
    ];

    /// The name the configuration spells it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::AmdGraphics => "amd_graphics",
            Self::IntelGraphics => "intel_graphics",
            Self::NvidiaGraphics => "nvidia_graphics",
            Self::Audio => "audio",
            Self::Wifi => "wifi",
        }
    }

    /// Whether this category needs a graphics stack in the image.
    ///
    /// The Mesa libraries, the Vulkan loader and the video acceleration drivers
    /// are the same packages for all three vendors — the vendor decides which
    /// kernel driver and which firmware, and nothing else.
    #[must_use]
    pub fn is_graphics(self) -> bool {
        matches!(
            self,
            Self::AmdGraphics | Self::IntelGraphics | Self::NvidiaGraphics
        )
    }
}

/// Every category's word, in [`Hardware::ALL`]'s order: what a word that
/// names none is told there is.
const WORDS: [&str; Hardware::ALL.len()] = {
    let mut words = [""; Hardware::ALL.len()];
    let mut at = 0;
    while at < words.len() {
        words[at] = Hardware::ALL[at].word();
        at += 1;
    }
    words
};

/// From its word; [`BLUETOOTH_REMOVED`]'s refusal for `bluetooth`, and any
/// other word refused naming the categories there are.
impl<'de> Deserialize<'de> for Hardware {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        if word == "bluetooth" {
            return Err(serde::de::Error::custom(BLUETOOTH_REMOVED));
        }
        Self::ALL
            .into_iter()
            .find(|hardware| hardware.word() == word)
            .ok_or_else(|| serde::de::Error::unknown_variant(&word, &WORDS))
    }
}

/// The categories this configuration asks for, in a settled order and each one
/// once.
#[must_use]
pub fn chosen(hardware: &[Spanned<Hardware>]) -> Vec<Hardware> {
    let mut chosen: Vec<Hardware> = hardware.iter().map(|driver| driver.value).collect();
    chosen.sort_unstable();
    chosen.dedup();
    chosen
}

/// Check the list.
///
/// There is only one way to be wrong that the parser does not already catch: a
/// category named twice. It is not harmful — the second one adds nothing — but
/// it is almost always the visible half of a mistake, a list pasted together
/// from two files where one of the two also said something else.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, hardware: &[Spanned<Hardware>]) -> Result<(), Error> {
    let mut seen: Vec<Hardware> = Vec::with_capacity(hardware.len());
    for driver in hardware {
        if !seen.contains(&driver.value) {
            seen.push(driver.value);
            continue;
        }
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(driver),
            field: "hardware".to_owned(),
            problem: "the same hardware category twice".to_owned(),
            expected: "each category at most once".to_owned(),
            found: format!("{:?}", driver.value.word()),
            remedy: "delete one of them. Naming a category twice installs nothing extra, so a \
                     list with a repeat in it is usually two lists that were merged and one of \
                     them said something else as well"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}
