// SPDX-License-Identifier: Apache-2.0

//! The families of Q-466 as the kernel's module tree has them: each the
//! directories of the tree whose modules drive its devices, and the
//! modules a set of families carries -- those modules and every module
//! each needs, as the kernel's `modules.dep` names them, read by the one
//! reader of it ([`atomos_kernel_modules::dependencies`]; roadmap M3.51's
//! mapping, M24.15's).
//!
//! A family is a directory of the kernel's own source tree, not a list of
//! drivers: a driver the kernel adds to a directory is in its family the
//! day the kernel ships it, and the firmware it asks for with it
//! ([`crate::selection`]). The two that every real machine takes (Q-466,
//! "every real machine all network and storage firmware") are
//! [`Family::Network`] and [`Family::Storage`]; the others are the
//! configuration's hardware categories.

use std::collections::BTreeSet;

use atomos_kernel_modules::Name;
use atomos_kernel_modules::dependencies::{Dependencies, Module};

/// A family of devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    /// Wired network cards, USB network adapters and their PHYs.
    Network,
    /// Storage controllers: SCSI, SATA, NVM Express, block devices, MMC, UFS and
    /// USB storage.
    Storage,
    /// Wireless network cards.
    Wifi,
    /// Bluetooth controllers.
    Bluetooth,
    /// Sound cards and audio DSPs.
    Audio,
    /// AMD's graphics: amdgpu (radeon, for cards before 2012, is left out:
    /// D-20261223-0556).
    AmdGraphics,
    /// Intel's graphics: i915 and xe.
    IntelGraphics,
    /// NVIDIA's graphics: nouveau, and nova with NVIDIA's GSP firmware.
    NvidiaGraphics,
}

/// Every family, in order.
pub const ALL: [Family; 8] = [
    Family::Network,
    Family::Storage,
    Family::Wifi,
    Family::Bluetooth,
    Family::Audio,
    Family::AmdGraphics,
    Family::IntelGraphics,
    Family::NvidiaGraphics,
];

impl Family {
    /// Its word: what the step's inputs and the measurement say.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Storage => "storage",
            Self::Wifi => "wifi",
            Self::Bluetooth => "bluetooth",
            Self::Audio => "audio",
            Self::AmdGraphics => "amd-graphics",
            Self::IntelGraphics => "intel-graphics",
            Self::NvidiaGraphics => "nvidia-graphics",
        }
    }

    /// The family its word names.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        ALL.into_iter().find(|family| family.word() == word)
    }

    /// The directories of the kernel's module tree its modules are in, each
    /// as `modules.dep` writes a module's place, a slash at its end.
    #[must_use]
    pub fn directories(self) -> &'static [&'static str] {
        match self {
            Self::Network => &[
                "kernel/drivers/net/ethernet/",
                "kernel/drivers/net/usb/",
                "kernel/drivers/net/phy/",
            ],
            Self::Storage => &[
                "kernel/drivers/scsi/",
                "kernel/drivers/ata/",
                "kernel/drivers/nvme/",
                "kernel/drivers/block/",
                "kernel/drivers/mmc/",
                "kernel/drivers/ufs/",
                "kernel/drivers/usb/storage/",
            ],
            Self::Wifi => &["kernel/drivers/net/wireless/"],
            Self::Bluetooth => &["kernel/drivers/bluetooth/"],
            Self::Audio => &["kernel/sound/"],
            Self::AmdGraphics => &["kernel/drivers/gpu/drm/amd/"],
            Self::IntelGraphics => &["kernel/drivers/gpu/drm/i915/", "kernel/drivers/gpu/drm/xe/"],
            Self::NvidiaGraphics => &[
                "kernel/drivers/gpu/drm/nouveau/",
                "kernel/drivers/gpu/nova-core/",
                "kernel/drivers/gpu/drm/nova/",
            ],
        }
    }
}

/// The modules `families` carry in the tree `dependencies` lists: each
/// module in a family's directories, and every module it needs.
#[must_use]
pub fn carried(dependencies: &Dependencies, families: &[Family]) -> BTreeSet<Name> {
    let directories: Vec<&str> = families
        .iter()
        .flat_map(|family| family.directories().iter().copied())
        .collect();
    let roots: BTreeSet<Name> = dependencies.under(&directories).map(Module::name).collect();
    dependencies
        .restricted(&roots)
        .modules()
        .map(Module::name)
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_kernel_modules::{Name, dependencies};

    use super::{ALL, Family, carried};

    /// Requirement: a family carries the modules in its directories and
    /// every module they need, and nothing of another family's (Q-466,
    /// M24.15). Technique: equivalence partitioning over a small tree.
    /// Oracle: the tree's lines, by hand.
    #[test]
    fn a_family_carries_its_directories_modules_and_what_they_need() {
        let tree = dependencies::read(
            "kernel/drivers/net/wireless/intel/iwlwifi/iwlwifi.ko.xz: kernel/net/wireless/cfg80211.ko.xz\n\
             kernel/net/wireless/cfg80211.ko.xz:\n\
             kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko.xz:\n\
             kernel/drivers/gpu/drm/radeon/radeon.ko.xz:\n",
        )
        .expect("a tree");
        let names = |names: &[&str]| names.iter().map(|name| Name::new(name)).collect();
        assert_eq!(
            carried(&tree, &[Family::Wifi]),
            names(&["iwlwifi", "cfg80211"])
        );
        assert_eq!(carried(&tree, &[Family::Network]), names(&["e1000e"]));
        assert_eq!(
            carried(&tree, &ALL),
            names(&["iwlwifi", "cfg80211", "e1000e"]),
            "radeon is no family's"
        );
        for family in ALL {
            assert_eq!(Family::of_word(family.word()), Some(family));
        }
    }
}
