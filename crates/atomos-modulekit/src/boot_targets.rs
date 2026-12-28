// SPDX-License-Identifier: Apache-2.0

//! The targets of systemd's that the boot's assessment and the network
//! name, which the engine's audit of an image and the unit module both
//! read a unit's order against. systemd's unit files themselves are read
//! and written by `atomos-unit-file`.

/// The targets the boot's assessment waits for (decision 0061):
/// `systemd-boot-check-no-failures` runs after `multi-user.target` and
/// `graphical.target`, `boot-complete.target` is the assessment's own, and
/// `default.target` is the name the boot starts the first two by, whose
/// wants systemd gives the one it names (systemd.special(7)). No unit any
/// of them waits for may wait for the network (the brief trialnetwork):
/// the unit module refuses the direct form, the audit of a finished image
/// the chain.
pub const THE_BOOT_S: [&str; 4] = [
    "multi-user.target",
    "graphical.target",
    "boot-complete.target",
    "default.target",
];

/// The target a unit is ordered after to start once the network is up
/// (systemd.special(7)).
pub const NETWORK_ONLINE: &str = "network-online.target";
