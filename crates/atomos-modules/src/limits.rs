// SPDX-License-Identifier: Apache-2.0

//! How long each kind of step may take (decision 0051): each step names its
//! own, from these, and none falls back on a default.
//!
//! Sized as five times the slowest of the measured runs, rounded up, never
//! under 30 seconds (docs/measurements/0082-how-long-a-step-takes.md). A step
//! that installs packages is given more for what they weigh once the build
//! has read the archive's index (`atomos_engine::watchdog::allowance`) --
//! these are what it needs besides.

use atomos_modulekit::limit::Limit;

/// Configuration written in the build's own process: measured under a
/// millisecond, the floor of 30 seconds.
pub const WRITES: Limit = Limit::seconds(30);

/// A step that installs packages, besides what each package adds: its
/// maintainer scripts and its configuration. The slowest measured, the
/// kernel's with its microcode, took 17 seconds.
pub const INSTALLS: Limit = Limit::minutes(2);

/// The upgrade of the base image's packages (Q-284), besides what the
/// packages it upgrades add: the build counts, as an allowance on the first
/// step that installs, every package of the base image the archive's indexes
/// have a newer version of. Their maintainer scripts are the base system's
/// own -- the C library's, `dpkg`'s -- and the floor is a step that installs.
pub const UPGRADES: Limit = INSTALLS;
