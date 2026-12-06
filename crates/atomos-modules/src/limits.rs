// SPDX-License-Identifier: Apache-2.0

//! How long each kind of step may take (decision 0051): each step names its
//! own, from these, and none falls back on a default.
//!
//! Sized as five times the slowest of the measured runs, rounded up, never
//! under 30 seconds (docs/measurements/0082-how-long-a-step-takes.md). A step
//! that installs packages is given more for what they weigh once the build
//! has read the archive's index (`atomos_engine::watchdog::allowance`) --
//! these are what it needs besides.

use atomos_modulekit::Limit;

/// Configuration written in the build's own process: measured under a
/// millisecond, the floor of 30 seconds.
pub const WRITES: Limit = Limit::seconds(30);

/// A step that installs packages, besides what each package adds: its
/// maintainer scripts and its configuration. The slowest measured, the
/// kernel's with its microcode, took 17 seconds.
pub const INSTALLS: Limit = Limit::minutes(2);

/// Container images baked into the image: fetched from their registries
/// and written into the store, a few hundred megabytes at most measured.
pub const BAKES: Limit = Limit::minutes(10);

/// An app built by its own toolchain in a sandbox of its own (the apps
/// module, which goes, M1.6).
pub const BUILDS: Limit = Limit::minutes(30);
