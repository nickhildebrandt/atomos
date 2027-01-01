// SPDX-License-Identifier: MIT OR Apache-2.0

//! The words the health watch (`atomos-node-health`, roadmap M7.16) tells
//! systemd its verdict in (`STATUS=`, `StatusText`), where nothing it
//! watches is wrong: the one text the watch writes and the claims of a
//! test image read back (`health:sensors_within_limits`,
//! `health:memory_errors`), here beside the checks the watch judges by
//! (decision 0302: the texts come from the catalogue), so that neither
//! reaches the other for it.

/// The start of the verdict where no sensor is past a critical limit --
/// none judged a fault: what `health:sensors_within_limits` reads.
pub const SENSORS_WITHIN: &str = "No sensor past a critical limit,";

/// The end of the verdict where no memory controller counted an error and
/// every controller's counts were read: what `health:memory_errors` reads.
pub const MEMORY_NOUGHT: &str = "; no memory error counted";
