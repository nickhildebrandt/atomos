// SPDX-License-Identifier: Apache-2.0

//! What the time service, `atomos-time`, and the build that sets it up,
//! `atomos-config`'s claims and its project's coherence, share (decisions
//! 0207 and 0367): where the build writes the service's configuration --
//! one constant, so that no crate links the program's library for a name
//! (CONTRIBUTING §5d rule 4).
//!
//! ```
//! assert!(atomos_time_interface::CONFIGURATION.starts_with("/etc/atomos/"));
//! ```

#![forbid(unsafe_code)]

/// Where the build writes the time service's configuration.
pub const CONFIGURATION: &str = "/etc/atomos/time.yaml";
