// SPDX-License-Identifier: Apache-2.0

//! What the dynamic DNS client, `atomos-dyndns`, and the build that sets it
//! up, `atomos-config`'s claims and `atomos-modules`' unit, share (decision
//! 0367): where the build writes the client's settings, and the name of the
//! credential the keyring gives its unit -- each one constant, so that no
//! crate links the program's library for a name (CONTRIBUTING §5d rule 4).
//!
//! ```
//! assert!(atomos_dyndns_interface::SETTINGS.starts_with("/etc/atomos/"));
//! assert!(!atomos_dyndns_interface::CREDENTIAL.contains('/'));
//! ```

#![forbid(unsafe_code)]

/// Where the build writes the client's settings, a line for each, as
/// `atomos_setting_lines` reads and writes them.
pub const SETTINGS: &str = "/etc/atomos/dyndns";

/// The credential the keyring gives the client's unit, in the directory
/// systemd names in `$CREDENTIALS_DIRECTORY`: the password, or the key.
pub const CREDENTIAL: &str = "secret";
