// SPDX-License-Identifier: Apache-2.0

//! What the time service, `atomos-time`, and the build that sets it up,
//! `atomos-config`'s claims and its project's coherence, share (decisions
//! 0207 and 0367): where the build writes the service's configuration --
//! one constant, so that no crate links the program's library for a name
//! (CONTRIBUTING §5d rule 4) -- and where the servers atomos recommends
//! stand beside their names ([`hints`]), which the build writes into that
//! configuration, the test world stands them at and the CI resolves again.
//!
//! ```
//! assert!(atomos_time_interface::CONFIGURATION.starts_with("/etc/atomos/"));
//! ```

#![forbid(unsafe_code)]

pub mod hints;

/// Where the build writes the time service's configuration.
pub const CONFIGURATION: &str = "/etc/atomos/time.yaml";

#[cfg(test)]
mod tests {
    use std::path::{Component, Path};

    use super::CONFIGURATION;

    #[test]
    fn the_configuration_lies_in_atomos_s_own_directory_as_yaml() {
        let path = Path::new(CONFIGURATION);
        assert!(path.starts_with("/etc/atomos"), "{CONFIGURATION}");
        assert!(
            path.components()
                .skip(1)
                .all(|component| matches!(component, Component::Normal(_))),
            "{CONFIGURATION}"
        );
        assert_eq!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("yaml")
        );
    }
}
