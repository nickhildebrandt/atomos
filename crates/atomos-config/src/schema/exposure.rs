// SPDX-License-Identifier: Apache-2.0

//! What the internet reaches (Q-018, Q-132): one block for the whole machine,
//! naming the services, while every service's `reachable_from` names internal
//! networks alone.
//!
//! ```yaml
//! exposure:
//!   services: [shop]
//! ```
//!
//! A site named here is reached from the public network on 443, 80
//! redirecting there; a service whose port is opened as it is, on that port.
//! `WireGuard`'s port needs no line: reaching it from outside is what an access
//! is for. Without the block, nothing else is reached from outside. Every
//! service named here warns: a site of the user's own reachable from the
//! internet, or a port of theirs the proxy does not stand in front of
//! (Q-200).

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// The block itself.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exposure {
    /// The services the public network reaches, by name; where the list was
    /// written, so that an empty one can be pointed at.
    pub services: Spanned<Vec<Spanned<String>>>,
}

/// Every check the block makes of itself; that each name is a service, with a
/// port, on a machine with a public network, is the coherence check's.
pub(super) fn validate(path: &str, exposure: &Spanned<Exposure>) -> Result<(), ConfigError> {
    let services = &exposure.value.services;
    if services.value.is_empty() {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(services),
            field: "exposure.services".to_owned(),
            problem: "the block exposes nothing".to_owned(),
            expected: "the services the internet reaches, by name".to_owned(),
            found: "an empty list".to_owned(),
            remedy: "name a service, or take the block out: without it the internet reaches \
                     nothing but WireGuard"
                .to_owned(),
        }
        .at());
    }
    super::once(path, &services.value, "exposure.services", "service")
}
