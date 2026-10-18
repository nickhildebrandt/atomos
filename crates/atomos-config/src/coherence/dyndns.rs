// SPDX-License-Identifier: Apache-2.0

//! `DynDNS` against the rest of the file (Q-135): the domain it keeps, and a way
//! to the address it keeps it at.

use super::{Anchor, ConfigError, Contradiction, location};
use crate::schema::Config;
use crate::schema::dyndns::Dyndns;

/// Check the block against the rest of the file.
///
/// # Errors
///
/// Returns the first [`ConfigError::Contradiction`] found, or the refusal of a
/// block not built yet.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some(dyndns) = &config.dyndns else {
        return Ok(());
    };
    a_domain_to_keep(path, config, dyndns)?;
    a_way_to_the_address(path, config, dyndns)?;
    not_built_yet(path, dyndns)
}

/// The name kept is the instance's one domain (Q-135), which is no field of
/// the block.
fn a_domain_to_keep(path: &str, config: &Config, dyndns: &Dyndns) -> Result<(), ConfigError> {
    if config.domain.is_some() {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: "DynDNS keeps the instance's domain pointing at its address, and the instance \
                  has no domain"
            .to_owned(),
        primary: anchor(location(&dyndns.protocol), "dyndns.protocol", "kept here"),
        related: Vec::new(),
        remedy: "write `domain:`, the one name of the instance, inside and out -- the name the \
                 provider's record is"
            .to_owned(),
    }
    .at())
}

/// The address is the public network's own, or what `address_from` answers;
/// a machine with neither has none to keep.
fn a_way_to_the_address(path: &str, config: &Config, dyndns: &Dyndns) -> Result<(), ConfigError> {
    let public = config
        .networks
        .iter()
        .any(|network| network.marked_public().is_some());
    if public || dyndns.address_from.is_some() {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: "DynDNS keeps the public address, and nothing says where it comes from".to_owned(),
        primary: anchor(location(&dyndns.protocol), "dyndns.protocol", "kept here"),
        related: Vec::new(),
        remedy: "mark the network this machine reaches the world through `public: true` -- its \
                 address is the one kept -- or, behind somebody else's NAT, say where to ask with \
                 `address_from`"
            .to_owned(),
    }
    .at())
}

/// Refused rather than built without it: a configuration that validated and
/// booted with its record kept by nobody would say something untrue about
/// itself. The steps are docs/planning/dyndns.md's. Last, so that everything
/// else about the block is checked first.
fn not_built_yet(path: &str, dyndns: &Dyndns) -> Result<(), ConfigError> {
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: location(&dyndns.protocol),
        field: "dyndns.protocol".to_owned(),
        problem: "DynDNS is not built yet".to_owned(),
        expected: "what is built: docs/planning/dyndns.md".to_owned(),
        found: format!("dyndns over {}", dyndns.protocol.value.as_str()),
        remedy: "for now, keep the record with the provider's own client, or by hand".to_owned(),
    }
    .at())
}

fn anchor(location: crate::error::Location, field: &str, note: &str) -> Anchor {
    Anchor {
        location,
        field: field.to_owned(),
        note: note.to_owned(),
    }
}
