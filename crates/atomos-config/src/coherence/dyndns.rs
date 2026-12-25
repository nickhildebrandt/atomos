// SPDX-License-Identifier: Apache-2.0

//! `DynDNS` against the rest of the file (Q-135): the domain it keeps, and a way
//! to the address it keeps it at.

use super::{Anchor, Contradiction, Error, location};
use crate::schema::Config;
use crate::schema::dyndns::Dyndns;

/// Check the block against the rest of the file.
///
/// # Errors
///
/// Returns the first [`Error::Contradiction`] found.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    let Some(dyndns) = &config.dyndns else {
        return Ok(());
    };
    a_domain_to_keep(path, config, dyndns)?;
    a_way_to_the_address(path, config, dyndns)
}

/// The name kept is the instance's one domain (Q-135), which is no field of
/// the block.
fn a_domain_to_keep(path: &str, config: &Config, dyndns: &Dyndns) -> Result<(), Error> {
    if config.domain.is_some() {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: "DynDNS keeps the instance's domain pointing at its address, and the instance \
                  has no domain"
            .to_owned(),
        primary: anchor(
            location(&dyndns.protocol),
            crate::expectations::dyndns::field_of(dyndns.protocol.value),
            "kept here",
        ),
        related: Vec::new(),
        remedy: "write `domain:`, the one name of the instance, inside and out -- the name the \
                 provider's record is"
            .to_owned(),
    }
    .at())
}

/// The address is the exposed network's own, or what `address_from` answers;
/// a machine with neither has none to keep.
fn a_way_to_the_address(path: &str, config: &Config, dyndns: &Dyndns) -> Result<(), Error> {
    let public = config
        .networks
        .iter()
        .any(|network| network.marked_exposed().is_some());
    if public || dyndns.address_from.is_some() {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: "DynDNS keeps the public address, and nothing says where it comes from".to_owned(),
        primary: anchor(
            location(&dyndns.protocol),
            crate::expectations::dyndns::field_of(dyndns.protocol.value),
            "kept here",
        ),
        related: Vec::new(),
        remedy: "write `internet: exposed` on the network the internet reaches this machine \
                 by -- its address is the one kept -- or, behind somebody else's NAT \
                 (`internet: outbound`), say where to ask with `address_from`"
            .to_owned(),
    }
    .at())
}

fn anchor(location: crate::error::Location, field: &str, note: &str) -> Anchor {
    Anchor {
        file: None,
        location,
        field: field.to_owned(),
        note: note.to_owned(),
    }
}
