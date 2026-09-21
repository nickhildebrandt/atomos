// SPDX-License-Identifier: Apache-2.0

//! Logical networks and their roles.
//!
//! A network has exactly one role, and the role decides everything else. Names
//! are logical — `private`, `external`, `guest` — never `eth0`: the file
//! describes networks, and which socket each one is gets decided by the
//! installer against the machine in front of it.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// One logical network.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Logical name, used everywhere else in the file to refer to this network.
    pub name: Spanned<String>,

    /// What we are on this network.
    pub role: Spanned<Role>,

    /// How the address is obtained or what it is.
    pub address: Spanned<String>,
}

/// What we are on a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// We hang off somebody else's network: DHCP, a static address, or `PPPoE`.
    Participant,
    /// We are the network: we serve DHCP, DNS and NTP on it.
    Provider,
}

/// Check every declared network.
///
/// # Errors
///
/// Returns the first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, networks: &[Network]) -> Result<(), ConfigError> {
    for network in networks {
        validate_name(path, &network.name)?;
        validate_address(path, network)?;
    }
    Ok(())
}

/// Logical names are lowercase words. The restriction is not cosmetic: the name
/// becomes an interface alias and a firewall chain name, and both have opinions.
fn validate_name(path: &str, name: &Spanned<String>) -> Result<(), ConfigError> {
    let value = &name.value;
    let ok = !value.is_empty()
        && value.len() <= 15
        && value.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "networks.name".to_owned(),
        problem: "not a usable network name".to_owned(),
        expected: "1 to 15 characters of a-z, 0-9 and underscore, starting with a letter"
            .to_owned(),
        found: format!("{value:?}"),
        remedy: "name the network by what it is -- private, external, guest -- not by the \
                 socket it will end up on"
            .to_owned(),
    }
    .at())
}

/// `dhcp`, `pppoe`, or an address with a prefix length.
fn validate_address(path: &str, network: &Network) -> Result<(), ConfigError> {
    let value = &network.address.value;

    if matches!(value.as_str(), "dhcp" | "pppoe") {
        return Ok(());
    }
    if parse_cidr(value).is_some() {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(&network.address),
        field: "networks.address".to_owned(),
        problem: "not an address or a way of getting one".to_owned(),
        expected: "dhcp, pppoe, or an IPv4 address with a prefix length such as 192.168.10.1/24"
            .to_owned(),
        found: format!("{value:?}"),
        remedy: "an address without a prefix length does not say how large the network is"
            .to_owned(),
    }
    .at())
}

/// An IPv4 address and prefix length, as the four octets and the length.
///
/// Written out rather than taken from a crate because the answer needed is not
/// "does this parse" but "is this a sane thing to put on an interface", and the
/// checks below are the whole reason this exists.
pub(crate) fn parse_cidr(value: &str) -> Option<([u8; 4], u8)> {
    let (address, prefix) = value.split_once('/')?;
    let prefix: u8 = prefix.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mut octets = [0u8; 4];
    let mut parts = address.split('.');
    for octet in &mut octets {
        let part = parts.next()?;
        // Rejects `01`, which some parsers read as octal and others as one.
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        *octet = part.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some((octets, prefix))
}
