// SPDX-License-Identifier: Apache-2.0

//! Logical networks: what this machine is on each of them.
//!
//! Names are logical — `private`, `external`, `guest` — never `eth0`. The file
//! describes networks; which socket each one is gets decided by the installer
//! against the machine in front of it.
//!
//! A network can be a VLAN, and ideally is: then a switch can simply be
//! plugged in and several networks share one physical interface without the
//! configuration changing shape.
//!
//! IPv4 only. IPv6 is not partially supported; it is off.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use super::vault_ref::VaultRef;
use crate::error::ConfigError;

/// One logical network.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Logical name, used everywhere else in the file to refer to this network.
    pub name: Spanned<String>,

    /// What this machine is on this network.
    pub role: Spanned<Role>,

    /// `dhcp`, `pppoe`, or an address with a prefix length.
    pub address: Spanned<String>,

    /// VLAN id. Absent means the interface is used untagged.
    #[serde(default)]
    pub vlan: Option<Spanned<u16>>,

    /// Marks the network the public address comes from. At most one.
    #[serde(default)]
    pub public: bool,

    /// The subdomain this network answers under, below the instance's domain.
    /// Only a network we serve has one, because only there do we run the DNS.
    #[serde(default)]
    pub subdomain: Option<Spanned<String>>,

    /// The range handed out on this network. Only for a network we serve.
    #[serde(default)]
    pub dhcp: Option<Dhcp>,

    /// A wireless network to join. Only for a network somebody else runs.
    #[serde(default)]
    pub wlan: Option<Wlan>,
}

/// What this machine is on a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Somebody else runs this network and we are on it.
    Consumer,
    /// We run this network: we address it, serve DHCP and answer DNS.
    Provider,
}

/// The addresses handed out on a network we serve.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dhcp {
    /// First and last address, inclusive: `192.168.10.100-192.168.10.200`.
    pub range: Spanned<String>,
}

/// A wireless network to join.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wlan {
    /// The network name as it is broadcast.
    pub ssid: Spanned<String>,

    /// The passphrase, as a vault reference. Never the passphrase itself.
    pub passphrase: Spanned<VaultRef>,
}

/// Check every declared network on its own terms.
///
/// # Errors
///
/// Returns the first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, networks: &[Network]) -> Result<(), ConfigError> {
    for network in networks {
        validate_name(path, &network.name)?;
        validate_address(path, network)?;
        if let Some(vlan) = &network.vlan {
            validate_vlan(path, vlan)?;
        }
        if let Some(subdomain) = &network.subdomain {
            validate_label(path, subdomain, "networks.subdomain")?;
        }
        if let Some(dhcp) = &network.dhcp {
            validate_range(path, &dhcp.range)?;
        }
        if let Some(wlan) = &network.wlan {
            validate_ssid(path, &wlan.ssid)?;
        }
    }
    Ok(())
}

/// Logical names are lowercase words. The restriction is not cosmetic: the
/// name becomes an interface alias and a firewall chain name, and both have
/// opinions about length and character set.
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
    if matches!(value.as_str(), "dhcp" | "pppoe") || parse_cidr(value).is_some() {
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

/// 802.1Q: 1 to 4094. Zero and 4095 are reserved.
fn validate_vlan(path: &str, vlan: &Spanned<u16>) -> Result<(), ConfigError> {
    if (1..=4094).contains(&vlan.value) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(vlan),
        field: "networks.vlan".to_owned(),
        problem: "not a usable VLAN id".to_owned(),
        expected: "1 to 4094".to_owned(),
        found: vlan.value.to_string(),
        remedy: "0 and 4095 are reserved by 802.1Q; leave the field out for an untagged \
                 interface"
            .to_owned(),
    }
    .at())
}

/// A single DNS label: letters, digits and hyphens, not at the ends.
fn validate_label(path: &str, label: &Spanned<String>, field: &str) -> Result<(), ConfigError> {
    let value = &label.value;
    let ok = !value.is_empty()
        && value.len() <= 63
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(label),
        field: field.to_owned(),
        problem: "not a usable DNS label".to_owned(),
        expected: "one label of a-z, 0-9 and hyphen, at most 63 characters".to_owned(),
        found: format!("{value:?}"),
        remedy: "write the label alone; it is placed under the instance's domain, so a dot \
                 here would make a name nobody declared"
            .to_owned(),
    }
    .at())
}

/// `first-last`, both IPv4 addresses without a prefix length.
fn validate_range(path: &str, range: &Spanned<String>) -> Result<(), ConfigError> {
    if parse_range(&range.value).is_some() {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(range),
        field: "networks.dhcp.range".to_owned(),
        problem: "not a usable address range".to_owned(),
        expected: "first and last address: 192.168.10.100-192.168.10.200".to_owned(),
        found: format!("{:?}", range.value),
        remedy: "both ends are plain addresses, and the first must not be above the last"
            .to_owned(),
    }
    .at())
}

/// 1 to 32 octets, and printable: an SSID with a control character in it is
/// not something anybody typed on purpose.
fn validate_ssid(path: &str, ssid: &Spanned<String>) -> Result<(), ConfigError> {
    let value = &ssid.value;
    let ok = !value.is_empty() && value.len() <= 32 && !value.chars().any(char::is_control);
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(ssid),
        field: "networks.wlan.ssid".to_owned(),
        problem: "not a usable SSID".to_owned(),
        expected: "1 to 32 bytes, printable".to_owned(),
        found: format!("{value:?}"),
        remedy: "the SSID is what the access point broadcasts; copy it exactly".to_owned(),
    }
    .at())
}

/// An IPv4 address and prefix length, as the four octets and the length.
///
/// Written out rather than taken from a crate because the question is not
/// "does this parse" but "is this a sane thing to put on an interface", and
/// the rejections below are the whole reason it exists.
#[must_use]
pub fn parse_cidr(value: &str) -> Option<([u8; 4], u8)> {
    let (address, prefix) = value.split_once('/')?;
    let prefix: u8 = prefix.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    Some((parse_octets(address)?, prefix))
}

/// Four dotted octets, rejecting a leading zero — which some parsers read as
/// octal and others as decimal, and an address that means two things is worse
/// than one that means nothing.
#[must_use]
pub fn parse_octets(value: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut parts = value.split('.');
    for octet in &mut octets {
        let part = parts.next()?;
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        *octet = part.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(octets)
}

/// `first-last`, as two addresses in host order, first not above last.
#[must_use]
pub fn parse_range(value: &str) -> Option<(u32, u32)> {
    let (first, last) = value.split_once('-')?;
    let first = u32::from_be_bytes(parse_octets(first)?);
    let last = u32::from_be_bytes(parse_octets(last)?);
    (first <= last).then_some((first, last))
}
