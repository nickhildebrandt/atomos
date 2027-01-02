// SPDX-License-Identifier: Apache-2.0

//! The names and numbers a plan holds to their protocol's rules as it is
//! read: a link's name as the kernel takes one, a VLAN id as IEEE 802.1Q
//! allows one, a vault entry's name as the vault holds one, and a country
//! as ISO 3166-1 codes one.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A link's name, as the kernel takes one (`dev_valid_name` in
/// `net/core/dev.c`): one to fifteen bytes -- `IFNAMSIZ` less the zero that
/// ends it -- none of them a slash, a colon, white space or a zero, and
/// neither `.` nor `..`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct InterfaceName(String);

impl InterfaceName {
    /// The longest name the kernel takes, in bytes.
    pub const LONGEST: usize = 15;

    /// The name, as the kernel is told it.
    #[must_use]
    pub fn word(&self) -> &str {
        &self.0
    }
}

atomos_error::error! {
    /// Why a name is no link's.
    #[error(
        "{name:?} is no link's name: a link is named with 1 to 15 bytes, none of them a slash, a \
         colon, white space or a zero, and neither `.` nor `..` (the kernel's dev_valid_name)"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unnamed {
        /// The name as it was given.
        pub name: String,
    }
}

impl TryFrom<String> for InterfaceName {
    type Error = Unnamed;

    fn try_from(name: String) -> Result<Self, Unnamed> {
        let refused = name.is_empty()
            || name.len() > Self::LONGEST
            || name == "."
            || name == ".."
            || name
                .bytes()
                .any(|byte| matches!(byte, b'/' | b':' | 0) || byte.is_ascii_whitespace());
        if refused {
            return Err(Unnamed { name });
        }
        Ok(Self(name))
    }
}

impl From<InterfaceName> for String {
    fn from(name: InterfaceName) -> Self {
        name.0
    }
}

impl fmt::Display for InterfaceName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The name of a link the plan makes for a network: the network's name and
/// `suffix`, the name shortened rather than the suffix, so that the whole
/// fits the kernel's fifteen bytes and still says what it is. The schema,
/// the settings and the plan name every such link by it (roadmap M21.1).
#[must_use]
pub fn derived(network: &str, suffix: &str) -> String {
    let room = InterfaceName::LONGEST.saturating_sub(suffix.len());
    let cut = network
        .char_indices()
        .nth(room)
        .map_or(network, |(at, _)| &network[..at]);
    format!("{cut}{suffix}")
}

/// The name of the port a `PPPoE` network's session runs over (Q-112): the
/// network's name and `_port`. The same port's name where the network
/// arrives untagged on a socket that carries a VLAN as well, and is a link
/// of its own above it (decision 0086).
#[must_use]
pub fn pppoe_port(network: &str) -> String {
    derived(network, "_port")
}

/// The name of the VLAN device a tagged `PPPoE` network's session runs over
/// (Q-121): the network's name and `_vlan`.
#[must_use]
pub fn pppoe_vlan(network: &str) -> String {
    derived(network, "_vlan")
}

/// The name of the `WireGuard` interface beside a network with a wire, which
/// an access's peers are on (Q-132): the network's name and `-wg`. No
/// network's name ends in it, so that it is never another network's; two
/// networks whose names shorten alike are refused by the configuration's
/// check.
#[must_use]
pub fn beside_the_wire(network: &str) -> String {
    derived(network, "-wg")
}

/// A VLAN id, 1 to 4094: IEEE 802.1Q reserves 0 for a frame that carries
/// a priority and no VLAN, and 4095 for the implementation's own use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct VlanId(u16);

impl VlanId {
    /// The id, as the kernel is told it.
    #[must_use]
    pub fn number(self) -> u16 {
        self.0
    }
}

atomos_error::error! {
    /// Why a number is no VLAN id.
    #[error("{0} is no VLAN id: an id is 1 to 4094 (IEEE 802.1Q reserves 0 and 4095)")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Untagged(pub u16);
}

impl TryFrom<u16> for VlanId {
    type Error = Untagged;

    fn try_from(id: u16) -> Result<Self, Untagged> {
        if (1..=4094).contains(&id) {
            Ok(Self(id))
        } else {
            Err(Untagged(id))
        }
    }
}

impl From<VlanId> for u16 {
    fn from(id: VlanId) -> Self {
        id.0
    }
}

/// A secret, named: the vault entry it is in, never the secret itself. A
/// name is 1 to 64 characters of `a-z`, `0-9`, `_` and `-`, as the vault
/// holds one (`atomos-vault`'s `format`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SecretReference(String);

impl SecretReference {
    /// The longest name of an entry, as the vault holds one.
    pub const LONGEST: usize = 64;

    /// The entry's name.
    #[must_use]
    pub fn word(&self) -> &str {
        &self.0
    }
}

atomos_error::error! {
    /// Why a name is no vault entry's: said without the name given, which may
    /// be the secret itself written where its reference belongs (C-SECRET-1).
    #[error(
        "the name is no vault entry's: an entry is named with 1 to 64 characters of a-z, 0-9, \
         underscore and hyphen"
    )]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unreferenced;
}

impl TryFrom<String> for SecretReference {
    type Error = Unreferenced;

    fn try_from(name: String) -> Result<Self, Unreferenced> {
        let named = !name.is_empty()
            && name.len() <= Self::LONGEST
            && name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-".contains(&byte)
            });
        if named {
            Ok(Self(name))
        } else {
            Err(Unreferenced)
        }
    }
}

impl From<SecretReference> for String {
    fn from(name: SecretReference) -> Self {
        name.0
    }
}

/// A country, by its ISO 3166-1 alpha-2 code: two capital letters, as the
/// kernel's regulatory core is asked for one (`NL80211_ATTR_REG_ALPHA2`).
/// The world's domain is no country: a plan that names none leaves the
/// kernel's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Country([u8; 2]);

/// The world's regulatory domain, as the kernel and the configuration say
/// it (`atomos_config::country::WORLD`): legal everywhere, the most
/// restrictive, and no country.
pub const WORLD: &str = "00";

impl Country {
    /// The country of the regulatory domain the configuration derives for
    /// a machine (`atomos_config::country::of`'s code): none for the
    /// world's, [`WORLD`], whose domain the kernel keeps without being
    /// asked.
    ///
    /// # Errors
    ///
    /// [`Uncountried`]: a code neither the world's nor a country's.
    pub fn of_domain(code: &str) -> Result<Option<Self>, Uncountried> {
        if code == WORLD {
            Ok(None)
        } else {
            Self::try_from(code.to_owned()).map(Some)
        }
    }

    /// The code, as the kernel is told it.
    #[must_use]
    pub fn code(&self) -> &str {
        // Two ASCII capital letters, by the one constructor.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

atomos_error::error! {
    /// Why a word is no country's code.
    #[error(
        "{0:?} is no country's code: a country is named by two capital letters (ISO 3166-1 alpha-2)"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Uncountried(pub String);
}

impl TryFrom<String> for Country {
    type Error = Uncountried;

    fn try_from(code: String) -> Result<Self, Uncountried> {
        match code.as_bytes() {
            [first, second] if first.is_ascii_uppercase() && second.is_ascii_uppercase() => {
                Ok(Self([*first, *second]))
            }
            _ => Err(Uncountried(code)),
        }
    }
}

impl From<Country> for String {
    fn from(country: Country) -> Self {
        country.code().to_owned()
    }
}

impl fmt::Display for Country {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        InterfaceName, SecretReference, Unreferenced, VlanId, beside_the_wire, derived, pppoe_port,
        pppoe_vlan,
    };

    #[test]
    fn a_derived_name_keeps_its_suffix_and_the_kernel_s_fifteen_bytes() {
        // Boundary values: a name that fits, one a byte too long, and one
        // far too long, each cut before its suffix and never after it.
        assert_eq!(pppoe_port("external"), "external_port");
        assert_eq!(pppoe_vlan("external"), "external_vlan");
        assert_eq!(beside_the_wire("office"), "office-wg");
        assert_eq!(pppoe_port("a_very_long_net"), "a_very_lon_port");
        assert_eq!(beside_the_wire("abcdefghijklm"), "abcdefghijkl-wg");
        assert_eq!(derived("abcdefghijk", "_0"), "abcdefghijk_0");
        for network in ["x", "exactly_ten", "a_very_long_net", "fifteen_letters"] {
            for named in [
                pppoe_port(network),
                pppoe_vlan(network),
                beside_the_wire(network),
            ] {
                assert!(
                    InterfaceName::try_from(named.clone()).is_ok(),
                    "{named} is a link's name"
                );
            }
        }
    }

    #[test]
    fn a_link_s_name_is_held_to_the_kernel_s_rules() {
        for good in ["lan", "external_port", "a", "x23456789012345", "wg-0.1"] {
            let name = InterfaceName::try_from(good.to_owned()).expect("a link's name");
            assert_eq!(name.word(), good);
            assert_eq!(name.to_string(), good);
            assert_eq!(String::from(name), good);
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a:1",
            "a b",
            "a\tb",
            "x234567890123456",
            "a\0",
        ] {
            let refused = InterfaceName::try_from(bad.to_owned()).expect_err(bad);
            assert_eq!(refused.name, bad);
            assert!(refused.to_string().contains("dev_valid_name"));
        }
    }

    #[test]
    fn a_vlan_id_is_one_to_four_thousand_and_ninety_four() {
        for good in [1, 7, 4094] {
            assert_eq!(VlanId::try_from(good).expect("an id").number(), good);
            assert_eq!(u16::from(VlanId::try_from(good).expect("an id")), good);
        }
        for bad in [0, 4095, u16::MAX] {
            let refused = VlanId::try_from(bad).expect_err("no id");
            assert_eq!(refused.0, bad);
            assert!(refused.to_string().contains("1 to 4094"));
        }
    }

    #[test]
    fn a_secret_is_named_as_the_vault_names_an_entry() {
        for good in ["pppoe_password", "wlan-office", "a", &"x".repeat(64)] {
            let name = SecretReference::try_from(good.to_owned()).expect("an entry");
            assert_eq!(name.word(), good);
            assert_eq!(String::from(name), good);
        }
        for bad in ["", "Upper", "a b", "a/b", &"x".repeat(65)] {
            let refused = SecretReference::try_from(bad.to_owned()).expect_err(bad);
            assert_eq!(refused, Unreferenced);
            assert!(
                refused
                    .to_string()
                    .starts_with("the name is no vault entry's")
            );
        }
        // A secret written where its reference belongs is not said back.
        let refused = SecretReference::try_from("Q7hunter2!".to_owned()).expect_err("no name");
        assert!(!refused.to_string().contains("hunter2"));
        assert!(!format!("{refused:?}").contains("hunter2"));
    }
}
