// SPDX-License-Identifier: Apache-2.0

//! The scanners a DNS-SD browse found: each instance of `_uscans._tcp` and
//! `_uscan._tcp` made a scanner the service can name, reach and judge, the
//! instances of one device made one scanner (decision 0224).
//!
//! - **Its id** is the device's own UUID, from its TXT record's `UUID` key,
//!   where it gives one that reads as a UUID: the same device under both
//!   services, and under a new address, is the same scanner, and the key a
//!   person confirmed for it stays its key. A device that gives none is
//!   named by its instance's name, hashed: the name may hold any
//!   character, and an id holds only those [`is_id`] takes.
//! - **Its address** is the one `atomos-mdns` decides it is reached at
//!   ([`atomos_mdns::admission::reachable`], roadmap M12.75): one the
//!   service's admission takes -- the local network's and never this
//!   machine's own ([`atomos_mdns::admission::admits`]), which only a
//!   test's discovery widens --, IPv4 first, never an IPv6 link-local
//!   one. An instance with no such address is passed over.
//! - **TLS is preferred** (SC-14): where a device answers under both
//!   services, `_uscans` is taken. One that answers only under `_uscan` is
//!   listed, as not secure, so that an app can say why it is not used.
//! - **The path** of its eSCL resources is its TXT record's `rs`, `eSCL`
//!   where it names none and the root where it is empty, held to the
//!   characters of a path's segments.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr as _;
use std::sync::LazyLock;

use atomos_dns::name::Name;
use atomos_ip_address::{Family, LOCAL_NETWORK, Prefix};
use atomos_mdns::admission;
use atomos_mdns::browse::Instance;

/// The DNS-SD service of eSCL over TLS.
pub const SECURE: &str = "_uscans._tcp.local";

/// The DNS-SD service of eSCL over plain HTTP.
pub const PLAIN: &str = "_uscan._tcp.local";

/// A multicast group, by its address (RFC 5771, RFC 4291 section 2.7).
/// Only [`Group::new`] makes one, and it makes none of another address,
/// at compile time in a constant as [`Prefix::block`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Group(IpAddr);

impl Group {
    /// The group at `address`.
    ///
    /// # Panics
    ///
    /// Where `address` is no multicast address, of `224.0.0.0/4` or
    /// `ff00::/8`; in a constant, the compiler's error.
    #[must_use]
    pub const fn new(address: IpAddr) -> Self {
        assert!(
            address.is_multicast(),
            "a group's address is a multicast address"
        );
        Self(address)
    }

    /// Its address, whose family is the group's.
    #[must_use]
    pub const fn address(self) -> IpAddr {
        self.0
    }
}

impl std::fmt::Display for Group {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// The local networks: those a scanner is reached at -- the blocks of the
/// scopes atomos-mdns's admission takes as the local network's
/// ([`atomos_ip_address::LOCAL_NETWORK`]: private, shared and link-local,
/// of IPv4 and of IPv6), in order of their addresses. IPv6's link-local
/// network is among them, which a browse's answers come from, and no
/// scanner is reached at an address of it: one needs its interface named
/// ([`atomos_ip_address::zoned`]), which an `https` address cannot carry
/// ([`atomos_mdns::admission::reachable`]). What the service's unit holds
/// its reach to (`IPAddressAllow=`, roadmap M22.96) and the firewall lets
/// a browse's answers in from, beside [`MDNS_GROUPS`].
pub static LOCAL_NETWORKS: LazyLock<Vec<Prefix>> = LazyLock::new(|| {
    [Family::Ipv4, Family::Ipv6]
        .into_iter()
        .flat_map(|family| {
            atomos_ip_address::blocks(family, |scope, _| LOCAL_NETWORK.contains(&scope))
        })
        .collect()
});

/// The multicast DNS groups a browse asks at (RFC 6762 section 3), as
/// atomos-mdns asks them: the one multicast the service sends.
pub const MDNS_GROUPS: [Group; 2] = [
    Group::new(atomos_mdns::browse::MULTICAST.ip()),
    Group::new(atomos_mdns::browse::MULTICAST_V6.ip()),
];

/// The longest name of a scanner kept, in characters.
const MOST_NAME: usize = 128;

/// A scanner found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scanner {
    /// What the service names it by.
    pub id: String,
    /// What a person calls it: the device's model, or its instance's name.
    pub name: String,
    /// Where it is reached.
    pub address: SocketAddr,
    /// The path of its eSCL resources, without a slash at either end:
    /// empty at the root.
    pub resources: String,
    /// Whether it speaks TLS.
    pub secure: bool,
}

impl Scanner {
    /// The base of its eSCL resources' addresses.
    #[must_use]
    pub fn base(&self) -> String {
        let scheme = if self.secure { "https" } else { "http" };
        format!("{scheme}://{}/{}", self.address, self.resources)
    }
}

/// Whether `id` is one the service makes: at least one and at most
/// [`crate::interface::MOST_ID`] characters, each an ASCII letter or digit,
/// `-`, `.` or `:`.
#[must_use]
pub fn is_id(id: &str) -> bool {
    (1..=crate::interface::MOST_ID).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':'))
}

/// The scanners `instances` describe, by their ids, at the addresses
/// `admits` takes.
#[must_use]
pub fn scanners(
    instances: &[Instance],
    admits: &dyn Fn(IpAddr) -> bool,
) -> BTreeMap<String, Scanner> {
    let mut found: BTreeMap<String, Scanner> = BTreeMap::new();
    for scanner in instances
        .iter()
        .filter_map(|instance| scanner(instance, admits))
    {
        match found.get(&scanner.id) {
            Some(known) if known.secure || !scanner.secure => {}
            _ => {
                found.insert(scanner.id.clone(), scanner);
            }
        }
    }
    found
}

/// The scanner `instance` describes, where it is one the service can use.
fn scanner(instance: &Instance, admits: &dyn Fn(IpAddr) -> bool) -> Option<Scanner> {
    let secure = if instance.service == Name::from_str(SECURE).ok()? {
        true
    } else if instance.service == Name::from_str(PLAIN).ok()? {
        false
    } else {
        return None;
    };
    let address = admission::reachable(&instance.addresses, admits)?;
    let resources = instance
        .text
        .value_text("rs")
        .unwrap_or_else(|| "eSCL".to_owned());
    let resources = resources.trim_matches('/').to_owned();
    // An empty path is the root: the scanner's eSCL at its address itself.
    if !resources.is_empty() && !resources.split('/').all(is_segment) {
        return None;
    }
    let id = instance
        .text
        .value_text("uuid")
        .and_then(|uuid| uuid_of(&uuid))
        .unwrap_or_else(|| named(&instance.name.to_string()));
    let name = instance
        .text
        .value_text("ty")
        .filter(|model| !model.trim().is_empty())
        .unwrap_or_else(|| instance.instance.clone());
    Some(Scanner {
        id,
        name: printable(&name),
        address: SocketAddr::new(address, instance.port),
        resources,
        secure,
    })
}

/// Whether `segment` is one segment of a path an eSCL device names: at
/// least one character, each a letter, a digit, `-`, `_` or `.`, and not a
/// step up or nowhere.
fn is_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// The id of a device whose TXT record names `uuid`, where it reads as a
/// UUID -- 32 hexadecimal digits in its five groups, an `urn:uuid:` before
/// them allowed -- in lower case.
fn uuid_of(uuid: &str) -> Option<String> {
    let uuid = uuid.trim();
    let uuid = uuid
        .get(..9)
        .filter(|prefix| prefix.eq_ignore_ascii_case("urn:uuid:"))
        .map_or(uuid, |_| &uuid[9..]);
    let groups: Vec<&str> = uuid.split('-').collect();
    let lengths: Vec<usize> = groups.iter().map(|group| group.len()).collect();
    let digits = groups
        .iter()
        .all(|group| group.bytes().all(|byte| byte.is_ascii_hexdigit()));
    (lengths == [8, 4, 4, 4, 12] && digits).then(|| format!("uuid:{}", uuid.to_ascii_lowercase()))
}

/// The id of a device that names no UUID: its instance's whole name,
/// hashed, so that any name makes an id of the alphabet ids take.
fn named(name: &str) -> String {
    let digest = atomos_cryptography::digest::sha256(name.as_bytes());
    format!("name:{}", hex::encode(&digest[..16]))
}

/// `text` as a person is shown it: its control characters left out, at
/// most [`MOST_NAME`] characters of it.
pub(crate) fn printable(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .take(MOST_NAME)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::str::FromStr as _;

    use atomos_dns::name::Name;
    use atomos_mdns::admission::{self, is_local};
    use atomos_mdns::browse::Instance;
    use proptest::prelude::{any, proptest};

    use super::{Group, PLAIN, SECURE, Scanner, is_id, scanners};

    /// An instance of `service` named `instance`, at `addresses`, with the
    /// TXT strings `text`.
    fn instance(service: &str, instance: &str, addresses: &[IpAddr], text: &[&str]) -> Instance {
        let service = Name::from_str(service).expect("a service");
        Instance {
            name: Name::below(instance.as_bytes(), &service).expect("a name"),
            instance: instance.to_owned(),
            service,
            host: Name::from_str("scanner.local").expect("a host"),
            port: 443,
            addresses: addresses.to_vec(),
            text: atomos_mdns::text::read(
                &text
                    .iter()
                    .map(|string| string.as_bytes().to_vec())
                    .collect::<Vec<_>>(),
            )
            .expect("a TXT record"),
        }
    }

    const UUID: &str = "UUID=00000000-0000-1000-8000-001912000000";
    const LAN: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));

    #[test]
    fn a_device_found_under_both_services_is_one_scanner_over_tls() {
        for order in [[SECURE, PLAIN], [PLAIN, SECURE]] {
            let found = scanners(
                &[
                    instance(
                        order[0],
                        "Canon LiDE 400",
                        &[LAN],
                        &[UUID, "ty=Canon LiDE 400"],
                    ),
                    instance(
                        order[1],
                        "Canon LiDE 400",
                        &[LAN],
                        &[UUID, "ty=Canon LiDE 400"],
                    ),
                ],
                &is_local,
            );
            assert_eq!(
                found.values().collect::<Vec<_>>(),
                [&Scanner {
                    id: "uuid:00000000-0000-1000-8000-001912000000".to_owned(),
                    name: "Canon LiDE 400".to_owned(),
                    address: SocketAddr::new(LAN, 443),
                    resources: "eSCL".to_owned(),
                    secure: true,
                }]
            );
        }
    }

    #[test]
    fn a_device_found_only_without_tls_is_listed_as_not_secure() {
        let found = scanners(
            &[instance(PLAIN, "MFP", &[LAN], &[UUID, "rs=/eSCL/"])],
            &is_local,
        );
        let scanner = found.values().next().expect("a scanner");
        assert!(!scanner.secure);
        assert_eq!(scanner.base(), "http://192.168.1.20:443/eSCL");
        assert_eq!(scanner.name, "MFP");
    }

    #[test]
    fn a_device_whose_path_is_empty_has_its_escl_at_the_root() {
        for rs in ["rs=", "rs=/"] {
            let found = scanners(&[instance(SECURE, "MFP", &[LAN], &[UUID, rs])], &is_local);
            let scanner = found.values().next().expect("a scanner");
            assert_eq!(scanner.resources, "", "{rs}");
            assert_eq!(scanner.base(), "https://192.168.1.20:443/", "{rs}");
        }
    }

    #[test]
    fn a_device_without_a_uuid_is_named_by_its_instance_hashed() {
        let found = scanners(
            &[
                instance(SECURE, "B\u{fc}ro\u{7}drucker", &[LAN], &["UUID=not-one"]),
                instance(SECURE, "Keller", &[LAN], &[]),
            ],
            &is_local,
        );
        let ids: Vec<&String> = found.keys().collect();
        assert_eq!(ids.len(), 2);
        assert!(
            ids.iter().all(|id| id.starts_with("name:") && is_id(id)),
            "{ids:?}"
        );
        let names: Vec<&str> = found
            .values()
            .map(|scanner| scanner.name.as_str())
            .collect();
        assert!(names.contains(&"B\u{fc}rodrucker"), "{names:?}");
        assert_eq!(
            scanners(
                &[instance(
                    SECURE,
                    "x",
                    &[LAN],
                    &["UUID=urn:uuid:00000000-0000-1000-8000-0019120000AB"]
                )],
                &is_local
            )
            .keys()
            .collect::<Vec<_>>(),
            ["uuid:00000000-0000-1000-8000-0019120000ab"]
        );
    }

    #[test]
    fn an_address_outside_the_local_network_or_a_strange_path_is_passed_over() {
        let public = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let link_local_six = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        assert!(
            scanners(
                &[instance(SECURE, "far", &[public, link_local_six], &[UUID])],
                &is_local
            )
            .is_empty()
        );
        assert!(
            scanners(
                &[instance(SECURE, "up", &[LAN], &[UUID, "rs=../admin"])],
                &is_local
            )
            .is_empty()
        );
        assert!(
            scanners(
                &[instance(SECURE, "q", &[LAN], &[UUID, "rs=eSCL?x"])],
                &is_local
            )
            .is_empty()
        );
        assert!(
            scanners(
                &[instance(SECURE, "dot", &[LAN], &[UUID, "rs=."])],
                &is_local
            )
            .is_empty()
        );
        assert!(
            scanners(
                &[instance("_ipp._tcp.local", "printer", &[LAN], &[UUID])],
                &is_local
            )
            .is_empty()
        );
        let both = scanners(
            &[instance(
                SECURE,
                "both",
                &[IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 5)), LAN],
                &[UUID],
            )],
            &is_local,
        );
        assert_eq!(
            both.values().next().map(|scanner| scanner.address.ip()),
            Some(LAN)
        );
    }

    #[test]
    fn an_id_is_held_to_its_length_and_alphabet() {
        assert!(is_id("uuid:00000000-0000-1000-8000-001912000000"));
        assert!(!is_id(""));
        assert!(!is_id(&"a".repeat(129)));
        assert!(is_id(&"a".repeat(128)));
        assert!(!is_id("a/b"));
    }

    /// Requirement: the local networks and the multicast DNS groups are
    /// written as systemd's `IPAddressAllow=` and nftables read them, each
    /// the network its RFC names. Technique: exhaustive over the two lists.
    /// Oracle: specification -- RFC 1918 section 3, RFC 6598 section 7, RFC
    /// 3927 section 2.1, RFC 4193 section 3.1 and RFC 4291 section 2.5.6
    /// for the networks, RFC 6762 section 3 for the groups.
    #[test]
    fn the_local_networks_and_groups_are_written_as_their_rfcs_name_them() {
        assert_eq!(
            super::LOCAL_NETWORKS
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "10.0.0.0/8",
                "100.64.0.0/10",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "fc00::/7",
                "fe80::/10",
            ]
        );
        assert_eq!(
            super::MDNS_GROUPS.map(|group| group.to_string()),
            ["224.0.0.251", "ff02::fb"]
        );
        assert_eq!(
            super::MDNS_GROUPS.map(|group| group.address().is_ipv6()),
            [false, true]
        );
    }

    /// Whether `address` is of the local network as the standard library
    /// classifies the same RFCs' networks, sharing no code with the
    /// service's list: private, shared (RFC 6598, by its octets: the
    /// library has no stable test of it), link-local, unique local.
    fn local_by_the_library(address: IpAddr) -> bool {
        match address {
            IpAddr::V4(four) => {
                let [first, second, ..] = four.octets();
                four.is_private() || four.is_link_local() || (first == 100 && second & 0xc0 == 64)
            }
            IpAddr::V6(six) => six.is_unique_local() || six.is_unicast_link_local(),
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: the unit's reach (`IPAddressAllow=`) holds every
        /// address of the local network and no other: the networks the
        /// service's unit and the firewall are written from are exactly
        /// those atomos-mdns's admission takes as the local network's
        /// (roadmap M12.75, M22.96). Technique: property, over every
        /// address of both families. Oracle: reference -- the standard
        /// library's classification of the same RFCs' networks, which
        /// shares no code with the list or the admission.
        #[test]
        fn the_listed_networks_are_exactly_those_the_admission_takes_as_local(
            v4 in any::<u32>(),
            v6 in any::<u128>(),
        ) {
            for address in [
                IpAddr::V4(Ipv4Addr::from(v4)),
                IpAddr::V6(Ipv6Addr::from(v6)),
            ] {
                let listed = super::LOCAL_NETWORKS.iter().any(|network| network.contains(address));
                proptest::prop_assert_eq!(listed, local_by_the_library(address), "{}", address);
                proptest::prop_assert_eq!(is_local(address), listed, "{}", address);
            }
        }
    }

    /// Requirement: each local network holds its first and last address
    /// and neither neighbour, and no scanner is reached at an address of
    /// IPv6's link-local one, whose answers the unit admits: its zone
    /// cannot be named in an `https` address (decision 0224; the rule
    /// [`atomos_ip_address::zoned`] names). Technique: boundary, both ends
    /// of each prefix and the value beyond each. Oracle: specification --
    /// each RFC's range, written out, and RFC 4007 section 6.
    #[test]
    fn the_edges_of_each_local_network_are_in_it_and_their_neighbours_are_not() {
        let listed = |address: IpAddr| {
            super::LOCAL_NETWORKS
                .iter()
                .any(|network| network.contains(address))
        };
        for (inside, outside) in [
            ("10.0.0.0", "9.255.255.255"),
            ("10.255.255.255", "11.0.0.0"),
            ("172.16.0.0", "172.15.255.255"),
            ("172.31.255.255", "172.32.0.0"),
            ("192.168.0.0", "192.167.255.255"),
            ("192.168.255.255", "192.169.0.0"),
            ("100.64.0.0", "100.63.255.255"),
            ("100.127.255.255", "100.128.0.0"),
            ("169.254.0.0", "169.253.255.255"),
            ("169.254.255.255", "169.255.0.0"),
            ("fc00::", "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::"),
            ("fe80::", "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fec0::"),
        ] {
            let (inside, outside) = (
                IpAddr::from_str(inside).expect("an address"),
                IpAddr::from_str(outside).expect("an address"),
            );
            assert!(listed(inside), "{inside}");
            assert!(!listed(outside), "{outside}");
        }
        // IPv6's link-local network: admitted as local, and reached never,
        // whatever an admission takes.
        let link_local = IpAddr::from_str("fe80::20").expect("an address");
        assert!(is_local(link_local));
        assert_eq!(
            admission::reachable(&[link_local], &|_| true),
            None,
            "{link_local}"
        );
        let scanners = scanners(&[instance(SECURE, "x", &[link_local], &[])], &is_local);
        assert!(scanners.is_empty(), "{scanners:?}");
    }

    /// Requirement: no group is made of an address that is no multicast
    /// one. Technique: boundary -- the last address before and the first
    /// after each family's multicast range. Oracle: specification, RFC 5771
    /// section 3 and RFC 4291 section 2.7.
    #[test]
    fn a_group_is_a_multicast_address_and_nothing_else() {
        for group in ["224.0.0.0", "239.255.255.255", "ff00::"] {
            let address = IpAddr::from_str(group).expect("an address");
            assert_eq!(Group::new(address).address(), address);
        }
        for address in [
            "223.255.255.255",
            "240.0.0.0",
            "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let address = IpAddr::from_str(address).expect("an address");
            let refused = std::panic::catch_unwind(|| Group::new(address)).expect_err("no group");
            assert_eq!(
                refused.downcast_ref::<&str>().copied(),
                Some("a group's address is a multicast address"),
                "{address}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_scanner_found_has_an_id_the_interface_takes(
            name in any::<String>(),
            uuid in any::<String>(),
            model in any::<String>(),
        ) {
            let text = [format!("UUID={uuid}"), format!("ty={model}")];
            let text: Vec<&str> = text.iter().map(String::as_str).collect();
            let service = Name::from_str(SECURE).expect("the service");
            if let Ok(name) = Name::below(name.as_bytes(), &service) {
                let mut found = instance(SECURE, "x", &[LAN], &text);
                found.name = name;
                for scanner in scanners(&[found], &is_local).values() {
                    proptest::prop_assert!(is_id(&scanner.id));
                    proptest::prop_assert!(scanner.name.chars().all(|character| !character.is_control()));
                }
            }
        }
    }
}
