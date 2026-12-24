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
//! - **Its address** is one of the local network's ([`is_local`]): a
//!   private, shared or link-local IPv4 address, or a unique local IPv6
//!   one. A record that names another is passed over: a browse is answered
//!   by anybody on the network, and the service is no way to reach the
//!   internet -- a public address, which no scanner on the local network
//!   has -- nor this machine's own services: no address of this machine's
//!   own ([`is_own`]), loopback or one of its interfaces', which only a
//!   test's discovery admits. An IPv6 link-local address needs its
//!   interface named, which an `https` address cannot carry, and is passed
//!   over too.
//! - **TLS is preferred** (SC-14): where a device answers under both
//!   services, `_uscans` is taken. One that answers only under `_uscan` is
//!   listed, as not secure, so that an app can say why it is not used.
//! - **The path** of its eSCL resources is its TXT record's `rs`, `eSCL`
//!   where it names none and the root where it is empty, held to the
//!   characters of a path's segments.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr as _;

use atomos_dns::name::Name;
use atomos_mdns::browse::Instance;

/// The DNS-SD service of eSCL over TLS.
pub const SECURE: &str = "_uscans._tcp.local";

/// The DNS-SD service of eSCL over plain HTTP.
pub const PLAIN: &str = "_uscan._tcp.local";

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

/// Whether `address` is one of the local network's, as a scanner's is.
#[must_use]
pub fn is_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let [first, second, ..] = address.octets();
            address.is_private()
                || address.is_link_local()
                // The shared address space of carrier-grade NAT, RFC 6598.
                || (first == 100 && (64..128).contains(&second))
        }
        IpAddr::V6(address) => address.is_unique_local(),
    }
}

/// Whether `address` is one of this machine's own, at the moment it is
/// asked: the kernel binds a socket only to an address of its own
/// interfaces (`EADDRNOTAVAIL` for any other), so a bind to its port 0 is
/// the kernel's word, with no list of interfaces read and kept. A machine
/// that lets a program bind any address (`ip_nonlocal_bind`, a socket's
/// `IP_FREEBIND`, neither of which the service sets) would call every
/// address its own, and the service would speak to no scanner: it fails
/// closed.
#[must_use]
pub fn is_own(address: IpAddr) -> bool {
    std::net::UdpSocket::bind((address, 0)).is_ok()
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
    let address = instance
        .addresses
        .iter()
        .copied()
        .filter(|address| admits(*address))
        // IPv4 first, where a device has both: no interface to name.
        .min_by_key(|address| (address.is_ipv6(), *address))?;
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
    use atomos_mdns::browse::Instance;
    use proptest::prelude::{any, proptest};

    use super::{PLAIN, SECURE, Scanner, is_id, is_local, scanners};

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
    fn the_local_network_is_its_private_shared_and_link_local_addresses() {
        for local in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "fd12::1",
        ] {
            assert!(is_local(local.parse().expect("an address")), "{local}");
        }
        for far in [
            "8.8.8.8",
            "100.128.0.1",
            "100.63.0.1",
            "fe80::1",
            "2001:db8::1",
            "127.0.0.1",
            "::1",
        ] {
            assert!(!is_local(far.parse().expect("an address")), "{far}");
        }
    }

    #[test]
    fn this_machine_s_own_addresses_are_its_own_and_no_other_is() {
        use super::is_own;
        assert!(is_own("127.0.0.1".parse().expect("an address")));
        assert!(
            is_own("127.0.0.2".parse().expect("an address")),
            "all of 127/8 is the loopback's"
        );
        // The address this machine sends from: a datagram socket connected
        // sends nothing, and says the source the kernel's route gives it.
        let probe = std::net::UdpSocket::bind(("0.0.0.0", 0)).expect("a socket");
        probe.connect(("192.0.2.1", 9)).expect("a route out");
        let source = probe.local_addr().expect("its address").ip();
        assert!(is_own(source), "{source}");
        // Documentation's addresses (RFC 5737, RFC 3849) are nobody's.
        assert!(!is_own("192.0.2.1".parse().expect("an address")));
        assert!(!is_own("2001:db8::1".parse().expect("an address")));
    }

    #[test]
    fn an_id_is_held_to_its_length_and_alphabet() {
        assert!(is_id("uuid:00000000-0000-1000-8000-001912000000"));
        assert!(!is_id(""));
        assert!(!is_id(&"a".repeat(129)));
        assert!(is_id(&"a".repeat(128)));
        assert!(!is_id("a/b"));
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
