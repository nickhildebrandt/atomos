// SPDX-License-Identifier: Apache-2.0

//! Where a machine asks: its resolvers, and the answers it checks.

use atomos_config::error::Error;

use super::{SERVED, SERVING, on_served};
use crate::common::projects::on;

/// A machine's file with a served network, so that a `dns` block is in
/// place, and the vault serving one needs.
fn with_dns(upstream: &str) -> String {
    format!("{SERVING}dns:\n  upstream: {upstream}\n")
}

#[test]
fn no_resolvers_point_at_the_block_they_are_missing_from() {
    // An empty list has no line of its own; the block it is in does.
    let invalid = match on(SERVED, &with_dns("[]")) {
        Err(Error::Invalid(invalid)) => *invalid,
        other => panic!("expected no resolver to be refused, got {other:?}"),
    };
    assert_eq!(invalid.field, "dns.upstream");
    let dns = with_dns("[]")
        .lines()
        .position(|line| line == "dns:")
        .expect("the block");
    assert_eq!(
        usize::try_from(invalid.location.line).expect("a line"),
        dns + 2,
        "the line after `dns:`: {invalid}"
    );
}

#[test]
fn one_resolver_is_not_resilience() {
    let invalid = match on(SERVED, &with_dns("[9.9.9.9]")) {
        Err(Error::Invalid(invalid)) => *invalid,
        other => panic!("expected one resolver to be refused, got {other:?}"),
    };
    assert_eq!(invalid.field, "dns.upstream");
    assert!(invalid.problem.contains("not resilience"), "{invalid:?}");
    assert!(
        invalid.remedy.contains("single point of failure"),
        "{invalid:?}"
    );
}

#[test]
fn an_empty_list_is_refused_like_a_short_one() {
    // And says so without a line to point at, which is the case that would
    // otherwise panic looking for one.
    let invalid = match on(SERVED, &with_dns("[]")) {
        Err(Error::Invalid(invalid)) => *invalid,
        other => panic!("expected an empty list to be refused, got {other:?}"),
    };
    assert_eq!(invalid.field, "dns.upstream");
}

#[test]
fn a_resolver_is_an_address_a_query_can_be_sent_to() {
    for (bad, expected) in [
        ("[dns.example.com, 9.9.9.9]", "not an IPv4 address"),
        ("[127.0.0.1, 9.9.9.9]", "loopback"),
        ("[0.0.0.0, 9.9.9.9]", "not an address"),
        ("[224.0.0.1, 9.9.9.9]", "multicast"),
        ("[255.255.255.255, 9.9.9.9]", "multicast"),
    ] {
        let invalid = match on(SERVED, &with_dns(bad)) {
            Err(Error::Invalid(invalid)) => *invalid,
            other => panic!("expected {bad} to be refused, got {other:?}"),
        };
        assert!(
            invalid.problem.contains(expected),
            "for {bad}: {}",
            invalid.problem
        );
    }
}

#[test]
fn two_ordinary_resolvers_are_accepted() {
    let config = on(SERVED, &with_dns("[9.9.9.9, 149.112.112.112]")).expect("should parse");
    let dns = config.dns.expect("the block is there").value;
    assert_eq!(dns.upstream.len(), 2);
    assert_eq!(dns.upstream[0].value, "9.9.9.9");
}

#[test]
fn a_resolver_on_a_network_of_somebody_s_own_is_not_the_internet() {
    // RFC 1918's three, the carriers' shared space (RFC 6598) and link-local,
    // each to its edges, and the addresses just outside them.
    let only_the_internet = |resolver: &str| {
        // Beside a resolver atomos does not know, the name they prove is
        // the file's to write; Quad9's pair proves its own.
        let tls_name = if resolver == "149.112.112.112" {
            ""
        } else {
            "  tls_name: none\n"
        };
        on_served(&format!(
            "dns:\n  upstream: [{resolver}, 9.9.9.9]\n{tls_name}"
        ))
        .expect("accepted")
        .dns
        .expect("a block")
        .value
        .asks_only_the_internet()
    };
    for private in [
        "10.0.0.1",
        "192.168.0.1",
        "169.254.1.1",
        "172.16.0.1",
        "172.31.255.254",
        "100.64.0.1",
        "100.127.255.254",
    ] {
        assert!(!only_the_internet(private), "{private}");
    }
    for public in [
        "149.112.112.112",
        "172.15.255.254",
        "172.32.0.1",
        "100.63.255.254",
        "100.128.0.1",
        "171.16.0.1",
        "101.64.0.1",
    ] {
        assert!(only_the_internet(public), "{public}");
    }
}

#[test]
fn answers_are_checked_unless_the_file_says_otherwise() {
    let dns = |block: &str| {
        on_served(&format!(
            "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n{block}"
        ))
    };
    let validates = |block: &str| {
        dns(block)
            .expect("accepted")
            .dns
            .expect("a block")
            .value
            .validates()
    };
    assert!(validates(""));
    assert!(!validates("  dnssec: false\n"));
    // The standard written states nothing, and is turned away (D6).
    let Err(Error::Invalid(written)) = dns("  dnssec: true\n") else {
        panic!("the standard written, taken");
    };
    assert_eq!(written.field, "dns.dnssec");
    assert!(
        written.problem.contains("the standard written"),
        "{written}"
    );
}

/// The gateway's `dns` block, its resolvers `upstream` and its lines
/// `more` after them.
fn asking(upstream: &str, more: &str) -> Result<atomos_config::schema::Config, Error> {
    on(
        SERVED,
        &format!("{SERVING}dns:\n  upstream: {upstream}\n{more}"),
    )
}

#[test]
fn the_name_resolvers_atomos_knows_prove_follows_and_is_never_written() {
    // M3.55: the resolvers' certificates' name, derived from addresses
    // atomos knows, at the first resolver's line.
    for (upstream, name) in [
        ("[9.9.9.9, 149.112.112.112]", "dns.quad9.net"),
        ("[1.1.1.2, 1.0.0.2]", "security.cloudflare-dns.com"),
        ("[8.8.8.8, 8.8.4.4]", "dns.google"),
    ] {
        let config = asking(upstream, "")
            .unwrap_or_else(|error| panic!("{upstream}: {}", atomos_error::said(&error)));
        let dns = config.dns.expect("a block").value;
        let proven = dns.proven_name().expect("derived");
        assert_eq!(proven.value, name, "{upstream}");
        assert_eq!(proven.defined.line(), dns.upstream[0].defined.line());
        assert_eq!(dns.known_name(), Some(name));
        assert!(dns.in_the_clear().is_none());
    }
    // Written beside them, the name they prove or another, it is refused.
    for (written, says) in [
        ("dns.quad9.net", "follows from the resolvers"),
        ("dns.example.net", "not the name these resolvers prove"),
    ] {
        let Err(Error::Invalid(invalid)) = asking(
            "[9.9.9.9, 149.112.112.112]",
            &format!("  tls_name: {written}\n"),
        ) else {
            panic!("{written} taken beside Quad9's");
        };
        assert_eq!(invalid.field, "dns.tls_name");
        assert!(invalid.problem.contains(says), "{written}: {invalid}");
    }
    // Two providers' resolvers prove no one name: written, or refused.
    let mixed = "[9.9.9.9, 1.1.1.1]";
    assert!(matches!(asking(mixed, ""), Err(Error::Invalid(_))));
}

#[test]
fn a_resolver_without_a_post_quantum_exchange_is_refused_over_tls_with_why() {
    // D-20261227-1555-8, the coordinator's ruling of 2026-12-28: DNS4EU's
    // resolvers agree X25519 alone, which Unbound -- one TLS context for
    // every resolver -- cannot except; written, they are refused at their
    // line, named, with no exception advised. Asked in the clear, no key is
    // agreed, and the weakening is acknowledged as its own.
    for (upstream, more) in [
        ("[86.54.11.1, 86.54.11.201]", ""),
        ("[9.9.9.9, 86.54.11.100]", ""),
        ("[192.0.2.53, 86.54.11.12]", "  tls_name: dns.example.net\n"),
    ] {
        let Err(Error::Invalid(refused)) = asking(upstream, more) else {
            panic!("{upstream} taken");
        };
        assert_eq!(refused.field, "dns.upstream", "{upstream}");
        assert!(
            refused
                .problem
                .contains(".joindns4.eu, which agrees no post-quantum key exchange"),
            "{refused}"
        );
        assert!(
            refused.remedy.contains("no declared exception"),
            "{refused}"
        );
        assert!(
            !refused.remedy.contains("cryptographic_exceptions"),
            "{refused}"
        );
    }
    let clear = asking("[86.54.11.1, 86.54.11.201]", "  tls_name: none\n")
        .unwrap_or_else(|error| panic!("in the clear: {}", atomos_error::said(&error)));
    assert!(clear.dns.expect("a block").value.in_the_clear().is_some());
}

/// How the machine `config` asks upstream, as the build says it: what was
/// decided, and because of what.
fn upstream_decided(config: &atomos_config::schema::Config) -> (String, String) {
    atomos_config::decisions::derive(config)
        .into_iter()
        .find(|decision| decision.about == "upstream")
        .map(|decision| (decision.decided, decision.because))
        .expect("the upstream is decided")
}

#[test]
fn resolvers_atomos_does_not_know_are_asked_under_the_name_written_or_refused() {
    let unknown = "[94.140.14.14, 94.140.15.15]";
    let Err(Error::Invalid(invalid)) = asking(unknown, "") else {
        panic!("resolvers of nobody atomos knows, taken without a name");
    };
    assert_eq!(invalid.field, "dns.tls_name");
    assert!(invalid.remedy.contains("`tls_name: none`"), "{invalid}");
    assert_eq!(invalid.found, "94.140.14.14, 94.140.15.15");
    let named = asking(unknown, "  tls_name: dns.adguard-dns.com\n").expect("named");
    assert_eq!(
        upstream_decided(&named),
        (
            "asked over TLS on port 853, as dns.adguard-dns.com".to_owned(),
            "`dns.tls_name` at line 9".to_owned()
        )
    );
    let dns = named.dns.expect("a block").value;
    assert_eq!(
        dns.proven_name().map(|name| name.value).as_deref(),
        Some("dns.adguard-dns.com")
    );
    // `none` asks in the clear, and says so: no name, and the line.
    let clear = asking(unknown, "  tls_name: none\n").expect("in the clear");
    assert_eq!(
        upstream_decided(&clear),
        (
            "asked in the clear, on port 53".to_owned(),
            "`dns.tls_name: none` at line 9 says so".to_owned()
        )
    );
    let warned: Vec<String> = atomos_config::caveats::derive(&clear)
        .iter()
        .map(|warning| warning.id().to_owned())
        .collect();
    assert!(
        warned.iter().any(|id| id == "dns-in-the-clear"),
        "{warned:?}"
    );
    let dns = clear.dns.expect("a block").value;
    assert_eq!(dns.proven_name(), None);
    assert_eq!(dns.in_the_clear().map(|none| none.defined.line()), Some(9));
}

#[test]
fn the_resolvers_are_asked_over_tls_by_the_name_they_prove() {
    // `dns.tls_name` (M5.4): one name every resolver proves over TLS, where
    // atomos does not know them.
    let written = |name: &str| {
        format!("{SERVING}dns:\n  upstream: [94.140.14.14, 94.140.15.15]\n  tls_name: {name}\n")
    };
    let tls = |name: &str| on(SERVED, &written(name));
    let config = tls("dns.adguard-dns.com").expect("accepted");
    let dns = config.dns.expect("a block").value;
    assert_eq!(
        dns.tls_name.map(|name| name.value).as_deref(),
        Some("dns.adguard-dns.com")
    );

    // A name a certificate proves: not one label, not an address, nothing a
    // DNS name cannot be, and in the case certificates are compared in.
    for bad in [
        "adguard",
        "9.9.9.9",
        "Dns.Adguard-dns.Com",
        "dns..adguard-dns.com",
        "-dns.adguard-dns.com",
        "\"dns adguard-dns.com\"",
    ] {
        let invalid = match tls(bad) {
            Err(Error::Invalid(invalid)) => *invalid,
            other => panic!("expected {bad} to be refused, got {other:?}"),
        };
        assert_eq!(invalid.field, "dns.tls_name", "{bad}");
        assert!(
            invalid.problem.contains("certificate proves"),
            "{bad}: {invalid}"
        );
        assert_eq!(invalid.path, "gw.atomos.yaml", "{bad}");
        assert_eq!(
            usize::try_from(invalid.location.line).expect("a line"),
            written(bad)
                .lines()
                .position(|line| line.starts_with("  tls_name: "))
                .expect("the line")
                + 1,
            "{bad}: the line it is on"
        );
    }
}

/// The reverse zones of the network `text` names.
fn reverse_zones_of(text: &str) -> Vec<String> {
    atomos_config::schema::dns::reverse_zones(
        atomos_config::schema::networks::parse_cidr(text).expect("a network"),
    )
}

#[test]
fn a_network_s_reverse_zones_are_at_the_octet_boundary_at_or_below_its_prefix() {
    // Boundary values of the prefix length (RFC 1035, 3.5): on an octet's
    // boundary, the one zone; between two, every zone of the next; past the
    // third octet, each address's own name -- never the zone of its /24,
    // which holds a neighbouring network's names too.
    assert_eq!(reverse_zones_of("10.0.0.0/8"), ["10.in-addr.arpa"]);
    assert_eq!(
        reverse_zones_of("192.168.10.0/24"),
        ["10.168.192.in-addr.arpa"]
    );
    assert_eq!(
        reverse_zones_of("192.168.8.0/22"),
        [
            "8.168.192.in-addr.arpa",
            "9.168.192.in-addr.arpa",
            "10.168.192.in-addr.arpa",
            "11.168.192.in-addr.arpa",
        ]
    );
    let sixteen = reverse_zones_of("172.16.0.0/12");
    assert_eq!(
        (sixteen.len(), sixteen.first(), sixteen.last()),
        (
            16,
            Some(&"16.172.in-addr.arpa".to_owned()),
            Some(&"31.172.in-addr.arpa".to_owned())
        )
    );
    assert_eq!(
        reverse_zones_of("192.168.10.5/32"),
        ["5.10.168.192.in-addr.arpa"]
    );
    assert_eq!(
        reverse_zones_of("192.168.10.4/30"),
        [
            "4.10.168.192.in-addr.arpa",
            "5.10.168.192.in-addr.arpa",
            "6.10.168.192.in-addr.arpa",
            "7.10.168.192.in-addr.arpa",
        ]
    );
    let half = reverse_zones_of("192.168.10.128/25");
    assert_eq!(
        (half.len(), half.first(), half.last()),
        (
            128,
            Some(&"128.10.168.192.in-addr.arpa".to_owned()),
            Some(&"255.10.168.192.in-addr.arpa".to_owned())
        )
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_address_of_a_network_is_named_in_exactly_one_of_its_reverse_zones(
        octets in proptest::array::uniform4(proptest::num::u8::ANY),
        prefix in 8u8..=32,
        offset in proptest::num::u32::ANY,
    ) {
        // Property: the zones partition the network's addresses -- each
        // address's zone, its first octets reversed down to the zones'
        // depth, is listed once -- and no zone lies outside it.
        let network = u32::from_be_bytes(octets) & atomos_ip_address::ipv4_mask(prefix);
        let zones = atomos_config::schema::dns::reverse_zones(
            atomos_config::schema::networks::parse_cidr(&format!(
                "{}/{prefix}",
                std::net::Ipv4Addr::from(network)
            ))
            .expect("a network"),
        );
        let size = (u64::from(u32::MAX) >> prefix) + 1;
        let host = u32::try_from(u64::from(offset) % size).expect("within the network");
        let address = (network + host).to_be_bytes();
        let depth = usize::from(prefix.div_ceil(8).clamp(1, 4));
        let mut labels: Vec<String> = address[..depth].iter().rev().map(u8::to_string).collect();
        labels.push("in-addr.arpa".to_owned());
        let zone = labels.join(".");
        proptest::prop_assert_eq!(zones.iter().filter(|listed| **listed == zone).count(), 1);
        let first = network.to_be_bytes();
        for listed in &zones {
            let octets: Vec<u8> = listed
                .trim_end_matches(".in-addr.arpa")
                .split('.')
                .rev()
                .map(|label| label.parse().expect("an octet"))
                .collect();
            let mut held = [0u8; 4];
            held[..octets.len()].copy_from_slice(&octets);
            let start = u32::from_be_bytes(held);
            let mask = atomos_ip_address::ipv4_mask(prefix.min(8 * u8::try_from(depth).expect("small")));
            proptest::prop_assert_eq!(start & mask, u32::from_be_bytes(first) & mask, "{}", listed);
        }
    }
}

/// Verifies: a declared exception for a resolver the machine asks over TLS
/// is refused at its line, as the resolver program asks every resolver at
/// one level and would never apply it; an exception for any other server
/// stands, and so does one over SSH, which the resolver program never
/// reads. Technique: decision table -- the resolvers atomos knows or a
/// project's own under its `tls_name`, x an exception over TLS (by
/// `protocol` or by the `https://` scheme) naming a resolver by its
/// address, by the name the resolvers prove, another server, or none, and
/// one over SSH naming a resolver. Oracle: the coordinator's ruling of 2026-12-30 on the machine's one
/// OpenSSL policy -- an exception accepted and then not applied is worse
/// than none.
#[test]
fn an_exception_for_a_resolver_asked_over_tls_is_refused_at_its_line() {
    let quad9 = with_dns("[9.9.9.9, 149.112.112.112]");
    let own = format!(
        "{SERVING}dns:\n  upstream: [203.0.113.53, 203.0.113.54]\n  tls_name: \
         resolver.example.net\n"
    );
    // A bare host says its protocol in `protocol: tls`; an address with a
    // scheme says it by the scheme.
    let excepting = |server: &str| {
        let protocol = if server.contains("://") {
            ""
        } else {
            "\n    protocol: tls"
        };
        format!(
            "{SERVED}cryptographic_exceptions:\n  - server: {server}{protocol}\n    allows: \
             classical_key_agreement\n"
        )
    };
    for (machine, server, refused) in [
        (&quad9, Some("9.9.9.9"), true),
        (&quad9, Some("149.112.112.112"), true),
        (&quad9, Some("dns.quad9.net"), true),
        (&quad9, Some("https://dns.quad9.net"), true),
        (&quad9, Some("ssh://9.9.9.9"), false),
        (&quad9, Some("s3.storage.example.net"), false),
        (&quad9, None, false),
        (&own, Some("203.0.113.54"), true),
        (&own, Some("resolver.example.net"), true),
        (&own, Some("ssh://resolver.example.net"), false),
        (&own, Some("dns.quad9.net"), false),
        (&own, None, false),
    ] {
        let project = server.map_or_else(|| SERVED.to_owned(), excepting);
        let read = on(&project, machine);
        if !refused {
            read.unwrap_or_else(|error| panic!("{server:?}: {}", atomos_error::said(&error)));
            continue;
        }
        let invalid = match read {
            Err(Error::Invalid(invalid)) => *invalid,
            Err(other) => panic!("{server:?}: {}", atomos_error::said(&other)),
            Ok(_) => panic!("{server:?}: accepted"),
        };
        assert_eq!(
            invalid.field, "cryptographic_exceptions.server",
            "{invalid}"
        );
        assert!(
            invalid
                .problem
                .contains("asks every resolver at one level, in one TLS context"),
            "{invalid}"
        );
        assert!(
            invalid.remedy.contains("hybrid key agreement with ML-KEM")
                && !invalid.remedy.contains("none"),
            "{invalid}"
        );
    }
}
