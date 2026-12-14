// SPDX-License-Identifier: Apache-2.0

//! Where a machine asks: its resolvers, and the answers it checks.

use atomos_config::error::Error;
use atomos_config::read;

use super::{SERVING, with_preamble};

/// A configuration with a served network, so that a `dns` block is in place,
/// and the domain and the vault serving one needs.
fn with_dns(upstream: &str) -> String {
    with_preamble(&format!(
        "networks:\n  - name: lan\n    role: provider\n    vlan: 70\n    address: 192.168.10.1/24\n  \
         - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\ndns:\n  \
         upstream: {upstream}\ndomain: home.arpa\nvault:\n  unlock: passphrase\n"
    ))
}

#[test]
fn no_resolvers_point_at_the_block_they_are_missing_from() {
    // An empty list has no line of its own; the block it is in does.
    let invalid = match read("t.yaml", &with_dns("[]")) {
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
    let invalid = match read("t.yaml", &with_dns("[9.9.9.9]")) {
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
    let invalid = match read("t.yaml", &with_dns("[]")) {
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
        let invalid = match read("t.yaml", &with_dns(bad)) {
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
    let config = read("t.yaml", &with_dns("[9.9.9.9, 149.112.112.112]")).expect("should parse");
    let dns = config.dns.expect("the block is there").value;
    assert_eq!(dns.upstream.len(), 2);
    assert_eq!(dns.upstream[0].value, "9.9.9.9");
}

#[test]
fn a_resolver_on_a_network_of_somebody_s_own_is_not_the_internet() {
    // RFC 1918's three, the carriers' shared space (RFC 6598) and link-local,
    // each to its edges, and the addresses just outside them.
    let only_the_internet = |resolver: &str| {
        let source = with_preamble(&format!(
            "{SERVING}dns:\n  upstream: [{resolver}, 9.9.9.9]\n"
        ));
        read("test.yaml", &source)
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
    let validates = |block: &str| {
        let source = with_preamble(&format!(
            "{SERVING}dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n{block}"
        ));
        read("test.yaml", &source)
            .expect("accepted")
            .dns
            .expect("a block")
            .value
            .validates()
    };
    assert!(validates(""));
    assert!(validates("  dnssec: true\n"));
    assert!(!validates("  dnssec: false\n"));
}

#[test]
fn the_resolvers_are_asked_over_tls_by_the_name_they_prove() {
    // `dns.tls` (M5.4): one name every resolver proves over TLS, as a public
    // resolver's addresses all prove theirs.
    let tls = |name: &str| {
        let source = with_preamble(&format!(
            "{SERVING}dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n  tls: {name}\n"
        ));
        read("test.yaml", &source)
    };
    let config = tls("dns.quad9.net").expect("accepted");
    let dns = config.dns.expect("a block").value;
    assert_eq!(
        dns.tls.map(|name| name.value).as_deref(),
        Some("dns.quad9.net")
    );
    let plain = read(
        "test.yaml",
        &with_preamble(&format!(
            "{SERVING}dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        )),
    )
    .expect("accepted");
    assert!(plain.dns.expect("a block").value.tls.is_none());

    // A name a certificate proves: not one label, not an address, nothing a
    // DNS name cannot be, and in the case certificates are compared in.
    for bad in [
        "quad9",
        "9.9.9.9",
        "Dns.Quad9.Net",
        "dns..quad9.net",
        "-dns.quad9.net",
        "\"dns quad9.net\"",
    ] {
        let invalid = match tls(bad) {
            Err(Error::Invalid(invalid)) => *invalid,
            other => panic!("expected {bad} to be refused, got {other:?}"),
        };
        assert_eq!(invalid.field, "dns.tls", "{bad}");
        assert!(
            invalid.problem.contains("certificate proves"),
            "{bad}: {invalid}"
        );
        assert_eq!(
            usize::try_from(invalid.location.line).expect("a line"),
            with_preamble(&format!(
                "{SERVING}dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n  tls: {bad}\n"
            ))
            .lines()
            .position(|line| line.starts_with("  tls: "))
            .expect("the line")
                + 1,
            "{bad}: the line it is on"
        );
    }
}
