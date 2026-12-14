// SPDX-License-Identifier: Apache-2.0

//! The firewall: groups, clients, ceilings, ports and rates as nftables
//! lists them.

use atomos_config::error::Error;
use atomos_config::read;

use super::{SERVING, expect_invalid_body, invalid_field, with_preamble};

#[test]
fn a_rate_is_spelled_the_way_nftables_lists_it() {
    // Confirmed against nftables by the module's oracle; written down here so
    // that every spelling is held on every machine.
    use atomos_config::schema::firewall::nft_named_limit;
    use atomos_config::schema::units::Rate;
    for (written, listed) in [
        ("100/min", "rate over 100/minute"),
        ("7/h", "rate over 7/hour"),
        ("1500B/s", "rate over 1500 bytes/second"),
        ("4096B/s", "rate over 4 kbytes/second"),
        ("2048KiB/min", "rate over 2 mbytes/minute"),
        ("500KiB/min", "rate over 500 kbytes/minute"),
        ("10MiB/s", "rate over 10 mbytes/second"),
        ("1GiB/s", "rate over 1024 mbytes/second"),
    ] {
        let rate = written.parse::<Rate>().expect("a rate");
        assert_eq!(nft_named_limit(&rate), listed, "{written}");
    }
}

fn one_group(clients: &str) -> String {
    // The `dns` block is here because a machine that serves a network has to
    // say where it asks about the rest, and the domain and the vault because
    // it needs them too (Q-278), which is coherence rather than what these
    // fixtures are about.
    with_preamble(&format!(
        "domain: home.arpa\nvault:\n  unlock: passphrase\n\
         networks:\n  - name: lan\n    role: provider\n    vlan: 30\n    address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nfirewall:\n  groups:\n    \
         - name: printers\n      network: lan\n      clients:\n{clients}"
    ))
}

#[test]
fn group_names_must_be_identifiers() {
    let source = with_preamble(
        "firewall:\n  groups:\n    - name: Printers\n      network: lan\n      clients: []\n",
    );
    let invalid = match read("t.yaml", &source) {
        Err(Error::Invalid(invalid)) => *invalid,
        other => panic!("expected a validation error, got {other:?}"),
    };
    assert_eq!(invalid.field, "firewall.groups.name");
}

#[test]
fn a_client_address_must_be_an_address() {
    for bad in ["192.168.10", "192.168.10.1/32", "printer.local", ""] {
        let source = one_group(&format!("        - address: {bad:?}\n"));
        let error = read("t.yaml", &source).expect_err("rejected");
        assert!(
            error.to_string().contains("IPv4"),
            "for {bad:?}: {}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn a_group_s_connection_ceilings_are_ones_the_table_can_hold() {
    // A ceiling of none would refuse every client its first connection, and
    // one above the table's size is a ceiling the table reaches first
    // (measurement 0051).
    let with = |connections: &str| {
        one_group(&format!(
            "        - address: 192.168.10.50\n      connections: {connections}\n"
        ))
    };
    for (bad, field) in [
        ("{}", "firewall.groups.connections"),
        ("{concurrent: 0}", "firewall.groups.connections.concurrent"),
        (
            "{concurrent: 131073}",
            "firewall.groups.connections.concurrent",
        ),
        ("{new: 65536/s}", "firewall.groups.connections.new"),
        ("{new: 100/min}", "firewall.groups.connections.new"),
        ("{new: 1MiB/s}", "firewall.groups.connections.new"),
        (
            "{concurrent: 20000, new: 65536/s}",
            "firewall.groups.connections.new",
        ),
    ] {
        let invalid = match read("t.yaml", &with(bad)) {
            Err(Error::Invalid(invalid)) => *invalid,
            other => panic!("expected {bad} to be refused, got {other:?}"),
        };
        assert_eq!(invalid.field, field, "for {bad}");
        assert!(
            invalid.remedy.contains("8192 at once"),
            "{}",
            invalid.remedy
        );
    }
    // What the table can hold is accepted where a route carries it, which
    // is coherence's to say.
}

#[test]
fn hardware_addresses_have_one_spelling() {
    // So that two entries for one device cannot look different.
    for bad in [
        "AA:BB:CC:DD:EE:FF",
        "aa-bb-cc-dd-ee-ff",
        "aa:bb:cc:dd:ee",
        "a:b:c:d:e:f",
        // Two characters, and one of them a sign that reads as a zero.
        "+a:bb:cc:dd:ee:ff",
        "aa:bb:cc:dd:ee:-0",
    ] {
        let source = one_group(&format!(
            "        - address: 192.168.10.50\n          mac: {bad:?}\n"
        ));
        let error = read("t.yaml", &source).expect_err("rejected");
        assert!(
            error.to_string().contains("hardware address"),
            "for {bad:?}: {}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn a_lowercase_mac_is_accepted() {
    let source =
        one_group("        - address: 192.168.10.50\n          mac: \"aa:bb:cc:dd:ee:ff\"\n");
    read("t.yaml", &source).expect("should parse");
}

#[test]
fn only_tcp_and_udp_ports_exist() {
    for bad in [
        "443", "icmp/0", "tcp/0", "tcp/abc", "sctp/443", "tcp/+443", "udp/ 53",
    ] {
        let source = with_preamble(&format!(
            "networks:\n  - name: lan\n    role: provider\n    vlan: 40\n    address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\nfirewall:\n  routes:\n    - from: lan\n      to: wan\n      ports: [{bad:?}]\n"
        ));
        let error = read("t.yaml", &source).expect_err("rejected");
        assert!(
            error.to_string().contains("port"),
            "for {bad:?}: {}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn rates_have_a_count_and_a_unit_of_time() {
    for bad in [
        "100",
        "100/",
        "0/s",
        "100/fortnight",
        "abc/s",
        // The spelling before the rules: a word for the window, and a byte
        // unit nobody else writes.
        "100/minute",
        "10mbyte/second",
        // And a unit nobody writes.
        "10bits/s",
    ] {
        let source = with_preamble(&rated_body(&format!("{bad:?}")));
        let error = read("t.yaml", &source).expect_err("rejected");
        assert!(
            error.to_string().contains("rate"),
            "for {bad:?}: {}",
            atomos_journal::said(&error)
        );
    }
    // What the firewall cannot count, refused where the reason is readable
    // rather than rewritten into something else.
    let invalid = expect_invalid_body(&rated_body("10MiB/h"));
    assert_eq!(invalid.field, "firewall.routes.rate");
    assert!(invalid.problem.contains("an hour"), "{}", invalid.problem);
}

/// A route from lan to wan carrying `rate` as written, YAML and all.
fn rated_body(rate: &str) -> String {
    limited_body(&format!("rate: {rate}"))
}

/// A route from lan to wan with what limits it, as written.
fn limited_body(limits: &str) -> String {
    format!(
        "domain: home.arpa\nvault:\n  unlock: passphrase\n\
         networks:\n  - name: lan\n    role: provider\n    vlan: 50\n    \
         address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    \
         internet: exposed\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         firewall:\n  routes:\n    - from: lan\n      to: wan\n      {limits}\n"
    )
}

/// The same, as a whole file.
fn rated(rate: &str) -> String {
    with_preamble(&rated_body(rate))
}

#[test]
fn a_rate_is_one_for_both_ways_or_the_two_apart() {
    use atomos_config::schema::firewall::Way;
    let read = |limits: &str| {
        let config = read("t.yaml", &with_preamble(&limited_body(limits))).expect("accepted");
        let rated = config.firewall.routes[0].rated().expect("a rate");
        let way = |way| rated.way(way).map(|rate| rate.value.to_string());
        (way(Way::Ingress), way(Way::Egress))
    };
    let both = Some("1MiB/s".to_owned());
    assert_eq!(read("rate: 1MiB/s"), (both.clone(), both));
    assert_eq!(
        read("download: 10MiB/s\n      upload: 1MiB/s"),
        (Some("10MiB/s".to_owned()), Some("1MiB/s".to_owned()))
    );
    // A way left out is not held.
    assert_eq!(read("upload: 100/min"), (None, Some("100/min".to_owned())));
    assert_eq!(read("download: 5/s"), (Some("5/s".to_owned()), None));
}

#[test]
fn a_rate_both_ways_and_one_way_apart_is_two_answers() {
    for limits in [
        "rate: 1MiB/s\n      upload: 100KiB/s",
        "rate: 1MiB/s\n      download: 100KiB/s",
    ] {
        let Err(Error::Contradiction(contradiction)) =
            read("t.yaml", &with_preamble(&limited_body(limits)))
        else {
            panic!("refused: {limits}");
        };
        assert_eq!(contradiction.primary.field, "firewall.routes.rate");
        assert!(
            contradiction.problem.contains("alike and one way apart"),
            "{}",
            contradiction.problem
        );
    }
    // The map of before is no shape a rate has.
    let error = read("t.yaml", &rated("{ ingress: 10MiB/s }")).expect_err("refused");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_rate_the_firewall_cannot_count_is_refused_at_the_field_that_holds_it() {
    for (limits, field, problem) in [
        ("upload: 10MiB/h", "firewall.routes.upload", "an hour"),
        ("download: 10MiB/h", "firewall.routes.download", "an hour"),
        ("rate: 5000000TiB/s", "firewall.routes.rate", "more bytes"),
        ("rate: 5000000000/s", "firewall.routes.rate", "more packets"),
    ] {
        let invalid = expect_invalid_body(&limited_body(limits));
        assert_eq!(invalid.field, field, "{limits}");
        assert!(
            invalid.problem.contains(problem),
            "{limits}: {}",
            invalid.problem
        );
    }
}

#[test]
fn the_three_units_of_time_are_accepted() {
    for good in [
        "1/s",
        "100/min",
        "5000/h",
        // And the byte spelling, which is what somebody means by "slow this
        // guest network down".
        "10MiB/s",
        "500KiB/min",
        "4096B/s",
    ] {
        read("t.yaml", &rated(&format!("{good:?}"))).unwrap_or_else(|error| {
            panic!("{good} should parse: {}", atomos_journal::said(&error))
        });
    }
}

#[test]
fn a_rate_that_is_no_text_says_what_a_rate_is() {
    let source = with_preamble(
        "networks:\n  - name: lan\n    role: provider\n    vlan: 10\n    address: \
         192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\nfirewall:\n  \
         routes:\n    - from: lan\n      to: wan\n      rate: [1, 2]\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
    );
    let said = read("test.yaml", &source).expect_err("refused").to_string();
    assert!(said.contains("expected a rate"), "{said}");
}

#[test]
fn a_group_is_named_as_a_route_can_refer_to_it() {
    let group = |name: &str| {
        with_preamble(&format!(
            "{SERVING}firewall:\n  groups:\n    - name: \"{name}\"\n      network: lan\n      \
             clients:\n        - address: 192.168.10.50\n"
        ))
    };
    let field = Some("firewall.groups.name".to_owned());
    for refused in [
        "",
        "1abc",
        "Abc",
        "a_b",
        "a-",
        "a.b",
        "a b",
        &"a".repeat(64),
    ] {
        assert_eq!(invalid_field(&group(refused)), field, "{refused:?}");
    }
    for named in ["a", "a-1", "printers", &"a".repeat(63)] {
        assert_ne!(invalid_field(&group(named)), field, "{named:?}");
    }
}
