// SPDX-License-Identifier: Apache-2.0

//! The operator's tests against the networks and the databases they name.

use indoc::indoc;

use super::accepts_on;
use crate::common::refusals::{expect_contradiction, expect_contradiction_on};

/// A project under `home.arpa`: the internet's network, `uplink`; `lan`,
/// with a wire; and `vpn`, a network of its tunnel's own, with a sensor on
/// it.
const PROJECT: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: uplink
        internet: exposed
      - name: lan
        range: 192.168.10.0/24
        vlan: 10
      - name: vpn
        range: 10.99.0.0/24
        wireguard:
          peers:
            - name: sensor
              address: 10.99.0.2
              key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
"};

/// The same without the tunnel: a project of `uplink` and `lan` alone.
const LAN: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: uplink
        internet: exposed
      - name: lan
        range: 192.168.10.0/24
        vlan: 10
"};

#[test]
fn a_test_asked_from_outside_names_networks_a_wire_carries() {
    // Q-186: the prober stands on the machine's wires, and on nothing else.
    let with = |tests: &str| {
        format!(
            "networks:\n  - network: uplink\n  - network: lan\n    role: provider\n  \
             - network: vpn\n    role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
             vault:\n  unlock: passphrase\ntests:\n{tests}"
        )
    };
    accepts_on(
        PROJECT,
        &with(
            "  - name: out\n    route: uplink\n    from: lan\n  - name: ssh\n    port: tcp/22\n    \
         network: lan\n    from: uplink\n    holds: false\n",
        ),
    );
    for (tests, field, said) in [
        (
            "  - name: x\n    port: tcp/22\n    from: office\n",
            "tests.from",
            "not declared",
        ),
        (
            "  - name: x\n    port: tcp/22\n    network: office\n    from: lan\n",
            "tests.network",
            "not declared",
        ),
        (
            "  - name: x\n    route: office\n    from: lan\n",
            "tests.route",
            "not declared",
        ),
        (
            "  - name: x\n    ping: vpn\n    from: lan\n    holds: false\n",
            "tests.ping",
            "no wire carries",
        ),
        (
            "  - name: x\n    port: tcp/22\n    from: vpn\n",
            "tests.from",
            "no wire carries",
        ),
        (
            "  - name: x\n    ntp: office\n    from: lan\n",
            "tests.ntp",
            "not declared",
        ),
    ] {
        let refused = expect_contradiction_on(PROJECT, &with(tests));
        assert_eq!(refused.primary.field, field, "{tests}");
        assert!(refused.problem.contains(said), "{tests}: {refused:?}");
    }
}

#[test]
fn a_query_asks_a_database_the_machine_has() {
    let refused = expect_contradiction(
        "postgres:\n  databases:\n    - name: notes\nacknowledge:\n  - warning: \
         databases-in-memory\n    because: a test bench\ntests:\n  - name: q\n    postgres: \
         select true\n    database: books\n",
    );
    assert_eq!(refused.primary.field, "tests.database");
    let nothing = expect_contradiction(
        "tests:\n  - name: q\n    postgres: select true\n    database: postgres\n",
    );
    assert!(nothing.problem.contains("runs none"), "{nothing:?}");
}

#[test]
fn an_authenticated_answer_is_asked_only_of_a_resolver_that_checks_signatures() {
    let with = |dnssec: &str| {
        format!(
            "networks:\n  - network: uplink\n  - network: lan\n    role: provider\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\n{dnssec}acknowledge:\n  - warning: dns-without-dnssec\n    \
             because: the plant's names are unsigned anyway\nvault:\n  unlock: \
             passphrase\ntests:\n  - name: debian-found\n    resolves: deb.debian.org\n    \
             authenticated: true\n    from: lan\n"
        )
    };
    let refused = expect_contradiction_on(LAN, &with("  dnssec: false\n"));
    assert_eq!(refused.path, "gw.atomos.yaml");
    assert_eq!(refused.primary.field, "tests.authenticated");
    assert_eq!(refused.related[0].field, "dns.dnssec");
    assert_eq!(refused.primary.location.line, 16, "{refused:?}");
    assert_eq!(refused.related[0].location.line, 7, "{refused:?}");
    assert!(
        refused.problem.contains("\"debian-found\"") && refused.problem.contains("checks no"),
        "{refused:?}"
    );
    // Checked, by default or said so, the test is the resolver's to pass.
    let checked = |dnssec: &str| {
        with(dnssec).replace(
            "acknowledge:\n  - warning: dns-without-dnssec\n    because: the plant's names are \
         unsigned anyway\n",
            "",
        )
    };
    accepts_on(LAN, &checked(""));
    accepts_on(LAN, &checked("  dnssec: true\n"));
}
