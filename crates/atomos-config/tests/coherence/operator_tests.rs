// SPDX-License-Identifier: Apache-2.0

//! The operator's tests against the networks and the databases they name.

use indoc::indoc;

use super::accepts_on;
use crate::common::refusals::expect_contradiction_on;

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
            "  - name: x\n    port: tcp/22\n    network: office\n    from: lan\n    holds: false\n",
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
            "  - name: x\n    ntp: office\n    from: lan\n    holds: false\n",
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
    // Checked, as atomos's standard, the test is the resolver's to pass.
    let checked = |dnssec: &str| {
        with(dnssec).replace(
            "acknowledge:\n  - warning: dns-without-dnssec\n    because: the plant's names are \
         unsigned anyway\n",
            "",
        )
    };
    accepts_on(LAN, &checked(""));
}

/// Requirement decision 0277 §3, with the coordinator's ruling on a
/// disturbance with nothing to do: partition of the words a machine's
/// networks decide -- each accepted where the machine has what it takes
/// away, and refused at its word where it has none of it. Oracle: the
/// refusal docs/schema/README.md lists.
#[test]
fn a_step_disturbs_only_what_the_machine_s_networks_give_it() {
    let steps = |word: &str| {
        format!(
            "tests:\n  - name: x\n    steps:\n      - disturb: {word}\n      - unit: a.service\n"
        )
    };
    let refused = |blocks: &str, machine: &str, word: &str| {
        let refused = expect_contradiction_on(blocks, &format!("{machine}{}", steps(word)));
        assert_eq!(refused.path, "gw.atomos.yaml", "{word}");
        assert_eq!(refused.primary.field, "tests.steps.disturb", "{word}");
        refused.problem
    };
    // Two ways out: fibre, leased by DHCP, first; dsl, dialled, next.
    let two = "networks:\n  - name: fibre\n    internet: exposed\n  - name: dsl\n    \
               internet: exposed\n";
    let dialling = "networks:\n  - network: fibre\n    priority: 1\n  - network: dsl\n    \
                    priority: 2\n    pppoe:\n      username: isp-user\n      password: \
                    vault:pppoe-isp\nvault:\n  unlock: passphrase\n";
    for word in ["dhcp", "dns", "provider", "uplink"] {
        accepts_on(two, &format!("{dialling}{}", steps(word)));
    }
    assert!(
        refused(two, dialling, "air").contains("\"x\" disturbs air, and the machine has no WLAN"),
        "joins none"
    );
    // One way out, dialled: handed a resolver by the session, leasing
    // nothing, and nothing to fail over to.
    let one = "networks:\n  - name: dsl\n    internet: exposed\n";
    let dialled = "networks:\n  - network: dsl\n    pppoe:\n      username: isp-user\n      \
                   password: vault:pppoe-isp\nvault:\n  unlock: passphrase\n";
    for word in ["dns", "provider"] {
        accepts_on(one, &format!("{dialled}{}", steps(word)));
    }
    assert!(refused(one, dialled, "dhcp").contains("no network it leases its address on"));
    // Leased, and a tunnel of its own network's: a server's routes have
    // what it carries to aim at (attack-r7-1). Leased, or not, and no
    // tunnel: nothing.
    accepts_on(
        PROJECT,
        &format!(
            "networks:\n  - network: uplink\n  - network: lan\n    role: provider\n  \
             - network: vpn\n    role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
             vault:\n  unlock: passphrase\n{}",
            steps("routes")
        ),
    );
    for (blocks, machine) in [(two, dialling), (one, dialled)] {
        assert!(
            refused(blocks, machine, "routes").contains("or no tunnel whose prefixes"),
            "{machine}"
        );
    }
    assert!(refused(one, dialled, "uplink").contains("no second way out"));
    // A WLAN it joins, and no provider.
    let wireless = "networks:\n  - name: office\n    internet: none\n    wifi:\n      ssid: \
                    OfficeNet\n      passphrase: vault:office-wifi\nsites:\n  - name: office\n    \
                    timezone: Europe/Vienna\n";
    let joined = "hardware: [wifi]\nnetworks:\n  - network: office\nvault:\n  unlock: passphrase\n";
    accepts_on(wireless, &format!("{joined}{}", steps("air")));
    assert!(refused(wireless, joined, "provider").contains("no provider it dials"));
}
