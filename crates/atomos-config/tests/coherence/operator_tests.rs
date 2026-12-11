// SPDX-License-Identifier: Apache-2.0

//! The operator's tests against the networks and the databases they name.

use super::accepts;
use crate::common::refusals::expect_contradiction;

#[test]
fn a_test_asked_from_outside_names_networks_a_wire_carries() {
    // Q-186: the prober stands on the machine's wires, and on nothing else.
    let with = |tests: &str| {
        format!(
            "name: gw\ndomain: home.arpa\n\
             networks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
             internet: exposed\n  - name: lan\n    role: provider\n    vlan: 10\n    address: \
             192.168.10.1/24\n  - name: vpn\n    role: provider\n    address: 10.99.0.1/24\n\
             dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nwireguard:\n  - network: vpn\n    \
             peers:\n      - name: sensor\n        address: 10.99.0.2\n        key: \
             AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nvault:\n  unlock: passphrase\n\
             tests:\n{tests}"
        )
    };
    accepts(&with(
        "  - name: out\n    route: uplink\n    from: lan\n  - name: ssh\n    port: tcp/22\n    \
         network: lan\n    from: uplink\n    holds: false\n",
    ));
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
        let refused = expect_contradiction(&with(tests));
        assert_eq!(refused.primary.field, field, "{tests}");
        assert!(refused.problem.contains(said), "{tests}: {refused:?}");
    }
}

#[test]
fn a_query_asks_a_database_the_machine_has() {
    let refused = expect_contradiction(
        "name: gw\npostgres:\n  databases:\n    - name: notes\nacknowledge:\n  - warning: \
         databases-in-memory\n    because: a test bench\ntests:\n  - name: q\n    postgres: \
         select true\n    database: books\n",
    );
    assert_eq!(refused.primary.field, "tests.database");
    let nothing = expect_contradiction(
        "name: gw\ntests:\n  - name: q\n    postgres: select true\n    database: postgres\n",
    );
    assert!(nothing.problem.contains("runs none"), "{nothing:?}");
}
