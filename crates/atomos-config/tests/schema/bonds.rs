// SPDX-License-Identifier: Apache-2.0

//! Sockets named in the configuration (Q-119): a hardware address, a slot,
//! a wireless radio, a bond.

use atomos_config::error::Error;

use crate::common::projects::{alone, on};
use crate::common::refusals::{expect_invalid, expect_invalid_on};

/// The project's network the machine joins, which somebody else runs.
const LAN: &str = "networks:\n  - name: lan\n    internet: none\n";

/// The machine's file on [`LAN`], with whatever binding lines are given.
fn joined(binding: &str) -> String {
    format!("networks:\n  - network: lan\n{binding}")
}

#[test]
fn a_network_names_its_socket_by_address_slot_or_bond() {
    for binding in [
        "    socket: a4:bb:6d:00:1f:01\n    tagged: false\nadapters:\n  - adapter: \
         a4:bb:6d:00:1f:01\n    bus: pci\n",
        "    socket: pci-0000:03:00.0\n    tagged: false\n",
    ] {
        on(LAN, &joined(binding))
            .unwrap_or_else(|error| panic!("{binding}: {}", atomos_error::said(&error)));
    }
    let bonded = format!(
        "{}bonds:\n  - name: trunk\n    mode: active-backup\n    sockets: [pci-0000:03:00.0, \
         pci-0000:03:00.1]\n",
        joined("    socket: trunk\n    tagged: false\n")
    );
    let config = on(LAN, &bonded).expect("a bond by its slots");
    assert_eq!(
        config.bonds[0].mode.value,
        atomos_config::schema::bonds::Mode::ActiveBackup
    );
}

#[test]
fn a_socket_and_whether_it_is_tagged_come_together() {
    for (binding, field, why) in [
        (
            "    tagged: false\n",
            "networks.tagged",
            "tagged on no socket",
        ),
        (
            "    socket: a4:bb:6d:00:1f:01\n",
            "networks.socket",
            "without saying whether",
        ),
        (
            "    socket: enp3s0\n    tagged: false\n",
            "networks.socket",
            "not a socket, and no bond",
        ),
        (
            "    socket: \"A4:BB:6D:00:1F:01\"\n    tagged: false\n",
            "networks.socket",
            "not a socket",
        ),
        (
            "    socket: pci-0000:03:20.0\n    tagged: false\n",
            "networks.socket",
            "not a socket",
        ),
        (
            "    socket: pci-0000:03:00.0\n    tagged: true\n",
            "networks.tagged",
            "no VLAN id",
        ),
    ] {
        let invalid = expect_invalid_on(LAN, &joined(binding));
        assert_eq!(invalid.field, field, "{binding}");
        assert!(
            invalid.problem.contains(why),
            "{binding}: {}",
            invalid.problem
        );
    }
}

#[test]
fn a_wlan_is_on_its_radio_and_carries_no_tag() {
    let shop = "networks:\n  - name: shop\n    internet: none\n    wifi:\n      ssid: shop\n      \
                passphrase: vault:wifi\nsites:\n  - name: shop\n    timezone: Europe/Vienna\n";
    // A radio named by its address records where it was found.
    let wifi = |binding: &str| {
        let adapters = if binding.contains("a4:bb:6d:00:1f:01") {
            "adapters:\n  - adapter: a4:bb:6d:00:1f:01\n    bus: pci\n"
        } else {
            ""
        };
        format!(
            "networks:\n  - network: shop\n{binding}hardware: [wifi]\nvault:\n  unlock: \
             passphrase\n{adapters}"
        )
    };
    // A radio carries the one network, so its socket says nothing of a tag --
    // and may say it is untagged, which is true.
    for binding in [
        "",
        "    socket: a4:bb:6d:00:1f:01\n",
        "    socket: pci-0000:03:00.0\n",
        "    socket: a4:bb:6d:00:1f:01\n    tagged: false\n",
    ] {
        on(shop, &wifi(binding))
            .unwrap_or_else(|error| panic!("{binding:?}: {}", atomos_error::said(&error)));
    }
    for (binding, field, why) in [
        (
            "    socket: a4:bb:6d:00:1f:01\n    tagged: true\n",
            "networks.tagged",
            "a WLAN tagged",
        ),
        ("    tagged: true\n", "networks.tagged", "a WLAN tagged"),
        (
            "    socket: trunk\n",
            "networks.socket",
            "not a radio's socket",
        ),
        (
            "    socket: wlp2s0\n",
            "networks.socket",
            "not a radio's socket",
        ),
    ] {
        let invalid = expect_invalid_on(shop, &wifi(binding));
        assert_eq!(invalid.field, field, "{binding}");
        assert!(
            invalid.problem.contains(why),
            "{binding}: {}",
            invalid.problem
        );
    }
}

#[test]
fn a_bond_is_named_once_and_bundles_sockets() {
    for (bonds, field, why) in [
        (
            "bonds:\n  - name: Trunk\n    mode: lacp\n    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n",
            "bonds.name",
            "not a name",
        ),
        (
            "bonds:\n  - name: trunk\n    mode: lacp\n    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n  - \
             name: trunk\n    mode: lacp\n    sockets: [a4:bb:6d:00:1f:03, a4:bb:6d:00:1f:04]\n",
            "bonds.name",
            "declared twice",
        ),
        (
            "bonds:\n  - name: trunk\n    mode: lacp\n    sockets: [eth0, eth1]\n",
            "bonds.sockets",
            "not a socket",
        ),
        // A pod's interface's beginning (decision 0309, amended 2026-12-24).
        (
            "bonds:\n  - name: veth0\n    mode: lacp\n    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n",
            "bonds.name",
            "as a pod's interface's name does",
        ),
    ] {
        let invalid = expect_invalid(bonds);
        assert_eq!(invalid.field, field, "{bonds}");
        assert!(
            invalid.problem.contains(why),
            "{bonds}: {}",
            invalid.problem
        );
    }
    // A mode the settings file does not know is no mode.
    let error = alone("bonds:\n  - name: trunk\n    mode: roundrobin\n    sockets: []\n")
        .expect_err("an unknown mode");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-RISK-5. Technique: boundary. Oracle: specification.
/// A bond's `switches` against its two sockets: none and three refused, one and two taken --
/// the classes' fact rule (rules.md: a fact is refused where it contradicts what is derived,
/// and a socket reaches one switch) and Q-613.
#[test]
fn a_bond_reaches_one_switch_at_least_and_no_more_than_its_sockets() {
    let bond = |switches: u8| {
        format!(
            "bonds:\n  - name: trunk\n    mode: active-backup\n    sockets: [a4:bb:6d:00:1f:01, \
             a4:bb:6d:00:1f:02]\n    switches: {switches}\n"
        )
    };
    for (switches, problem) in [
        (0, "a bond that reaches no switch"),
        (3, "3 switches reached through 2 sockets"),
    ] {
        let invalid = expect_invalid(&bond(switches));
        assert_eq!(
            (invalid.field.as_str(), invalid.problem.as_str()),
            ("bonds.switches", problem)
        );
    }
    for switches in [1, 2] {
        let bonded = format!(
            "{}{}adapters:\n  - adapter: a4:bb:6d:00:1f:01\n    bus: pci\n  - adapter: \
             a4:bb:6d:00:1f:02\n    bus: pci\n",
            joined("    socket: trunk\n    tagged: false\n"),
            bond(switches)
        );
        let config = on(LAN, &bonded)
            .unwrap_or_else(|error| panic!("{switches}: {}", atomos_error::said(&error)));
        assert_eq!(
            config.bonds[0]
                .switches
                .as_ref()
                .map(|reached| reached.value),
            Some(switches)
        );
    }
}
