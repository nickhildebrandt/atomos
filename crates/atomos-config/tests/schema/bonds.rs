// SPDX-License-Identifier: Apache-2.0

//! Sockets named in the configuration (Q-119): a port, a slot, a wireless
//! radio, a bond.

use atomos_config::error::Error;
use atomos_config::read;

use super::{expect_invalid_body, with_preamble};

/// A network this machine joins, with whatever binding lines are given.
fn joined(binding: &str) -> String {
    format!("networks:\n  - name: lan\n    role: consumer\n    address: dhcp\n{binding}")
}

#[test]
fn a_network_names_its_socket_by_address_slot_or_bond() {
    for binding in [
        "    port: a4:bb:6d:00:1f:01\n    tagged: false\n",
        "    port: pci-0000:03:00.0\n    tagged: false\n",
    ] {
        read("test.yaml", &with_preamble(&joined(binding)))
            .unwrap_or_else(|error| panic!("{binding}: {}", atomos_journal::said(&error)));
    }
    let bonded = format!(
        "{}bonds:\n  - name: trunk\n    mode: active-backup\n    ports: [pci-0000:03:00.0, \
         pci-0000:03:00.1]\n",
        joined("    port: trunk\n    tagged: false\n")
    );
    let config = read("test.yaml", &with_preamble(&bonded)).expect("a bond by its slots");
    assert_eq!(
        config.bonds[0].mode_or_default(),
        atomos_config::schema::bonds::Mode::ActiveBackup
    );
}

#[test]
fn a_port_and_whether_it_is_tagged_come_together() {
    for (binding, field, why) in [
        (
            "    tagged: false\n",
            "networks.tagged",
            "tagged on no port",
        ),
        (
            "    port: a4:bb:6d:00:1f:01\n",
            "networks.port",
            "without saying whether",
        ),
        (
            "    port: enp3s0\n    tagged: false\n",
            "networks.port",
            "not a socket, and no bond",
        ),
        (
            "    port: \"A4:BB:6D:00:1F:01\"\n    tagged: false\n",
            "networks.port",
            "not a socket",
        ),
        (
            "    port: pci-0000:03:20.0\n    tagged: false\n",
            "networks.port",
            "not a socket",
        ),
        (
            "    port: pci-0000:03:00.0\n    tagged: true\n",
            "networks.tagged",
            "no VLAN id",
        ),
    ] {
        let invalid = expect_invalid_body(&joined(binding));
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
    let wifi = |binding: &str| {
        format!(
            "networks:\n  - name: shop\n    role: consumer\n    address: dhcp\n{binding}    \
             wifi:\n      ssid: shop\n      passphrase: vault:wifi\ndrivers: [wifi]\nvault:\n  \
             unlock: passphrase\n"
        )
    };
    // A radio carries the one network, so its port says nothing of a tag --
    // and may say it is untagged, which is true.
    for binding in [
        "",
        "    port: a4:bb:6d:00:1f:01\n",
        "    port: pci-0000:03:00.0\n",
        "    port: a4:bb:6d:00:1f:01\n    tagged: false\n",
    ] {
        read("test.yaml", &with_preamble(&wifi(binding)))
            .unwrap_or_else(|error| panic!("{binding:?}: {}", atomos_journal::said(&error)));
    }
    for (binding, field, why) in [
        (
            "    port: a4:bb:6d:00:1f:01\n    tagged: true\n",
            "networks.tagged",
            "a WLAN tagged",
        ),
        ("    tagged: true\n", "networks.tagged", "a WLAN tagged"),
        ("    port: trunk\n", "networks.port", "not a radio's socket"),
        (
            "    port: wlp2s0\n",
            "networks.port",
            "not a radio's socket",
        ),
    ] {
        let invalid = expect_invalid_body(&wifi(binding));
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
            "bonds:\n  - name: Trunk\n    ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n",
            "bonds.name",
            "not a name",
        ),
        (
            "bonds:\n  - name: trunk\n    ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n  - \
             name: trunk\n    ports: [a4:bb:6d:00:1f:03, a4:bb:6d:00:1f:04]\n",
            "bonds.name",
            "declared twice",
        ),
        (
            "bonds:\n  - name: trunk\n    ports: [eth0, eth1]\n",
            "bonds.ports",
            "not a socket",
        ),
    ] {
        let invalid = expect_invalid_body(bonds);
        assert_eq!(invalid.field, field, "{bonds}");
        assert!(
            invalid.problem.contains(why),
            "{bonds}: {}",
            invalid.problem
        );
    }
    // A mode the settings file does not know is no mode.
    let error = read(
        "test.yaml",
        &with_preamble("bonds:\n  - name: trunk\n    mode: roundrobin\n    ports: []\n"),
    )
    .expect_err("an unknown mode");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_journal::said(&error)
    );
}
