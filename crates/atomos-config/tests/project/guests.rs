// SPDX-License-Identifier: Apache-2.0

//! A single virtual machine's settings, derived as the project is
//! assembled, and every card's address the project's own (roadmap M11.8;
//! REQ-CONFIG-504, REQ-CONFIG-505).

use atomos_config::error::Error;
use atomos_config::schema::Config;
use atomos_settings::{Settings, hardware_address};

use super::ROUTER;

/// The office with `machines` beside its router `gw`, each written as its
/// project entry.
fn guest_project(machines: &str) -> String {
    format!(
        "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
machines:
  - name: gw
    instances: one
{machines}"
    )
}

/// A virtual machine on `lan`, handed its address there.
const GUEST: &str =
    "target: vm\nnetworks:\n  - network: lan\n    role: consumer\n    address: dhcp\n";

/// Every machine of the office with `machines`, each file by its name.
fn assembled_with_files(machines: &str, files: &[(&str, &str)]) -> Result<Vec<Config>, Error> {
    let mut every = vec![("gw", ROUTER)];
    every.extend_from_slice(files);
    atomos_config::recommended::by_name(&guest_project(machines), &every)
}

/// The machine `name` of `machines`.
fn named<'a>(machines: &'a [Config], name: &str) -> &'a Config {
    machines
        .iter()
        .find(|config| config.name.value.host_name() == name)
        .unwrap_or_else(|| panic!("no machine {name}"))
}

/// Verifies: REQ-CONFIG-504. Technique: partition -- a single virtual
/// machine, one whose every network its file binds, a class of virtual
/// machines, a single installed machine. Oracle: specification -- the
/// settings a single virtual machine is derived (Q-034 as Q-404 amended it:
/// "a `vm`'s is known at build time"; rule 4: nothing of a device in a
/// class's image), each network its file binds to no socket on a card at
/// the address of the project's, the machine's and the network's names.
#[test]
fn a_single_virtual_machine_s_settings_are_derived_and_no_other_machine_s() {
    let bound = "target: vm\nnetworks:\n  - network: lan\n    role: consumer\n    address: dhcp\n    \
                 socket: \"a4:bb:6d:00:1f:02\"\n    tagged: false\n";
    let machines = assembled_with_files(
        "  - name: runner\n    instances: one\n  - name: bound\n    instances: one\n  - name: \
         builders\n    instances: many\n  - name: desk\n    instances: one\n",
        &[
            ("runner", GUEST),
            ("bound", bound),
            ("builders", GUEST),
            (
                "desk",
                "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n",
            ),
        ],
    )
    .expect("the office assembles");
    assert_eq!(
        named(&machines, "runner").derived_settings,
        Some(Settings::derived("office", "runner", ["lan"])),
    );
    let derived = named(&machines, "runner")
        .derived_settings
        .as_ref()
        .expect("derived");
    assert_eq!(
        derived.networks[0].socket,
        hardware_address("office", "runner", "lan")
    );
    for none in ["gw", "bound", "builders", "desk"] {
        assert_eq!(named(&machines, none).derived_settings, None, "{none}");
    }
}

/// Verifies: REQ-CONFIG-504. Technique: partition -- a virtual machine's
/// wired network bound by no socket, one its file binds by `socket:`, a
/// wireless one, a `WireGuard` network of its own; and each member of a
/// router pair. Oracle: specification -- a card derived for each wired
/// network the file binds to no socket, none for a network the file binds
/// (Q-119), a radio, whose address no hypervisor chooses, or a tunnel, on
/// no card at all; a pair's members are two machines, each its own cards.
#[test]
fn a_card_is_derived_for_each_wired_network_left_unbound_and_each_member_of_a_pair() {
    let till = atomos_config::recommended::machine(
        "sites:\n  - name: here\n    timezone: UTC\n    country: AT\nnetworks:\n  - name: \
         shop\n    internet: outbound\n    wifi:\n      ssid: Cafe\n      passphrase: \
         vault:wifi\n  - name: lan\n    internet: none\n  - name: wired\n    internet: \
         none\nname: cafe\nmachines:\n  - name: till\n    instances: one\n",
        "till",
        "target: vm\nnetworks:\n  - network: shop\n  - network: lan\n    address: \
         10.0.0.2/24\n  - network: wired\n    address: 10.0.1.2/24\n    socket: \
         \"a4:bb:6d:00:1f:02\"\n    tagged: false\nhardware: [wifi]\nvault:\n  unlock: \
         hypervisor\n",
    )
    .expect("the till assembles");
    assert_eq!(
        till.derived_settings,
        Some(Settings::derived("cafe", "till", ["lan"]))
    );
    // A WireGuard network the machine serves is a tunnel of its own (Q-132),
    // on no card: its uplink alone is derived.
    let gateway = atomos_config::recommended::machine(
        "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: \
         vpn\n    range: 10.99.0.0/24\n    wireguard:\n      port: 51821\n      peers:\n        \
         - name: sensor-hall\n          address: 10.99.0.2\n          key: \
         AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nname: home\nmachines:\n  - name: \
         gw\n    instances: one\n",
        "gw",
        "target: vm\nnetworks:\n  - network: uplink\n  - network: vpn\n    role: \
         provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: hypervisor\n",
    )
    .expect("the gateway assembles");
    assert!(
        gateway.is_tunnel(
            gateway
                .networks
                .iter()
                .find(|network| network.name.value == "vpn")
                .expect("its tunnel")
        )
    );
    assert_eq!(
        gateway.derived_settings,
        Some(Settings::derived("home", "gw", ["uplink"]))
    );
    let pair = format!("target: vm\n{}", super::pair::PAIR);
    let machines = atomos_config::recommended::by_name(
        super::pair::PAIRED,
        &[
            ("gw-a", &pair),
            ("gw-b", &pair),
            ("files", super::pair::FILES),
        ],
    )
    .expect("the pair assembles");
    for member in ["gw-a", "gw-b"] {
        assert_eq!(
            named(&machines, member).derived_settings,
            Some(Settings::derived(
                "office",
                member,
                ["lan", "voice", "uplink"]
            )),
            "{member}"
        );
    }
}

/// Verifies: REQ-CONFIG-505. Technique: decision table -- a card derived
/// against one derived, against a socket a file writes, and each in either
/// order. Oracle: specification -- every address derived is its card's
/// alone in the project; the two found to collide by a birthday search over
/// the digest computed apart from atomos (`vm2636679` and `vm5408168` on
/// `lan`, both `32:3c:a4:a3:20:7e`).
#[test]
fn an_address_derived_that_another_card_of_the_project_has_is_refused() {
    let collided = "32:3c:a4:a3:20:7e";
    assert_eq!(hardware_address("office", "vm2636679", "lan"), collided);
    let refused =
        |machines: &str, files: &[(&str, &str)]| match assembled_with_files(machines, files) {
            Err(Error::Contradiction(contradiction)) => *contradiction,
            other => panic!("expected the project refused, got {other:?}"),
        };
    // Two cards derived: the later machine's refused, the earlier's beside it.
    let both = refused(
        "  - name: vm2636679\n    instances: one\n  - name: vm5408168\n    instances: one\n",
        &[("vm2636679", GUEST), ("vm5408168", GUEST)],
    );
    assert_eq!(both.path, "vm5408168.atomos.yaml");
    assert_eq!(
        both.problem,
        format!(
            "{collided} is the hardware address of two cards of the project: the card derived for \
             vm2636679's lan, and the card derived for vm5408168's lan"
        )
    );
    assert_eq!(both.primary.field, "networks.name");
    assert_eq!(both.primary.location.line, 3);
    assert_eq!(both.related.len(), 1);
    assert_eq!(
        both.related[0].file.as_deref(),
        Some("vm2636679.atomos.yaml")
    );
    assert!(
        both.remedy.starts_with("a card's address is derived from"),
        "{}",
        both.remedy
    );
    // A card derived, and a socket another machine's file writes with its
    // address: refused either way round, at the later of the two.
    let written = format!(
        "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n    socket: \
         \"{collided}\"\n    tagged: false\n"
    );
    let after = refused(
        "  - name: vm2636679\n    instances: one\n  - name: desk\n    instances: one\n",
        &[("vm2636679", GUEST), ("desk", &written)],
    );
    assert_eq!(after.path, "desk.atomos.yaml");
    assert_eq!(after.primary.field, "networks.socket");
    assert_eq!(after.related[0].field, "networks.name");
    assert!(
        after.problem.ends_with(
            "the card derived for vm2636679's lan, and the socket desk's file writes for lan"
        ),
        "{}",
        after.problem
    );
    assert!(
        after
            .remedy
            .starts_with("a socket written in a file is one card's"),
        "{}",
        after.remedy
    );
    let before = refused(
        "  - name: desk\n    instances: one\n  - name: vm2636679\n    instances: one\n",
        &[("vm2636679", GUEST), ("desk", &written)],
    );
    assert_eq!(before.path, "vm2636679.atomos.yaml");
    assert_eq!(before.primary.field, "networks.name");
    assert_eq!(before.related[0].field, "networks.socket");
    // And a bond's socket written with it.
    let bonded = format!(
        "bonds:\n  - name: uplink\n    mode: active-backup\n    sockets: [\"{collided}\", \
         \"a4:bb:6d:00:1f:09\"]\nnetworks:\n  - network: lan\n    role: consumer\n    address: \
         dhcp\n    socket: uplink\n    tagged: false\n"
    );
    let bond = refused(
        "  - name: vm2636679\n    instances: one\n  - name: desk\n    instances: one\n",
        &[("vm2636679", GUEST), ("desk", &bonded)],
    );
    assert_eq!(bond.primary.field, "bonds.sockets");
    assert!(
        bond.problem
            .ends_with("the socket desk's file writes for uplink"),
        "{}",
        bond.problem
    );
}
