// SPDX-License-Identifier: Apache-2.0

//! The machines the settings tests bind: a gateway's networks as its image
//! declares them, and the settings that put them on its sockets -- each
//! shape of wiring the profiles and the network plan are both made for.

use std::fmt::Write as _;

use atomos_network_plan::{Authentication, Plan, Renewal};
use atomos_settings::{Address, Declared, Peer, Place, Settings, Tunnel, Wlan, plan};

/// A gateway's three networks: one it runs on a socket of its own, a guest
/// network tagged on the same socket, and a wireless one it joins and routes
/// out of.
pub(crate) fn declared() -> Vec<Declared> {
    vec![
        Declared {
            name: "private".to_owned(),
            address: Address::Manual("192.168.10.1/24".to_owned()),
            vlan: Some(10),
            way_out: false,
            place: None,
            gateway: None,
            wlan: None,
            joined: None,
            range: None,
        },
        Declared {
            name: "guests".to_owned(),
            address: Address::Manual("192.168.40.1/24".to_owned()),
            vlan: Some(40),
            way_out: false,
            place: None,
            gateway: None,
            wlan: None,
            joined: None,
            range: None,
        },
        Declared {
            name: "office".to_owned(),
            address: Address::Dhcp,
            vlan: None,
            way_out: true,
            place: None,
            gateway: None,
            wlan: Some(wlan("Office 5GHz")),
            joined: None,
            range: None,
        },
    ]
}

/// The gateway with its way out on a fixed address its provider handed it,
/// and the provider's router beside it (Q-275).
pub(crate) fn fixed() -> Vec<Declared> {
    let mut networks = declared();
    networks[2] = Declared {
        name: "office".to_owned(),
        address: Address::Manual("198.51.100.20/24".to_owned()),
        vlan: None,
        way_out: true,
        place: None,
        gateway: Some("198.51.100.1".to_owned()),
        wlan: None,
        joined: None,
        range: None,
    };
    networks
}

/// A wireless network broadcast as `ssid`, its passphrase the vault's
/// `office-wlan`.
pub(crate) fn wlan(ssid: &str) -> Wlan {
    Wlan {
        ssid: ssid.to_owned(),
        entry: "office-wlan".to_owned(),
    }
}

/// The same gateway, the wireless network it joins broadcast as `ssid`.
pub(crate) fn joining(ssid: &str) -> Vec<Declared> {
    let mut networks = declared();
    networks[2].wlan = Some(wlan(ssid));
    networks
}

/// Names a key file would misread written as they are: a leading space it
/// drops, a backslash it takes for an escape, semicolons it takes for a list
/// of bytes -- and one that is not ASCII at all.
pub(crate) const AWKWARD_SSIDS: [(&str, &str); 6] = [
    (" Office", "\\sOffice"),
    ("  two", "\\s\\stwo"),
    ("back\\slash", "back\\\\slash"),
    ("1;2;", "1\\\\;2\\\\;"),
    ("trailing ", "trailing "),
    ("Caf\u{e9}", "67;97;102;195;169;"),
];

/// The `adapters` of settings whose sockets by address are `addresses`,
/// each found in a PCI slot.
pub(crate) fn on_pci(addresses: &[&str]) -> String {
    let entries: String = addresses
        .iter()
        .map(|address| ["  - adapter: ", address, "\n    bus: pci\n"].concat())
        .collect();
    format!("adapters:\n{entries}")
}

pub(crate) fn settings(hostname: &str) -> Settings {
    Settings::read(&format!(
        "hostname: {hostname}\nnetworks:\n  - network: private\n    socket: \
         a4:bb:6d:00:1f:02\n    tagged: false\n  - network: guests\n    socket: \
         a4:bb:6d:00:1f:02\n    tagged: true\n  - network: office\n    socket: \
         a4:bb:6d:00:1f:09\n    tagged: false\n{}",
        on_pci(&["a4:bb:6d:00:1f:02", "a4:bb:6d:00:1f:09"])
    ))
    .expect("settings")
}

/// The same gateway with its private network on a bond of two sockets, in
/// LACP, and the guest network tagged on the bond.
pub(crate) fn bonded(hostname: &str) -> Settings {
    Settings::read(&format!(
        "hostname: {hostname}\nbonds:\n  - name: trunk\n    sockets: \
         [a4:bb:6d:00:1f:02, a4:bb:6d:00:1f:03]\nnetworks:\n  - network: private\n    socket: \
         trunk\n    tagged: false\n  - network: guests\n    socket: trunk\n    tagged: true\n  \
         - network: office\n    socket: a4:bb:6d:00:1f:09\n    tagged: false\n{}",
        on_pci(&[
            "a4:bb:6d:00:1f:02",
            "a4:bb:6d:00:1f:03",
            "a4:bb:6d:00:1f:09"
        ])
    ))
    .expect("settings")
}

/// The same gateway on identical hardware, its sockets named by the PCI slots
/// they are in (Q-119): the bond of two, and the wireless card.
pub(crate) fn slotted(hostname: &str) -> Settings {
    Settings::read(&format!(
        "hostname: {hostname}\nbonds:\n  - name: trunk\n    sockets: \
         [pci-0000:03:00.0, pci-0000:03:00.1]\nnetworks:\n  - network: private\n    socket: \
         trunk\n    tagged: false\n  - network: guests\n    socket: trunk\n    tagged: true\n  \
         - network: office\n    socket: pci-0000:04:00.0\n    tagged: false\n"
    ))
    .expect("settings")
}

/// A gateway whose uplink is a PPPoE session: on a socket of its own, or --
/// the commonest German uplink -- tagged with VLAN 7 on the modem's socket,
/// which carries nothing else (Q-121).
pub(crate) fn uplink(authentication: Authentication) -> Vec<Declared> {
    let mut networks = declared();
    networks[2] = Declared {
        name: "external".to_owned(),
        address: Address::Pppoe {
            username: "isp-user@provider".to_owned(),
            authentication,
            entry: "isp".to_owned(),
            renewal: Renewal::Learnt,
        },
        vlan: Some(7),
        way_out: true,
        place: None,
        gateway: None,
        wlan: None,
        joined: None,
        range: None,
    };
    networks
}

/// The PPPoE uplink's settings: on the socket untagged, tagged there, or on a
/// bond.
pub(crate) fn dialled(how: &str) -> Settings {
    let (bonds, socket, tagged, adapters) = match how {
        "untagged" => (
            "",
            "a4:bb:6d:00:1f:09",
            false,
            on_pci(&["a4:bb:6d:00:1f:02", "a4:bb:6d:00:1f:09"]),
        ),
        "tagged" => (
            "",
            "a4:bb:6d:00:1f:09",
            true,
            on_pci(&["a4:bb:6d:00:1f:02", "a4:bb:6d:00:1f:09"]),
        ),
        bonded => (
            "bonds:\n  - name: modem\n    mode: active-backup\n    sockets: \
             [a4:bb:6d:00:1f:08, a4:bb:6d:00:1f:09]\n",
            "modem",
            bonded != "bonded untagged",
            on_pci(&[
                "a4:bb:6d:00:1f:02",
                "a4:bb:6d:00:1f:08",
                "a4:bb:6d:00:1f:09",
            ]),
        ),
    };
    Settings::read(&format!(
        "hostname: gw01\n{bonds}networks:\n  - network: private\n    socket: \
         a4:bb:6d:00:1f:02\n    tagged: false\n  - network: guests\n    socket: \
         a4:bb:6d:00:1f:02\n    tagged: true\n  - network: external\n    socket: {socket}\n    \
         tagged: {tagged}\n{adapters}"
    ))
    .expect("settings")
}

/// The gateway, with a `WireGuard` network of its own beside its wired ones
/// (Q-132): two peers, one key with a slash and a plus in it.
pub(crate) fn tunnelled() -> Vec<Declared> {
    let mut networks = declared();
    networks.push(Declared {
        name: "vpn".to_owned(),
        address: Address::Tunnel(Tunnel {
            interface: "vpn".to_owned(),
            address: "10.99.0.1/24".to_owned(),
            port: 51821,
            entry: "wireguard_vpn".to_owned(),
            peers: vec![
                Peer::device(PHONE, "10.99.0.2"),
                Peer::device(LAPTOP, "10.99.0.3"),
            ],
            to: None,
            carries: vec![prefix("10.99.0.0/24")],
        }),
        vlan: None,
        way_out: false,
        place: None,
        gateway: None,
        wlan: None,
        joined: None,
        range: None,
    });
    networks
}

/// The gateway, its private network joined by a `WireGuard` access (Q-132):
/// the tunnel beside the wire, with the machine's address there alone.
pub(crate) fn joined() -> Vec<Declared> {
    let mut networks = declared();
    networks[0].joined = Some(Tunnel {
        interface: "private-wg".to_owned(),
        address: "192.168.10.1/32".to_owned(),
        port: 51820,
        entry: "wireguard_private".to_owned(),
        peers: vec![Peer::device(LAPTOP, "192.168.10.201")],
        to: None,
        carries: vec![prefix("192.168.10.201/32")],
    });
    networks
}

/// The gateway as Berlin's end of a link between sites, `ber-ham` (Q-274):
/// at its address on its network alone, the other end let in from the other
/// site's networks, dialled at its fixed address, the way kept open.
pub(crate) fn linked() -> Vec<Declared> {
    let mut networks = declared();
    networks.push(Declared {
        name: "ber-ham".to_owned(),
        address: Address::Tunnel(Tunnel {
            interface: "ber-ham".to_owned(),
            address: "192.168.10.1/32".to_owned(),
            port: 51820,
            entry: "wireguard_ber-ham_gw01".to_owned(),
            peers: vec![Peer {
                public: LAPTOP.to_owned(),
                allowed: vec!["192.168.20.0/24".to_owned(), "192.168.30.0/24".to_owned()],
                endpoint: Some("198.51.100.20:51820".to_owned()),
                keepalive: true,
            }],
            to: Some("gw-hamburg".to_owned()),
            carries: vec![prefix("192.168.20.0/24"), prefix("192.168.30.0/24")],
        }),
        vlan: None,
        way_out: false,
        place: None,
        gateway: None,
        wlan: None,
        joined: None,
        range: None,
    });
    networks
}

/// `written`, a prefix: what a test writes it as.
pub(crate) fn prefix(written: &str) -> atomos_ip_address::Prefix {
    written.parse().expect("a prefix")
}

/// Two peers' public keys, as `wg pubkey` prints them.
pub(crate) const PHONE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
pub(crate) const LAPTOP: &str = "+/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=";

/// The place of the way out `nth` among several (Q-272), as the
/// configuration derives one.
pub(crate) fn nth(nth: u32) -> Place {
    Place {
        metric: nth * 100,
        table: 1000 + nth,
        neighbours: 33_000 + nth,
        marked: 34_000 + nth,
        in_its_place: 35_000 + nth,
    }
}

/// The plan of a machine that binds.
pub(crate) fn planned(declared: &[Declared], settings: &Settings) -> Plan {
    plan(declared, &[], settings, None)
        .unwrap_or_else(|error| panic!("bound: {}", atomos_error::said(&error)))
}

/// A network learnt by DHCP that is no way out, `range` its written range
/// where it has one.
pub(crate) fn side(name: &str, range: Option<&str>) -> Declared {
    Declared {
        name: name.to_owned(),
        address: Address::Dhcp,
        vlan: None,
        way_out: false,
        place: None,
        gateway: None,
        wlan: None,
        joined: None,
        range: range.map(str::to_owned),
    }
}

/// The gateway of the settings tests -- its private and guest networks, its
/// wireless way out `office` -- and two side networks learnt by DHCP: a lab
/// numbered privately, and a storage network numbered from public space
/// with its range written.
pub(crate) fn sided() -> Vec<Declared> {
    let mut networks = declared();
    networks.push(side("lab", None));
    networks.push(side("storage", Some("192.0.2.0/24")));
    networks
}

/// The settings of [`sided`]'s gateway: the side networks each on a socket
/// of its own, and any `more` networks after them, each on a socket of its
/// own.
pub(crate) fn sided_settings(more: &[String]) -> Settings {
    let mut text = "hostname: gw01\nnetworks:\n  - network: private\n    socket: \
                    a4:bb:6d:00:1f:02\n    tagged: false\n  - network: guests\n    socket: \
                    a4:bb:6d:00:1f:02\n    tagged: true\n  - network: office\n    socket: \
                    a4:bb:6d:00:1f:09\n    tagged: false\n  - network: lab\n    socket: \
                    a4:bb:6d:00:1f:0a\n    tagged: false\n  - network: storage\n    socket: \
                    a4:bb:6d:00:1f:0b\n    tagged: false\n"
        .to_owned();
    for (at, network) in more.iter().enumerate() {
        let _ = write!(
            text,
            "  - network: {network}\n    socket: a4:bb:6d:00:{:02x}:{:02x}\n    tagged: false\n",
            at / 256,
            at % 256
        );
    }
    Settings::read(&text).expect("settings")
}
