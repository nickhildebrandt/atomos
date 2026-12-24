// SPDX-License-Identifier: Apache-2.0

//! WireGuard's generic family against the kernel the tests run on (roadmap
//! M21.10): in a user and network namespace of each test's own, where it is
//! root, a device's key, port, mark and peers set through the one codec
//! (`atomos_netlink::wireguard`) and read back whole -- a peer of more
//! addresses than one request or one part of the dump holds among them --,
//! peers taken away and changed only where present, the key taken away,
//! and the kernel's refusals of a device that is not there or not
//! WireGuard's. The test marked as an oracle holds the reading to `wg`'s own
//! (`wg show all dump`, Debian's, pinned) both ways: what this codec set,
//! and what `wg` set.

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use atomos_cryptography::base64;
use atomos_netlink::wireguard::{
    Allowed, AllowedChange, BUDGET, Device, Interface, KeyChange, PeerConfiguration, PeerSetting,
    PublicKey, Setting, clamped,
};
use atomos_network_manager::netlink::Error;
use atomos_network_manager::netlink::generic::Generic;
use atomos_secret::Key;

use common::{ip, namespaced};

/// A key of one byte repeated: a private key the kernel takes as any other
/// (Curve25519 clamps it).
fn filled_key(byte: u8) -> Key {
    Key::init_with_mut(|key| key.fill(byte))
}

/// `count` host addresses of 10.100.0.0/16, each a /32.
fn hosts(count: u16) -> Vec<Allowed> {
    (0..count)
        .map(|host| {
            let [high, low] = host.to_be_bytes();
            Allowed::new(IpAddr::V4(Ipv4Addr::new(10, 100, high, low)), 32).expect("a /32")
        })
        .collect()
}

/// The prefix `address`/`length`.
fn allowed_prefix(address: &str, length: u8) -> Allowed {
    Allowed::new(address.parse().expect("an address"), length).expect("a prefix")
}

/// The peers of [`set_up`]: one with a preshared key, an IPv4 endpoint, a
/// keepalive and an address of each family; one with an IPv6 endpoint; and
/// one of 2,000 addresses, more than one request and one part of a dump
/// hold.
struct Peers {
    preshared: Key,
    first: [Allowed; 2],
    second: [Allowed; 1],
    many: Vec<Allowed>,
}

impl Peers {
    fn new() -> Self {
        Self {
            preshared: filled_key(3),
            first: [
                allowed_prefix("10.99.0.2", 32),
                allowed_prefix("fd00::2", 128),
            ],
            second: [allowed_prefix("10.99.1.0", 24)],
            many: hosts(2000),
        }
    }

    fn settings(&self) -> [PeerSetting<'_>; 3] {
        [
            PeerSetting::Set(PeerConfiguration {
                public_key: PublicKey::new([1; 32]),
                only_if_present: false,
                preshared_key: KeyChange::Set(&self.preshared),
                endpoint: Some("192.0.2.1:51820".parse().expect("an endpoint")),
                keepalive: Some(25),
                allowed: AllowedChange::Replaced(&self.first),
            }),
            PeerSetting::Set(PeerConfiguration {
                public_key: PublicKey::new([2; 32]),
                only_if_present: false,
                preshared_key: KeyChange::Kept,
                endpoint: Some("[2001:db8::1]:443".parse().expect("an endpoint")),
                keepalive: None,
                allowed: AllowedChange::Replaced(&self.second),
            }),
            PeerSetting::Set(PeerConfiguration {
                public_key: PublicKey::new([4; 32]),
                only_if_present: false,
                preshared_key: KeyChange::Kept,
                endpoint: None,
                keepalive: None,
                allowed: AllowedChange::Replaced(&self.many),
            }),
        ]
    }
}

/// `wg0` made, and set through the codec: its key, port, mark and
/// [`Peers`]; what was read back of it.
fn wg0_set_up(generic: &mut Generic, private: &Key, peers: &Peers) -> Device {
    ip(&["link", "add", "wg0", "type", "wireguard"]);
    let settings = peers.settings();
    let setting = Setting {
        interface: Interface::Name("wg0"),
        private_key: KeyChange::Set(private),
        port: Some(51_820),
        mark: Some(0x42),
        replace_peers: true,
        peers: &settings,
    };
    assert!(
        setting.commands().expect("written").len() > 1,
        "more than one request of {BUDGET} bytes"
    );
    generic.set_wireguard(&setting).expect("set");
    generic
        .wireguard(Interface::Name("wg0"))
        .expect("read back")
}

/// Verifies: REQ-NETLINK-30, REQ-NETLINK-21. Technique: scenario. Oracle: specification.
/// A device set through the codec, in more than one request, is read back
/// as it was set: its private key, and a public key beside it; its port
/// and mark; its three peers in order, each with what was set of it, the
/// third with its 2,000 addresses in order across the dump's parts.
#[test]
fn a_device_set_in_parts_is_read_back_whole() {
    namespaced("a_device_set_in_parts_is_read_back_whole", || {
        let mut generic = Generic::new().expect("generic netlink");
        let private = filled_key(8);
        let peers = Peers::new();
        let device = wg0_set_up(&mut generic, &private, &peers);
        assert_eq!(device.name, "wg0");
        let shown = common::shown(&["link", "show", "dev", "wg0"]);
        assert_eq!(
            u64::from(device.index),
            shown[0]["ifindex"].as_u64().expect("an index")
        );
        assert_eq!(
            device.private_key.as_ref().map(|key| *key.expose_secret()),
            Some(*clamped(&private).expose_secret()),
            "clamped, as the kernel holds it"
        );
        assert!(device.public_key.is_some());
        assert_eq!((device.port, device.mark), (51_820, 0x42));
        let [first, second, third] = &device.peers[..] else {
            panic!("three peers: {device:?}");
        };
        assert_eq!(first.public_key, PublicKey::new([1; 32]));
        assert_eq!(
            first.preshared_key.as_ref().map(|key| *key.expose_secret()),
            Some([3; 32])
        );
        assert_eq!(
            first.endpoint,
            Some("192.0.2.1:51820".parse().expect("an endpoint"))
        );
        assert_eq!((first.keepalive, first.handshake), (25, None));
        assert_eq!(first.protocol, 1);
        assert_eq!(first.allowed, peers.first);
        assert_eq!(second.public_key, PublicKey::new([2; 32]));
        assert!(second.preshared_key.is_none());
        assert_eq!(
            second.endpoint,
            Some(
                "[2001:db8::1]:443"
                    .parse::<SocketAddr>()
                    .expect("an endpoint")
            )
        );
        assert_eq!(second.allowed, peers.second);
        assert_eq!(third.public_key, PublicKey::new([4; 32]));
        assert_eq!(third.allowed, peers.many);
    });
}

/// Verifies: REQ-NETLINK-30. Technique: state-transition. Oracle: specification.
/// A peer taken away is gone, the others kept in order; a peer changed only
/// where present is not made where absent, and changed where present --
/// its addresses added to its own; the private key taken away leaves the
/// device with neither key.
#[test]
fn peers_are_taken_away_and_changed_only_where_present() {
    namespaced(
        "peers_are_taken_away_and_changed_only_where_present",
        || {
            let mut generic = Generic::new().expect("generic netlink");
            let peers = Peers::new();
            let _ = wg0_set_up(&mut generic, &filled_key(8), &peers);
            let added = [allowed_prefix("10.99.2.0", 24)];
            let changes = [
                PeerSetting::Removed(PublicKey::new([2; 32])),
                PeerSetting::Set(PeerConfiguration {
                    public_key: PublicKey::new([5; 32]),
                    only_if_present: true,
                    preshared_key: KeyChange::Kept,
                    endpoint: None,
                    keepalive: None,
                    allowed: AllowedChange::Added(&added),
                }),
                PeerSetting::Set(PeerConfiguration {
                    public_key: PublicKey::new([1; 32]),
                    only_if_present: true,
                    preshared_key: KeyChange::Removed,
                    endpoint: None,
                    keepalive: Some(0),
                    allowed: AllowedChange::Added(&added),
                }),
            ];
            generic
                .set_wireguard(&Setting {
                    interface: Interface::Name("wg0"),
                    private_key: KeyChange::Removed,
                    port: None,
                    mark: None,
                    replace_peers: false,
                    peers: &changes,
                })
                .expect("set");
            let device = generic.wireguard(Interface::Name("wg0")).expect("read");
            assert!(device.private_key.is_none());
            assert_eq!(device.public_key, None);
            assert_eq!((device.port, device.mark), (51_820, 0x42), "kept");
            let keys: Vec<PublicKey> = device.peers.iter().map(|peer| peer.public_key).collect();
            assert_eq!(keys, [PublicKey::new([1; 32]), PublicKey::new([4; 32])]);
            let first = &device.peers[0];
            assert!(first.preshared_key.is_none());
            assert_eq!(first.keepalive, 0);
            assert_eq!(
                first.allowed,
                [peers.first.to_vec(), added.to_vec()].concat()
            );
        },
    );
}

/// Verifies: REQ-NETLINK-30, REQ-NETLINK-27. Technique: partition. Oracle: specification.
/// The kernel refuses the dump of a device that is not there (`ENODEV`)
/// and of one of another kind (`EOPNOTSUPP`), each said as refused.
#[test]
fn a_device_not_there_or_of_another_kind_is_refused() {
    namespaced("a_device_not_there_or_of_another_kind_is_refused", || {
        let mut generic = Generic::new().expect("generic netlink");
        // The family is registered only once its module is loaded.
        ip(&["link", "add", "wg9", "type", "wireguard"]);
        ip(&["link", "add", "d0", "type", "dummy"]);
        for (name, errno) in [("wg0", 19), ("d0", 95)] {
            let refused = generic
                .wireguard(Interface::Name(name))
                .expect_err("refused");
            assert!(
                matches!(&refused, Error::Refused { source, .. } if source.raw_os_error() == Some(errno)),
                "{name}: {refused:?}"
            );
        }
        let index = common::shown(&["link", "show", "dev", "wg9"])[0]["ifindex"]
            .as_u64()
            .expect("an index");
        let device = generic
            .wireguard(Interface::Index(u32::try_from(index).expect("an index")))
            .expect("by its index");
        assert_eq!((device.name.as_str(), device.peers.len()), ("wg9", 0));
    });
}

/// `wg` -- Debian's, pinned (decision 0077) -- run in this test's network
/// namespace with the rights over it this test has: the environment laid
/// over `/usr` and `/etc` in a mount namespace of its own. A user namespace
/// of its own, which `run::pinned` starts a program in, holds no right over
/// a network namespace it does not own, where `wg` is refused (`EPERM`).
fn wg() -> atomos_testkit::run::Command {
    let mut wg = atomos_testkit::run::command("unshare");
    wg.args([
        "--mount",
        "sh",
        "-c",
        &format!(
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n{}\nexec wg \"$@\"",
            atomos_testkit::oracle::laid_over()
        ),
        "sh",
    ]);
    wg
}

/// Verifies: REQ-NETLINK-30. Technique: boundary. Oracle: specification.
/// A setting past the bounds, or naming its device by a name no attribute
/// says, is refused as the codec refuses it -- its own words, carried
/// whole -- before anything is sent: no device needs to be there.
#[test]
fn a_setting_past_the_bounds_is_refused_in_the_codec_s_words() {
    let mut generic = Generic::new().expect("generic netlink");
    let many: Vec<PeerSetting<'_>> = (0..=atomos_netlink::wireguard::MOST_PEERS)
        .map(|_| PeerSetting::Removed(PublicKey::new([1; 32])))
        .collect();
    let crowded = Setting {
        interface: Interface::Name("wg0"),
        private_key: KeyChange::Kept,
        port: None,
        mark: None,
        replace_peers: false,
        peers: &many,
    };
    let refused = generic.set_wireguard(&crowded).expect_err("too many");
    assert!(
        matches!(
            refused,
            Error::Unwritable(atomos_netlink::wireguard::Unwritable::TooMany)
        ),
        "{refused:?}"
    );
    assert_eq!(
        refused.to_string(),
        atomos_netlink::wireguard::Unwritable::TooMany.to_string()
    );
    let long = "w".repeat(70_000);
    let named = Setting {
        interface: Interface::Name(&long),
        peers: &[],
        ..crowded
    };
    let refused = generic.set_wireguard(&named).expect_err("overlong");
    assert!(
        matches!(
            refused,
            Error::Unwritable(atomos_netlink::wireguard::Unwritable::Overlong(_))
        ),
        "{refused:?}"
    );
}

/// What `wg show all dump` says: the device's line and each peer's, the
/// keys in base64, `(none)` and `off` for what is not set, as `wg(8)`
/// prints them.
fn wg_dump() -> Vec<Vec<String>> {
    let out = wg()
        .args(["show", "all", "dump"])
        .output()
        .expect("wg runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("text")
        .lines()
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect()
}

/// What `wg` says of a key: its base64, or `(none)`.
fn as_wg_says(key: Option<&Key>) -> String {
    key.map_or_else(
        || "(none)".to_owned(),
        |key| base64::encode(key.expose_secret()),
    )
}

/// The device read, as `wg show all dump` prints it.
fn as_wg_prints(device: &Device) -> Vec<Vec<String>> {
    let mut lines = vec![vec![
        device.name.clone(),
        as_wg_says(device.private_key.as_ref()),
        device
            .public_key
            .map_or_else(|| "(none)".to_owned(), |key| base64::encode(key.bytes())),
        device.port.to_string(),
        if device.mark == 0 {
            "off".to_owned()
        } else {
            format!("0x{:x}", device.mark)
        },
    ]];
    for peer in &device.peers {
        let allowed: Vec<String> = peer
            .allowed
            .iter()
            .map(|allowed| format!("{}/{}", allowed.address, allowed.length))
            .collect();
        lines.push(vec![
            device.name.clone(),
            base64::encode(peer.public_key.bytes()),
            as_wg_says(peer.preshared_key.as_ref()),
            peer.endpoint
                .map_or_else(|| "(none)".to_owned(), |endpoint| endpoint.to_string()),
            if allowed.is_empty() {
                "(none)".to_owned()
            } else {
                allowed.join(",")
            },
            peer.handshake
                .map_or(0, |since| since.as_secs())
                .to_string(),
            peer.received.to_string(),
            peer.sent.to_string(),
            if peer.keepalive == 0 {
                "off".to_owned()
            } else {
                peer.keepalive.to_string()
            },
        ]);
    }
    lines
}

/// Verifies: REQ-NETLINK-30. Technique: scenario. Oracle: reference.
/// What the codec set is what `wg` shows, line by line; and a device `wg`
/// set -- its own key, a peer with a preshared key, an endpoint, a
/// keepalive and addresses of both families -- is read as `wg` shows it.
#[test]
#[ignore = "an oracle: needs the pinned wg, ip and unshare, and the mechanism stage runs it"]
fn a_device_is_what_wg_shows() {
    namespaced("a_device_is_what_wg_shows", || {
        let mut generic = Generic::new().expect("generic netlink");
        let peers = Peers::new();
        let device = wg0_set_up(&mut generic, &filled_key(8), &peers);
        assert_eq!(as_wg_prints(&device), wg_dump());
        ip(&["link", "del", "wg0"]);
        ip(&["link", "add", "wg1", "type", "wireguard"]);
        let secrets = tempfile::tempdir().expect("a directory");
        let private = secrets.path().join("private");
        let preshared = secrets.path().join("preshared");
        std::fs::write(&private, format!("{}\n", base64::encode(&[7; 32]))).expect("written");
        std::fs::write(&preshared, format!("{}\n", base64::encode(&[6; 32]))).expect("written");
        let out = wg()
            .args([
                "set",
                "wg1",
                "listen-port",
                "51821",
                "fwmark",
                "0x7",
                "private-key",
            ])
            .arg(&private)
            .args(["peer", &base64::encode(&[1; 32]), "preshared-key"])
            .arg(&preshared)
            .args([
                "endpoint",
                "[2001:db8::9]:51820",
                "persistent-keepalive",
                "15",
                "allowed-ips",
                "10.0.0.0/8,fd00::/8",
            ])
            .output()
            .expect("wg runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let device = generic.wireguard(Interface::Name("wg1")).expect("read");
        assert_eq!(as_wg_prints(&device), wg_dump());
    });
}
