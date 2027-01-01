// SPDX-License-Identifier: Apache-2.0

//! WireGuard's claims answered of the kernel the tests run on: in a user
//! and network namespace of each test's own, where it is root, a device set
//! up through the codec, each kind asked of it, broken by the daemon and
//! put back as the kernel held it; and what a claim's fields cannot say,
//! refused before anything is asked.

use atomos_netlink::wireguard::{
    Allowed, AllowedChange, Interface, KeyChange, PeerConfiguration, PeerSetting, PublicKey,
    Setting,
};
use atomos_secret::Key;

use super::kernel::Kernel;
use super::{Taken, about, broken, peer_removed, preshared_changed, set, setting};
use crate::answer::Answer;

/// Set where a test runs inside its namespace.
const INSIDE: &str = "ATOMOS_TESTD_WIREGUARD_INSIDE";

/// Runs `inside` as root of a user and network namespace of its own: the
/// test `name` runs itself again there.
fn namespaced(name: &str, inside: fn()) {
    if std::env::var_os(INSIDE).is_some() {
        inside();
        return;
    }
    let out = atomos_testkit::run::command("timeout")
        .args(["90", "unshare", "--map-root-user", "--net"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args([
            "--exact",
            &format!("wireguard::tests::{name}"),
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, "1")
        .output()
        .expect("timeout and unshare are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

/// `ip` with `arguments`, which has to succeed.
fn ip(arguments: &[&str]) {
    let out = atomos_testkit::run::command("ip")
        .args(arguments)
        .output()
        .expect("ip is installed");
    assert!(
        out.status.success(),
        "ip {arguments:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A key of one byte repeated.
fn key(byte: u8) -> Key {
    Key::init_with_mut(|key| key.fill(byte))
}

/// The prefix `address`/`length`.
fn prefix(address: &str, length: u8) -> Allowed {
    Allowed::new(address.parse().expect("an address"), length).expect("a prefix")
}

/// The base64 of a public key of one byte repeated.
fn printed(byte: u8) -> String {
    atomos_cryptography::base64::encode(&[byte; 32])
}

/// `wg0` with a key, port 51820, a phone's peer -- a preshared key, an
/// endpoint, a keepalive and one address -- and a site's peer with two
/// networks; `wg1` with neither key nor peer.
fn set_up() {
    ip(&["link", "add", "wg0", "type", "wireguard"]);
    ip(&["link", "add", "wg1", "type", "wireguard"]);
    let private = key(8);
    let preshared = key(3);
    let phone = [prefix("10.99.0.2", 32)];
    let site = [prefix("192.168.20.0", 24), prefix("192.168.30.0", 24)];
    let peers = [
        PeerSetting::Set(PeerConfiguration {
            public_key: PublicKey::new([1; 32]),
            only_if_present: false,
            preshared_key: KeyChange::Set(&preshared),
            endpoint: Some("192.0.2.1:51820".parse().expect("an endpoint")),
            keepalive: Some(25),
            allowed: AllowedChange::Replaced(&phone),
        }),
        PeerSetting::Set(PeerConfiguration {
            public_key: PublicKey::new([2; 32]),
            only_if_present: false,
            preshared_key: KeyChange::Kept,
            endpoint: None,
            keepalive: None,
            allowed: AllowedChange::Replaced(&site),
        }),
    ];
    Kernel::new()
        .expect("generic netlink")
        .set(&Setting {
            interface: Interface::Name("wg0"),
            private_key: KeyChange::Set(&private),
            port: Some(51_820),
            mark: None,
            replace_peers: true,
            peers: &peers,
        })
        .expect("set");
}

/// The preshared key the peer of one byte repeated, `byte`, holds on `wg0`
/// now, as the kernel says it.
fn preshared_of(byte: u8) -> Option<[u8; 32]> {
    Kernel::new()
        .expect("generic netlink")
        .device(Interface::Name("wg0"))
        .expect("read")
        .peers
        .iter()
        .find(|peer| peer.public_key == PublicKey::new([byte; 32]))
        .and_then(|peer| peer.preshared_key.as_ref().map(|key| *key.expose_secret()))
}

/// The answer to `kind` with `fields`.
fn asked(kind: &str, fields: &[&str]) -> Answer {
    about(kind, fields).expect("a kind of WireGuard's")
}

/// Verifies: REQ-TEST-875. Technique: partition. Oracle: specification.
/// Each kind asked of the kernel: the port a device answers on, or
/// another; a key held, or none; a peer by its key with its one address
/// exactly, or with another; a site's peer with each of its networks among
/// its own, which is not exactly one of them; any peer with an address
/// exactly; a peer the device has not; a device that is not there.
#[test]
fn each_kind_is_answered_of_the_kernel() {
    namespaced("each_kind_is_answered_of_the_kernel", || {
        set_up();
        let phone = printed(1);
        let site = printed(2);
        for (kind, fields, word) in [
            ("wireguard-listens", vec!["wg0", "51820", "51821"], "ok"),
            ("wireguard-listens", vec!["wg0", "51821", "51822"], "failed"),
            ("wireguard-keyed", vec!["wg0"], "ok"),
            ("wireguard-keyed", vec!["wg1"], "failed"),
            ("wireguard-keyed", vec!["wg9"], "failed"),
            (
                "wireguard-peer",
                vec!["wg0", &phone, "exactly", "10.99.0.2/32"],
                "ok",
            ),
            (
                "wireguard-peer",
                vec!["wg0", &phone, "exactly", "10.99.0.2/31"],
                "failed",
            ),
            (
                "wireguard-peer",
                vec!["wg0", &site, "among", "192.168.30.0/24", "192.168.20.0/24"],
                "ok",
            ),
            (
                "wireguard-peer",
                vec!["wg0", &site, "exactly", "192.168.20.0/24"],
                "failed",
            ),
            (
                "wireguard-peer",
                vec!["wg0", "-", "exactly", "10.99.0.2/32"],
                "ok",
            ),
            (
                "wireguard-peer",
                vec!["wg0", "-", "exactly", "10.99.0.3/32"],
                "failed",
            ),
            (
                "wireguard-peer",
                vec!["wg0", &printed(7), "exactly", "10.99.0.2/32"],
                "failed",
            ),
        ] {
            let answer = asked(kind, &fields);
            assert_eq!(answer.word(), word, "{kind} {fields:?}: {answer:?}");
        }
        // What a claim that holds was answered by: the port, the device's
        // public key, the peer's key with the prefixes it may send from.
        assert_eq!(
            asked("wireguard-listens", &["wg0", "51820", "51821"]),
            Answer::Ok(crate::answer::value("51820"))
        );
        let device = Kernel::new()
            .expect("generic netlink")
            .device(Interface::Name("wg0"))
            .expect("wg0");
        let public = device.public_key.expect("wg0's public key");
        assert_eq!(
            asked("wireguard-keyed", &["wg0"]),
            Answer::Ok(crate::answer::value(atomos_cryptography::base64::encode(
                public.bytes()
            )))
        );
        assert_eq!(
            asked(
                "wireguard-peer",
                &["wg0", &phone, "exactly", "10.99.0.2/32"]
            ),
            Answer::Ok(crate::answer::value(format!("{phone} 10.99.0.2/32")))
        );
    });
}

/// Verifies: REQ-TEST-875. Technique: partition. Oracle: specification.
/// A claim that fails says what the kernel holds instead: the port the
/// device answers on, the prefixes the peer may send from, against
/// exactly or each of those claimed, a device or a peer that is not
/// there, a device without a key, and a peer that may send from nothing;
/// a setting the kernel refuses is said as its refusal.
#[test]
fn each_kind_failed_says_what_the_kernel_holds() {
    namespaced("each_kind_failed_says_what_the_kernel_holds", || {
        set_up();
        let site = printed(2);
        assert_eq!(
            asked("wireguard-listens", &["wg0", "51821", "51822"]),
            Answer::Failed("wg0 answers on 51820".to_owned())
        );
        let Answer::Failed(why) = asked(
            "wireguard-peer",
            &["wg0", &site, "exactly", "192.168.20.0/24"],
        ) else {
            panic!("failed");
        };
        assert_eq!(
            why,
            format!(
                "the peer {site} of wg0 may send from 192.168.20.0/24 192.168.30.0/24, not \
                 from exactly 192.168.20.0/24"
            )
        );
        let Answer::Failed(why) = asked("wireguard-keyed", &["wg9"]) else {
            panic!("failed");
        };
        assert!(why.starts_with("the WireGuard device wg9: "), "{why}");
        assert_eq!(
            asked(
                "wireguard-peer",
                &["wg0", &printed(7), "exactly", "10.99.0.2/32"]
            ),
            Answer::Failed(format!("wg0 has no peer {}", printed(7)))
        );
        assert_eq!(
            asked("wireguard-peer", &["wg1", "-", "exactly", "10.99.0.3/32"]),
            Answer::Failed(
                "no peer of wg1 may send from exactly 10.99.0.3/32: 0 peer(s)".to_owned()
            )
        );
        assert_eq!(
            asked("wireguard-keyed", &["wg1"]),
            Answer::Failed("wg1 holds no private key".to_owned())
        );
        let Answer::Failed(why) = asked(
            "wireguard-peer",
            &["wg0", &site, "among", "192.168.40.0/24"],
        ) else {
            panic!("failed");
        };
        assert_eq!(
            why,
            format!(
                "the peer {site} of wg0 may send from 192.168.20.0/24 192.168.30.0/24, not \
                 from each of 192.168.40.0/24"
            )
        );
        let mut kernel = Kernel::new().expect("generic netlink");
        let bare = [PeerSetting::Set(PeerConfiguration {
            public_key: PublicKey::new([4; 32]),
            only_if_present: false,
            preshared_key: KeyChange::Kept,
            endpoint: None,
            keepalive: None,
            allowed: AllowedChange::Replaced(&[]),
        })];
        set(&mut kernel, &setting("wg1", &bare)).expect("set");
        assert_eq!(
            asked(
                "wireguard-peer",
                &["wg1", &printed(4), "exactly", "10.99.0.4/32"]
            ),
            Answer::Failed(format!(
                "the peer {} of wg1 may send from none, not from exactly 10.99.0.4/32",
                printed(4)
            ))
        );
        let why = set(&mut kernel, &setting("wg9", &[])).expect_err("no such device");
        assert!(why.starts_with("setting the WireGuard device: "), "{why}");
    });
}

/// Verifies: REQ-TEST-875. Technique: state-transition. Oracle: specification.
/// Each kind broken by the daemon fails while broken, and holds again once
/// put back, the device as the kernel held it before: its port, its
/// private key, and its peer whole -- preshared key, endpoint, keepalive
/// and addresses; a module's peer taken away and put back alike.
#[test]
fn each_kind_broken_fails_and_holds_again_once_put_back() {
    namespaced(
        "each_kind_broken_fails_and_holds_again_once_put_back",
        || {
            set_up();
            let phone = printed(1);
            let before = Kernel::new()
                .expect("generic netlink")
                .device(Interface::Name("wg0"))
                .expect("read");
            let claims: [(&str, Vec<&str>); 3] = [
                ("wireguard-listens", vec!["wg0", "51820", "51821"]),
                ("wireguard-keyed", vec!["wg0"]),
                (
                    "wireguard-peer",
                    vec!["wg0", &phone, "exactly", "10.99.0.2/32"],
                ),
            ];
            for (kind, fields) in &claims {
                assert!(asked(kind, fields).holds(), "{kind} before");
                let taken = broken(kind, fields).expect("of its kind").expect("broken");
                assert!(!asked(kind, fields).holds(), "{kind} broken");
                taken.put_back().expect("put back");
                assert!(asked(kind, fields).holds(), "{kind} put back");
            }
            let taken = peer_removed("wg0", &printed(2)).expect("taken away");
            assert!(matches!(&taken, Taken::Peer { device, .. } if device == "wg0"));
            assert!(
                !asked(
                    "wireguard-peer",
                    &["wg0", &printed(2), "among", "192.168.20.0/24"]
                )
                .holds()
            );
            taken.put_back().expect("put back");
            let after = Kernel::new()
                .expect("generic netlink")
                .device(Interface::Name("wg0"))
                .expect("read");
            assert_eq!(after.port, before.port);
            assert_eq!(
                after.private_key.as_ref().map(|key| *key.expose_secret()),
                before.private_key.as_ref().map(|key| *key.expose_secret())
            );
            let mut seen: Vec<_> = after
                .peers
                .iter()
                .map(|peer| {
                    (
                        peer.public_key,
                        peer.preshared_key.as_ref().map(|key| *key.expose_secret()),
                        peer.endpoint,
                        peer.keepalive,
                        peer.allowed.clone(),
                    )
                })
                .collect();
            let mut was: Vec<_> = before
                .peers
                .iter()
                .map(|peer| {
                    (
                        peer.public_key,
                        peer.preshared_key.as_ref().map(|key| *key.expose_secret()),
                        peer.endpoint,
                        peer.keepalive,
                        peer.allowed.clone(),
                    )
                })
                .collect();
            seen.sort_by_key(|peer| peer.0);
            was.sort_by_key(|peer| peer.0);
            assert_eq!(seen, was);
            // Nothing to take where there is nothing: a device without a key,
            // a peer it has not, a device that is not there.
            for (kind, fields) in [
                ("wireguard-keyed", vec!["wg1"]),
                (
                    "wireguard-peer",
                    vec!["wg1", "-", "exactly", "10.99.0.2/32"],
                ),
                ("wireguard-listens", vec!["wg9", "51820", "51821"]),
            ] {
                assert!(
                    broken(kind, &fields).expect("of its kind").is_err(),
                    "{kind} {fields:?}"
                );
            }
            let Err(why) = peer_removed("wg1", &printed(1)) else {
                panic!("no such peer");
            };
            assert_eq!(why, format!("wg1 has no peer {}", printed(1)));
        },
    );
}

/// Verifies: decision 0066 (a device joins by its preshared key), Q-230.
/// Technique: state transition -- a peer's preshared key held, changed by
/// the daemon, put back -- and partitions of what cannot be changed: a
/// peer the device has not, a key that is no key. Oracle: Noise's
/// `IKpsk2` (the key both sides mix in) and docs/boot/testd.md: one side's
/// key changed to one nobody holds, the peer still there, then the very
/// bytes the kernel held put back.
#[test]
fn a_peer_s_preshared_key_changed_is_put_back_as_the_kernel_held_it() {
    namespaced(
        "a_peer_s_preshared_key_changed_is_put_back_as_the_kernel_held_it",
        || {
            set_up();
            let phone = printed(1);
            let held = preshared_of(1);
            assert_eq!(held, Some([3; 32]));
            let taken = preshared_changed("wg0", &phone).expect("changed");
            let changed = preshared_of(1);
            assert!(changed.is_some_and(|key| Some(key) != held), "unchanged");
            assert!(
                asked(
                    "wireguard-peer",
                    &["wg0", &phone, "exactly", "10.99.0.2/32"]
                )
                .holds()
            );
            taken.put_back().expect("put back");
            assert_eq!(preshared_of(1), held);
            let Err(why) = preshared_changed("wg1", &phone) else {
                panic!("no such peer");
            };
            assert_eq!(why, format!("wg1 has no peer {phone}"));
            let Err(why) = preshared_changed("wg0", "AAAA") else {
                panic!("no key");
            };
            assert_eq!(why, "\"AAAA\" is no WireGuard public key");
        },
    );
}

/// Verifies: REQ-TEST-875. Technique: partition. Oracle: specification.
/// What a claim's fields cannot say is said before anything is asked: a
/// peer's claim without its prefixes' word, or with another, a key that is
/// no key, a prefix that is no prefix, a port that is no port; and another
/// kind is no WireGuard kind.
#[test]
fn what_a_claim_cannot_say_is_refused_before_anything_is_asked() {
    let failed = |kind: &str, fields: &[&str]| match about(kind, fields) {
        Some(Answer::Failed(why)) => why,
        other => panic!("{kind} {fields:?}: {other:?}"),
    };
    assert_eq!(
        failed("wireguard-peer", &["wg0", "-"]),
        "a WireGuard peer claim without its key and its prefixes"
    );
    assert_eq!(
        failed("wireguard-peer", &["wg0", "-", "about", "10.0.0.1/32"]),
        "\"about\" is neither exactly nor among"
    );
    assert_eq!(
        failed("wireguard-peer", &["wg0", "AAAA", "exactly", "10.0.0.1/32"]),
        "\"AAAA\" is no WireGuard public key"
    );
    for wrong in ["10.0.0.1", "10.0.0.1/33", "nowhere/8", "10.0.0.1/x"] {
        assert_eq!(
            failed("wireguard-peer", &["wg0", "-", "exactly", wrong]),
            format!("{wrong:?} is no prefix")
        );
    }
    let Some(Err(why)) = broken("wireguard-listens", &["wg0", "51820", "high"]) else {
        panic!("refused");
    };
    assert_eq!(why, "\"high\" is no port");
    // A port is read before the device is asked: neither port of a claim
    // about a device that is not there is any.
    assert_eq!(
        failed("wireguard-listens", &["wg9", "51820", "high"]),
        "\"high\" is no port"
    );
    assert_eq!(
        failed("wireguard-listens", &["wg9", "port", "51821"]),
        "\"port\" is no port"
    );
    assert_eq!(
        failed("wireguard-peer", &["wg0", "-", "among"]),
        "a WireGuard peer claim that names no prefix"
    );
    assert!(about("file-equals", &["/etc/hostname", "gw01"]).is_none());
    assert!(broken("file-equals", &["/etc/hostname", "gw01"]).is_none());
    // A kind of WireGuard's with fields it has not is refused as such,
    // never passed to another kind.
    for (kind, fields, why) in [
        (
            "wireguard-keyed",
            &[][..],
            "a WireGuard key claim names its device alone",
        ),
        (
            "wireguard-listens",
            &["wg0", "51820"][..],
            "a WireGuard port claim names its device, its port and another",
        ),
        (
            "wireguard-peer",
            &[][..],
            "a WireGuard peer claim without its device",
        ),
    ] {
        assert_eq!(failed(kind, fields), why);
        let Some(Err(refused)) = broken(kind, fields) else {
            panic!("{kind}: refused");
        };
        assert_eq!(refused, why);
    }
    assert_eq!(
        peer_removed("wg0", "AAAA").map(|_| ()),
        Err("\"AAAA\" is no WireGuard public key".to_owned())
    );
    // Asked as the daemon asks every claim, a kind of WireGuard's is
    // answered here, never by a kind it is not.
    assert_eq!(
        crate::answer::about(&crate::claim::Claim {
            id: "wireguard:keyed/wg0".to_owned(),
            live: true,
            origin: "wireguard:1".to_owned(),
            kind: "wireguard-keyed".to_owned(),
            fields: Vec::new(),
        }),
        Answer::Failed("a WireGuard key claim names its device alone".to_owned())
    );
}
