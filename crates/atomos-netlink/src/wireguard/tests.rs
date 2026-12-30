// SPDX-License-Identifier: Apache-2.0

//! WireGuard's messages, written here as the kernel writes them
//! (`drivers/net/wireguard/netlink.c`: `wg_get_device_dump` and
//! `get_peer`, the device's own attributes in a dump's first part, a peer
//! continued in the next by its public key), and read back; the settings
//! split into requests and applied, by a model of `wg_set_device`, as
//! they would be applied whole. The numbers are `linux/wireguard.h`'s; the
//! kernel itself and `wg` hold them in the Network Manager's namespace
//! tests (`tests/wireguard.rs`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use atomos_secret::Key;
use proptest::prelude::{any, prop_oneof, proptest};
use proptest::strategy::{Just, Strategy};

use super::{
    Allowed, AllowedChange, BUDGET, Device, Incoherent, Interface, KeyChange, MOST_ALLOWED,
    MOST_PEERS, Part, PeerConfiguration, PeerSetting, PublicKey, Setting, Unwritable, device,
    whole,
};
use crate::attributes::{Malformed, Overlong, Writer, by_kind, read};
use crate::generic::{Command, Family, Generic};

/// A key of one byte repeated.
fn key(byte: u8) -> Key {
    Key::init_with_mut(|key| key.fill(byte))
}

/// The prefix `address`/`length`.
fn allowed(address: &str, length: u8) -> Allowed {
    Allowed::new(address.parse().expect("an address"), length).expect("a prefix")
}

/// A peer as the kernel writes one into a dump: its key, and in its first
/// part the rest -- the preshared key always, nought for none --, then its
/// allowed addresses.
#[derive(Debug, Clone)]
struct Written {
    public: [u8; 32],
    first: Option<First>,
    allowed: Vec<Allowed>,
}

/// What the kernel writes of a peer in its first part.
#[derive(Debug, Clone)]
struct First {
    preshared: [u8; 32],
    endpoint: Option<Vec<u8>>,
    keepalive: u16,
    handshake: (i64, i64),
    received: u64,
    sent: u64,
    protocol: u32,
}

impl First {
    /// A peer's first part with nothing set: no preshared key, endpoint,
    /// keepalive or handshake.
    fn plain() -> Self {
        Self {
            preshared: [0; 32],
            endpoint: None,
            keepalive: 0,
            handshake: (0, 0),
            received: 0,
            sent: 0,
            protocol: 1,
        }
    }
}

/// An allowed address's nest, as `get_allowedips` writes it.
fn write_allowed(writer: &mut Writer, allowed: &Allowed) {
    writer.nest(0, |one| {
        match allowed.address {
            IpAddr::V4(address) => {
                one.put(1, &2_u16.to_ne_bytes()).put(2, &address.octets());
            }
            IpAddr::V6(address) => {
                one.put(1, &10_u16.to_ne_bytes()).put(2, &address.octets());
            }
        }
        one.u8(3, allowed.length);
    });
}

/// A peer's nest in a dump.
fn write_peer(writer: &mut Writer, peer: &Written) {
    writer.nest(0, |nest| {
        nest.put(1, &peer.public);
        if let Some(first) = &peer.first {
            nest.put(2, &first.preshared);
            let mut time = first.handshake.0.to_ne_bytes().to_vec();
            time.extend_from_slice(&first.handshake.1.to_ne_bytes());
            nest.put(6, &time)
                .put(5, &first.keepalive.to_ne_bytes())
                .put(8, &first.sent.to_ne_bytes())
                .put(7, &first.received.to_ne_bytes())
                .u32(10, first.protocol);
            if let Some(endpoint) = &first.endpoint {
                nest.put(4, endpoint);
            }
        }
        nest.nest(9, |allowed| {
            for one in &peer.allowed {
                write_allowed(allowed, one);
            }
        });
    });
}

/// A dump's part: the device's own attributes where given -- port, mark,
/// index, name, then its keys --, and its peers.
fn written_part(own: Option<(u32, &str, Option<[u8; 32]>)>, peers: &[Written]) -> Vec<u8> {
    let mut writer = Writer::new();
    if let Some((index, name, private)) = own {
        writer
            .put(6, &51_820_u16.to_ne_bytes())
            .u32(7, 0)
            .u32(1, index)
            .string(2, name);
        if let Some(private) = private {
            writer.put(3, &private).put(4, &[9; 32]);
        }
    }
    writer.nest(8, |nest| {
        for peer in peers {
            write_peer(nest, peer);
        }
    });
    writer.bytes().expect("written").into_vec()
}

/// The part the attributes `bytes` are.
fn part(bytes: &[u8]) -> Result<Part, Malformed> {
    Part::read(0, bytes)
}

/// An endpoint as `struct sockaddr_in`: 192.0.2.1:51820.
fn sockaddr_in() -> Vec<u8> {
    let mut bytes = 2_u16.to_ne_bytes().to_vec();
    bytes.extend_from_slice(&51_820_u16.to_be_bytes());
    bytes.extend_from_slice(&[192, 0, 2, 1]);
    bytes.resize(16, 0);
    bytes
}

/// An endpoint as `struct sockaddr_in6`: `[2001:db8::1%7]:443`, flow label 5.
fn sockaddr_in6() -> Vec<u8> {
    let mut bytes = 10_u16.to_ne_bytes().to_vec();
    bytes.extend_from_slice(&443_u16.to_be_bytes());
    bytes.extend_from_slice(&5_u32.to_be_bytes());
    bytes.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().expect("v6").octets());
    bytes.extend_from_slice(&7_u32.to_ne_bytes());
    bytes
}

/// Verifies: REQ-NETLINK-30. Technique: partition. Oracle: specification.
/// The family's name, version, commands, attributes and flags are
/// `linux/wireguard.h`'s.
#[test]
fn the_numbers_are_the_kernel_s() {
    assert_eq!(Part::NAME, "wireguard");
    assert_eq!(Part::VERSION, 1);
    assert_eq!((super::GET_DEVICE, super::SET_DEVICE), (0, 1));
    assert_eq!(
        [
            super::DEVICE_INDEX,
            super::DEVICE_NAME,
            super::DEVICE_PRIVATE_KEY,
            super::DEVICE_PUBLIC_KEY,
            super::DEVICE_FLAGS,
            super::DEVICE_PORT,
            super::DEVICE_MARK,
            super::DEVICE_PEERS,
        ],
        [1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert_eq!(
        [
            super::PEER_PUBLIC_KEY,
            super::PEER_PRESHARED_KEY,
            super::PEER_FLAGS,
            super::PEER_ENDPOINT,
            super::PEER_KEEPALIVE,
            super::PEER_HANDSHAKE,
            super::PEER_RECEIVED,
            super::PEER_SENT,
            super::PEER_ALLOWED,
            super::PEER_PROTOCOL,
        ],
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    );
    assert_eq!(
        [
            super::ALLOWED_FAMILY,
            super::ALLOWED_ADDRESS,
            super::ALLOWED_LENGTH
        ],
        [1, 2, 3]
    );
    assert_eq!(
        [
            super::REPLACE_PEERS,
            super::REMOVE_ME,
            super::REPLACE_ALLOWED,
            super::UPDATE_ONLY
        ],
        [1, 1, 2, 4]
    );
}

/// Verifies: REQ-NETLINK-30. Technique: partition. Oracle: specification.
/// A private key is held clamped, as RFC 7748's `decodeScalar25519` and
/// the kernel's `curve25519_clamp_secret` clamp it: the low three bits of
/// the first byte and the top bit of the last cleared, the bit below it
/// set; a key clamped already is itself.
#[test]
fn a_private_key_is_clamped_as_curve25519_clamps_it() {
    let clamped = super::clamped(&key(0xff));
    let mut expected = [0xff; 32];
    expected[0] = 0xf8;
    expected[31] = 0x7f;
    assert_eq!(*clamped.expose_secret(), expected);
    let low = super::clamped(&key(0));
    let mut expected = [0; 32];
    expected[31] = 0x40;
    assert_eq!(*low.expose_secret(), expected);
    assert_eq!(
        *super::clamped(&clamped).expose_secret(),
        *clamped.expose_secret()
    );
}

/// Verifies: REQ-NETLINK-30. Technique: boundary. Oracle: specification.
/// A prefix holds its address with the bits past its length cleared, as
/// the kernel holds it: none at length nought, all at the family's whole
/// length; a length past the family's is no prefix.
#[test]
fn a_prefix_is_held_with_its_host_bits_cleared() {
    let said = |address: &str, length: u8| {
        Allowed::new(address.parse().expect("an address"), length)
            .map(|allowed| format!("{}/{}", allowed.address, allowed.length))
    };
    for (address, length, held) in [
        ("10.1.2.3", 24, Some("10.1.2.0/24")),
        ("10.1.2.3", 0, Some("0.0.0.0/0")),
        ("10.1.2.3", 31, Some("10.1.2.2/31")),
        ("10.1.2.3", 32, Some("10.1.2.3/32")),
        ("10.1.2.3", 33, None),
        ("fd00::1", 64, Some("fd00::/64")),
        ("fd00::1", 0, Some("::/0")),
        ("fd00::1", 128, Some("fd00::1/128")),
        ("fd00::1", 129, None),
    ] {
        assert_eq!(said(address, length).as_deref(), held, "{address}/{length}");
    }
}

/// Verifies: REQ-NETLINK-30. Technique: partition. Oracle: specification.
/// A device's dump in one part: its index, name, port, mark and keys, a
/// peer reached over IPv4 with a keepalive, a handshake and no preshared
/// key, and one over IPv6 with a preshared key and no handshake; each
/// peer's allowed addresses of both families.
#[test]
fn a_device_in_one_part_is_read_with_its_keys_and_peers() {
    let peers = [
        Written {
            public: [1; 32],
            first: Some(First {
                endpoint: Some(sockaddr_in()),
                keepalive: 25,
                handshake: (1_700_000_000, 5),
                received: 100,
                sent: 200,
                ..First::plain()
            }),
            allowed: vec![allowed("10.99.0.2", 32), allowed("fd00::", 64)],
        },
        Written {
            public: [2; 32],
            first: Some(First {
                preshared: [3; 32],
                endpoint: Some(sockaddr_in6()),
                ..First::plain()
            }),
            allowed: vec![allowed("0.0.0.0", 0)],
        },
    ];
    let device =
        whole([part(&written_part(Some((3, "wg0", Some([8; 32]))), &peers)).expect("read")])
            .expect("whole");
    assert_eq!((device.index, device.name.as_str()), (3, "wg0"));
    assert_eq!((device.port, device.mark), (51_820, 0));
    assert_eq!(
        device.private_key.as_ref().map(|key| *key.expose_secret()),
        Some([8; 32])
    );
    assert_eq!(device.public_key, Some(PublicKey::new([9; 32])));
    let [first, second] = &device.peers[..] else {
        panic!("two peers: {device:?}");
    };
    assert_eq!(first.public_key, PublicKey::new([1; 32]));
    assert!(first.preshared_key.is_none(), "nought is no key");
    assert_eq!(
        first.endpoint,
        Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(192, 0, 2, 1),
            51_820
        )))
    );
    assert_eq!(first.keepalive, 25);
    assert_eq!(first.handshake, Some(Duration::new(1_700_000_000, 5)));
    assert_eq!((first.received, first.sent, first.protocol), (100, 200, 1));
    assert_eq!(
        first.allowed,
        [allowed("10.99.0.2", 32), allowed("fd00::", 64)]
    );
    assert_eq!(
        second
            .preshared_key
            .as_ref()
            .map(|key| *key.expose_secret()),
        Some([3; 32])
    );
    assert_eq!(
        second.endpoint,
        Some(SocketAddr::V6(SocketAddrV6::new(
            "2001:db8::1".parse().expect("v6"),
            443,
            5,
            7
        )))
    );
    assert_eq!(second.handshake, None, "a handshake that never was");
    assert_eq!(second.allowed, [allowed("0.0.0.0", 0)]);
}

/// Verifies: REQ-NETLINK-30. Technique: partition. Oracle: specification.
/// A device without a private key says neither key, and a part without a
/// mark, or without peers, reads as nought and none.
#[test]
fn a_device_without_a_key_or_peers_is_read_so() {
    let mut writer = Writer::new();
    writer
        .put(6, &0_u16.to_ne_bytes())
        .u32(1, 4)
        .string(2, "wg1");
    let device = whole([part(&writer.bytes().expect("written")).expect("read")]).expect("whole");
    assert!(device.private_key.is_none());
    assert_eq!(device.public_key, None);
    assert_eq!((device.port, device.mark), (0, 0));
    assert!(device.peers.is_empty());
    // A peer's first part with only its preshared key: the rest nought.
    let mut writer = Writer::new();
    writer
        .put(6, &0_u16.to_ne_bytes())
        .u32(1, 4)
        .string(2, "wg1");
    writer.nest(8, |peers| {
        peers.nest(0, |peer| {
            peer.put(1, &[5; 32]).put(2, &[0; 32]);
        });
    });
    let device = whole([part(&writer.bytes().expect("written")).expect("read")]).expect("whole");
    let [peer] = &device.peers[..] else {
        panic!("one peer");
    };
    assert_eq!(
        (peer.keepalive, peer.received, peer.sent, peer.protocol),
        (0, 0, 0, 0)
    );
    assert_eq!((peer.endpoint, peer.handshake), (None, None));
    assert_eq!(peer.allowed, []);
}

/// Verifies: REQ-NETLINK-30. Technique: partition. Oracle: specification.
/// A dump in three parts: a peer whose addresses did not fit the first
/// goes on in the second by its key, its addresses after those it had; the
/// device's own attributes said again in a part are the same device; a
/// further peer after it is a peer of its own.
#[test]
fn a_peer_continued_in_the_next_part_is_made_whole() {
    let first = written_part(
        Some((3, "wg0", None)),
        &[Written {
            public: [1; 32],
            first: Some(First::plain()),
            allowed: vec![allowed("10.0.0.0", 24)],
        }],
    );
    let second = written_part(
        Some((3, "wg0", None)),
        &[
            Written {
                public: [1; 32],
                first: None,
                allowed: vec![allowed("10.0.1.0", 24)],
            },
            Written {
                public: [2; 32],
                first: Some(First::plain()),
                allowed: vec![allowed("10.0.2.0", 24)],
            },
        ],
    );
    let third = written_part(
        None,
        &[Written {
            public: [2; 32],
            first: None,
            allowed: vec![allowed("10.0.3.0", 24)],
        }],
    );
    let device = whole(
        [first, second, third]
            .iter()
            .map(|bytes| part(bytes).expect("read")),
    )
    .expect("whole");
    let found: Vec<(PublicKey, Vec<Allowed>)> = device
        .peers
        .iter()
        .map(|peer| (peer.public_key, peer.allowed.clone()))
        .collect();
    assert_eq!(
        found,
        [
            (
                PublicKey::new([1; 32]),
                vec![allowed("10.0.0.0", 24), allowed("10.0.1.0", 24)]
            ),
            (
                PublicKey::new([2; 32]),
                vec![allowed("10.0.2.0", 24), allowed("10.0.3.0", 24)]
            ),
        ]
    );
}

/// Verifies: REQ-NETLINK-30. Technique: partition. Oracle: specification.
/// Parts that make no one device are refused: none names the device, two
/// name two, a part goes on with a peer the one before did not end with or
/// with none at all, a peer begins twice in a row; and a device past the
/// bounds.
#[test]
fn parts_that_make_no_device_are_refused() {
    let plain = |public: u8, first: bool| Written {
        public: [public; 32],
        first: first.then(First::plain),
        allowed: vec![allowed("10.0.0.1", 32)],
    };
    let read = |parts: &[Vec<u8>]| whole(parts.iter().map(|bytes| part(bytes).expect("read")));
    let device = |peers: &[Written]| written_part(Some((3, "wg0", None)), peers);
    assert_eq!(
        read(&[written_part(None, &[plain(1, true)])])
            .map(|_| ())
            .unwrap_err(),
        Incoherent::Unnamed
    );
    assert_eq!(
        read(&[device(&[]), written_part(Some((4, "wg1", None)), &[])])
            .map(|_| ())
            .unwrap_err(),
        Incoherent::TwoDevices
    );
    assert_eq!(
        read(&[device(&[plain(1, true)]), device(&[plain(2, false)])])
            .map(|_| ())
            .unwrap_err(),
        Incoherent::Unfollowed
    );
    assert_eq!(
        read(&[device(&[plain(2, false)])]).map(|_| ()).unwrap_err(),
        Incoherent::Unfollowed
    );
    assert_eq!(
        read(&[device(&[plain(1, true)]), device(&[plain(1, true)])])
            .map(|_| ())
            .unwrap_err(),
        Incoherent::Unfollowed
    );
    // One peer more than the bound, and one address more than the bound
    // over the device's peers: a peer of 4096 addresses, continued.
    let own = || part(&device(&[])).expect("read").device;
    let said = || super::Said {
        preshared_key: None,
        endpoint: None,
        keepalive: 0,
        handshake: None,
        received: 0,
        sent: 0,
        protocol: 1,
    };
    let mut crowded = Part {
        device: own(),
        peers: Vec::new(),
    };
    for count in 0..=MOST_PEERS {
        let mut public = [0; 32];
        public[..8].copy_from_slice(&(count as u64).to_ne_bytes());
        crowded.peers.push(super::PeerPart {
            public_key: PublicKey::new(public),
            first: Some(said()),
            allowed: Vec::new(),
        });
    }
    assert_eq!(
        whole([crowded]).map(|_| ()).unwrap_err(),
        Incoherent::TooMany
    );
    let parts = (0..=MOST_ALLOWED / 4096).map(|count| Part {
        device: if count == 0 { own() } else { None },
        peers: vec![super::PeerPart {
            public_key: PublicKey::new([1; 32]),
            first: (count == 0).then(said),
            allowed: vec![allowed("10.0.0.1", 32); 4096],
        }],
    });
    assert_eq!(whole(parts).map(|_| ()).unwrap_err(), Incoherent::TooMany);
}

/// Verifies: REQ-NETLINK-30. Technique: state-transition. Oracle: specification.
/// Taken part by part as a dump is read, the first refusal stands: what
/// was taken is let go, and a part after it -- even one that would make a
/// device of its own -- is dropped unread; each refusal says what it is.
#[test]
fn a_dump_read_part_by_part_keeps_its_first_refusal() {
    let device = written_part(Some((3, "wg0", None)), &[]);
    let mut taken = super::Whole::default();
    taken.take(part(&device).expect("read"));
    taken.take(Part {
        device: None,
        peers: vec![super::PeerPart {
            public_key: PublicKey::new([7; 32]),
            first: None,
            allowed: Vec::new(),
        }],
    });
    assert!(taken.device.is_none() && taken.peers.is_empty());
    taken.take(part(&device).expect("read"));
    assert_eq!(
        taken.device().map(|_| ()).unwrap_err(),
        Incoherent::Unfollowed
    );
    for (said, words) in [
        (
            Incoherent::Unnamed,
            "no part of the dump said the WireGuard device's own attributes",
        ),
        (
            Incoherent::TwoDevices,
            "the parts of the dump said two WireGuard devices",
        ),
        (
            Incoherent::Unfollowed,
            "a part of the dump went on with a peer the part before it did not end with",
        ),
        (
            Incoherent::TooMany,
            "the WireGuard device has more than 65536 peers or 262144 allowed addresses",
        ),
    ] {
        assert_eq!(said.to_string(), words);
    }
}

/// The device's own attributes as the kernel writes them first: its
/// index, name and port.
fn named(writer: &mut Writer) {
    writer
        .u32(1, 3)
        .string(2, "wg0")
        .put(6, &0_u16.to_ne_bytes());
}

/// A part of the device [`named`] with one peer, `inner` its attributes,
/// read.
fn with_peer(inner: impl FnOnce(&mut Writer)) -> Result<(), Malformed> {
    let mut writer = Writer::new();
    named(&mut writer);
    writer.nest(8, |peers| {
        peers.nest(0, inner);
    });
    part(&writer.bytes().expect("written")).map(|_| ())
}

/// Verifies: REQ-NETLINK-30, REQ-NETLINK-20. Technique: boundary. Oracle: specification.
/// What the kernel never writes of a device or a peer's key and endpoint
/// is refused, never read as something else: a key of another length, an
/// index without its name or port, a peer without its key, an endpoint of
/// another family or size.
#[test]
fn what_the_kernel_never_writes_is_refused() {
    let refused = |written: fn(&mut Writer)| {
        let mut writer = Writer::new();
        written(&mut writer);
        part(&writer.bytes().expect("written")).map(|_| ())
    };
    assert_eq!(
        refused(|writer| {
            writer.u32(1, 3).put(6, &[0, 0]);
        }),
        Err(Malformed)
    );
    assert_eq!(
        refused(|writer| {
            writer.u32(1, 3).string(2, "wg0");
        }),
        Err(Malformed)
    );
    assert_eq!(
        refused(|writer| {
            writer
                .u32(1, 3)
                .string(2, "wg0")
                .put(6, &[0, 0])
                .put(3, &[1; 31]);
        }),
        Err(Malformed)
    );
    assert_eq!(
        refused(|writer| {
            writer
                .u32(1, 3)
                .string(2, "wg0")
                .put(6, &[0, 0])
                .put(4, &[1; 33]);
        }),
        Err(Malformed)
    );
    assert_eq!(
        with_peer(|peer| {
            peer.put(2, &[0; 32]);
        }),
        Err(Malformed),
        "no key"
    );
    assert_eq!(
        with_peer(|peer| {
            peer.put(1, &[1; 32]).put(2, &[0; 31]);
        }),
        Err(Malformed),
        "a short preshared key"
    );
    for endpoint in [
        {
            let mut bytes = sockaddr_in();
            bytes.truncate(15);
            bytes
        },
        {
            let mut bytes = sockaddr_in6();
            bytes[..2].copy_from_slice(&2_u16.to_ne_bytes());
            bytes
        },
        {
            let mut bytes = sockaddr_in();
            bytes[..2].copy_from_slice(&1_u16.to_ne_bytes());
            bytes
        },
        vec![2],
    ] {
        assert_eq!(
            with_peer(|peer| {
                peer.put(1, &[1; 32]).put(2, &[0; 32]).put(4, &endpoint);
            }),
            Err(Malformed),
            "{endpoint:?}"
        );
    }
}

/// Verifies: REQ-NETLINK-30, REQ-NETLINK-20. Technique: boundary. Oracle: specification.
/// What the kernel never writes of a peer's handshake and addresses is
/// refused: a handshake before the epoch or with a second's worth of
/// nanoseconds, or of another size; an allowed address of another family,
/// of the other family's size or longer than its family, or without one of
/// its attributes; and a command the family has not.
#[test]
fn what_the_kernel_never_writes_of_a_peer_s_handshake_and_addresses_is_refused() {
    for (seconds, nanoseconds, length) in [
        (-1_i64, 0_i64, 16),
        (1, 1_000_000_000, 16),
        (1, -1, 16),
        (1, 0, 8),
        (1, 0, 15),
    ] {
        let mut time = seconds.to_ne_bytes().to_vec();
        time.extend_from_slice(&nanoseconds.to_ne_bytes());
        time.truncate(length);
        assert_eq!(
            with_peer(|peer| {
                peer.put(1, &[1; 32]).put(2, &[0; 32]).put(6, &time);
            }),
            Err(Malformed),
            "{seconds} {nanoseconds} {length}"
        );
    }
    for (family, address, length) in [
        (7_u16, vec![10, 0, 0, 1], 32_u8),
        (2, vec![0; 16], 32),
        (10, vec![10, 0, 0, 1], 32),
        (2, vec![10, 0, 0, 1], 33),
        (10, vec![0; 16], 129),
    ] {
        assert_eq!(
            with_peer(|peer| {
                peer.put(1, &[1; 32]).nest(9, |allowed| {
                    allowed.nest(0, |one| {
                        one.put(1, &family.to_ne_bytes())
                            .put(2, &address)
                            .u8(3, length);
                    });
                });
            }),
            Err(Malformed),
            "{family} {address:?} {length}"
        );
    }
    for missing in [1_u16, 2, 3] {
        assert_eq!(
            with_peer(|peer| {
                peer.put(1, &[1; 32]).nest(9, |allowed| {
                    allowed.nest(0, |one| {
                        for (kind, value) in [
                            (1, &2_u16.to_ne_bytes()[..]),
                            (2, &[10, 0, 0, 1]),
                            (3, &[32]),
                        ] {
                            if kind != missing {
                                one.put(kind, value);
                            }
                        }
                    });
                });
            }),
            Err(Malformed),
            "without {missing}"
        );
    }
    assert!(
        Part::reader(1).is_none(),
        "the kernel answers a setting with no message"
    );
    assert_eq!(Allowed::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 33), None);
    assert_eq!(Allowed::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 129), None);
}

/// Verifies: REQ-NETLINK-30, REQ-NETLINK-21. Technique: partition. Oracle: specification.
/// The dump of one device is asked by its index or its name, the
/// family's version beside the command.
#[test]
fn a_device_is_asked_by_its_index_or_its_name() {
    let by_index = device(Interface::Index(3)).expect("written");
    assert_eq!(by_index.command(), 0);
    assert_eq!(by_index.attributes(), [8, 0, 1, 0, 3, 0, 0, 0]);
    let by_name = device(Interface::Name("wg0")).expect("written");
    assert_eq!(by_name.attributes(), [8, 0, 2, 0, b'w', b'g', b'0', 0]);
    let request = crate::Requests::default().framed(&by_name.to(0x1e), crate::flags::DUMP);
    assert_eq!(&request.bytes()[16..20], [0, 1, 0, 0]);
    assert_eq!(device(Interface::Name(&"w".repeat(70_000))), Err(Overlong));
    assert_eq!(
        format!("{:?}", PublicKey::new([7; 32])),
        format!("PublicKey({:?})", [7_u8; 32])
    );
}

/// What a request of `SET_DEVICE` says, read back: the device's own
/// attributes and each peer's.
#[derive(Clone, PartialEq, Eq, Default)]
struct Asked {
    named: Option<Vec<u8>>,
    flags: Option<u32>,
    private: Option<[u8; 32]>,
    port: Option<u16>,
    mark: Option<u32>,
    peers: Vec<AskedPeer>,
}

/// Its private key withheld, as every secret is (§5d rule 48): whether
/// the request said one.
impl fmt::Debug for Asked {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Asked")
            .field("named", &self.named)
            .field("flags", &self.flags)
            .field("private", &self.private.map(|_| "withheld"))
            .field("port", &self.port)
            .field("mark", &self.mark)
            .field("peers", &self.peers)
            .finish()
    }
}

/// A peer of a request of `SET_DEVICE`, read back.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct AskedPeer {
    public: [u8; 32],
    flags: u32,
    preshared: Option<[u8; 32]>,
    endpoint: Option<Vec<u8>>,
    keepalive: Option<u16>,
    allowed: Option<Vec<Allowed>>,
}

/// The request `command` read back as the kernel's `wg_set_device` reads
/// it.
fn asked(command: &Command) -> Asked {
    assert_eq!(command.command(), 1);
    let said = by_kind(command.attributes()).expect("attributes");
    let fixed = |kind: u16| -> Option<[u8; 32]> {
        said.get(&kind)
            .map(|value| (*value).try_into().expect("32 bytes"))
    };
    let mut out = Asked {
        named: said.get(&1).or(said.get(&2)).map(|value| value.to_vec()),
        flags: said
            .get(&5)
            .map(|value| u32::from_ne_bytes((*value).try_into().expect("u32"))),
        private: fixed(3),
        port: said
            .get(&6)
            .map(|value| u16::from_ne_bytes((*value).try_into().expect("u16"))),
        mark: said
            .get(&7)
            .map(|value| u32::from_ne_bytes((*value).try_into().expect("u32"))),
        peers: Vec::new(),
    };
    if let Some(peers) = said.get(&8) {
        for peer in read(peers).expect("peers") {
            let peer = by_kind(peer.value).expect("a peer");
            out.peers.push(AskedPeer {
                public: (*peer.get(&1).expect("a key"))
                    .try_into()
                    .expect("32 bytes"),
                flags: u32::from_ne_bytes((*peer.get(&3).expect("flags")).try_into().expect("u32")),
                preshared: peer
                    .get(&2)
                    .map(|value| (*value).try_into().expect("32 bytes")),
                endpoint: peer.get(&4).map(|value| value.to_vec()),
                keepalive: peer
                    .get(&5)
                    .map(|value| u16::from_ne_bytes((*value).try_into().expect("u16"))),
                allowed: peer.get(&9).map(|allowed| {
                    read(allowed)
                        .expect("addresses")
                        .iter()
                        .map(|one| super::allowed_of(one.value).expect("an address"))
                        .collect()
                }),
            });
        }
    }
    out
}

/// Verifies: REQ-NETLINK-30. Technique: partition. Oracle: specification.
/// A setting in one request: the device by its name, its flags with the
/// replacement of its peers, its private key, port and mark; a peer made
/// with its preshared key, endpoint, keepalive and addresses in place of
/// its own; a peer taken away; a peer changed only where present, its
/// preshared key taken away and addresses added -- each as
/// `wg_set_device` reads it.
#[test]
fn a_setting_is_written_as_the_kernel_reads_it() {
    let private = key(8);
    let preshared = key(3);
    let addresses = [allowed("10.99.0.2", 32), allowed("fd00::2", 128)];
    let added = [allowed("10.99.1.0", 24)];
    let peers = [
        PeerSetting::Set(PeerConfiguration {
            public_key: PublicKey::new([1; 32]),
            only_if_present: false,
            preshared_key: KeyChange::Set(&preshared),
            endpoint: Some("192.0.2.1:51820".parse().expect("an endpoint")),
            keepalive: Some(25),
            allowed: AllowedChange::Replaced(&addresses),
        }),
        PeerSetting::Removed(PublicKey::new([2; 32])),
        PeerSetting::Set(PeerConfiguration {
            public_key: PublicKey::new([4; 32]),
            only_if_present: true,
            preshared_key: KeyChange::Removed,
            endpoint: Some("[2001:db8::1%7]:443".parse().expect("an endpoint")),
            keepalive: None,
            allowed: AllowedChange::Added(&added),
        }),
    ];
    let setting = Setting {
        interface: Interface::Name("wg0"),
        private_key: KeyChange::Set(&private),
        port: Some(51_820),
        mark: Some(7),
        replace_peers: true,
        peers: &peers,
    };
    let [command]: [Command; 1] = setting
        .commands()
        .expect("written")
        .try_into()
        .expect("one");
    let mut v6 = sockaddr_in6();
    // `"[2001:db8::1%7]:443"` parses with no flow label.
    v6[4..8].copy_from_slice(&[0; 4]);
    assert_eq!(
        asked(&command),
        Asked {
            named: Some(b"wg0\0".to_vec()),
            flags: Some(1),
            private: Some([8; 32]),
            port: Some(51_820),
            mark: Some(7),
            peers: vec![
                AskedPeer {
                    public: [1; 32],
                    flags: 2,
                    preshared: Some([3; 32]),
                    endpoint: Some(sockaddr_in()),
                    keepalive: Some(25),
                    allowed: Some(addresses.to_vec()),
                },
                AskedPeer {
                    public: [2; 32],
                    flags: 1,
                    ..AskedPeer::default()
                },
                AskedPeer {
                    public: [4; 32],
                    flags: 4,
                    preshared: Some([0; 32]),
                    endpoint: Some(v6),
                    keepalive: None,
                    allowed: Some(added.to_vec()),
                },
            ],
        }
    );
    // Nothing of the device's own changed, by its index, no peer: its
    // name and flags alone, no peers' nest.
    let quiet = Setting {
        interface: Interface::Index(3),
        private_key: KeyChange::Kept,
        port: None,
        mark: None,
        replace_peers: false,
        peers: &[],
    };
    let [command]: [Command; 1] = quiet.commands().expect("written").try_into().expect("one");
    assert_eq!(
        command.attributes(),
        [8, 0, 1, 0, 3, 0, 0, 0, 8, 0, 5, 0, 0, 0, 0, 0]
    );
    // The private key taken away: nought.
    let removed = Setting {
        private_key: KeyChange::Removed,
        ..quiet
    };
    let [command]: [Command; 1] = removed
        .commands()
        .expect("written")
        .try_into()
        .expect("one");
    assert_eq!(asked(&command).private, Some([0; 32]));
    // Read back, the request's key is no more said than the request's own.
    let said = format!("{:?}", asked(&command));
    assert!(said.contains("private: Some(\"withheld\")"), "{said}");
    let said = format!("{:?}", Model::default());
    assert!(said.starts_with("Model { private: \"withheld\""), "{said}");
}

/// Verifies: REQ-NETLINK-32. Technique: equivalence classes. Oracle:
/// specification. A request that carries a key -- the device's private
/// key, a peer's preshared key -- is wiped when it goes, and so is the
/// command it is framed from; one that carries none, a key taken away
/// among them, is not.
#[test]
fn a_request_that_carries_a_key_is_wiped() {
    let private = key(8);
    let preshared = key(3);
    let framed = |setting: &Setting<'_>| {
        let [command]: [Command; 1] = setting
            .commands()
            .expect("written")
            .try_into()
            .expect("one");
        crate::Requests::default().framed(&command.to(0x1e), crate::flags::ACKNOWLEDGE)
    };
    let quiet = Setting {
        interface: Interface::Index(3),
        private_key: KeyChange::Kept,
        port: Some(51_820),
        mark: None,
        replace_peers: false,
        peers: &[],
    };
    assert!(!framed(&quiet).wipes());
    let removed = Setting {
        private_key: KeyChange::Removed,
        ..quiet
    };
    assert!(!framed(&removed).wipes());
    let own = Setting {
        private_key: KeyChange::Set(&private),
        ..quiet
    };
    assert!(framed(&own).wipes());
    let peers = [PeerSetting::Set(PeerConfiguration {
        public_key: PublicKey::new([1; 32]),
        only_if_present: false,
        preshared_key: KeyChange::Set(&preshared),
        endpoint: None,
        keepalive: None,
        allowed: AllowedChange::Added(&[]),
    })];
    let peer = Setting {
        peers: &peers,
        ..quiet
    };
    assert!(framed(&peer).wipes());
}

/// Verifies: REQ-NETLINK-30. Technique: boundary. Oracle: specification.
/// A setting past the bounds is written in no request, and a name no
/// attribute can say is refused; a name the kernel would refuse for its
/// length still ends in requests, one address a request.
#[test]
fn a_setting_past_the_bounds_is_refused() {
    let many: Vec<PeerSetting<'_>> = (0..=MOST_PEERS)
        .map(|_| PeerSetting::Removed(PublicKey::new([1; 32])))
        .collect();
    let setting = Setting {
        interface: Interface::Index(3),
        private_key: KeyChange::Kept,
        port: None,
        mark: None,
        replace_peers: false,
        peers: &many,
    };
    assert_eq!(setting.commands().map(|_| ()), Err(Unwritable::TooMany));
    let addresses = vec![allowed("10.0.0.1", 32); MOST_ALLOWED + 1];
    let crowded = [PeerSetting::Set(PeerConfiguration {
        public_key: PublicKey::new([1; 32]),
        only_if_present: false,
        preshared_key: KeyChange::Kept,
        endpoint: None,
        keepalive: None,
        allowed: AllowedChange::Added(&addresses),
    })];
    let setting = Setting {
        peers: &crowded,
        ..setting
    };
    assert_eq!(setting.commands().map(|_| ()), Err(Unwritable::TooMany));
    let long = "w".repeat(70_000);
    let named = Setting {
        interface: Interface::Name(&long),
        peers: &[],
        ..setting
    };
    assert_eq!(
        named.commands().map(|_| ()),
        Err(Unwritable::Overlong(Overlong))
    );
    // A name of 9000 bytes leaves no room in any request: each takes one
    // address all the same, and the setting ends.
    let wide = "w".repeat(9000);
    let three = [
        allowed("10.0.0.1", 32),
        allowed("10.0.0.2", 32),
        allowed("10.0.0.3", 32),
    ];
    let peer = [PeerSetting::Set(PeerConfiguration {
        public_key: PublicKey::new([1; 32]),
        only_if_present: false,
        preshared_key: KeyChange::Kept,
        endpoint: None,
        keepalive: None,
        allowed: AllowedChange::Replaced(&three),
    })];
    let wide = Setting {
        interface: Interface::Name(&wide),
        peers: &peer,
        ..named
    };
    let commands = wide.commands().expect("written");
    let counts: Vec<usize> = commands
        .iter()
        .map(|command| {
            asked(command)
                .peers
                .iter()
                .map(|peer| peer.allowed.as_ref().map_or(0, Vec::len))
                .sum()
        })
        .collect();
    assert_eq!(counts, [1, 1, 1]);
    // The peer's first part replaces its addresses; each part after it goes
    // on with the peer only where it is there (`WGPEER_F_UPDATE_ONLY`),
    // never making one of its further addresses alone.
    let flags: Vec<u32> = commands
        .iter()
        .map(|command| asked(command).peers[0].flags)
        .collect();
    assert_eq!(flags, [2, 4, 4]);
    for (said, words) in [
        (
            Unwritable::TooMany,
            "a WireGuard setting of more than 65536 peers or 262144 allowed addresses",
        ),
        (
            Unwritable::Overlong(Overlong),
            "a netlink attribute longer than its length can say",
        ),
    ] {
        assert_eq!(said.to_string(), words);
    }
}

/// Verifies: REQ-NETLINK-30. Technique: boundary. Oracle: specification.
/// A request too full for the next peer's part is ended there and the next
/// takes the part whole: a peer taken away whose part no longer fits after
/// a first peer that fills the request to its last byte, and a peer whose
/// part fits without any of its addresses -- never a part of a peer with
/// none of its addresses left behind in the full request.
#[test]
fn a_request_too_full_for_a_peers_part_is_ended() {
    /// The peer of the public key of `public`, made with `allowed` in place
    /// of its own addresses and nothing else of it set.
    fn peer(public: u8, allowed: &[Allowed]) -> PeerSetting<'_> {
        PeerSetting::Set(PeerConfiguration {
            public_key: PublicKey::new([public; 32]),
            only_if_present: false,
            preshared_key: KeyChange::Kept,
            endpoint: None,
            keepalive: None,
            allowed: AllowedChange::Replaced(allowed),
        })
    }
    // By its index, nothing of its own: 16 bytes, the peers' nest 4, a
    // peer's part 52 without its addresses, each IPv4 address 28.
    let addresses: Vec<Allowed> = (0..290_u32)
        .map(|number| {
            Allowed::new(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + number)), 32).expect("a prefix")
        })
        .collect();
    let second = [allowed("10.99.0.1", 32)];
    // 290 addresses fill the first request to 8192 bytes: the peer taken
    // away after them, 48 bytes, goes in the second.
    let peers = [
        peer(1, &addresses),
        PeerSetting::Removed(PublicKey::new([2; 32])),
    ];
    let setting = Setting {
        interface: Interface::Index(3),
        private_key: KeyChange::Kept,
        port: None,
        mark: None,
        replace_peers: false,
        peers: &peers,
    };
    let commands = setting.commands().expect("written");
    let sizes: Vec<usize> = commands
        .iter()
        .map(|command| command.attributes().len())
        .collect();
    assert_eq!(sizes, [BUDGET, 60]);
    let requests: Vec<Asked> = commands.iter().map(asked).collect();
    assert_eq!(
        requests[0].peers,
        [AskedPeer {
            public: [1; 32],
            flags: 2,
            allowed: Some(addresses.clone()),
            ..AskedPeer::default()
        }]
    );
    assert_eq!(
        (requests[1].flags, &requests[1].peers[..]),
        (
            None,
            &[AskedPeer {
                public: [2; 32],
                flags: 1,
                ..AskedPeer::default()
            }][..]
        )
    );
    // 288 addresses leave 56 bytes: room for the next peer's 52, none for
    // its one address of 28. The second request takes its part whole.
    let peers = [peer(1, &addresses[..288]), peer(4, &second)];
    let setting = Setting {
        peers: &peers,
        ..setting
    };
    let requests: Vec<Asked> = setting
        .commands()
        .expect("written")
        .iter()
        .map(asked)
        .collect();
    let parts: Vec<Vec<([u8; 32], u32, usize)>> = requests
        .iter()
        .map(|request| {
            request
                .peers
                .iter()
                .map(|peer| {
                    (
                        peer.public,
                        peer.flags,
                        peer.allowed.as_ref().map_or(0, Vec::len),
                    )
                })
                .collect()
        })
        .collect();
    assert_eq!(parts, [vec![([1; 32], 2, 288)], vec![([4; 32], 2, 1)]]);
    assert_eq!(requests[1].peers[0].allowed.as_deref(), Some(&second[..]));
}

/// A model of the kernel's device as `wg_set_device` changes it: the
/// private key, port and mark, and its peers in order, each with its
/// preshared key, endpoint, keepalive and addresses.
#[derive(Clone, PartialEq, Eq, Default)]
struct Model {
    private: [u8; 32],
    port: u16,
    mark: u32,
    peers: Vec<ModelPeer>,
}

/// Its private key withheld, as every secret is (§5d rule 48).
impl fmt::Debug for Model {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Model")
            .field("private", &"withheld")
            .field("port", &self.port)
            .field("mark", &self.mark)
            .field("peers", &self.peers)
            .finish()
    }
}

/// A peer of [`Model`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct ModelPeer {
    public: [u8; 32],
    preshared: [u8; 32],
    endpoint: Option<Vec<u8>>,
    keepalive: u16,
    allowed: Vec<Allowed>,
}

impl Model {
    /// The request `asked` applied.
    fn apply(&mut self, asked: &Asked) {
        if asked.flags.unwrap_or(0) & 1 != 0 {
            self.peers.clear();
        }
        if let Some(private) = asked.private {
            self.private = private;
        }
        if let Some(port) = asked.port {
            self.port = port;
        }
        if let Some(mark) = asked.mark {
            self.mark = mark;
        }
        for peer in &asked.peers {
            let found = self
                .peers
                .iter()
                .position(|known| known.public == peer.public);
            if peer.flags & 1 != 0 {
                if let Some(found) = found {
                    self.peers.remove(found);
                }
                continue;
            }
            let found = match (found, peer.flags & 4 != 0) {
                (Some(found), _) => found,
                (None, true) => continue,
                (None, false) => {
                    self.peers.push(ModelPeer {
                        public: peer.public,
                        preshared: [0; 32],
                        endpoint: None,
                        keepalive: 0,
                        allowed: Vec::new(),
                    });
                    self.peers.len() - 1
                }
            };
            let known = &mut self.peers[found];
            if let Some(preshared) = peer.preshared {
                known.preshared = preshared;
            }
            if let Some(endpoint) = &peer.endpoint {
                known.endpoint = Some(endpoint.clone());
            }
            if let Some(keepalive) = peer.keepalive {
                known.keepalive = keepalive;
            }
            if peer.flags & 2 != 0 {
                known.allowed.clear();
            }
            known.allowed.extend(peer.allowed.iter().flatten());
        }
    }
}

/// A key's change of the property tests: kept, removed, or set to the key
/// of one byte throughout.
#[derive(Debug, Clone, Copy)]
enum OwnedKey {
    Kept,
    Removed,
    Set(u8),
}

/// Any key's change.
fn owned_key() -> impl Strategy<Value = OwnedKey> {
    prop_oneof![
        Just(OwnedKey::Kept),
        Just(OwnedKey::Removed),
        (1_u8..).prop_map(OwnedKey::Set),
    ]
}

/// A peer's setting of the property tests, owned.
#[derive(Debug, Clone)]
enum OwnedPeer {
    Removed(u8),
    Set {
        public: u8,
        only_if_present: bool,
        preshared: OwnedKey,
        endpoint: Option<SocketAddr>,
        keepalive: Option<u16>,
        replaced: bool,
        allowed: Vec<Allowed>,
    },
}

/// Arbitrary allowed addresses of either family, fewer than `most`.
fn addresses(most: usize) -> impl Strategy<Value = Vec<Allowed>> {
    proptest::collection::vec(
        prop_oneof![
            (any::<[u8; 4]>(), 0_u8..=32)
                .prop_map(|(octets, length)| Allowed::new(IpAddr::from(octets), length)),
            (any::<[u8; 16]>(), 0_u8..=128)
                .prop_map(|(octets, length)| Allowed::new(IpAddr::from(octets), length)),
        ]
        .prop_map(|allowed| allowed.expect("a prefix within its family")),
        0..most,
    )
}

/// Arbitrary peers' settings.
fn peers() -> impl Strategy<Value = Vec<OwnedPeer>> {
    proptest::collection::vec(
        prop_oneof![
            (0_u8..8).prop_map(OwnedPeer::Removed),
            (
                0_u8..8,
                any::<bool>(),
                owned_key(),
                proptest::option::of(any::<SocketAddr>()),
                proptest::option::of(any::<u16>()),
                any::<bool>(),
                addresses(400),
            )
                .prop_map(
                    |(
                        public,
                        only_if_present,
                        preshared,
                        endpoint,
                        keepalive,
                        replaced,
                        allowed,
                    )| {
                        OwnedPeer::Set {
                            public,
                            only_if_present,
                            preshared,
                            endpoint,
                            keepalive,
                            replaced,
                            allowed,
                        }
                    }
                ),
            Just(OwnedPeer::Removed(9)),
        ],
        0..24,
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NETLINK-30. Technique: property. Oracle: model.
    /// Property: a setting is written in requests each within the budget,
    /// the first alone with the device's own attributes, and the requests
    /// applied one after another to a device -- by a model of
    /// `wg_set_device` -- leave it as the setting applied whole does.
    #[test]
    fn a_setting_split_into_requests_does_what_it_does_whole(
        owned in peers(),
        private in owned_key(),
        port in proptest::option::of(any::<u16>()),
        mark in proptest::option::of(any::<u32>()),
        replace_peers in any::<bool>(),
        by_name in any::<bool>(),
    ) {
        let keys: Vec<Key> = (0..=u8::MAX).map(key).collect();
        let change = |said: OwnedKey| match said {
            OwnedKey::Kept => KeyChange::Kept,
            OwnedKey::Removed => KeyChange::Removed,
            OwnedKey::Set(byte) => KeyChange::Set(&keys[usize::from(byte)]),
        };
        let settings: Vec<PeerSetting<'_>> = owned
            .iter()
            .map(|peer| match peer {
                OwnedPeer::Removed(public) => PeerSetting::Removed(PublicKey::new([*public; 32])),
                OwnedPeer::Set { public, only_if_present, preshared, endpoint, keepalive, replaced, allowed } => {
                    PeerSetting::Set(PeerConfiguration {
                        public_key: PublicKey::new([*public; 32]),
                        only_if_present: *only_if_present,
                        preshared_key: change(*preshared),
                        endpoint: *endpoint,
                        keepalive: *keepalive,
                        allowed: if *replaced {
                            AllowedChange::Replaced(allowed)
                        } else {
                            AllowedChange::Added(allowed)
                        },
                    })
                }
            })
            .collect();
        let setting = Setting {
            interface: if by_name { Interface::Name("wg-office") } else { Interface::Index(3) },
            private_key: change(private),
            port,
            mark,
            replace_peers,
            peers: &settings,
        };
        let commands = setting.commands().expect("written");
        let mut split = Model::default();
        for (place, command) in commands.iter().enumerate() {
            proptest::prop_assert!(command.attributes().len() <= BUDGET, "{}", command.attributes().len());
            let asked = asked(command);
            proptest::prop_assert_eq!(asked.flags.is_some(), place == 0);
            proptest::prop_assert!(place == 0 || (asked.private, asked.port, asked.mark) == (None, None, None));
            split.apply(&asked);
        }
        // The setting whole: one request of no bound, as the kernel would
        // read it.
        let mut once = Model::default();
        once.apply(&Asked {
            named: None,
            flags: Some(u32::from(replace_peers)),
            private: match setting.private_key {
                KeyChange::Kept => None,
                KeyChange::Set(key) => Some(*key.expose_secret()),
                KeyChange::Removed => Some([0; 32]),
            },
            port,
            mark,
            peers: settings
                .iter()
                .map(|peer| match peer {
                    PeerSetting::Removed(public) => AskedPeer {
                        public: *public.bytes(),
                        flags: 1,
                        ..AskedPeer::default()
                    },
                    PeerSetting::Set(peer) => AskedPeer {
                        public: *peer.public_key.bytes(),
                        flags: u32::from(peer.only_if_present) * 4
                            + u32::from(matches!(peer.allowed, AllowedChange::Replaced(_))) * 2,
                        preshared: match peer.preshared_key {
                            KeyChange::Kept => None,
                            KeyChange::Set(key) => Some(*key.expose_secret()),
                            KeyChange::Removed => Some([0; 32]),
                        },
                        endpoint: peer.endpoint.map(super::sockaddr),
                        keepalive: peer.keepalive,
                        allowed: Some(peer.allowed.addresses().to_vec()),
                    },
                })
                .collect(),
        });
        proptest::prop_assert_eq!(split, once);
    }

    /// Verifies: REQ-NETLINK-30. Technique: property. Oracle: relation.
    /// Property: a device written in parts as the kernel writes its dump,
    /// cut at any places, each peer's addresses at any place, is read back
    /// whole: its peers in order, each with all its addresses.
    #[test]
    fn a_device_dumped_in_any_parts_is_read_back_whole(
        peers in proptest::collection::vec(addresses(60), 0..12),
        cuts in proptest::collection::vec(any::<proptest::sample::Index>(), 0..12),
    ) {
        // Each peer cut into two runs of its addresses, at an arbitrary
        // place; the runs dealt into parts at arbitrary boundaries.
        let mut runs: Vec<Written> = Vec::new();
        for (number, addresses) in peers.iter().enumerate() {
            let at = cuts
                .get(number)
                .map_or(addresses.len(), |cut| cut.index(addresses.len() + 1));
            let public = [u8::try_from(number).expect("few"); 32];
            runs.push(Written { public, first: Some(First::plain()), allowed: addresses[..at].to_vec() });
            if at < addresses.len() {
                runs.push(Written { public, first: None, allowed: addresses[at..].to_vec() });
            }
        }
        let mut dealt: Vec<Vec<Written>> = vec![Vec::new()];
        for (place, run) in runs.iter().enumerate() {
            if cuts.get(place).is_some_and(|cut| cut.index(2) == 0) {
                dealt.push(Vec::new());
            }
            dealt.last_mut().expect("a part").push(run.clone());
        }
        let parts: Vec<Vec<u8>> = dealt
            .iter()
            .enumerate()
            .map(|(place, runs)| {
                written_part((place == 0).then_some((3, "wg0", Some([8; 32]))), runs)
            })
            .collect();
        let device: Device = whole(parts.iter().map(|bytes| part(bytes).expect("read"))).expect("whole");
        proptest::prop_assert_eq!(device.peers.len(), peers.len());
        for (read, written) in device.peers.iter().zip(&peers) {
            proptest::prop_assert_eq!(&read.allowed, written);
        }
    }

    /// Verifies: REQ-NETLINK-30. Technique: property. Oracle: invariant.
    /// Property: any attributes are read as a part or refused, never a
    /// panic, and parts read are made a device or refused.
    #[test]
    fn any_bytes_are_read_as_a_part_or_refused(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        if let Ok(read) = part(&bytes) {
            let _ = whole([read]);
        }
    }
}

/// Verifies: REQ-NETLINK-30, REQ-NETLINK-21. Technique: partition. Oracle: specification.
/// The fuzz target's seed read as the kernel's answer it stands for: a
/// device's dump in two parts, a peer continued from the first into the
/// second and a peer after it, and the dump's end.
#[test]
fn the_fuzzers_seed_is_read() {
    let request = device(Interface::Name("wg0")).expect("written").to(0x1e);
    let mut answer = crate::Requests::default()
        .framed(&request, crate::flags::DUMP)
        .answer();
    let mut parts = Vec::new();
    let heard = answer
        .read(
            &crate::seed("read_wireguard_device", "device.bin"),
            |message: Generic<Part>| parts.push(message.message),
        )
        .expect("read");
    assert_eq!(heard, crate::Heard::Dumped);
    assert_eq!(parts.len(), 2);
    let device = whole(parts).expect("whole");
    assert_eq!(
        (device.index, device.name.as_str(), device.port),
        (3, "wg0", 51_820)
    );
    let found: Vec<(PublicKey, usize, Option<SocketAddr>)> = device
        .peers
        .iter()
        .map(|peer| (peer.public_key, peer.allowed.len(), peer.endpoint))
        .collect();
    assert_eq!(
        found,
        [
            (
                PublicKey::new([1; 32]),
                2,
                Some("192.0.2.1:51820".parse().expect("an endpoint"))
            ),
            (PublicKey::new([2; 32]), 1, None),
        ]
    );
    assert_eq!(
        device.peers[0].allowed,
        [allowed("10.99.0.2", 32), allowed("fd00::", 64)]
    );
}
