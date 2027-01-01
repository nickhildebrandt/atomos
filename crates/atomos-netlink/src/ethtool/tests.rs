// SPDX-License-Identifier: Apache-2.0

//! ethtool's messages, written here as the kernel writes them
//! (`net/ethtool/bitset.c`, `features.c`, `linkmodes.c`, `linkstate.c`,
//! `channels.c`, `rings.c`), and read back.

use std::collections::BTreeMap;

use proptest::prelude::{any, proptest};

use super::{
    Bit, Card, Channel, Count, Counts, Device, Duplex, Ethtool, LinkModes, LinkState, Ring,
    channels_of, every_features, features_of, link_modes_of, link_state_of, rings_of, set_features,
};
use crate::attributes::{Malformed, Writer, read};
use crate::generic::{Command, Family, Generic};

/// The header the kernel writes in every answer: the card's index and name.
fn header(writer: &mut Writer, index: u32, name: &str) {
    writer.nest(1, |header| {
        header.u32(1, index).string(2, name);
    });
}

/// A verbose bit set without a mask, as the kernel writes one: the bits
/// on, each with its index and name.
fn verbose(writer: &mut Writer, kind: u16, size: u32, on: &[(u32, &str)]) {
    writer.nest(kind, |set| {
        set.flag(1).u32(2, size);
        set.nest(3, |bits| {
            for (index, name) in on {
                bits.nest(1, |bit| {
                    bit.u32(1, *index).string(2, name);
                });
            }
        });
    });
}

fn card() -> Card {
    Card {
        index: 2,
        name: "eth0".to_owned(),
    }
}

/// Verifies: REQ-NETLINK-23. Technique: partition. Oracle: specification.
/// A features answer: four verbose bit sets without a mask, the bits said
/// on and every other off.
#[test]
fn a_card_s_features_are_read_by_their_names() {
    let mut writer = Writer::new();
    header(&mut writer, 2, "eth0");
    verbose(
        &mut writer,
        2,
        64,
        &[(0, "tx-scatter-gather"), (14, "rx-gro")],
    );
    verbose(&mut writer, 3, 64, &[(14, "rx-gro")]);
    verbose(&mut writer, 4, 64, &[(14, "rx-gro"), (20, "highdma")]);
    verbose(&mut writer, 5, 64, &[(20, "highdma")]);
    let bytes = writer.bytes().expect("written");
    let Ok(Ethtool::Features(features)) = Ethtool::read(11, &bytes) else {
        panic!("features");
    };
    assert_eq!(features.card, card());
    assert_eq!(
        features.active.on().collect::<Vec<_>>(),
        ["rx-gro", "highdma"]
    );
    assert_eq!(features.active.named("rx-gro"), Some(true));
    assert_eq!(
        features.active.named("rx-lro"),
        Some(false),
        "said by not being said"
    );
    assert_eq!(features.fixed.named("highdma"), Some(true));
    assert_eq!(features.changeable.named("rx-gro"), Some(true));
    assert!(!features.wanted.masked);
    assert_eq!(features.wanted.size, 64);
    // The notification reads the same.
    assert!(matches!(
        Ethtool::read(13, &bytes),
        Ok(Ethtool::Features(_))
    ));
    // Without one of its four sets, no answer.
    let mut short = Writer::new();
    header(&mut short, 2, "eth0");
    verbose(&mut short, 2, 64, &[]);
    assert_eq!(
        Ethtool::read(11, &short.bytes().expect("written")),
        Err(Malformed)
    );
}

/// Verifies: REQ-NETLINK-23. Technique: partition. Oracle: specification.
/// A bit set with a mask says the bits of its mask, each with its value;
/// the compact form says them as bitmaps of 32-bit words, unnamed.
#[test]
fn a_bit_set_is_read_in_both_its_forms_with_and_without_a_mask() {
    let mut masked = Writer::new();
    masked.u32(2, 40).nest(3, |bits| {
        bits.nest(1, |bit| {
            bit.u32(1, 3).string(2, "10baseT/Full").flag(3);
        });
        bits.nest(1, |bit| {
            bit.u32(1, 33).string(2, "Autoneg");
        });
    });
    let set = super::bitset(&masked.bytes().expect("written")).expect("read");
    assert!(set.masked);
    assert_eq!(set.named("10baseT/Full"), Some(true));
    assert_eq!(set.named("Autoneg"), Some(false));
    assert_eq!(set.named("1000baseT/Full"), None, "outside the mask");
    // Compact, with a mask: bits 0 and 33 in the mask, 0 on.
    let mut compact = Writer::new();
    compact
        .u32(2, 40)
        .put(4, &[1, 0, 0, 0, 0, 0, 0, 0])
        .put(5, &[1, 0, 0, 0, 2, 0, 0, 0]);
    let set = super::bitset(&compact.bytes().expect("written")).expect("read");
    assert_eq!(
        set.bits,
        BTreeMap::from([
            (
                0,
                Bit {
                    name: None,
                    on: true
                }
            ),
            (
                33,
                Bit {
                    name: None,
                    on: false
                }
            ),
        ])
    );
    assert_eq!(
        set.named("anything"),
        None,
        "the compact form names nothing"
    );
    // Compact, without a mask: the bits on.
    let mut unmasked = Writer::new();
    unmasked.flag(1).u32(2, 8).put(4, &[0b101, 0, 0, 0]);
    let set = super::bitset(&unmasked.bytes().expect("written")).expect("read");
    assert_eq!(set.bits.keys().copied().collect::<Vec<_>>(), [0, 2]);
    assert_eq!(set.on().count(), 0, "unnamed bits have no name to give");
}

/// Verifies: REQ-NETLINK-23. Technique: boundary. Oracle: specification.
#[test]
fn a_bit_set_that_does_not_hold_together_is_malformed() {
    let read = |written: &dyn Fn(&mut Writer)| {
        let mut writer = Writer::new();
        written(&mut writer);
        super::bitset(&writer.bytes().expect("written"))
    };
    // No size.
    assert_eq!(
        read(&|writer| {
            writer.flag(1);
        }),
        Err(Malformed)
    );
    // A bit past the size.
    assert_eq!(
        read(&|writer| {
            writer.flag(1).u32(2, 8).nest(3, |bits| {
                bits.nest(1, |bit| {
                    bit.u32(1, 8);
                });
            });
        }),
        Err(Malformed)
    );
    // A bit without its index, and something that is no bit among them.
    assert_eq!(
        read(&|writer| {
            writer.flag(1).u32(2, 8).nest(3, |bits| {
                bits.nest(1, |bit| {
                    bit.string(2, "x");
                });
            });
        }),
        Err(Malformed)
    );
    assert_eq!(
        read(&|writer| {
            writer.flag(1).u32(2, 8).nest(3, |bits| {
                bits.u32(2, 1);
            });
        }),
        Err(Malformed)
    );
    // A bit whose name is no text: not ended by its NUL.
    assert_eq!(
        read(&|writer| {
            writer.flag(1).u32(2, 8).nest(3, |bits| {
                bits.nest(1, |bit| {
                    bit.u32(1, 0).put(2, b"x");
                });
            });
        }),
        Err(Malformed)
    );
    // A compact bitmap of the wrong length, or without its mask.
    assert_eq!(
        read(&|writer| {
            writer.flag(1).u32(2, 40).put(4, &[0; 4]);
        }),
        Err(Malformed)
    );
    assert_eq!(
        read(&|writer| {
            writer.u32(2, 8).put(4, &[0; 4]);
        }),
        Err(Malformed)
    );
    // Neither form.
    assert_eq!(
        read(&|writer| {
            writer.flag(1).u32(2, 8);
        }),
        Err(Malformed)
    );
    // A size of nought says no bits.
    assert_eq!(
        read(&|writer| {
            writer.flag(1).u32(2, 0).put(4, &[]);
        })
        .map(|set| set.bits.len()),
        Ok(0)
    );
}

/// Verifies: REQ-NETLINK-23. Technique: partition. Oracle: specification.
#[test]
fn a_card_s_link_modes_and_link_state_are_read() {
    let mut writer = Writer::new();
    header(&mut writer, 2, "eth0");
    writer.u8(2, 1).u32(5, 10_000).u8(6, 1).u32(9, 1).u8(7, 0);
    let bytes = writer.bytes().expect("written");
    assert_eq!(
        Ethtool::read(4, &bytes),
        Ok(Ethtool::LinkModes(LinkModes {
            card: card(),
            autonegotiation: Some(true),
            ours: None,
            peer: None,
            speed: Some(10_000),
            duplex: Some(Duplex::Full),
            lanes: Some(1),
        }))
    );
    // Unknown speed and duplex (`SPEED_UNKNOWN`, `DUPLEX_UNKNOWN`), half
    // duplex, and the modes' bit sets.
    let mut writer = Writer::new();
    header(&mut writer, 2, "eth0");
    writer.u32(5, u32::MAX).u8(6, 0xff);
    verbose(&mut writer, 3, 8, &[(1, "10baseT/Full")]);
    verbose(&mut writer, 4, 8, &[]);
    let Ok(Ethtool::LinkModes(modes)) = Ethtool::read(5, &writer.bytes().expect("written")) else {
        panic!("link modes");
    };
    assert_eq!((modes.speed, modes.duplex), (None, None));
    assert_eq!(
        modes.ours.map(|ours| ours.named("10baseT/Full")),
        Some(Some(true))
    );
    assert_eq!(modes.peer.map(|peer| peer.bits.len()), Some(0));
    let mut half = Writer::new();
    header(&mut half, 2, "eth0");
    half.u8(6, 0);
    assert!(matches!(
        Ethtool::read(4, &half.bytes().expect("written")),
        Ok(Ethtool::LinkModes(LinkModes {
            duplex: Some(Duplex::Half),
            ..
        }))
    ));
    let mut writer = Writer::new();
    header(&mut writer, 2, "eth0");
    writer
        .u8(2, 0)
        .u32(3, 5)
        .u32(4, 7)
        .u8(5, 1)
        .u8(6, 3)
        .u32(7, 4);
    assert_eq!(
        Ethtool::read(6, &writer.bytes().expect("written")),
        Ok(Ethtool::LinkState(LinkState {
            card: card(),
            link: Some(false),
            quality: Some((5, 7)),
            down_because: Some((1, Some(3))),
            downs: Some(4),
        }))
    );
    let mut bare = Writer::new();
    header(&mut bare, 2, "eth0");
    bare.u32(3, 5).u8(6, 3);
    assert_eq!(
        Ethtool::read(6, &bare.bytes().expect("written")),
        Ok(Ethtool::LinkState(LinkState {
            card: card(),
            link: None,
            quality: None,
            down_because: None,
            downs: None,
        })),
        "a quality without its most, a detail without its state: neither said"
    );
}

/// Verifies: REQ-NETLINK-23. Technique: partition. Oracle: specification.
#[test]
fn a_card_s_channels_and_rings_are_read_kind_by_kind() {
    let mut writer = Writer::new();
    header(&mut writer, 2, "eth0");
    writer.u32(2, 8).u32(6, 4).u32(9, 1);
    let bytes = writer.bytes().expect("written");
    assert_eq!(
        Ethtool::read(18, &bytes),
        Ok(Ethtool::Channels(Counts {
            card: card(),
            counts: BTreeMap::from([
                (
                    Channel::Receive,
                    Count {
                        most: Some(8),
                        set: Some(4)
                    }
                ),
                (
                    Channel::Combined,
                    Count {
                        most: None,
                        set: Some(1)
                    }
                ),
            ]),
        }))
    );
    assert!(matches!(
        Ethtool::read(19, &bytes),
        Ok(Ethtool::Channels(_))
    ));
    let Ok(Ethtool::Rings(rings)) = Ethtool::read(16, &bytes) else {
        panic!("rings");
    };
    assert_eq!(
        rings.counts.get(&Ring::Receive),
        Some(&Count {
            most: Some(8),
            set: Some(4)
        })
    );
    assert_eq!(
        rings.counts.get(&Ring::Send),
        Some(&Count {
            most: None,
            set: Some(1)
        })
    );
    assert!(matches!(Ethtool::read(17, &bytes), Ok(Ethtool::Rings(_))));
    // A count of the wrong size.
    let mut wrong = Writer::new();
    header(&mut wrong, 2, "eth0");
    wrong.u8(2, 8);
    assert_eq!(
        Ethtool::read(18, &wrong.bytes().expect("written")),
        Err(Malformed)
    );
}

/// Verifies: REQ-NETLINK-23, REQ-NETLINK-4. Technique: partition. Oracle: specification.
#[test]
fn a_message_without_its_card_or_of_a_command_not_read_is_malformed() {
    let mut writer = Writer::new();
    header(&mut writer, 2, "eth0");
    let bytes = writer.bytes().expect("written");
    for command in [0, 1, 2, 3, 7, 12, 14, 20, 200] {
        assert_eq!(Ethtool::read(command, &bytes), Err(Malformed), "{command}");
    }
    assert_eq!(Ethtool::read(18, &[]), Err(Malformed), "no header");
    let mut nameless = Writer::new();
    nameless.nest(1, |header| {
        header.u32(1, 2);
    });
    assert_eq!(
        Ethtool::read(18, &nameless.bytes().expect("written")),
        Err(Malformed)
    );
    let mut indexless = Writer::new();
    indexless.nest(1, |header| {
        header.string(2, "eth0");
    });
    assert_eq!(
        Ethtool::read(18, &indexless.bytes().expect("written")),
        Err(Malformed)
    );
}

/// Verifies: REQ-NETLINK-23. Technique: partition. Oracle: specification.
/// Each request: its command, and the header naming the card by index or
/// by name, nested as the kernel's strict policy asks (`NLA_F_NESTED`).
#[test]
fn each_request_names_its_card_in_a_nested_header() {
    let by_index = features_of(Device::Index(2)).expect("written");
    assert_eq!(by_index.command(), 11);
    assert_eq!(
        by_index.attributes(),
        [12, 0, 1, 0x80, 8, 0, 1, 0, 2, 0, 0, 0]
    );
    let by_name = channels_of(Device::Name("eth0")).expect("written");
    assert_eq!(by_name.command(), 17);
    assert_eq!(
        by_name.attributes(),
        [
            16, 0, 1, 0x80, 9, 0, 2, 0, b'e', b't', b'h', b'0', 0, 0, 0, 0
        ]
    );
    assert_eq!(rings_of(Device::Index(2)).expect("written").command(), 15);
    assert_eq!(
        link_modes_of(Device::Index(2)).expect("written").command(),
        4
    );
    assert_eq!(
        link_state_of(Device::Index(2)).expect("written").command(),
        6
    );
    assert!(features_of(Device::Name(&"x".repeat(70_000))).is_err());
    // Every card's: the same command, and no header, which the kernel
    // reads as a dump of every device.
    let every = every_features().expect("written");
    assert_eq!(every.command(), 11);
    assert_eq!(every.attributes(), b"");
}

/// Verifies: REQ-NETLINK-23. Technique: partition. Oracle: specification.
/// Setting features: the header asking for no answer but the
/// acknowledgement (`ETHTOOL_FLAG_OMIT_REPLY`), and the wanted set with a
/// mask, each feature named, its value flagged where it is to be on.
#[test]
fn features_are_set_by_name_in_a_masked_set_and_answered_by_the_acknowledgement() {
    let wanted = BTreeMap::from([
        ("rx-gro".to_owned(), false),
        ("tx-nocache-copy".to_owned(), true),
    ]);
    let request = set_features(Device::Index(2), &wanted).expect("written");
    assert_eq!(request.command(), 12);
    let said = read(request.attributes()).expect("attributes");
    assert_eq!(said.len(), 2);
    let header = crate::attributes::by_kind(said[0].value).expect("header");
    assert_eq!(header.get(&3).copied(), Some(&2_u32.to_ne_bytes()[..]));
    assert_eq!(said[1].kind, 3, "wanted");
    let set = crate::attributes::by_kind(said[1].value).expect("set");
    assert!(
        !set.contains_key(&1),
        "no NOMASK: the features named, the rest as they are"
    );
    let bits = read(set[&3]).expect("bits");
    let named: Vec<(String, bool)> = bits
        .iter()
        .map(|bit| {
            let fields = crate::attributes::by_kind(bit.value).expect("a bit");
            (
                crate::attributes::string_of(fields[&2]).expect("a name"),
                fields.contains_key(&3),
            )
        })
        .collect();
    assert_eq!(
        named,
        [
            ("rx-gro".to_owned(), false),
            ("tx-nocache-copy".to_owned(), true)
        ]
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NETLINK-23, REQ-NETLINK-4. Technique: property. Oracle: invariant.
    /// Property: any bytes are read as ethtool's or refused, never a panic.
    #[test]
    fn any_bytes_are_read_as_ethtool_s_or_refused(
        command in any::<u8>(),
        bytes in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let _ = Ethtool::read(command, &bytes);
    }
}

/// Verifies: REQ-NETLINK-23, REQ-NETLINK-21. Technique: partition. Oracle: specification.
///
/// Verifies: REQ-NETLINK-23, REQ-NETLINK-21. Technique: partition. Oracle: specification.
/// The monitor group carries notifications no reader of atomos reads
/// beside those it does: a Wake-on-LAN one (`ETHTOOL_MSG_WOL_NTF`, 10)
/// between two of features is passed over, and both of those are read; a
/// features notification that does not hold together is refused still,
/// and so is an answer of Wake-on-LAN.
#[test]
fn an_announcement_of_a_kind_not_read_is_passed_over() {
    let notified = |command: u8, written: fn(&mut Writer)| {
        let message = Command::of::<Ethtool>(command, written)
            .expect("written")
            .to(0x14);
        crate::Requests::default()
            .framed(&message, 0)
            .bytes()
            .to_vec()
    };
    let features: fn(&mut Writer) = |writer| {
        header(writer, 2, "eth0");
        for kind in 2..=5 {
            verbose(writer, kind, 64, &[(14, "rx-gro")]);
        }
    };
    let wake_on_lan: fn(&mut Writer) = |writer| {
        header(writer, 2, "eth0");
        writer.nest(2, |modes| {
            modes.flag(1).u32(2, 8);
        });
    };
    let datagram = [
        notified(13, features),
        notified(10, wake_on_lan),
        notified(13, features),
    ]
    .concat();
    let mut heard = Vec::new();
    crate::announced(&datagram, |message: Generic<Ethtool>| {
        heard.push(message.message);
    })
    .expect("every one read or passed over");
    assert!(
        matches!(
            heard.as_slice(),
            [Ethtool::Features(_), Ethtool::Features(_)]
        ),
        "{heard:?}"
    );
    let broken = [
        notified(10, wake_on_lan),
        notified(13, |writer| header(writer, 2, "eth0")),
    ]
    .concat();
    assert!(matches!(
        crate::announced(&broken, |_: Generic<Ethtool>| {}),
        Err(crate::Error::Undecodable)
    ));
    let mut answer = Writer::new();
    wake_on_lan(&mut answer);
    assert_eq!(
        Ethtool::read(10, &answer.bytes().expect("written")),
        Err(Malformed)
    );
}

/// The fuzz target's seeds read as the kernel's answers they stand for: a
/// card's features in the verbose form, its high-memory DMA on and
/// changeable, and its channels, each acknowledged.
#[test]
fn the_fuzzers_seeds_are_read() {
    let read = |name: &str| {
        let request = features_of(Device::Index(2)).expect("written").to(0x14);
        let mut answer = crate::Requests::default().framed(&request, 0).answer();
        let mut said = Vec::new();
        let heard = answer.read(
            &crate::seed("read_ethtool_message", name),
            |message: crate::generic::Generic<Ethtool>| said.push(message.message),
        );
        assert_eq!(heard.expect("read"), crate::Heard::Acknowledged);
        said
    };
    let said: [Ethtool; 1] = read("features.bin").try_into().expect("one answer");
    let [Ethtool::Features(features)] = said else {
        panic!("features");
    };
    assert_eq!(features.card, card());
    for set in [&features.changeable, &features.wanted, &features.active] {
        assert_eq!(set.on().collect::<Vec<_>>(), ["highdma"]);
        assert_eq!(set.named("tx-scatter-gather"), Some(false));
    }
    assert_eq!(features.fixed.named("highdma"), Some(false));
    assert_eq!(
        read("channels.bin"),
        [Ethtool::Channels(Counts {
            card: card(),
            counts: BTreeMap::from([
                (
                    Channel::Receive,
                    Count {
                        most: Some(2),
                        set: Some(2)
                    }
                ),
                (
                    Channel::Send,
                    Count {
                        most: Some(4),
                        set: Some(4)
                    }
                ),
            ]),
        })]
    );
}
