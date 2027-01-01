// SPDX-License-Identifier: Apache-2.0

//! Layer U (roadmap M21.31; research atomos-network-manager, sections 4.6,
//! 4.8 and 4.10): each test names the requirement it traces, its technique
//! and its oracle.
//!
//! - Only where persons sit (research section 4.8, Q-465): every change
//!   refused elsewhere, and no automatic profile made -- partition.
//! - What the plan declares is left to nobody (decision 0245 point 3,
//!   research section 4.9's T0): a profile or a join of a declared network
//!   or link refused, naming it -- partition.
//! - Joins (research section 4.8): a wired profile on its own card alone,
//!   one profile a link and one link a profile, a tunnel never joined, what
//!   is not there refused -- state transitions.
//! - The directory's bound (decision 0245 point 4): 256 kept profiles, a
//!   profile made for a card not counted -- boundary values.
//! - The automatic profile (research section 4.8): a card with a carrier
//!   and nothing joined joined by its own kept profile or one made for it,
//!   a gone card left -- state transitions.
//! - What a profile learnt (decision 0243: SAE once proven, SAE alone):
//!   raised and never lowered -- property.
//! - What a restart keeps (research section 4.10, RFC 6241 section 8.4):
//!   the joins again, or the checkpoint's rolled back -- state transitions.
//! - A person's radios (research section 4.5, roadmap M21.31): a kind's
//!   soft block kept, every kind's replacing the kinds' before it --
//!   state transitions.

mod common;

use std::collections::BTreeMap;

use atomos_network_manager::profile::layer::{
    Change, Key, Layer, Refusal, Retained, RetainedCheckpoint, RetainedJoin, Stored, automatic,
    stored,
};
use atomos_network_manager::profile::{self, Kind, MOST_PROFILES, Owner, Profile, Wireguard, Wlan};
use atomos_network_manager::wifi::rfkill;
use atomos_network_manager::wifi::security::Proven;
use atomos_network_manager::wifi::station;
use atomos_network_plan::Peer;
use proptest::prelude::{prop_assert_eq, proptest};
use proptest::strategy::{Just, Strategy};

use common::persons::{laptop, wired_dock, wireless_home};
use common::{joined_on, name, prefix, wired_card, wireless_card};

/// A `WireGuard` key of zeros, as `wg` prints one: no key anybody holds.
const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// A `WireGuard` client of everyone's.
fn tunnel() -> Profile {
    Profile {
        name: "Office tunnel".to_owned(),
        owner: Owner::Everyone,
        autoconnect: false,
        kind: Kind::Wireguard(Wireguard {
            link: name("wg-office"),
            addresses: vec![prefix("10.8.0.2/32")],
            peer: Peer {
                public: KEY.to_owned(),
                allowed: vec![prefix("10.8.0.0/24")],
                endpoint: Some("vpn.example.org:51820".to_owned()),
                keepalive: None,
            },
            private_key: None,
        }),
    }
}

/// A layer where persons sit, holding `profiles`.
fn seated_layer(profiles: impl IntoIterator<Item = Profile>) -> Layer {
    Layer::new(true, profiles)
}

/// `change` made to `layer`, where T0 admits it.
fn made(layer: &mut Layer, change: Change) {
    assert_eq!(layer.refusal(&change, &laptop()), None, "{change:?}");
    layer.apply(change);
}

fn join(profile: &Profile, link: &str) -> Change {
    Change::Join {
        key: profile.key(),
        link: name(link),
    }
}

/// The station's profile of `home` after a join: what it proved, and the
/// frequencies it was joined on.
fn learnt_by_joining(proven: Proven, frequencies: &[u32]) -> station::Profile {
    let Kind::Wlan(wlan) = &wireless_home().kind else {
        unreachable!("home is a wireless network");
    };
    station::Profile {
        proven,
        frequencies: frequencies.to_vec(),
        ..wlan.station(None)
    }
}

#[test]
fn without_a_desktop_session_every_change_is_refused_and_no_card_is_joined() {
    // Partition: each kind of change, on a machine where nobody sits.
    let mut layer = Layer::new(false, [wireless_home()]);
    assert!(!layer.seated());
    assert!(
        layer.profiles().is_empty(),
        "nothing is taken from the directory"
    );
    for change in [
        Change::Keep(wireless_home()),
        Change::Forget(wireless_home().key()),
        join(&wireless_home(), "wlp2s0"),
        Change::Leave(name("wlp2s0")),
        Change::Block {
            kind: rfkill::Kind::Wlan,
            blocked: true,
        },
    ] {
        assert_eq!(
            layer.refusal(&change, &laptop()),
            Some(Refusal::Unseated),
            "{change:?}"
        );
    }
    assert_eq!(
        Refusal::Unseated.to_string(),
        "the machine has no desktop session: its plan is the whole of its network, and no person \
         joins networks of their own on it"
    );
    let cards = BTreeMap::from([(name("enx0"), wired_card(true))]);
    assert_eq!(layer.autoconnect(&cards), [] as [String; 0]);
    assert!(layer.joined().is_empty());
}

#[test]
fn a_profile_or_join_of_what_the_plan_declares_is_refused_naming_it() {
    // Partition: the plan's wireless network, its wired card, its wireless
    // card; the oracle is decision 0245 point 3 -- left to nobody.
    let layer = seated_layer([wireless_home(), wired_dock("enx0")]);
    let office = Profile {
        kind: Kind::Wlan(Wlan {
            // "office"
            ssid: "6f6666696365".to_owned(),
            ..match wireless_home().kind {
                Kind::Wlan(wlan) => wlan,
                _ => unreachable!("home is a wireless network"),
            }
        }),
        ..wireless_home()
    };
    assert_eq!(
        layer.refusal(&Change::Keep(office), &laptop()),
        Some(Refusal::Declared(profile::Refusal::DeclaredNetwork {
            ssid: "office".to_owned()
        }))
    );
    assert_eq!(
        layer.refusal(&Change::Keep(wired_dock("eth0")), &laptop()),
        Some(Refusal::Declared(profile::Refusal::DeclaredLink {
            link: "eth0".to_owned()
        }))
    );
    let declared = layer
        .refusal(&join(&wireless_home(), "wlan0"), &laptop())
        .expect("refused");
    assert_eq!(
        declared.to_string(),
        "the plan declares the link wlan0: what is on it is the plan's"
    );
}

#[test]
fn joins_follow_their_rules_and_each_refusal_says_why() {
    // State transitions of the joins, from an empty layer of three
    // profiles; each refusal's words are its oracle's.
    let mut layer = seated_layer([wireless_home(), wired_dock("enx0"), tunnel()]);
    let refused = |layer: &Layer, change: Change| {
        layer
            .refusal(&change, &laptop())
            .expect("refused")
            .to_string()
    };
    assert_eq!(
        refused(&layer, join(&wired_dock("enx0"), "enx1")),
        "the profile \"Dock\" of uid 1000 joins the card enx0, not enx1"
    );
    assert_eq!(
        refused(&layer, join(&tunnel(), "wg-office")),
        "the profile \"Office tunnel\" of everyone is a WireGuard client, whose link is made by \
         the writer of WireGuard's keys (roadmap M21.10), not by a join"
    );
    let stranger = Key {
        owner: Owner::User(1001),
        name: "Home".to_owned(),
    };
    assert_eq!(
        refused(
            &layer,
            Change::Join {
                key: stranger.clone(),
                link: name("wlp2s0")
            }
        ),
        "there is no the profile \"Home\" of uid 1001"
    );
    assert_eq!(
        refused(&layer, Change::Forget(stranger)),
        "there is no the profile \"Home\" of uid 1001"
    );
    assert_eq!(
        refused(&layer, Change::Leave(name("wlp2s0"))),
        "nothing is joined on wlp2s0"
    );
    made(&mut layer, join(&wireless_home(), "wlp2s0"));
    assert_eq!(joined_on(&layer, &name("wlp2s0")), Some(&wireless_home()));
    // Joined again where it is: nothing to refuse.
    assert_eq!(
        layer.refusal(&join(&wireless_home(), "wlp2s0"), &laptop()),
        None
    );
    assert_eq!(
        refused(&layer, join(&wireless_home(), "wlp3s0")),
        "the profile \"Home\" of uid 1000 is joined on wlp2s0 already"
    );
    let second = Profile {
        name: "Cafe".to_owned(),
        ..wireless_home()
    };
    made(&mut layer, Change::Keep(second.clone()));
    assert_eq!(
        refused(&layer, join(&second, "wlp2s0")),
        "the profile \"Home\" of uid 1000 is joined on wlp2s0: it is left first"
    );
    made(&mut layer, Change::Leave(name("wlp2s0")));
    made(&mut layer, join(&second, "wlp2s0"));
    // Forgotten where it is joined: left first, and gone.
    made(&mut layer, Change::Forget(second.key()));
    assert!(layer.joined().is_empty());
    assert!(!layer.profiles().contains_key(&second.key()));
    // A wired profile joined, its card changed: left, as it cannot be
    // joined on another card; kept as it is where its card stays.
    made(&mut layer, join(&wired_dock("enx0"), "enx0"));
    made(&mut layer, Change::Keep(wired_dock("enx0")));
    assert_eq!(joined_on(&layer, &name("enx0")), Some(&wired_dock("enx0")));
    made(&mut layer, Change::Keep(wired_dock("enx1")));
    assert!(layer.joined().is_empty());
    // A wireless profile kept anew stays joined.
    made(&mut layer, join(&wireless_home(), "wlp2s0"));
    made(
        &mut layer,
        Change::Keep(Profile {
            autoconnect: false,
            ..wireless_home()
        }),
    );
    assert_eq!(
        joined_on(&layer, &name("wlp2s0")).map(|profile| profile.autoconnect),
        Some(false)
    );
}

#[test]
fn the_directory_s_bound_counts_kept_profiles_alone() {
    // Boundary values around MOST_PROFILES: one below, at, and a profile
    // made for a card beside them.
    let numbered = |number: usize| Profile {
        name: format!("Network {number}"),
        ..wireless_home()
    };
    let mut layer = seated_layer((1..MOST_PROFILES).map(numbered));
    assert_eq!(layer.kept().count(), MOST_PROFILES - 1);
    // A card's own profile is no file of the directory's.
    layer.autoconnect(&BTreeMap::from([(name("enx0"), wired_card(true))]));
    assert_eq!(layer.kept().count(), MOST_PROFILES - 1);
    assert!(layer.made(&automatic(&name("enx0")).key()));
    made(&mut layer, Change::Keep(numbered(MOST_PROFILES)));
    assert_eq!(layer.kept().count(), MOST_PROFILES);
    assert_eq!(
        layer.refusal(&Change::Keep(numbered(MOST_PROFILES + 1)), &laptop()),
        Some(Refusal::Full)
    );
    // One kept already is put in place: no new file.
    assert_eq!(layer.refusal(&Change::Keep(numbered(1)), &laptop()), None);
    // The card's own profile kept by a person becomes a file: a new one,
    // refused when the directory is full.
    assert_eq!(
        layer.refusal(&Change::Keep(automatic(&name("enx0"))), &laptop()),
        Some(Refusal::Full)
    );
    assert_eq!(
        Refusal::Full.to_string(),
        "256 profiles are kept already, the most the directory holds"
    );
}

/// Verifies: REQ-SEC-250. Technique: partition, a person's profile and
/// everyone's. Oracle: specification (CONTRIBUTING §12d: a name a person
/// gave is their content, and a line says the profile by its owner).
#[test]
fn a_profile_is_said_by_its_owner_never_by_its_name() {
    let mine = Key {
        owner: Owner::User(1000),
        name: "Flat of Ada Lovelace".to_owned(),
    };
    assert_eq!(mine.said(), "a profile of uid 1000");
    let everyone = Key {
        owner: Owner::Everyone,
        name: "Ward 4 of the clinic".to_owned(),
    };
    assert_eq!(everyone.said(), "a profile of everyone");
}

#[test]
fn a_card_with_a_carrier_is_joined_by_its_own_profile_or_one_made_for_it() {
    // State transitions of the automatic profile: no carrier, a carrier, a
    // kept profile of the card's, the card gone.
    let mut layer = seated_layer([wireless_home()]);
    let mut cards = BTreeMap::from([
        (name("enx0"), wired_card(false)),
        (name("enx1"), wired_card(false)),
    ]);
    assert!(layer.autoconnect(&cards).is_empty(), "no carrier, no join");
    cards.insert(name("enx0"), wired_card(true));
    assert_eq!(
        layer.autoconnect(&cards),
        ["the card enx0 has a carrier, and the profile made for it is joined on it by itself"]
    );
    let made_for = automatic(&name("enx0"));
    assert_eq!(made_for.owner, Owner::Everyone);
    assert!(made_for.autoconnect);
    assert_eq!(joined_on(&layer, &name("enx0")), Some(&made_for));
    assert!(layer.made(&made_for.key()));
    assert_eq!(layer.kept().count(), 1, "kept nowhere");
    // Said once: joined, nothing more to say.
    assert_eq!(layer.autoconnect(&cards), [] as [String; 0]);
    // A kept profile of the second card's that joins by itself is joined
    // in place of one made for it.
    made(&mut layer, Change::Keep(wired_dock("enx1")));
    cards.insert(name("enx1"), wired_card(true));
    layer.autoconnect(&cards);
    assert_eq!(joined_on(&layer, &name("enx1")), Some(&wired_dock("enx1")));
    assert!(!layer.made(&wired_dock("enx1").key()));
    // The card gone: left, and the profile made for it with it; a kept
    // one stays kept.
    let gone = layer.autoconnect(&BTreeMap::new());
    assert_eq!(
        gone,
        [
            "the card enx0 is gone, and what was joined on it is left",
            "the card enx1 is gone, and what was joined on it is left"
        ]
    );
    assert!(layer.joined().is_empty());
    assert!(!layer.profiles().contains_key(&made_for.key()));
    assert!(layer.profiles().contains_key(&wired_dock("enx1").key()));
    // A kept profile of the automatic one's key that is not the card's to
    // join by itself is the person's choice: none is made over it.
    made(
        &mut layer,
        Change::Keep(Profile {
            autoconnect: false,
            ..automatic(&name("enx0"))
        }),
    );
    assert_eq!(
        layer.autoconnect(&cards),
        ["the card enx1 has a carrier, and a profile of uid 1000 is joined on it by itself"]
    );
    assert_eq!(joined_on(&layer, &name("enx0")), None);
}

fn proven() -> impl Strategy<Value = Proven> {
    proptest::sample::select(vec![Proven::Nothing, Proven::Secret, Proven::Sae])
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn what_a_profile_learnt_is_raised_and_never_lowered(
        steps in proptest::collection::vec(
            (
                proptest::bool::ANY,
                proven(),
                proptest::collection::vec(
                    proptest::prop_oneof![Just(0u32), 2400u32..7200, Just(65_536u32)],
                    0..6,
                ),
            ),
            1..8,
        )
    ) {
        // Property over sequences of joins and of a person's changes of the
        // profile; the oracle is decisions 0243 and 0245: what a join proved
        // stays proven, whatever a change of the same network says; the
        // frequencies are the last join's that were heard on a channel,
        // each once, as many as a station remembers, and a change keeps
        // them.
        let mut layer = seated_layer([wireless_home()]);
        let mut highest = Proven::Secret;
        let mut remembered: Vec<u32> = Vec::new();
        for (joined, proved, frequencies) in steps {
            if joined {
                let told = learnt_by_joining(proved, &frequencies);
                layer.learn(&wireless_home().key(), &told);
                remembered = Vec::new();
                for frequency in frequencies {
                    if (1..=65_535).contains(&frequency) && !remembered.contains(&frequency) {
                        remembered.push(frequency);
                    }
                }
                remembered.truncate(station::REMEMBERED_FREQUENCIES);
            } else {
                let Kind::Wlan(wlan) = wireless_home().kind else {
                    unreachable!("home is a wireless network");
                };
                let changed = Profile {
                    autoconnect: false,
                    kind: Kind::Wlan(Wlan { proven: proved, frequencies, ..wlan }),
                    ..wireless_home()
                };
                made(&mut layer, Change::Keep(changed));
            }
            highest = highest.max(proved);
            let Some(Profile { kind: Kind::Wlan(wlan), .. }) = layer.profiles().get(&wireless_home().key())
            else {
                unreachable!("home stays a wireless network");
            };
            prop_assert_eq!(wlan.proven, highest);
            prop_assert_eq!(&wlan.frequencies, &remembered);
        }
    }
}

#[test]
fn a_radio_s_carrier_joins_no_wired_profile() {
    // State transition: a wireless profile joined on a radio, the station
    // associated -- a carrier --, the profile left while the carrier stays;
    // the oracle is research section 4.8's rule, of wired cards alone.
    let mut layer = seated_layer([wireless_home(), wired_dock("wlp2s0")]);
    made(&mut layer, join(&wireless_home(), "wlp2s0"));
    let cards = BTreeMap::from([(name("wlp2s0"), wireless_card(true))]);
    assert_eq!(layer.autoconnect(&cards), [] as [String; 0]);
    made(&mut layer, Change::Leave(name("wlp2s0")));
    assert_eq!(layer.autoconnect(&cards), [] as [String; 0]);
    assert_eq!(joined_on(&layer, &name("wlp2s0")), None);
    assert!(
        !layer
            .profiles()
            .contains_key(&automatic(&name("wlp2s0")).key())
    );
}

#[test]
fn a_change_of_a_profile_keeps_what_it_learnt_of_the_same_network_alone() {
    // Partition of a person's change of a profile that learnt: the same
    // network (what it learnt kept), another network (nothing of it
    // kept); the oracle is decisions 0243 and 0245.
    let mut layer = seated_layer([wireless_home()]);
    layer.learn(
        &wireless_home().key(),
        &learnt_by_joining(Proven::Sae, &[5180]),
    );
    made(
        &mut layer,
        Change::Keep(Profile {
            autoconnect: false,
            ..wireless_home()
        }),
    );
    let wlan_of = |layer: &Layer| match &layer.profiles()[&wireless_home().key()].kind {
        Kind::Wlan(wlan) => wlan.clone(),
        kind => unreachable!("home is a wireless network, not {kind:?}"),
    };
    assert_eq!(
        (wlan_of(&layer).proven, wlan_of(&layer).frequencies),
        (Proven::Sae, vec![5180])
    );
    let Kind::Wlan(wlan) = wireless_home().kind else {
        unreachable!("home is a wireless network");
    };
    made(
        &mut layer,
        Change::Keep(Profile {
            kind: Kind::Wlan(Wlan {
                ssid: "63616665".to_owned(),
                ..wlan
            }),
            ..wireless_home()
        }),
    );
    assert_eq!(
        (wlan_of(&layer).proven, wlan_of(&layer).frequencies),
        (Proven::Secret, Vec::new())
    );
}

#[test]
fn a_joined_profile_changed_into_another_kind_is_left() {
    // State transition: joined, then changed from a wired profile into a
    // wireless one and back; each change of kind leaves the join, a change
    // of the same kind on the same card keeps it.
    let mut layer = seated_layer([wired_dock("enx0")]);
    made(&mut layer, join(&wired_dock("enx0"), "enx0"));
    made(
        &mut layer,
        Change::Keep(Profile {
            autoconnect: false,
            ..wired_dock("enx0")
        }),
    );
    assert!(
        joined_on(&layer, &name("enx0")).is_some(),
        "the same kind stays"
    );
    made(
        &mut layer,
        Change::Keep(Profile {
            kind: wireless_home().kind,
            ..wired_dock("enx0")
        }),
    );
    assert_eq!(
        joined_on(&layer, &name("enx0")),
        None,
        "wired made wireless"
    );
    made(&mut layer, join(&wired_dock("enx0"), "wlan9"));
    made(&mut layer, Change::Keep(wired_dock("wlan9")));
    assert_eq!(
        joined_on(&layer, &name("wlan9")),
        None,
        "wireless made wired"
    );
    made(&mut layer, join(&wired_dock("wlan9"), "wlan9"));
    made(
        &mut layer,
        Change::Keep(Profile {
            kind: tunnel().kind,
            ..wired_dock("wlan9")
        }),
    );
    assert_eq!(
        joined_on(&layer, &name("wlan9")),
        None,
        "wired made a tunnel"
    );
}

#[test]
fn only_a_wireless_profile_s_own_network_teaches_it() {
    // Partition: the same network, another network, a profile of another
    // kind, a profile not there.
    let mut layer = seated_layer([wireless_home(), wired_dock("enx0")]);
    // Boundary values of a frequency: nought (not heard) and the same twice
    // are no frequency to remember.
    let sae = learnt_by_joining(Proven::Sae, &[0, 5180, 5180]);
    let learnt = layer.learn(&wireless_home().key(), &sae).cloned();
    assert!(
        matches!(
            learnt,
            Some(Profile { kind: Kind::Wlan(Wlan { ref frequencies, .. }), .. })
                if *frequencies == [5180]
        ),
        "{learnt:?}"
    );
    assert!(
        layer.learn(&wireless_home().key(), &sae).is_none(),
        "nothing new"
    );
    let elsewhere = station::Profile {
        ssid: b"cafe".to_vec(),
        ..learnt_by_joining(Proven::Sae, &[2437])
    };
    assert!(layer.learn(&wireless_home().key(), &elsewhere).is_none());
    assert!(layer.learn(&wired_dock("enx0").key(), &sae).is_none());
    let nobody = Key {
        owner: Owner::Everyone,
        name: "Home".to_owned(),
    };
    assert!(layer.learn(&nobody, &sae).is_none());
}

#[test]
fn the_directory_is_written_what_one_layer_keeps_beyond_another() {
    // Partition of the writes: one new, one changed, one forgotten, one
    // unchanged, one made for a card.
    let before = seated_layer([wireless_home(), wired_dock("enx0"), tunnel()]);
    let mut after = before.clone();
    after.apply(Change::Keep(Profile {
        autoconnect: false,
        ..wireless_home()
    }));
    after.apply(Change::Forget(tunnel().key()));
    let cafe = Profile {
        name: "Cafe".to_owned(),
        ..wireless_home()
    };
    after.apply(Change::Keep(cafe.clone()));
    after.autoconnect(&BTreeMap::from([(name("enx9"), wired_card(true))]));
    assert_eq!(
        stored(&before, &after),
        [
            Stored::Keep(cafe),
            Stored::Keep(Profile {
                autoconnect: false,
                ..wireless_home()
            }),
            Stored::Forget(tunnel().key()),
        ]
    );
    assert_eq!(stored(&after, &after), [] as [Stored; 0]);
}

#[test]
fn a_restart_joins_again_or_rolls_its_open_checkpoint_back() {
    // State transitions of a restart: joins kept, a checkpoint open, a join
    // the layer can no longer make.
    let join_of = |profile: &Profile, link: &str| RetainedJoin {
        link: name(link),
        profile: profile.key(),
    };
    let retained = Retained {
        joined: vec![
            join_of(&wireless_home(), "wlp2s0"),
            join_of(&wired_dock("enx0"), "enx0"),
        ],
        checkpoint: None,
        checkpoints: 4,
    };
    assert!(retained.holds_together());
    let mut layer = seated_layer([wireless_home(), wired_dock("enx0")]);
    assert_eq!(layer.take_up(&retained, &laptop()), None);
    assert_eq!(layer.joined().len(), 2);
    // A checkpoint open: its joins, not the latest.
    let open = Retained {
        checkpoint: Some(RetainedCheckpoint {
            number: 4,
            joined: vec![join_of(&wireless_home(), "wlp2s0")],
        }),
        ..retained.clone()
    };
    let mut layer = seated_layer([wireless_home(), wired_dock("enx0")]);
    assert_eq!(layer.take_up(&open, &laptop()), Some(4));
    assert_eq!(layer.joined().keys().collect::<Vec<_>>(), [&name("wlp2s0")]);
    // A join of a profile the directory no longer keeps, or on a link the
    // plan now declares: not made.
    let stale = Retained {
        joined: vec![
            join_of(&tunnel(), "wg-office"),
            join_of(&wireless_home(), "wlan0"),
        ],
        ..Retained::default()
    };
    let mut layer = seated_layer([wireless_home()]);
    assert_eq!(layer.take_up(&stale, &laptop()), None);
    assert!(layer.joined().is_empty());
    // A name no directory keeps does not hold together.
    let broken = Retained {
        joined: vec![RetainedJoin {
            link: name("enx0"),
            profile: Key {
                owner: Owner::Everyone,
                name: String::new(),
            },
        }],
        ..Retained::default()
    };
    assert!(!broken.holds_together());
    let control = Retained {
        checkpoint: Some(RetainedCheckpoint {
            number: 1,
            joined: vec![RetainedJoin {
                link: name("enx0"),
                profile: Key {
                    owner: Owner::Everyone,
                    name: "a\nb".to_owned(),
                },
            }],
        }),
        ..Retained::default()
    };
    assert!(!control.holds_together());
}

#[test]
fn a_person_s_block_of_a_kind_of_radio_is_admitted_and_every_kind_s_replaces_the_kinds() {
    // State transitions: a kind's block, every kind's after it, a kind let
    // go after that.
    let mut layer = seated_layer([]);
    made(
        &mut layer,
        Change::Block {
            kind: rfkill::Kind::Bluetooth,
            blocked: false,
        },
    );
    assert_eq!(
        layer.radios(),
        &BTreeMap::from([(rfkill::Kind::Bluetooth, false)])
    );
    made(
        &mut layer,
        Change::Block {
            kind: rfkill::Kind::All,
            blocked: true,
        },
    );
    made(
        &mut layer,
        Change::Block {
            kind: rfkill::Kind::Wlan,
            blocked: false,
        },
    );
    assert_eq!(
        layer.radios(),
        &BTreeMap::from([(rfkill::Kind::All, true), (rfkill::Kind::Wlan, false)])
    );
}
