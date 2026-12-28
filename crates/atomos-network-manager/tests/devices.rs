// SPDX-License-Identifier: Apache-2.0

//! What the reconciler writes beside the links' own objects (research
//! atomos-network-manager, section 4.5; roadmap M21.3): each link's IPv4
//! settings and offloads, the regulatory domain and the radios' soft
//! blocks, against a kernel of the tests' own. Each is written once and
//! before the radios and links are up, and the next pass writes nothing.
//! One another changes after the kernel held it is a departure, said once
//! and never written back (the owner's decision D-20261223-0659-5). What a
//! driver or the kernel's regulatory database cannot hold is a finding:
//! said, and never asked again in a loop.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_netlink::ethtool::{Bitset, Card as EthtoolCard, Features};
use atomos_netlink::route::InetSetting;
use atomos_network_manager::departure::Planned;
use atomos_network_manager::intended::{Intended, Offload, intended};
use atomos_network_manager::kernel::{Action, Regulatory};
use atomos_network_manager::profile::layer::{Change, Layer};
use atomos_network_manager::reconciler::{Pass, Reconciler};
use atomos_network_manager::wifi::rfkill::{Event, Kind, Operation};
use atomos_network_plan::Country;

use common::{CARDS, Fake, UNKNOWN_COUNTRY, asked_at, features, gateway, leased, wanted};

/// The gateway's cards, each saying every offload the reconciler writes
/// on where `on` says, its driver able to change those of `changeable`.
fn featured(on: bool, changeable: &[Offload]) -> Fake {
    let mut fake = Fake::with_cards(&CARDS);
    for card in CARDS {
        let index = fake.indices()[card];
        fake.devices
            .features
            .insert(index, features(index, card, on, changeable));
    }
    fake
}

/// Every offload a driver can change.
const EVERY_OFFLOAD: [Offload; 3] = [
    Offload::GroList,
    Offload::UdpGroForwarding,
    Offload::VlanTagParsing,
];

/// The country of `code`.
fn country(code: &str) -> Country {
    Country::try_from(code.to_owned()).expect("a country's code")
}

/// The fake kernel's regulatory core, holding `holds`.
fn regulatory(holds: &str) -> Regulatory {
    Regulatory {
        country: holds.to_owned(),
    }
}

/// The gateway's intended state, in the country of `code`.
fn wanted_in(code: &str) -> Intended {
    Intended {
        country: Some(country(code)),
        ..wanted()
    }
}

/// The gateway's intended state with the radios' soft blocks `asked`, as a
/// person's layer asks them, one change after the other.
fn wanted_blocked(asked: &[(Kind, bool)]) -> Intended {
    let mut layer = Layer::default();
    for (kind, blocked) in asked {
        layer.apply(Change::Block {
            kind: *kind,
            blocked: *blocked,
        });
    }
    intended(&gateway(), &layer, &leased())
}

/// A radio switch of `kind` the fake kernel says, of `index`, blocked by
/// software where `soft` says, as an event of its says it.
fn switch(fake: &mut Fake, index: u32, kind: Kind, operation: Operation, soft: bool) {
    fake.devices.radios.heard(&Event {
        index,
        kind,
        operation,
        soft,
        hard: false,
    });
}

/// What `pass` began to say departed.
fn begun(pass: &Pass) -> Vec<String> {
    pass.begun
        .iter()
        .flat_map(|departure| &departure.departed)
        .map(ToString::to_string)
        .collect()
}

/// What `pass` found, each finding said.
fn findings_of(pass: &Pass) -> Vec<String> {
    pass.findings.iter().map(ToString::to_string).collect()
}

/// A pass on `fake` towards `intended` that converges and writes nothing.
fn writing_nothing(fake: &mut Fake, reconciler: &mut Reconciler, intended: &Intended) -> Pass {
    let pass = reconciler.pass(fake, intended).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert_eq!(pass.applied, Vec::new());
    assert_eq!(pass.begun, Vec::new());
    pass
}

/// Verifies: REQ-NET-666 (research atomos-network-manager, section 4.5;
/// measurement 0372; decision 0086). Technique: state-transition. Oracle:
/// specification.
/// Each card's offloads are turned off before the card is up: coalescing
/// off on every card, the VLAN tag left in the frame on each wired card of
/// the plan. The next pass writes nothing.
#[test]
fn each_card_s_offloads_are_turned_off_before_it_is_up_and_once() {
    let mut fake = featured(true, &EVERY_OFFLOAD);
    let mut reconciler = Reconciler::new();
    let wanted = wanted();
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert_eq!(findings_of(&pass), Vec::<String>::new());
    for card in CARDS {
        for offload in EVERY_OFFLOAD {
            let index = fake.indices()[card];
            assert_eq!(
                fake.devices.features[&index].active.named(offload.word()),
                Some(false),
                "{offload} of {card}"
            );
        }
    }
    let up = asked_at(&fake, "setting uplink up");
    for offload in ["rx-gro-list", "rx-udp-gro-forwarding", "rx-vlan-hw-parse"] {
        assert!(
            asked_at(
                &fake,
                &format!("turning the offload {offload} of uplink off")
            ) < up
        );
    }
    writing_nothing(&mut fake, &mut reconciler, &wanted);
}

/// Verifies: REQ-NET-666 (research section 4.5: a driver's refusal is a
/// finding, never retried in a loop). Technique: state-transition.
/// Oracle: specification.
/// An offload the driver cannot change is never asked, and one it keeps
/// though asked is asked no more: each is a finding of every pass, and the
/// pass converges.
#[test]
fn an_offload_the_driver_cannot_change_is_a_finding_never_asked_again() {
    let mut fake = featured(true, &[Offload::GroList, Offload::VlanTagParsing]);
    let mut reconciler = Reconciler::new();
    let wanted = wanted();
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert!(!pass.applied.iter().any(|action| matches!(
        action,
        Action::Offload {
            offload: Offload::UdpGroForwarding,
            ..
        }
    )));
    assert!(findings_of(&pass).contains(
        &"the driver of uplink cannot turn the offload rx-udp-gro-forwarding off, and it is left \
          on"
        .to_owned()
    ));
    assert_eq!(pass.findings.len(), CARDS.len());
    let again = writing_nothing(&mut fake, &mut reconciler, &wanted);
    assert_eq!(again.findings, pass.findings);
    // A driver that says it can change one, and keeps it all the same: the
    // service, started again, finds it asked and not taken.
    let uplink = fake.indices()["uplink"];
    let mut keeps = featured(true, &EVERY_OFFLOAD);
    let held = keeps.devices.features[&uplink].active.clone();
    Reconciler::new().pass(&mut keeps, &wanted).expect("a pass");
    keeps
        .devices
        .features
        .get_mut(&uplink)
        .expect("the uplink's features")
        .active = held;
    let asked = keeps.asked.len();
    let mut restarted = Reconciler::new();
    let pass = restarted.pass(&mut keeps, &wanted).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert_eq!(keeps.asked.len(), asked);
    assert_eq!(pass.begun, Vec::new());
    assert!(findings_of(&pass).contains(
        &"the driver of uplink keeps the offload rx-gro-list on though it was asked to turn it \
          off: it is not asked again"
            .to_owned()
    ));
}

/// Verifies: REQ-NET-666 (research atomos-network-manager, section 4.5).
/// Technique: partition. Oracle: specification.
/// A card whose driver names none of the offloads is asked none: nothing
/// to turn off, and nothing found.
#[test]
fn a_card_whose_driver_names_no_offload_is_asked_none() {
    let mut fake = Fake::with_cards(&CARDS);
    let none = Bitset {
        size: 0,
        bits: BTreeMap::new(),
        masked: true,
    };
    for card in CARDS {
        let index = fake.indices()[card];
        let unnamed = Features {
            card: EthtoolCard {
                index,
                name: card.to_owned(),
            },
            changeable: none.clone(),
            wanted: none.clone(),
            active: none.clone(),
            fixed: none.clone(),
        };
        fake.devices.features.insert(index, unnamed);
    }
    let mut reconciler = Reconciler::new();
    let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert_eq!(findings_of(&pass), Vec::<String>::new());
    assert!(
        !fake
            .asked
            .iter()
            .any(|action| matches!(action, Action::Offload { .. })),
        "{:?}",
        fake.asked
    );
}

/// Verifies: REQ-NET-666 (D-20261223-0659-5). Technique:
/// state-transition. Oracle: specification.
/// An offload another turns on after the kernel held it off is a
/// departure, said once, and never turned off again.
#[test]
fn an_offload_another_turns_on_after_it_was_held_is_a_departure_never_written() {
    let mut fake = featured(true, &EVERY_OFFLOAD);
    let mut reconciler = Reconciler::new();
    let wanted = wanted();
    reconciler.pass(&mut fake, &wanted).expect("a pass");
    // `ethtool -K uplink rx-gro-list on`.
    let uplink = fake.indices()["uplink"];
    let turned = fake
        .devices
        .features
        .get_mut(&uplink)
        .expect("the uplink's features");
    for set in [&mut turned.wanted, &mut turned.active] {
        set.bits.insert(
            common::feature_bit("rx-gro-list"),
            common::named("rx-gro-list", true),
        );
    }
    let asked = fake.asked.len();
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert_eq!(fake.asked.len(), asked);
    assert_eq!(
        begun(&pass),
        ["the offload rx-gro-list of uplink is to be off, and is on"]
    );
    let again = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert_eq!(again.begun, Vec::new());
    assert_eq!(fake.asked.len(), asked);
}

/// Verifies: REQ-NET-666 (D-20261223-0659-5). Technique:
/// state-transition. Oracle: specification.
/// An IPv4 setting another changes after the kernel held it is a
/// departure, said once, and never written back.
#[test]
fn an_ipv4_setting_another_changes_after_it_was_held_is_said_once_and_never_written() {
    let (mut fake, mut reconciler) = common::converged();
    let wanted = wanted();
    // `sysctl net.ipv4.conf.uplink.accept_redirects=1`.
    for link in &mut fake.held.links {
        if link.name == "uplink" {
            link.inet
                .get_or_insert_with(common::made_configuration)
                .insert(InetSetting::AcceptRedirects, 1);
        }
    }
    let asked = fake.asked.len();
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert_eq!(fake.asked.len(), asked);
    assert_eq!(
        begun(&pass),
        ["the IPv4 setting accept_redirects of uplink is to be 0, and is 1"]
    );
    let again = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert_eq!(again.begun, Vec::new());
    assert_eq!(fake.asked.len(), asked);
}

/// Verifies: REQ-NET-666 (Q-067: the regulatory domain by the machine's
/// country). Technique: state-transition. Oracle: specification.
/// The plan's country is asked of the kernel before a link is up, once;
/// the next pass writes nothing.
#[test]
fn the_plan_s_country_is_asked_before_a_radio_is_used_and_once() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.devices.regulatory = Some(regulatory("00"));
    let mut reconciler = Reconciler::new();
    let wanted = wanted_in("DE");
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    let asked = asked_at(&fake, "asking the kernel for the regulatory domain of DE");
    assert!(
        fake.asked[..asked]
            .iter()
            .all(|action| !matches!(action, Action::SetUp { up: true, .. }))
    );
    assert_eq!(fake.devices.regulatory, Some(regulatory("DE")));
    assert_eq!(
        reconciler.asked(),
        &BTreeSet::from([Planned::Country(country("DE"))])
    );
    let again = writing_nothing(&mut fake, &mut reconciler, &wanted);
    assert_eq!(again.findings, Vec::new());
}

/// Verifies: REQ-NET-666 (D-20261223-0659-5). Technique:
/// state-transition. Oracle: specification.
/// A regulatory domain another sets after the kernel held the plan's is a
/// departure, said once, and never asked back.
#[test]
fn a_regulatory_domain_another_sets_is_a_departure_never_asked_back() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.devices.regulatory = Some(regulatory("00"));
    let mut reconciler = Reconciler::new();
    let wanted = wanted_in("DE");
    reconciler.pass(&mut fake, &wanted).expect("a pass");
    // `iw reg set US`.
    if let Some(held) = &mut fake.devices.regulatory {
        held.country = "US".to_owned();
    }
    let asked = fake.asked.len();
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert_eq!(fake.asked.len(), asked);
    assert_eq!(
        begun(&pass),
        ["the regulatory domain is to be DE's, and is US"]
    );
    let again = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert_eq!(again.begun, Vec::new());
    assert_eq!(fake.asked.len(), asked);
}

/// Verifies: REQ-NET-666 (Q-067). Technique: state-transition. Oracle:
/// specification.
/// A country the kernel's database lacks is asked once and is a finding
/// from then on; with no country in the plan, the kernel's domain is left
/// as it is and said; in a container, and on a machine without the
/// kernel's wireless core, nothing is asked or said.
#[test]
fn a_country_the_kernel_does_not_take_is_asked_once_and_said() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.devices.regulatory = Some(regulatory("00"));
    let mut reconciler = Reconciler::new();
    let unknown = wanted_in(UNKNOWN_COUNTRY);
    let pass = reconciler.pass(&mut fake, &unknown).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    let asked = fake.asked.len();
    for _ in 0..2 {
        let pass = reconciler.pass(&mut fake, &unknown).expect("a pass");
        assert!(pass.converged, "{pass:?}");
        assert_eq!(
            findings_of(&pass),
            [
                "the kernel was asked for the regulatory domain of XX, and holds 00 so far: it \
                 is not asked again while the plan names it"
            ]
        );
    }
    assert_eq!(fake.asked.len(), asked);
    // No country in the plan.
    let mut fake = Fake::with_cards(&CARDS);
    fake.devices.regulatory = Some(regulatory("00"));
    let pass = Reconciler::new()
        .pass(&mut fake, &wanted())
        .expect("a pass");
    assert!(
        !fake
            .asked
            .iter()
            .any(|action| matches!(action, Action::Country(_)))
    );
    assert_eq!(
        findings_of(&pass),
        [
            "the plan names no country: the kernel's regulatory domain, 00, is left as it is (00 \
             is the world's, the most restrictive)"
        ]
    );
    // A container: the regulatory domain is its host's.
    let mut fake = Fake::with_cards(&CARDS);
    fake.devices.regulatory = Some(regulatory("00"));
    let contained = Intended {
        contained: true,
        ..wanted_in("DE")
    };
    let pass = Reconciler::new()
        .pass(&mut fake, &contained)
        .expect("a pass");
    assert_eq!(pass.findings, Vec::new());
    assert!(
        !fake
            .asked
            .iter()
            .any(|action| matches!(action, Action::Country(_)))
    );
    // No wireless core.
    let mut fake = Fake::with_cards(&CARDS);
    let pass = Reconciler::new()
        .pass(&mut fake, &wanted_in("DE"))
        .expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert_eq!(pass.findings, Vec::new());
    assert!(
        !fake
            .asked
            .iter()
            .any(|action| matches!(action, Action::Country(_)))
    );
}

/// Verifies: REQ-NET-666 (roadmap M21.31: airplane mode is a request).
/// Technique: state-transition. Oracle: specification.
/// A person's block of a kind of radio is written, that kind's alone, and
/// held; one another lets go after it was held is a departure, said once
/// and never written back.
#[test]
fn a_block_of_a_kind_of_radio_is_written_held_and_departs() {
    let mut fake = Fake::with_cards(&CARDS);
    switch(&mut fake, 1, Kind::Wlan, Operation::Add, false);
    switch(&mut fake, 2, Kind::Bluetooth, Operation::Add, false);
    let mut reconciler = Reconciler::new();
    let wanted = wanted_blocked(&[(Kind::Wlan, true)]);
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    assert!(pass.applied.contains(&Action::Radios {
        kind: Kind::Wlan,
        blocked: true,
    }));
    assert_eq!(
        fake.devices.radios.softly(Kind::Wlan, true, &[]),
        Some(true)
    );
    assert_eq!(
        fake.devices.radios.softly(Kind::Bluetooth, false, &[]),
        Some(true)
    );
    writing_nothing(&mut fake, &mut reconciler, &wanted);
    // `rfkill unblock wlan`.
    switch(&mut fake, 1, Kind::Wlan, Operation::Change, false);
    let asked = fake.asked.len();
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert_eq!(fake.asked.len(), asked);
    assert_eq!(
        begun(&pass),
        ["the soft block of the Wi-Fi radios is to be on, and is off"]
    );
    let again = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert_eq!(again.begun, Vec::new());
    assert_eq!(fake.asked.len(), asked);
}

/// Verifies: REQ-NET-666 (research section 4.5: a refusal is never asked
/// again in a loop; an intent that changes is another object). Technique:
/// state-transition. Oracle: specification.
/// What was asked once is asked once per intent: airplane mode on, Wi-Fi
/// let go, airplane mode off, on again and Wi-Fi let go again writes each
/// step, and the last leaves Wi-Fi let go with nothing found; a country
/// held, changed by another, no longer planned and then planned again is
/// asked again.
#[test]
fn what_was_asked_is_asked_again_once_the_intent_changed_and_came_back() {
    let mut fake = Fake::with_cards(&CARDS);
    switch(&mut fake, 1, Kind::Wlan, Operation::Add, false);
    switch(&mut fake, 2, Kind::Bluetooth, Operation::Add, false);
    let mut reconciler = Reconciler::new();
    let airplane = [(Kind::All, true)];
    let wifi_let_go = [(Kind::All, true), (Kind::Wlan, false)];
    for asked in [
        &airplane[..],
        &wifi_let_go[..],
        &[(Kind::All, false)][..],
        &airplane[..],
        &wifi_let_go[..],
    ] {
        let wanted = wanted_blocked(asked);
        let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
        assert!(pass.converged, "{asked:?}: {pass:?}");
        assert_eq!(findings_of(&pass), Vec::<String>::new(), "{asked:?}");
        assert_eq!(pass.begun, Vec::new(), "{asked:?}");
    }
    assert_eq!(
        fake.devices.radios.softly(Kind::Wlan, false, &[]),
        Some(true)
    );
    assert_eq!(
        fake.devices.radios.softly(Kind::Bluetooth, true, &[]),
        Some(true)
    );
    // The country.
    let mut fake = Fake::with_cards(&CARDS);
    fake.devices.regulatory = Some(regulatory("00"));
    let mut reconciler = Reconciler::new();
    reconciler
        .pass(&mut fake, &wanted_in("DE"))
        .expect("a pass");
    // `iw reg set US`, then a plan without a country, then DE again.
    if let Some(held) = &mut fake.devices.regulatory {
        held.country = "US".to_owned();
    }
    reconciler
        .pass(&mut fake, &wanted_in("DE"))
        .expect("a pass");
    reconciler.pass(&mut fake, &wanted()).expect("a pass");
    let pass = reconciler
        .pass(&mut fake, &wanted_in("DE"))
        .expect("a pass");
    assert_eq!(findings_of(&pass), Vec::<String>::new());
    assert_eq!(fake.devices.regulatory, Some(regulatory("DE")));
    assert_eq!(
        fake.asked
            .iter()
            .filter(|action| matches!(action, Action::Country(_)))
            .count(),
        2
    );
}

/// Verifies: REQ-NET-666 (roadmap M21.31). Technique: state-transition.
/// Oracle: specification.
/// Airplane mode with Wi-Fi let go within it blocks every other radio,
/// each kind on its own, and leaves Wi-Fi as it is; the next pass writes
/// nothing. Airplane mode asked again is another intent, said over
/// Wi-Fi's own word, and written. A machine without radios is asked
/// nothing.
#[test]
fn airplane_mode_with_wi_fi_let_go_converges() {
    let mut fake = Fake::with_cards(&CARDS);
    switch(&mut fake, 1, Kind::Wlan, Operation::Add, false);
    switch(&mut fake, 2, Kind::Bluetooth, Operation::Add, false);
    let mut reconciler = Reconciler::new();
    let wanted = wanted_blocked(&[(Kind::All, true), (Kind::Wlan, false)]);
    let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    let radios: Vec<&Action> = pass
        .applied
        .iter()
        .filter(|action| matches!(action, Action::Radios { .. }))
        .collect();
    // Each kind blocked on its own: the switch of every kind would block
    // Wi-Fi too, for a moment.
    assert_eq!(
        radios,
        [&Action::Radios {
            kind: Kind::Bluetooth,
            blocked: true,
        }]
    );
    assert_eq!(
        fake.devices.radios.softly(Kind::Wlan, false, &[]),
        Some(true)
    );
    assert_eq!(
        fake.devices.radios.softly(Kind::Bluetooth, true, &[]),
        Some(true)
    );
    writing_nothing(&mut fake, &mut reconciler, &wanted);
    let again = wanted_blocked(&[(Kind::All, true), (Kind::Wlan, false), (Kind::All, true)]);
    assert_eq!(
        Planned::Radio(wanted.radios[0].clone()).to_string(),
        "the soft block of every radio but the Wi-Fi radios"
    );
    assert_eq!(again.radios.len(), 1);
    reconciler.pass(&mut fake, &again).expect("a pass");
    assert_eq!(fake.devices.radios.softly(Kind::All, true, &[]), Some(true));
    // No radio.
    let mut bare = Fake::with_cards(&CARDS);
    Reconciler::new().pass(&mut bare, &wanted).expect("a pass");
    assert!(
        !bare
            .asked
            .iter()
            .any(|action| matches!(action, Action::Radios { .. }))
    );
}

/// Verifies: REQ-NET-666 (research section 4.5: a driver's refusal is a
/// finding, never retried in a loop). Technique: state-transition.
/// Oracle: specification.
/// A block the radios' driver refuses -- the switches keep their state,
/// though the write was taken -- is asked once, then a finding of every
/// pass, which converges: of one kind's radios, and of every radio's.
#[test]
fn a_block_the_driver_refuses_is_a_finding_never_asked_again() {
    for (kind, radios) in [(Kind::Wlan, "the Wi-Fi radios"), (Kind::All, "every radio")] {
        let mut fake = Fake::with_cards(&CARDS);
        fake.refusing_blocks = Some(kind);
        switch(&mut fake, 1, Kind::Wlan, Operation::Add, false);
        let mut reconciler = Reconciler::new();
        let wanted = wanted_blocked(&[(kind, true)]);
        let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
        assert!(pass.converged, "{pass:?}");
        let blocks = |fake: &Fake| {
            fake.asked
                .iter()
                .filter(|action| matches!(action, Action::Radios { .. }))
                .count()
        };
        assert_eq!(blocks(&fake), 1, "{kind:?}");
        for _ in 0..2 {
            let pass = reconciler.pass(&mut fake, &wanted).expect("a pass");
            assert!(pass.converged, "{pass:?}");
            assert_eq!(pass.begun, Vec::new());
            assert_eq!(
                findings_of(&pass),
                [format!(
                    "the soft block of {radios} stays off though it was asked on: it is not \
                     asked again"
                )]
            );
        }
        assert_eq!(blocks(&fake), 1, "{kind:?}");
    }
}
