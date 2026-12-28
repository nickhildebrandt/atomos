// SPDX-License-Identifier: Apache-2.0

//! The link-local address: which it chooses, when it claims one, and what a
//! conflict, ten of them, or a lost address does.

mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_dhcp::link_local::{Input, LinkLocal, Output};
use atomos_hardware_address::HardwareAddress;
use atomos_packet::arp::Packet;
use proptest::prelude::{prop_assert, proptest};

use common::{CARD, Constant, milliseconds, seconds};

/// Another card on the link.
const PEER: HardwareAddress = HardwareAddress([0x52, 0x54, 0x00, 0x65, 0x43, 0x21]);

/// Whether `address` lies in 169.254.1.0 to 169.254.254.255.
fn in_the_range(address: Ipv4Addr) -> bool {
    let [first, second, third, _] = address.octets();
    first == 169 && second == 254 && (1..=254).contains(&third)
}

/// The peer claiming what `link_local` tries.
fn peer_claims(link_local: &LinkLocal) -> Input {
    Input::Heard(Packet::announcement(PEER.0, link_local.address()))
}

/// Started at `now` on a link that sends, drawing nought: the first probe
/// asked for at once.
fn started_at(link_local: &mut LinkLocal, now: Duration) -> Vec<Output> {
    link_local.step(now, Input::Started { transmits: true }, &mut Constant(0))
}

/// A conflict at `now` with the address `link_local` probes, its first probe
/// sent; what the conflict asks.
fn conflicted_at(link_local: &mut LinkLocal, now: Duration) -> Vec<Output> {
    let probe = link_local.step(now, Input::Woken, &mut Constant(0));
    assert_eq!(
        probe[0],
        Output::Send(Packet::probe(CARD.0, link_local.address()))
    );
    let heard = peer_claims(link_local);
    link_local.step(now, heard, &mut Constant(0))
}

#[test]
fn a_card_s_first_candidate_is_its_own_each_time_and_another_card_s_differs() {
    let first = LinkLocal::new(CARD).address();
    assert!(in_the_range(first), "{first}");
    assert_eq!(LinkLocal::new(CARD).address(), first);
    assert_ne!(LinkLocal::new(PEER).address(), first);
}

#[test]
fn an_address_probed_clear_is_claimed_and_announced() {
    let mut link_local = LinkLocal::new(CARD);
    let address = link_local.address();
    assert_eq!(
        started_at(&mut link_local, Duration::ZERO),
        [Output::Wake(Duration::ZERO)]
    );
    for (now, next) in [(0, 50), (50, 100), (100, 250)] {
        assert_eq!(
            link_local.step(milliseconds(now), Input::Woken, &mut Constant(0)),
            [
                Output::Send(Packet::probe(CARD.0, address)),
                Output::Wake(milliseconds(next)),
            ]
        );
    }
    assert_eq!(
        link_local.step(milliseconds(250), Input::Woken, &mut Constant(0)),
        [
            Output::Claimed(address),
            Output::Send(Packet::announcement(CARD.0, address)),
            Output::Wake(milliseconds(350)),
        ]
    );
    assert_eq!(link_local.address(), address);
}

#[test]
fn a_conflict_in_the_probe_tries_the_next_candidate_at_once() {
    let mut link_local = LinkLocal::new(CARD);
    let first = link_local.address();
    started_at(&mut link_local, Duration::ZERO);
    assert_eq!(
        conflicted_at(&mut link_local, seconds(1)),
        [Output::Wake(seconds(1))]
    );
    let second = link_local.address();
    assert_ne!(second, first);
    assert!(in_the_range(second), "{second}");
    // The next candidate is the card's own as well: the same after the same
    // conflict.
    let mut again = LinkLocal::new(CARD);
    started_at(&mut again, Duration::ZERO);
    conflicted_at(&mut again, seconds(1));
    assert_eq!(again.address(), second);
}

#[test]
fn ten_conflicts_in_a_row_try_one_address_a_minute() {
    let mut link_local = LinkLocal::new(CARD);
    started_at(&mut link_local, Duration::ZERO);
    for conflict in 1..10 {
        assert_eq!(
            conflicted_at(&mut link_local, seconds(conflict)),
            [Output::Wake(seconds(conflict))]
        );
    }
    let held = link_local.address();
    assert_eq!(
        conflicted_at(&mut link_local, seconds(10)),
        [Output::Wake(seconds(70))]
    );
    assert_ne!(link_local.address(), held);
    // Within the minute: nothing, whatever the link does.
    assert_eq!(
        link_local.step(seconds(69), Input::Woken, &mut Constant(0)),
        []
    );
    assert_eq!(
        link_local.step(seconds(20), Input::Transmits(false), &mut Constant(0)),
        []
    );
    assert_eq!(
        link_local.step(seconds(30), Input::Transmits(true), &mut Constant(0)),
        []
    );
    assert_eq!(started_at(&mut link_local, seconds(40)), []);
    // The minute on: the next probed.
    assert_eq!(
        link_local.step(seconds(70), Input::Woken, &mut Constant(0)),
        [Output::Wake(seconds(70))]
    );
    // And a conflict again waits its minute.
    assert_eq!(
        conflicted_at(&mut link_local, seconds(70)),
        [Output::Wake(seconds(130))]
    );
}

#[test]
fn a_held_minute_waits_for_the_link_where_it_cannot_send() {
    let mut link_local = LinkLocal::new(CARD);
    started_at(&mut link_local, Duration::ZERO);
    for conflict in 1..=10 {
        conflicted_at(&mut link_local, seconds(conflict));
    }
    link_local.step(seconds(11), Input::Transmits(false), &mut Constant(0));
    assert_eq!(
        link_local.step(seconds(70), Input::Woken, &mut Constant(0)),
        []
    );
    assert_eq!(
        link_local.step(seconds(80), Input::Transmits(true), &mut Constant(0)),
        [Output::Wake(seconds(80))]
    );
}

#[test]
fn a_claim_resets_the_count_of_conflicts() {
    let mut link_local = LinkLocal::new(CARD);
    started_at(&mut link_local, Duration::ZERO);
    for conflict in 1..10 {
        conflicted_at(&mut link_local, seconds(conflict));
    }
    for now in [9000, 9050, 9100] {
        link_local.step(milliseconds(now), Input::Woken, &mut Constant(0));
    }
    let claimed = link_local.step(milliseconds(9250), Input::Woken, &mut Constant(0));
    assert_eq!(claimed[0], Output::Claimed(link_local.address()));
    // Lost twice over: the next tried at once, not after a minute.
    let held = link_local.address();
    let heard = peer_claims(&link_local);
    link_local.step(seconds(20), heard, &mut Constant(0));
    assert_eq!(
        link_local.step(seconds(21), heard, &mut Constant(0)),
        [Output::Lost(held), Output::Wake(seconds(21))]
    );
}

#[test]
fn a_claimed_address_is_defended_once_and_lost_at_a_second_conflict_within_ten_seconds() {
    let mut link_local = LinkLocal::new(CARD);
    started_at(&mut link_local, Duration::ZERO);
    for now in [0, 50, 100, 250] {
        link_local.step(milliseconds(now), Input::Woken, &mut Constant(0));
    }
    let claimed = link_local.address();
    let heard = peer_claims(&link_local);
    assert_eq!(
        link_local.step(seconds(5), heard, &mut Constant(0)),
        [Output::Send(Packet::announcement(CARD.0, claimed))]
    );
    assert_eq!(
        link_local.step(seconds(6), heard, &mut Constant(0)),
        [Output::Lost(claimed), Output::Wake(seconds(6))]
    );
    let next = link_local.address();
    assert_ne!(next, claimed);
    assert_eq!(
        link_local.step(seconds(6), Input::Woken, &mut Constant(0)),
        [
            Output::Send(Packet::probe(CARD.0, next)),
            Output::Wake(seconds(6) + milliseconds(50)),
        ]
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_link_local_candidate_lies_in_the_range(card in proptest::array::uniform6(proptest::num::u8::ANY)) {
        let mut link_local = LinkLocal::new(HardwareAddress(card));
        prop_assert!(in_the_range(link_local.address()));
        link_local.step(Duration::ZERO, Input::Started { transmits: true }, &mut Constant(0));
        for conflict in 1..=12 {
            let now = seconds(conflict * 60);
            link_local.step(now, Input::Woken, &mut Constant(0));
            let heard = Input::Heard(Packet::announcement(PEER.0, link_local.address()));
            link_local.step(now, heard, &mut Constant(0));
            prop_assert!(in_the_range(link_local.address()));
        }
    }
}
