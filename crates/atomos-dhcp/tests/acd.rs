// SPDX-License-Identifier: Apache-2.0

//! Address conflict detection, row by row of the authority table: when an
//! address is used, probed, announced, and what a conflict does to it.

mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_dhcp::Randomness;
use atomos_dhcp::acd::{self, Authority, Detector, Input, Output};
use atomos_hardware_address::HardwareAddress;
use atomos_packet::arp::{Operation, Packet};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

use common::{CARD, Constant, OFFERED, milliseconds, seconds};

/// Another card on the link.
const CLAIMANT: HardwareAddress = HardwareAddress([0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]);

/// The detector of the tests' address on the tests' card.
fn detector_of(authority: Authority) -> Detector {
    Detector::new(OFFERED, CARD, authority)
}

/// This card's probe.
fn probe() -> Output {
    Output::Send(Packet::probe(CARD.0, OFFERED))
}

/// This card's announcement.
fn announcement() -> Output {
    Output::Send(Packet::announcement(CARD.0, OFFERED))
}

/// The other card claiming the address.
fn claim() -> Input {
    Input::Heard(Packet::announcement(CLAIMANT.0, OFFERED))
}

/// Randomness replayed from bytes a property draws.
struct Replayed {
    bytes: Vec<u8>,
    at: usize,
}

impl Randomness for Replayed {
    fn fill(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            *byte = self.bytes[self.at % self.bytes.len()];
            self.at += 1;
        }
    }
}

/// Woken at `now`, drawing nought.
fn woken_at(detector: &mut Detector, now: Duration) -> Vec<Output> {
    detector.step(now, Input::Woken, &mut Constant(0))
}

/// A detector of `authority`, started where the link sends at nought and
/// probed through with `random`; the outputs of each step, the time it was
/// last woken at.
fn probed_through(
    authority: Authority,
    random: &mut dyn Randomness,
) -> (Detector, Vec<Vec<Output>>, Duration) {
    let mut detector = detector_of(authority);
    let mut steps = vec![detector.step(Duration::ZERO, Input::Started { transmits: true }, random)];
    let mut now = Duration::ZERO;
    while let Some(Output::Wake(at)) = steps.last().and_then(|out| out.last()).copied() {
        if detector.is_usable() {
            break;
        }
        now = at;
        steps.push(detector.step(now, Input::Woken, random));
    }
    (detector, steps, now)
}

#[test]
fn an_authoritative_address_is_used_at_once_whatever_the_link() {
    let mut detector = detector_of(Authority::Authoritative);
    assert_eq!(
        detector.step(
            Duration::ZERO,
            Input::Started { transmits: false },
            &mut Constant(0)
        ),
        [Output::Usable]
    );
    assert!(detector.is_usable());
    assert!(!detector.has_ended());
    // The link sends: announced twice, two seconds apart.
    assert_eq!(
        detector.step(seconds(5), Input::Transmits(true), &mut Constant(0)),
        [announcement(), Output::Wake(seconds(7))]
    );
    assert_eq!(woken_at(&mut detector, seconds(7)), [announcement()]);
    // Nothing pending: woken again, nothing.
    assert_eq!(woken_at(&mut detector, seconds(9)), []);
    // Lost and regained: announced again.
    assert_eq!(
        detector.step(seconds(20), Input::Transmits(false), &mut Constant(0)),
        []
    );
    assert_eq!(
        detector.step(seconds(30), Input::Transmits(true), &mut Constant(0)),
        [announcement(), Output::Wake(seconds(32))]
    );
    // Told the link sends while it does: nothing new.
    assert_eq!(
        detector.step(seconds(31), Input::Transmits(true), &mut Constant(0)),
        []
    );
    assert_eq!(woken_at(&mut detector, seconds(32)), [announcement()]);
}

#[test]
fn an_authoritative_address_is_defended_once_in_ten_seconds_and_never_given_up() {
    let mut detector = detector_of(Authority::Authoritative);
    detector.step(
        Duration::ZERO,
        Input::Started { transmits: true },
        &mut Constant(0),
    );
    let conflict = Output::Conflict { by: CLAIMANT };
    assert_eq!(acd::DEFEND_INTERVAL, seconds(10));
    assert_eq!(
        detector.step(seconds(1), claim(), &mut Constant(0)),
        [conflict, announcement()]
    );
    // Within ten seconds: said, not defended, not given up.
    assert_eq!(
        detector.step(seconds(5), claim(), &mut Constant(0)),
        [conflict]
    );
    assert_eq!(
        detector.step(milliseconds(10_999), claim(), &mut Constant(0)),
        [conflict]
    );
    // Ten seconds on: defended again.
    assert_eq!(
        detector.step(seconds(1) + acd::DEFEND_INTERVAL, claim(), &mut Constant(0)),
        [conflict, announcement()]
    );
    assert!(detector.is_usable());
    assert!(!detector.has_ended());
}

#[test]
fn a_learnt_address_is_probed_three_times_and_used_after_listening() {
    let (mut detector, steps, now) = probed_through(Authority::Learnt, &mut Constant(0));
    // Drawn at nought: each wait its least.
    assert_eq!(
        steps,
        [
            vec![Output::Wake(Duration::ZERO)],
            vec![probe(), Output::Wake(milliseconds(50))],
            vec![probe(), Output::Wake(milliseconds(100))],
            vec![probe(), Output::Wake(milliseconds(250))],
            vec![
                Output::Usable,
                announcement(),
                Output::Wake(milliseconds(350))
            ],
        ]
    );
    assert_eq!(now, milliseconds(250));
    assert!(detector.is_usable());
    // Then the second announcement, 100 ms after the first.
    assert_eq!(woken_at(&mut detector, milliseconds(350)), [announcement()]);
}

#[test]
fn a_learnt_address_s_probe_takes_at_most_its_bounds() {
    let (_, steps, now) = probed_through(Authority::Learnt, &mut Constant(0xff));
    let wakes: Vec<Duration> = steps
        .iter()
        .filter_map(|out| match out.last() {
            Some(Output::Wake(at)) => Some(*at),
            _ => None,
        })
        .collect();
    // 50 ms at most to the first, 100 ms between the next, 150 ms listening.
    assert_eq!(
        wakes[..4],
        [
            milliseconds(50),
            milliseconds(150),
            milliseconds(250),
            milliseconds(400)
        ]
    );
    assert_eq!(now, milliseconds(400));
    assert!(now <= milliseconds(450));
}

#[test]
fn a_wake_asked_for_later_does_nothing_before_its_time() {
    let mut detector = detector_of(Authority::Learnt);
    detector.step(
        Duration::ZERO,
        Input::Started { transmits: true },
        &mut Constant(0xff),
    );
    assert_eq!(woken_at(&mut detector, milliseconds(49)), []);
    assert_eq!(woken_at(&mut detector, milliseconds(50))[0], probe());
}

#[test]
fn a_claim_or_a_simultaneous_probe_during_the_probe_ends_it() {
    for heard in [
        claim(),
        Input::Heard(Packet::probe(CLAIMANT.0, OFFERED)),
        // A reply from the address is a claim as well.
        Input::Heard(Packet {
            operation: Operation::Reply,
            sender_hardware: CLAIMANT.0,
            sender_address: OFFERED,
            target_hardware: CARD.0,
            target_address: Ipv4Addr::new(192, 0, 2, 1),
        }),
    ] {
        let mut detector = detector_of(Authority::Learnt);
        detector.step(
            Duration::ZERO,
            Input::Started { transmits: true },
            &mut Constant(0),
        );
        woken_at(&mut detector, Duration::ZERO);
        assert_eq!(
            detector.step(milliseconds(10), heard, &mut Constant(0)),
            [Output::Conflict { by: CLAIMANT }],
            "{heard:?}"
        );
        assert!(detector.has_ended());
        assert!(!detector.is_usable());
        // Ended: nothing it is told asks anything more.
        for input in [
            Input::Woken,
            claim(),
            Input::Transmits(false),
            Input::Transmits(true),
            Input::Started { transmits: true },
        ] {
            assert_eq!(detector.step(seconds(1), input, &mut Constant(0)), []);
        }
    }
}

#[test]
fn packets_that_claim_nothing_of_the_address_are_no_conflict() {
    let (mut detector, _, now) = probed_through(Authority::Learnt, &mut Constant(0));
    let mut probing = detector_of(Authority::Learnt);
    probing.step(
        Duration::ZERO,
        Input::Started { transmits: true },
        &mut Constant(0),
    );
    for heard in [
        // This card's own packets, echoed back.
        Packet::announcement(CARD.0, OFFERED),
        Packet::probe(CARD.0, OFFERED),
        // Another card's, for another address.
        Packet::announcement(CLAIMANT.0, Ipv4Addr::new(192, 0, 2, 7)),
        Packet::probe(CLAIMANT.0, Ipv4Addr::new(192, 0, 2, 7)),
        // A question for the address: someone wants to reach it.
        Packet {
            operation: Operation::Request,
            sender_hardware: CLAIMANT.0,
            sender_address: Ipv4Addr::new(192, 0, 2, 7),
            target_hardware: [0; 6],
            target_address: OFFERED,
        },
        // A reply to a probe -- not one, the operation tells.
        Packet {
            operation: Operation::Reply,
            sender_hardware: CLAIMANT.0,
            sender_address: Ipv4Addr::UNSPECIFIED,
            target_hardware: CARD.0,
            target_address: OFFERED,
        },
    ] {
        assert_eq!(
            probing.step(milliseconds(1), Input::Heard(heard), &mut Constant(0)),
            []
        );
        assert_eq!(
            detector.step(now, Input::Heard(heard), &mut Constant(0)),
            []
        );
    }
    // Another's probe once the address is held is a host asking for it,
    // which the next announcement or defence answers, not a conflict.
    assert_eq!(
        detector.step(
            now,
            Input::Heard(Packet::probe(CLAIMANT.0, OFFERED)),
            &mut Constant(0)
        ),
        []
    );
    assert!(detector.is_usable());
    assert!(!probing.has_ended());
}

#[test]
fn a_learnt_address_is_defended_once_and_given_up_at_a_second_conflict_within_ten_seconds() {
    let (mut detector, _, now) = probed_through(Authority::Learnt, &mut Constant(0));
    let conflict = Output::Conflict { by: CLAIMANT };
    assert_eq!(
        detector.step(now + seconds(1), claim(), &mut Constant(0)),
        [conflict, announcement()]
    );
    // Ten seconds on: defended again.
    let later = now + seconds(1) + acd::DEFEND_INTERVAL;
    assert_eq!(
        detector.step(later, claim(), &mut Constant(0)),
        [conflict, announcement()]
    );
    // Within ten seconds of that: given up.
    assert_eq!(
        detector.step(later + seconds(9), claim(), &mut Constant(0)),
        [conflict, Output::GiveUp]
    );
    assert!(detector.has_ended());
    assert!(!detector.is_usable());
}

#[test]
fn a_confirmed_address_is_used_at_once_and_announced_100_ms_apart() {
    let mut detector = detector_of(Authority::Confirmed);
    assert_eq!(
        detector.step(
            seconds(1),
            Input::Started { transmits: true },
            &mut Constant(0)
        ),
        [
            Output::Usable,
            announcement(),
            Output::Wake(seconds(1) + milliseconds(100))
        ]
    );
    assert_eq!(
        woken_at(&mut detector, seconds(1) + milliseconds(100)),
        [announcement()]
    );
    let conflict = Output::Conflict { by: CLAIMANT };
    assert_eq!(
        detector.step(seconds(2), claim(), &mut Constant(0)),
        [conflict, announcement()]
    );
    assert_eq!(
        detector.step(seconds(3), claim(), &mut Constant(0)),
        [conflict, Output::GiveUp]
    );
}

#[test]
fn a_manual_address_is_used_where_the_link_cannot_send_and_probed_once_it_can() {
    let mut detector = detector_of(Authority::Manual);
    assert_eq!(
        detector.step(
            Duration::ZERO,
            Input::Started { transmits: false },
            &mut Constant(0)
        ),
        [Output::Usable]
    );
    assert_eq!(
        detector.step(seconds(1), Input::Transmits(true), &mut Constant(0)),
        [Output::Wake(seconds(1))]
    );
    assert_eq!(
        woken_at(&mut detector, seconds(1)),
        [probe(), Output::Wake(seconds(1) + milliseconds(50))]
    );
    // A conflict in that probe: the address, in use, is given up.
    assert_eq!(
        detector.step(seconds(1) + milliseconds(10), claim(), &mut Constant(0)),
        [Output::Conflict { by: CLAIMANT }, Output::GiveUp]
    );
    assert!(detector.has_ended());
    assert!(!detector.is_usable());
}

#[test]
fn a_manual_address_probed_clear_is_announced_two_seconds_apart_and_then_not_probed_again() {
    let mut detector = detector_of(Authority::Manual);
    detector.step(
        Duration::ZERO,
        Input::Started { transmits: false },
        &mut Constant(0),
    );
    detector.step(seconds(1), Input::Transmits(true), &mut Constant(0));
    for at in [1000, 1050, 1100] {
        woken_at(&mut detector, milliseconds(at));
    }
    // Usable already: not said again, announced.
    assert_eq!(
        woken_at(&mut detector, milliseconds(1250)),
        [announcement(), Output::Wake(milliseconds(3250))]
    );
    assert_eq!(
        woken_at(&mut detector, milliseconds(3250)),
        [announcement()]
    );
    detector.step(seconds(4), Input::Transmits(false), &mut Constant(0));
    // Regained: announced, not probed.
    assert_eq!(
        detector.step(seconds(5), Input::Transmits(true), &mut Constant(0)),
        [announcement(), Output::Wake(seconds(7))]
    );
}

#[test]
fn a_manual_address_is_probed_first_where_the_link_sends_and_given_up_at_its_first_conflict() {
    let (mut detector, steps, now) = probed_through(Authority::Manual, &mut Constant(0));
    assert_eq!(steps[1], [probe(), Output::Wake(milliseconds(50))]);
    assert_eq!(
        steps.last().expect("a step"),
        &[
            Output::Usable,
            announcement(),
            Output::Wake(milliseconds(2250))
        ]
    );
    assert_eq!(
        detector.step(now + seconds(60), claim(), &mut Constant(0)),
        [Output::Conflict { by: CLAIMANT }, Output::GiveUp]
    );
    assert!(detector.has_ended());
}

#[test]
fn a_manual_address_used_unprobed_is_given_up_at_a_claim() {
    let mut detector = detector_of(Authority::Manual);
    detector.step(
        Duration::ZERO,
        Input::Started { transmits: false },
        &mut Constant(0),
    );
    assert_eq!(
        detector.step(seconds(1), claim(), &mut Constant(0)),
        [Output::Conflict { by: CLAIMANT }, Output::GiveUp]
    );
}

#[test]
fn a_learnt_address_waits_for_the_link_and_a_probe_pauses_while_it_cannot_send() {
    let mut detector = detector_of(Authority::Learnt);
    assert_eq!(
        detector.step(
            Duration::ZERO,
            Input::Started { transmits: false },
            &mut Constant(0)
        ),
        []
    );
    assert!(!detector.is_usable());
    // Still nothing: not able to send, and woken for nothing.
    assert_eq!(
        detector.step(seconds(1), Input::Transmits(false), &mut Constant(0)),
        []
    );
    assert_eq!(woken_at(&mut detector, seconds(1)), []);
    assert_eq!(
        detector.step(seconds(2), Input::Transmits(true), &mut Constant(0)),
        [Output::Wake(seconds(2))]
    );
    assert_eq!(
        woken_at(&mut detector, seconds(2)),
        [probe(), Output::Wake(seconds(2) + milliseconds(50))]
    );
    // Lost in the probe: paused, the wake asked for forgotten.
    assert_eq!(
        detector.step(
            seconds(2) + milliseconds(10),
            Input::Transmits(false),
            &mut Constant(0)
        ),
        []
    );
    assert_eq!(woken_at(&mut detector, seconds(2) + milliseconds(50)), []);
    // Regained: probed from the start.
    assert_eq!(
        detector.step(seconds(3), Input::Transmits(true), &mut Constant(0)),
        [Output::Wake(seconds(3))]
    );
    assert_eq!(woken_at(&mut detector, seconds(3))[0], probe());
}

#[test]
fn a_wake_left_from_before_a_restart_does_nothing() {
    let mut detector = detector_of(Authority::Learnt);
    detector.step(
        Duration::ZERO,
        Input::Started { transmits: true },
        &mut Constant(0xff),
    );
    // Started again where the link cannot send: waiting, and the wake asked
    // at 50 ms finds nothing to do.
    assert_eq!(
        detector.step(
            milliseconds(10),
            Input::Started { transmits: false },
            &mut Constant(0)
        ),
        []
    );
    assert_eq!(woken_at(&mut detector, milliseconds(50)), []);
    assert!(!detector.is_usable());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_probe_ends_within_its_bounds_whatever_is_drawn(
        drawn in proptest::collection::vec(proptest::num::u8::ANY, 12..=12),
    ) {
        let mut random = Replayed { bytes: drawn, at: 0 };
        let (detector, steps, now) = probed_through(Authority::Learnt, &mut random);
        prop_assert!(detector.is_usable());
        prop_assert_eq!(steps.len(), 5);
        prop_assert!(now >= milliseconds(250) && now <= milliseconds(400));
        let probes = steps.iter().flatten().filter(|out| **out == probe()).count();
        prop_assert_eq!(probes, 3);
    }
}
