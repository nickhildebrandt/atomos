// SPDX-License-Identifier: Apache-2.0

//! The crate as the time service drives it, through its public interface
//! alone: an NTS key exchange's answer read, a source of each operator
//! made from it, each source's requests answered by a server written with
//! the crate's own answer, and the system's word carried out -- a step
//! where the servers agree on a time two seconds ahead.
//!
//! And the first answers that set a clock (decision 0153 item 6): a
//! source is taken from its first answer, its offset as uncertain as half
//! its round trip, wherever the selection's interval -- two standard
//! deviations and a quarter of the round trip, 1.25 round trips -- stays
//! within its quarter of a second: up to 200 ms. Breakers: a liar far off
//! with the shortest round trip beside honest operators, and an answer
//! held back on its way, set the clock no further than the honest ones and
//! half that round trip say, and one operator alone sets nothing.

use std::net::{IpAddr, SocketAddr};

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_cryptography::tls::Validity;
use atomos_ntp::algorithm::ClockAction;
use atomos_ntp::algorithm::kalman::AlgorithmConfiguration;
use atomos_ntp::configuration::{Operator, SourceConfiguration, SourceId, Synchronisation};
use atomos_ntp::identifiers::ReferenceId;
use atomos_ntp::key_exchange::{self, Direction};
use atomos_ntp::packet::{Answer, LeapIndicator, read};
use atomos_ntp::source::{NtsSession, Source, SourceAction, Unmeasured};
use atomos_ntp::system::{System, SystemAction};
use atomos_ntp::time::{MonotonicInstant, SignedDuration, Timestamp};
use atomos_testkit::floats;
use proptest::prelude::{prop_assert, prop_assert_eq, prop_oneof, proptest};

/// The answer of a key exchange server: NTP version 4, SIV-CMAC-256,
/// eight cookies.
fn key_exchange_answer() -> Vec<u8> {
    let mut bytes = vec![0x80, 1, 0, 2, 0, 0, 0x80, 4, 0, 2, 0, 15];
    for cookie in 0..8u8 {
        bytes.extend_from_slice(&[0, 5, 0, 64]);
        bytes.extend_from_slice(&[cookie; 64]);
    }
    bytes.extend_from_slice(&[0x80, 0, 0, 0]);
    bytes
}

/// The keys a TLS exporter would give both ends, client to server and
/// back, here made of each direction's context.
fn keys(algorithm: Algorithm) -> (Key, Key) {
    let derived = |direction: Direction| {
        let context = key_exchange::context(algorithm, direction);
        let mut material = vec![0; algorithm.key_length()];
        for (index, byte) in material.iter_mut().enumerate() {
            *byte = context[index % context.len()] ^ u8::try_from(index % 251).expect("small");
        }
        Key::new(algorithm, atomos_secret::bytes(&material)).expect("a key")
    };
    (
        derived(Direction::ClientToServer),
        derived(Direction::ServerToClient),
    )
}

/// How a server's answer travels: `ahead`, how far its clock is ahead of
/// the client's, in seconds; `there` and `back`, how long the request and
/// the answer take on the way, which the client sees only as their sum,
/// its round trip.
#[derive(Clone, Copy)]
struct Travel {
    ahead: f64,
    there: f64,
    back: f64,
}

impl Travel {
    /// A server `ahead` seconds ahead, its round trip `round_trip` seconds,
    /// half each way.
    fn even(ahead: f64, round_trip: f64) -> Self {
        Self {
            ahead,
            there: round_trip / 2.0,
            back: round_trip / 2.0,
        }
    }

    /// Its round trip, as the client measures it: there and back.
    fn round_trip(self) -> f64 {
        self.there + self.back
    }
}

/// What a stratum-one server says to a request sent at `sent`, its answer
/// travelling as `travel` says.
fn said(sent: Timestamp, travel: Travel) -> Answer {
    let arrival = sent + SignedDuration::from_seconds(travel.ahead + travel.there);
    Answer {
        leap: LeapIndicator::NoWarning,
        stratum: 1,
        precision: -20,
        root_delay: SignedDuration::from_seconds(0.001),
        root_dispersion: SignedDuration::from_seconds(0.001),
        reference_id: ReferenceId::from_bytes(*b"PTB\0"),
        reference_timestamp: arrival,
        receive: arrival,
        transmit: arrival,
    }
}

/// One poll of `source` at `now` on the monotonic clock, answered by its
/// server as `travel` says, the answer read at `read_at`: the update it
/// hands the system. The request leaves half the round trip before that
/// moment and the answer comes half of it after, so that every source's
/// measurement is of that moment alone, whatever its round trip.
fn poll(
    source: &mut Source,
    keys: &(Key, Key),
    (read_at, now): (Timestamp, MonotonicInstant),
    travel: Travel,
) -> Vec<SourceAction> {
    let actions = source.handle_timer(now).expect("a request");
    let Some(SourceAction::Send(request)) = actions.first() else {
        panic!("a request first: {actions:?}");
    };
    let half = SignedDuration::from_seconds(travel.round_trip() / 2.0);
    let sent = read_at - half;
    // The server: the request read under the client-to-server key, the
    // answer sealed under the other, with a fresh cookie.
    let request = read(request, &keys.0).expect("a request the server reads");
    let back = request
        .answer(&said(sent, travel), &[vec![0xC0; 64]], &keys.1)
        .expect("an answer");
    source.handle_incoming(&back, now, sent, read_at + half)
}

/// A system that sets the clock where two operators agree, and a source of
/// each server of `servers`, operator by operator: what its first answer
/// told the clock, each server's answer travelling as its `Travel` says,
/// and the system.
fn first_answers(servers: &[(u32, Travel)]) -> (Vec<ClockAction>, System) {
    let response = key_exchange::read(&key_exchange_answer()).expect("an answer");
    assert_eq!(response.cookies.len(), 8);
    let mut system = System::new(
        Synchronisation::default(),
        AlgorithmConfiguration::default(),
        0.0,
    );
    // The server's keys: the same exporter's, at the other end.
    let server = keys(response.algorithm);
    let read_at = Timestamp::from_seconds_nanoseconds(4_000_000_000, 0);
    let mut clock = Vec::new();
    for (index, &(operator, travel)) in servers.iter().enumerate() {
        let id = SourceId(u32::try_from(index + 1).expect("small"));
        let (mut source, actions) = system.create_ntp_source(
            id,
            (Some(Operator(operator)), Validity::Current),
            SourceConfiguration::default(),
            (
                IpAddr::from([192, 0, 2, 100]),
                SocketAddr::from(([192, 0, 2, 1], key_exchange::NTP_PORT)),
            ),
            {
                let (client_to_server, server_to_client) = keys(response.algorithm);
                NtsSession::new(client_to_server, server_to_client, response.cookies.clone())
            },
        );
        assert!(matches!(actions.as_slice(), [SourceAction::SetTimer(_)]));
        let actions = poll(
            &mut source,
            &server,
            (read_at, MonotonicInstant::now()),
            travel,
        );
        let [SourceAction::UpdateSystem(update)] = actions.as_slice() else {
            panic!("an update: {actions:?}");
        };
        // Each source took the cookie it was handed.
        assert_eq!(source.observe().nts_cookies, 8);
        clock.extend(
            system
                .handle_source_update(id, *update, read_at)
                .into_iter()
                .filter_map(|action| match action {
                    SystemAction::Clock(action) => Some(action),
                    _ => None,
                }),
        );
    }
    (clock, system)
}

/// The step among `clock`, in seconds, where there is one.
fn stepped(clock: &[ClockAction]) -> Option<f64> {
    clock.iter().find_map(|action| match action {
        ClockAction::Step(step) => Some(step.to_seconds()),
        _ => None,
    })
}

/// Verifies: REQ-TIME-133, REQ-TIME-34. Technique: scenario. Oracle: specification.
#[test]
fn two_operators_two_seconds_ahead_over_nts_step_the_clock() {
    let (clock, system) =
        first_answers(&[(1, Travel::even(2.0, 0.010)), (2, Travel::even(2.0, 0.010))]);
    let step = stepped(&clock).expect("a step");
    assert!((step - 2.0).abs() <= 0.005, "{step}");
    assert!(system.system_snapshot().synchronised);
    assert_eq!(system.used_sources().len(), 2);
}

/// Verifies: REQ-TIME-220. Technique: boundary. Oracle: specification.
#[test]
fn first_answers_of_up_to_200_ms_set_the_clock_and_of_more_do_not() {
    // At the formula's edge, 1.25 round trips against a quarter of a
    // second, and on either side of where upstream's form ended, some
    // 15 ms. 200 ms is as the wire carries it, a little under.
    for milliseconds in [15, 16, 199, 200] {
        let round_trip = f64::from(milliseconds) / 1000.0;
        let (clock, system) = first_answers(&[
            (1, Travel::even(2.0, round_trip)),
            (2, Travel::even(2.0, round_trip)),
        ]);
        let step = stepped(&clock).unwrap_or_else(|| panic!("no step at {milliseconds} ms"));
        assert!(
            (step - 2.0).abs() <= round_trip / 2.0,
            "{milliseconds} ms: {step}"
        );
        assert!(system.system_snapshot().synchronised, "{milliseconds} ms");
        assert_eq!(system.used_sources().len(), 2, "{milliseconds} ms");
    }
    let (clock, system) =
        first_answers(&[(1, Travel::even(2.0, 0.201)), (2, Travel::even(2.0, 0.201))]);
    assert_eq!(stepped(&clock), None, "{clock:?}");
    assert!(!system.system_snapshot().synchronised);
    assert_eq!(system.used_sources(), &[] as &[SourceId]);
}

/// Verifies: REQ-TIME-10, REQ-TIME-34. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn a_liar_far_off_with_the_shortest_round_trip_does_not_set_the_clock() {
    // Two honest operators two seconds ahead over 40 ms, and a third an
    // hour ahead over a millisecond, the most certain of the three: the
    // honest operators agree, the liar's interval meets neither, and the
    // clock goes where the honest ones say.
    // The liar answers first.
    let (clock, system) = first_answers(&[
        (3, Travel::even(3600.0, 0.001)),
        (1, Travel::even(2.0, 0.040)),
        (2, Travel::even(2.0, 0.040)),
    ]);
    let step = stepped(&clock).expect("a step");
    assert!((step - 2.0).abs() <= 0.020, "{step}");
    assert_eq!(system.used_sources().len(), 2);
    // Beside one honest operator alone, the two disagree: nothing is set.
    let (clock, system) = first_answers(&[
        (1, Travel::even(2.0, 0.040)),
        (3, Travel::even(3600.0, 0.001)),
    ]);
    assert_eq!(stepped(&clock), None, "{clock:?}");
    assert!(!system.system_snapshot().synchronised);
}

/// Verifies: REQ-TIME-10, REQ-TIME-11, REQ-TIME-34. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn an_answer_held_back_moves_the_clock_no_further_than_half_its_round_trip() {
    // Who holds an answer back on its way, 150 ms one way, makes it read
    // 75 ms early, half the delay added: within half its 160 ms round
    // trip, the bound its variance is taken from. Beside an operator whose
    // interval holds the time it says, the step lies between the two,
    // within that bound of the true time.
    let delayed = Travel {
        ahead: 2.0,
        there: 0.005,
        back: 0.155,
    };
    let held_back = delayed.round_trip() / 2.0;
    let (clock, system) = first_answers(&[(2, delayed), (1, Travel::even(2.0, 0.100))]);
    let step = stepped(&clock).expect("a step");
    assert!((step - 2.0).abs() <= held_back, "{step}");
    assert_eq!(system.used_sources().len(), 2);
    // Beside an operator measured more closely, whose interval leaves out
    // the time it says: within its own deviation, half its round trip,
    // lies the close one's time, which it vouches for and does not give
    // (decision 0207, amended 2026-12-31) -- the step is the close one's,
    // within its 12.5 ms. RFC 5905's count of centres outside the span set
    // nothing here.
    let (clock, system) = first_answers(&[(2, delayed), (1, Travel::even(2.0, 0.010))]);
    let step = stepped(&clock).expect("a step");
    assert!((step - 2.0).abs() <= 0.012_5, "{step}");
    assert_eq!(system.used_sources().len(), 2);
    // Alone -- one operator, however many of its servers -- it sets nothing.
    let (clock, system) = first_answers(&[(2, delayed), (2, Travel::even(2.0, 0.010))]);
    assert_eq!(stepped(&clock), None, "{clock:?}");
    assert!(!system.system_snapshot().synchronised);
}

/// Verifies: REQ-TIME-10. Technique: boundary, fault-injection. Oracle: specification.
#[test]
fn a_liar_near_with_the_shortest_round_trip_pulls_the_clock_no_further_than_the_honest_allow() {
    // A liar whose time lies just inside the honest operators' intervals,
    // over a millisecond -- it chooses its own round trip, the time it
    // says it held the request being its word -- and so the most certain
    // of the three: the step may lean towards it, never past where the
    // honest operators' interval ends, 1.25 of their 40 ms round trip.
    // Just past that end, its centre outside both, it is outvoted and the
    // honest operators set the clock.
    for (lie, honest_bound) in [(0.049, 0.050), (0.051, 0.020)] {
        let (clock, system) = first_answers(&[
            (3, Travel::even(2.0 + lie, 0.001)),
            (1, Travel::even(2.0, 0.040)),
            (2, Travel::even(2.0, 0.040)),
        ]);
        let step = stepped(&clock).unwrap_or_else(|| panic!("no step, the liar {lie} s off"));
        assert!(
            (step - 2.0).abs() <= honest_bound,
            "the liar {lie} s off: {step}"
        );
        assert!(system.system_snapshot().synchronised, "{lie}");
    }
}

/// Verifies: REQ-TIME-239. Technique: combinatorial. Oracle: specification.
#[test]
fn an_answer_measured_before_the_one_handed_over_first_counts_at_once() {
    // Two operators' servers asked round after round; each round the
    // second answer handed over was measured a little before the first --
    // its request sent first, its answer read after the other's. Upstream
    // dropped such an answer until its source's next poll and then moved
    // it forward a whole interval at a frequency as uncertain as ten
    // seconds a second, out of every selection, round after round until
    // both filters had their eighth sample: two minutes at 16 s. Every
    // estimate is now taken at the latest moment and a starting source's
    // frequency is as uncertain as the filter's own start, so the first
    // round steps, however the answers fall, at 16 s and in a burst's 2 s.
    for interval in [16_u64, 2] {
        for earlier in [0.000_02, 0.005, 0.020] {
            let response = key_exchange::read(&key_exchange_answer()).expect("an answer");
            let mut system = System::new(
                Synchronisation::default(),
                AlgorithmConfiguration::default(),
                0.0,
            );
            let server = keys(response.algorithm);
            let base = Timestamp::from_seconds_nanoseconds(4_000_000_000, 0);
            let start = MonotonicInstant::now();
            let mut sources: Vec<(SourceId, Source)> = (1..=2)
                .map(|index| {
                    let id = SourceId(index);
                    let (client_to_server, server_to_client) = keys(response.algorithm);
                    let (source, _) = system.create_ntp_source(
                        id,
                        (Some(Operator(index)), Validity::Current),
                        SourceConfiguration::default(),
                        (
                            IpAddr::from([192, 0, 2, 100]),
                            SocketAddr::from(([192, 0, 2, 1], key_exchange::NTP_PORT)),
                        ),
                        NtsSession::new(
                            client_to_server,
                            server_to_client,
                            response.cookies.clone(),
                        ),
                    );
                    (id, source)
                })
                .collect();
            let mut stepped_in = None;
            // Until the first step, which the sources are never told of.
            'rounds: for round in 0..9_u64 {
                let elapsed = round * interval;
                let now = start + std::time::Duration::from_secs(elapsed);
                let read_at = base
                    + SignedDuration::from_seconds(f64::from(
                        u32::try_from(elapsed).expect("small"),
                    ));
                for (position, (id, source)) in sources.iter_mut().enumerate() {
                    let at = if position == 0 {
                        read_at
                    } else {
                        read_at - SignedDuration::from_seconds(earlier)
                    };
                    let actions = poll(source, &server, (at, now), Travel::even(2.0, 0.001));
                    let [SourceAction::UpdateSystem(update)] = actions.as_slice() else {
                        panic!("an update: {actions:?}");
                    };
                    let clock: Vec<ClockAction> = system
                        .handle_source_update(*id, *update, at)
                        .into_iter()
                        .filter_map(|action| match action {
                            SystemAction::Clock(action) => Some(action),
                            _ => None,
                        })
                        .collect();
                    if stepped(&clock).is_some() {
                        stepped_in = Some(round);
                        break 'rounds;
                    }
                }
            }
            assert_eq!(
                stepped_in,
                Some(0),
                "every {interval} s, the second answer {earlier} s earlier"
            );
            assert!(system.system_snapshot().synchronised);
        }
    }
}

/// A server's source asking the time: its id, its operator and how its
/// answer travels, its answer read `moment` seconds after a round's start.
#[derive(Clone, Copy)]
struct Asked {
    operator: u32,
    travel: Travel,
    moment: f64,
}

/// One round of `servers`' first answers, handed to a system that sets the
/// clock where two operators agree in the order `order` names them: the
/// steps it told, the sources it used and whether it is synchronised.
fn handed(servers: &[Asked], order: &[usize]) -> (Vec<f64>, Vec<SourceId>, bool) {
    let response = key_exchange::read(&key_exchange_answer()).expect("an answer");
    let mut system = System::new(
        Synchronisation::default(),
        AlgorithmConfiguration::default(),
        0.0,
    );
    let server = keys(response.algorithm);
    let base = Timestamp::from_seconds_nanoseconds(4_000_000_000, 0);
    let now = MonotonicInstant::now();
    let mut sources: Vec<Source> = servers
        .iter()
        .enumerate()
        .map(|(index, asked)| {
            let (client_to_server, server_to_client) = keys(response.algorithm);
            system
                .create_ntp_source(
                    SourceId(u32::try_from(index + 1).expect("small")),
                    (Some(Operator(asked.operator)), Validity::Current),
                    SourceConfiguration::default(),
                    (
                        IpAddr::from([192, 0, 2, 100]),
                        SocketAddr::from(([192, 0, 2, 1], key_exchange::NTP_PORT)),
                    ),
                    NtsSession::new(client_to_server, server_to_client, response.cookies.clone()),
                )
                .0
        })
        .collect();
    let mut steps = Vec::new();
    for &index in order {
        let asked = servers[index];
        let at = base + SignedDuration::from_seconds(asked.moment);
        let actions = poll(&mut sources[index], &server, (at, now), asked.travel);
        let [SourceAction::UpdateSystem(update)] = actions.as_slice() else {
            panic!("an update: {actions:?}");
        };
        let id = SourceId(u32::try_from(index + 1).expect("small"));
        steps.extend(
            system
                .handle_source_update(id, *update, at)
                .into_iter()
                .filter_map(|action| match action {
                    SystemAction::Clock(ClockAction::Step(step)) => Some(step.to_seconds()),
                    _ => None,
                }),
        );
    }
    let mut used = system.used_sources().to_vec();
    used.sort_unstable();
    (steps, used, system.system_snapshot().synchronised)
}

/// Every order of `count` items.
fn orders(count: usize) -> Vec<Vec<usize>> {
    if count == 0 {
        return vec![Vec::new()];
    }
    let mut all = Vec::new();
    for rest in orders(count - 1) {
        for at in 0..=rest.len() {
            let mut order = rest.clone();
            order.insert(at, count - 1);
            all.push(order);
        }
    }
    all
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-TIME-10, REQ-TIME-34. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn answers_handed_over_in_any_order_set_the_clock_alike(
        moments in proptest::collection::vec(floats::within(-0.020..0.020f64), 3),
        round_trips in proptest::collection::vec(floats::within(0.000_2..0.040f64), 3),
        noise in proptest::collection::vec(floats::within(-0.000_1..0.000_1f64), 2),
        liar in proptest::option::of(prop_oneof![
            floats::within(-3600.0..-1.0f64),
            floats::within(1.0..3600.0f64),
        ]),
    ) {
        // Two honest operators two seconds ahead, each measured at its own
        // moment of a round, and perhaps a liar's server far off: in every
        // order the answers are handed over in, one step, the same to the
        // microsecond, from the honest operators alone -- the liar outvoted
        // wherever it comes, an older answer never left out.
        let mut servers: Vec<Asked> = (0..2)
            .map(|index| Asked {
                operator: u32::try_from(index + 1).expect("small"),
                travel: Travel::even(2.0 + noise[index], round_trips[index]),
                moment: moments[index],
            })
            .collect();
        if let Some(lie) = liar {
            servers.push(Asked {
                operator: 3,
                travel: Travel::even(2.0 + lie, round_trips[2]),
                moment: moments[2],
            });
        }
        let mut first: Option<f64> = None;
        for order in orders(servers.len()) {
            let (steps, used, synchronised) = handed(&servers, &order);
            prop_assert_eq!(steps.len(), 1, "{:?}: {:?}", order, steps);
            let step = steps[0];
            prop_assert!((step - 2.0).abs() <= 0.000_1 + 1e-6, "{:?}: {}", order, step);
            prop_assert_eq!(&used, &[SourceId(1), SourceId(2)], "{:?}", order);
            prop_assert!(synchronised);
            let first = *first.get_or_insert(step);
            prop_assert!((step - first).abs() < 1e-6, "{:?}: {} against {}", order, step, first);
        }
    }
}

/// Verifies: REQ-TIME-144. Technique: fault-injection. Oracle: specification.
#[test]
fn an_answer_handed_over_again_is_refused_by_its_source() {
    // A replayed answer -- the same bytes once more -- is refused by the
    // source before the system sees it, apart from the moment the system
    // takes its estimates at: only the first reaches it.
    let response = key_exchange::read(&key_exchange_answer()).expect("an answer");
    let mut system = System::new(
        Synchronisation::default(),
        AlgorithmConfiguration::default(),
        0.0,
    );
    let server = keys(response.algorithm);
    let (client_to_server, server_to_client) = keys(response.algorithm);
    let (mut source, _) = system.create_ntp_source(
        SourceId(1),
        (Some(Operator(1)), Validity::Current),
        SourceConfiguration::default(),
        (
            IpAddr::from([192, 0, 2, 100]),
            SocketAddr::from(([192, 0, 2, 1], key_exchange::NTP_PORT)),
        ),
        NtsSession::new(client_to_server, server_to_client, response.cookies.clone()),
    );
    let now = MonotonicInstant::now();
    let actions = source.handle_timer(now).expect("a request");
    let Some(SourceAction::Send(request)) = actions.first() else {
        panic!("a request first: {actions:?}");
    };
    let sent = Timestamp::from_seconds_nanoseconds(4_000_000_000, 0);
    let back = read(request, &server.0)
        .expect("a request the server reads")
        .answer(
            &said(sent, Travel::even(2.0, 0.001)),
            &[vec![0xC0; 64]],
            &server.1,
        )
        .expect("an answer");
    let received = sent + SignedDuration::from_seconds(0.001);
    let first = source.handle_incoming(&back, now, sent, received);
    assert!(
        matches!(first.as_slice(), [SourceAction::UpdateSystem(_)]),
        "{first:?}"
    );
    // The next request outstanding, the first answer again is refused as
    // answering none of it; a fresh answer to it is taken.
    let later = now + std::time::Duration::from_secs(16);
    let actions = source.handle_timer(later).expect("a request");
    let Some(SourceAction::Send(request)) = actions.first() else {
        panic!("a second request: {actions:?}");
    };
    let sent_again = sent + SignedDuration::from_seconds(16.0);
    let received_again = sent_again + SignedDuration::from_seconds(0.001);
    let again = source.handle_incoming(&back, later, sent_again, received_again);
    assert_eq!(again, [SourceAction::Unmeasured(Unmeasured::Foreign)]);
    let fresh = read(request, &server.0)
        .expect("a request the server reads")
        .answer(
            &said(sent_again, Travel::even(2.0, 0.001)),
            &[vec![0xC1; 64]],
            &server.1,
        )
        .expect("an answer");
    let taken = source.handle_incoming(&fresh, later, sent_again, received_again);
    assert!(
        matches!(taken.as_slice(), [SourceAction::UpdateSystem(_)]),
        "{taken:?}"
    );
}
