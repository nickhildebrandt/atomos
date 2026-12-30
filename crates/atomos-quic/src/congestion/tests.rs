// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The tests of the controller's interface on a connection end to end: a
//! loss told with the acknowledgement that found it, each packet heard of
//! as sent before it is settled, once, by its space, a lost MTU probe
//! among them; what held the sender back, the window or the application;
//! a Retry taken as no acknowledgement, the controller built anew; and
//! the pacer at the controller's rate.

use std::sync::{Arc, Mutex};

use crate::packet::SpaceId;
use crate::tests::pair::{Pair, client_config, stream_chunks, validate_incoming};
use crate::{Dir, Duration};

/// The congestion controllers the connection-level tests stand in for
/// CUBIC: one that records what it is told, and one that paces slowly
/// behind a window that never fills.
mod controllers {
    use std::num::NonZeroU64;
    use std::sync::{Arc, Mutex};

    use crate::congestion::cubic::{Cubic, CubicConfig};
    use crate::congestion::{Controller, ControllerFactory, Event, Pacing, Sent};
    use crate::connection::RttEstimator;
    use crate::packet::SpaceId;
    use crate::{Instant, TransportConfig};

    /// What a controller was told: that it was built, a packet sent, or
    /// what one event settled.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum Told {
        /// A controller built.
        Built,
        /// A packet sent.
        Sent(Sent),
        /// An event.
        Settled(Settled),
    }

    /// What one event told a controller.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct Settled {
        /// The packets it acknowledged, by space and number.
        pub(super) acked: Vec<(SpaceId, u64)>,
        /// The packets it declared lost, by space and number.
        pub(super) lost: Vec<(SpaceId, u64)>,
        /// The number of the MTU probe it declared lost, where it did.
        pub(super) lost_probe: Option<u64>,
        /// Whether its sample's packet was sent while the sender waited
        /// for the application; `None` where it had no sample.
        pub(super) sample_app_limited: Option<bool>,
        /// Whether the window held the sender back.
        pub(super) window_limited: bool,
        /// The bytes in flight before it, less those after it and those
        /// it settled.
        pub(super) unaccounted: i128,
    }

    /// CUBIC, each thing it is told recorded.
    #[derive(Clone)]
    struct Recording {
        cubic: Cubic,
        told: Arc<Mutex<Vec<Told>>>,
    }

    impl Recording {
        /// Records `told`.
        fn record(&self, told: Told) {
            self.told
                .lock()
                .expect("no test thread panicked holding it")
                .push(told);
        }
    }

    impl Controller for Recording {
        fn on_packet_sent(&mut self, now: Instant, sent: &Sent) {
            self.record(Told::Sent(*sent));
            self.cubic.on_packet_sent(now, sent);
        }

        fn on_congestion_event(&mut self, event: &Event<'_>) {
            let settled: u64 = event
                .acked
                .iter()
                .map(|acked| u64::from(acked.size))
                .chain(event.lost.iter().map(|lost| u64::from(lost.size)))
                .chain(event.lost_probe.map(|probe| u64::from(probe.size)))
                .sum();
            self.record(Told::Settled(Settled {
                acked: event
                    .acked
                    .iter()
                    .map(|acked| (acked.space, acked.number))
                    .collect(),
                lost: event
                    .lost
                    .iter()
                    .map(|lost| (lost.space, lost.number))
                    .collect(),
                lost_probe: event.lost_probe.map(|probe| probe.number),
                sample_app_limited: event.sample.map(|sample| sample.at_send.app_limited),
                window_limited: event.window_limited,
                unaccounted: i128::from(event.prior_in_flight)
                    - i128::from(event.in_flight)
                    - i128::from(settled),
            }));
            self.cubic.on_congestion_event(event);
        }

        fn on_mtu_update(&mut self, new_mtu: u16) {
            self.cubic.on_mtu_update(new_mtu);
        }

        fn window(&self) -> u64 {
            self.cubic.window()
        }

        fn pacing(&self, rtt: &RttEstimator) -> Option<Pacing> {
            self.cubic.pacing(rtt)
        }

        fn clone_box(&self) -> Box<dyn Controller> {
            Box::new(self.clone())
        }
    }

    /// What builds a [`Recording`] controller into one shared record.
    struct Recorder {
        told: Arc<Mutex<Vec<Told>>>,
    }

    impl ControllerFactory for Recorder {
        fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
            let recording = Recording {
                cubic: Cubic::new(&CubicConfig::default(), now, current_mtu),
                told: Arc::clone(&self.told),
            };
            recording.record(Told::Built);
            Box::new(recording)
        }
    }

    /// A transport whose controllers record what they are told into
    /// `told`, path MTU discovery on as by default.
    pub(super) fn recording(told: &Arc<Mutex<Vec<Told>>>) -> TransportConfig {
        TransportConfig {
            congestion_controller_factory: Arc::new(Recorder {
                told: Arc::clone(told),
            }),
            ..TransportConfig::default()
        }
    }

    /// What `told` holds: the packets sent, and the events.
    pub(super) fn split(told: &Mutex<Vec<Told>>) -> (Vec<Sent>, Vec<Settled>) {
        let told = told.lock().expect("no test thread panicked holding it");
        let sent = told
            .iter()
            .filter_map(|told| match told {
                Told::Sent(sent) => Some(*sent),
                Told::Built | Told::Settled(_) => None,
            })
            .collect();
        let settled = told
            .iter()
            .filter_map(|told| match told {
                Told::Settled(settled) => Some(settled.clone()),
                Told::Built | Told::Sent(_) => None,
            })
            .collect();
        (sent, settled)
    }

    /// How many controllers `told` records the building of.
    pub(super) fn builds(told: &Mutex<Vec<Told>>) -> usize {
        told.lock()
            .expect("no test thread panicked holding it")
            .iter()
            .filter(|told| matches!(told, Told::Built))
            .count()
    }

    /// A controller whose window never fills and which paces at a fixed
    /// rate and burst.
    #[derive(Clone, Copy)]
    struct Slow {
        pacing: Pacing,
    }

    impl Controller for Slow {
        fn on_congestion_event(&mut self, _event: &Event<'_>) {}

        fn on_mtu_update(&mut self, _new_mtu: u16) {}

        fn window(&self) -> u64 {
            1 << 40
        }

        fn pacing(&self, _rtt: &RttEstimator) -> Option<Pacing> {
            Some(self.pacing)
        }

        fn clone_box(&self) -> Box<dyn Controller> {
            Box::new(*self)
        }
    }

    impl ControllerFactory for Slow {
        fn build(self: Arc<Self>, _now: Instant, _current_mtu: u16) -> Box<dyn Controller> {
            Box::new(*self)
        }
    }

    /// A transport whose controllers pace at `rate` bytes a second in
    /// bursts of `quantum` bytes, their windows never full.
    pub(super) fn slow(rate: u64, quantum: u64) -> TransportConfig {
        TransportConfig {
            congestion_controller_factory: Arc::new(Slow {
                pacing: Pacing {
                    rate: NonZeroU64::new(rate).expect("the test's rate is not nought"),
                    quantum,
                },
            }),
            ..TransportConfig::default()
        }
    }
}

/// Verifies: REQ-QUIC-6, REQ-QUIC-17. Technique: fault-injection. Oracle: specification.
///
/// A datagram lost amid a flight is declared lost by the acknowledgement
/// that names the packets after it, and the controller is told that
/// loss with those packets in one event (RFC 9002 appendix A.7), never
/// an acknowledgement late. Each packet it hears of settled it heard of
/// as sent first, and settled once; acknowledgements bring
/// delivery-rate samples; on a path of 1,300 bytes the MTU probes larger
/// than it are lost, each told apart from the losses; and each event's
/// bytes in flight before it are those after it and those it settled,
/// the lost probes' among them.
#[test]
fn a_loss_reaches_the_controller_with_the_acknowledgement_that_found_it() {
    let told = Arc::new(Mutex::new(Vec::new()));
    let mut config = client_config();
    config.transport_config(Arc::new(controllers::recording(&told)));
    let mut pair = Pair {
        latency: Duration::from_millis(10),
        mtu: 1_300,
        ..Pair::default()
    };
    let (client_handle, _) = pair.connect_with(config);
    let stream = pair
        .client_streams(client_handle)
        .open(Dir::Uni)
        .expect("a stream opens");
    pair.client_send(client_handle, stream)
        .write(&[42; 12_000])
        .expect("the stream takes the write");
    pair.drive_client();
    assert!(
        pair.server.inbound.len() > 5,
        "a flight of {} datagrams",
        pair.server.inbound.len()
    );
    pair.server.inbound.remove(1);
    pair.drive();

    let (sent, settled) = controllers::split(&told);
    assert!(
        settled
            .iter()
            .any(|event| !event.acked.is_empty() && !event.lost.is_empty()),
        "{settled:?}"
    );
    let lost: Vec<_> = settled.iter().flat_map(|event| &event.lost).collect();
    assert_eq!(lost.len(), 1, "{settled:?}");
    let probes: Vec<_> = settled
        .iter()
        .filter_map(|event| event.lost_probe)
        .collect();
    assert!(!probes.is_empty(), "{settled:?}");
    assert!(
        settled
            .iter()
            .any(|event| event.sample_app_limited.is_some()),
        "{settled:?}"
    );
    assert!(
        settled.iter().all(|event| event.unaccounted == 0),
        "{settled:?}"
    );

    let mut heard: Vec<_> = settled
        .iter()
        .flat_map(|event| event.acked.iter().chain(&event.lost))
        .copied()
        .chain(probes.iter().map(|probe| (SpaceId::Data, *probe)))
        .collect();
    let count = heard.len();
    heard.sort_unstable();
    heard.dedup();
    assert_eq!(heard.len(), count, "a packet settled twice");
    let sent: Vec<_> = sent.iter().map(|sent| (sent.space, sent.number)).collect();
    assert!(
        heard.iter().all(|packet| sent.contains(packet)),
        "settled {heard:?}, sent {sent:?}"
    );
    assert!(
        heard.iter().any(|(space, _)| *space == SpaceId::Initial)
            && heard.iter().any(|(space, _)| *space == SpaceId::Data),
        "each packet by its space: {heard:?}"
    );
}

/// Verifies: REQ-QUIC-6, REQ-QUIC-17. Technique: state-transition. Oracle: specification.
///
/// A Retry is no acknowledgement (RFC 9002 section 6.3): no controller
/// hears an Initial sent before it settled, the client's controller is
/// built anew when it takes the Retry, and the connection completes.
#[test]
fn a_retry_settles_nothing_and_the_controller_is_built_anew() {
    let told = Arc::new(Mutex::new(Vec::new()));
    let mut config = client_config();
    config.transport_config(Arc::new(controllers::recording(&told)));
    let mut pair = Pair::default();
    pair.server.handle_incoming = Box::new(validate_incoming);
    pair.begin_connect(config);
    pair.drive_client();
    let (before, _) = controllers::split(&told);
    let before: Vec<_> = before
        .iter()
        .map(|sent| (sent.space, sent.number))
        .collect();
    assert!(
        !before.is_empty() && before.iter().all(|(space, _)| *space == SpaceId::Initial),
        "the first flight, Initials alone: {before:?}"
    );
    assert_eq!(
        controllers::builds(&told),
        1,
        "one controller, the client's"
    );

    pair.drive_server();
    pair.drive_client();
    assert_eq!(
        controllers::builds(&told),
        2,
        "the client's controller built anew"
    );
    let (_, settled) = controllers::split(&told);
    assert!(settled.is_empty(), "the Retry settled {settled:?}");

    pair.drive();
    let (_, settled) = controllers::split(&told);
    assert!(
        settled.iter().any(|event| !event.acked.is_empty()),
        "the connection goes on: {settled:?}"
    );
    assert!(
        settled
            .iter()
            .flat_map(|event| event.acked.iter().chain(&event.lost))
            .all(|packet| !before.contains(packet)),
        "sent before the Retry {before:?}, settled {settled:?}"
    );
}

/// Verifies: REQ-QUIC-6, REQ-QUIC-17. Technique: state-transition. Oracle: specification.
///
/// The controller hears what held the sender back: a stream larger than
/// the window is held by the window, and a write made after everything
/// was delivered and the sender waited for its application is sent,
/// and sampled, application-limited.
#[test]
fn the_controller_hears_whether_the_window_or_the_application_held_the_sender() {
    let told = Arc::new(Mutex::new(Vec::new()));
    let mut config = client_config();
    config.transport_config(Arc::new(controllers::recording(&told)));
    let mut pair = Pair {
        latency: Duration::from_millis(10),
        ..Pair::default()
    };
    let (client_handle, _) = pair.connect_with(config);
    let stream = pair
        .client_streams(client_handle)
        .open(Dir::Uni)
        .expect("a stream opens");
    pair.client_send(client_handle, stream)
        .write(&vec![42; 60_000])
        .expect("the stream takes the write");
    pair.drive();
    let (_, bulk) = controllers::split(&told);
    assert!(bulk.iter().any(|event| event.window_limited), "{bulk:?}");
    told.lock()
        .expect("no test thread panicked holding it")
        .clear();

    pair.client_send(client_handle, stream)
        .write(&[42; 100])
        .expect("the stream takes the write");
    pair.drive();
    let (sent, settled) = controllers::split(&told);
    assert!(
        !sent.is_empty() && sent.iter().all(|sent| sent.app_limited),
        "{sent:?}"
    );
    assert!(
        settled.iter().all(|event| !event.window_limited),
        "{settled:?}"
    );
    assert!(
        settled
            .iter()
            .any(|event| event.sample_app_limited == Some(true)),
        "{settled:?}"
    );
}

/// Verifies: REQ-QUIC-6. Technique: scenario. Oracle: specification.
///
/// A controller that paces at 200 kB a second in bursts of two
/// datagrams, behind a window that never fills, has 100 kB arrive no
/// sooner than the rate lets them leave and not much later: the pacer
/// follows the controller's rate. A pacer passed over would hand the
/// whole stream over in a round trip.
#[test]
fn the_connection_sends_at_the_controller_s_pacing_rate() {
    const RATE: u64 = 200_000;
    const TOTAL: usize = 100_000;
    let mut config = client_config();
    config.transport_config(Arc::new(controllers::slow(RATE, 2_904)));
    let mut pair = Pair {
        latency: Duration::from_millis(5),
        ..Pair::default()
    };
    let (client_handle, server_handle) = pair.connect_with(config);
    let stream = pair
        .client_streams(client_handle)
        .open(Dir::Uni)
        .expect("a stream opens");
    let start = pair.time;
    let written = pair
        .client_send(client_handle, stream)
        .write(&vec![42; TOTAL])
        .expect("the stream takes the write");
    assert_eq!(written, TOTAL, "the windows take it whole");
    let mut received = 0;
    let mut accepted = None;
    // Each step moves the clock to the next send or arrival: far fewer
    // than these carry the transfer, unless the pacer stalls it.
    for step in 0.. {
        if received >= TOTAL {
            break;
        }
        assert!(step < 100_000, "the transfer ends");
        assert!(pair.step(), "the transfer goes on");
        if accepted.is_none() {
            accepted = pair.server_streams(server_handle).accept(Dir::Uni);
        }
        if let Some(id) = accepted {
            received += stream_chunks(&mut pair.server_receive(server_handle, id)).len();
        }
    }
    let took = pair.time - start;

    // 100 kB, less the burst that leaves at once, at 200 kB a second:
    // 485 ms at the least; QUIC's framing and the round trip add little.
    assert!(took >= Duration::from_millis(485), "took {took:?}");
    assert!(took <= Duration::from_millis(650), "took {took:?}");
}
