// SPDX-License-Identifier: Apache-2.0

//! How a session ends and is dialled again: the backoff after failures and
//! refusals, a provider's ending, a stable session, and the client's own
//! renewal -- one Terminate-Request, the PADT, a PADI at once -- with the
//! Restart timer begun from the round trip.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use atomos_network_pppoe::{Event, Fact, Failure, Protocol, STABLE, Timer};
use atomos_pppoe::discovery::Code;
use atomos_pppoe::ppp::chap;
use atomos_pppoe::ppp::control::code;
use atomos_pppoe::ppp::protocol::{CHAP, IPCP, IPV6CP, LCP};

use crate::common::{
    AC, CHAP_MD5, HOST, Harness, SESSION, authenticated, challenge, confirmation, ipv4_up, offer,
    option_written, settings, spread, termination,
};

mod redial {
    use super::{
        AC, BTreeMap, Duration, Event, Fact, Failure, Harness, LCP, SESSION, STABLE, Timer,
        authenticated, code, confirmation, ipv4_up, offer, settings, spread, termination,
    };

    /// From the wait for the redial: discovery to a confirmed session
    /// again -- the concentrator asked at once where it carried IP before,
    /// `preferred`, and otherwise after the window for others' offers.
    fn again(harness: &mut Harness, preferred: bool) {
        assert!(harness.fire(Timer::Redial));
        let uniq = harness.host_uniq();
        harness.discovered(&offer(AC, &uniq, &[]));
        assert_eq!(harness.armed_for(Timer::Offers).is_none(), preferred);
        if !preferred {
            assert!(harness.fire(Timer::Offers));
        }
        harness.discovered(&confirmation(AC, SESSION.get(), &uniq, &[]));
    }

    #[test]
    fn failures_in_a_row_wait_twice_as_long_each_time_up_to_a_minute() {
        let mut harness = Harness::confirmed(settings());
        let mut waits = Vec::new();
        for _ in 0..8 {
            harness.discovered(&termination(AC, SESSION.get()));
            let (failure, redial) = harness.ended().expect("ended");
            assert_eq!(failure, Failure::EndedByConcentrator);
            waits.push(redial.expect("a redial"));
            assert_eq!(harness.armed_for(Timer::Redial), redial);
            again(&mut harness, false);
        }
        assert_eq!(
            waits[0],
            Duration::ZERO,
            "the first ending dialled again at once"
        );
        for (wait, around) in waits[1..].iter().zip([1, 2, 4, 8, 16, 32, 60]) {
            assert!(
                spread(*wait, Duration::from_secs(around), 20),
                "{wait:?} for {around}"
            );
        }
        assert_eq!(
            Failure::EndedByConcentrator.to_string(),
            "the access concentrator ended the session with a PADT"
        );
    }

    #[test]
    fn a_session_that_carried_ip_for_a_minute_and_was_hung_up_is_dialled_again_at_once() {
        let mut harness = authenticated();
        ipv4_up(&mut harness);
        assert_eq!(harness.armed_for(Timer::Stable), Some(STABLE));
        assert!(harness.fire(Timer::Stable));
        let sent = harness.discovery.len();
        harness.control(LCP, code::TERMINATE_REQUEST, 0x77, b"night \x07");
        assert_eq!(harness.last(LCP), (code::TERMINATE_ACK, 0x77, Vec::new()));
        harness.discovered(&termination(AC, SESSION.get()));
        let (failure, redial) = harness.ended().expect("ended");
        assert_eq!(
            failure,
            Failure::Terminated {
                message: "night \\x07".to_owned()
            }
        );
        assert_eq!(
            failure.to_string(),
            "the access concentrator ended the link: \"night \\x07\""
        );
        assert_eq!(redial, Some(Duration::ZERO));
        assert_eq!(
            harness.discovery.len(),
            sent,
            "no PADT for a session the concentrator ended"
        );
        assert_eq!(harness.armed_for(Timer::Stable), None);

        // Not yet a minute: dialled again at once, once -- and the next
        // ending so soon is a failure, waited for.
        let mut harness = authenticated();
        ipv4_up(&mut harness);
        harness.discovered(&termination(AC, SESSION.get()));
        assert_eq!(
            harness.ended(),
            Some((Failure::EndedByConcentrator, Some(Duration::ZERO)))
        );
        again(&mut harness, true);
        harness.discovered(&termination(AC, SESSION.get()));
        let (_, redial) = harness.ended().expect("ended");
        assert!(spread(
            redial.expect("a redial"),
            Duration::from_secs(1),
            20
        ));
        // The timer of a session that is over changes nothing.
        harness.feed(Event::Expired(Timer::Stable));
        harness.feed(Event::Expired(Timer::Restart(super::Protocol::Lcp)));
        harness.feed(Event::EchoDue {
            received_idle: Duration::MAX,
        });
        harness.feed(Event::Ppp(b"\xc0\x21\x01\x01\x00\x04"));
        assert!(matches!(harness.facts.last(), Some(Fact::Ended { .. })));
    }

    #[test]
    fn a_stable_session_renewed_clears_the_counts_as_any_stable_session_does() {
        let mut harness = Harness::confirmed(settings());
        // Two endings before any session carried IP: at once, then waited.
        harness.discovered(&termination(AC, SESSION.get()));
        again(&mut harness, false);
        harness.discovered(&termination(AC, SESSION.get()));
        let (_, redial) = harness.ended().expect("ended");
        assert!(redial.is_some_and(|redial| redial > Duration::ZERO));
        again(&mut harness, false);
        // A session that carried IP for a minute, renewed.
        harness.lcp_open(Some(super::CHAP_MD5));
        super::challenge(&mut harness, 0x22);
        harness.control(super::CHAP, super::chap::code::SUCCESS, 0x22, b"welcome");
        ipv4_up(&mut harness);
        assert!(harness.fire(Timer::Stable));
        harness.feed(Event::Renew);
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        let uniq = harness.host_uniq();
        harness.discovered(&offer(AC, &uniq, &[]));
        let uniq = harness.host_uniq();
        harness.discovered(&confirmation(AC, SESSION.get(), &uniq, &[]));
        // An ending of the next session within its first minute: at once,
        // the counts begun anew.
        harness.discovered(&termination(AC, SESSION.get()));
        assert_eq!(
            harness.ended(),
            Some((Failure::EndedByConcentrator, Some(Duration::ZERO)))
        );
    }

    #[test]
    fn lcp_never_answered_is_given_up_after_ten_requests() {
        let mut harness = Harness::confirmed(settings());
        for _ in 0..10 {
            assert!(harness.fire(Timer::Restart(super::Protocol::Lcp)));
        }
        assert_eq!(harness.sent(LCP, 0).len(), 10);
        let (failure, _) = harness.ended().expect("ended");
        assert_eq!(
            failure,
            Failure::Unanswered {
                protocol: super::Protocol::Lcp
            }
        );
    }

    #[test]
    fn stopped_in_every_stage_the_client_says_so_once_and_ends_its_session_first() {
        // Not started.
        let mut harness = Harness::new(settings());
        assert_eq!(harness.feed(Event::Stop), []);
        harness.feed(Event::Start);
        assert_eq!(harness.discovery_sent().len(), 1, "started after all");
        // Discovering.
        harness.feed(Event::Stop);
        assert_eq!(harness.ended(), Some((Failure::Stopped, None)));
        assert_eq!(harness.armed, BTreeMap::new());
        // In a session, LCP open: terminated, then the PADT.
        let mut harness = authenticated();
        harness.feed(Event::Stop);
        assert_eq!(harness.last(LCP).0, code::TERMINATE_REQUEST);
        assert_eq!(harness.ended(), None);
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        assert_eq!(harness.ended(), Some((Failure::Stopped, None)));
        let (to, code, session, _) = harness.discovery_sent().pop().expect("a PADT");
        assert_eq!(
            (to, code, session),
            (AC, super::Code::Termination, SESSION.get())
        );
        assert_eq!(harness.armed, BTreeMap::new());
        // Stopped while the concentrator never answers the Terminate-Request.
        let mut harness = Harness::confirmed(settings());
        harness.feed(Event::Stop);
        while harness.fire(Timer::Restart(super::Protocol::Lcp)) {}
        assert_eq!(harness.ended(), Some((Failure::Stopped, None)));
        // Waiting to dial again.
        let mut harness = Harness::confirmed(settings());
        harness.discovered(&termination(AC, SESSION.get()));
        harness.feed(Event::Stop);
        assert_eq!(harness.ended(), Some((Failure::Stopped, None)));
        assert_eq!(harness.armed_for(Timer::Redial), None);
        assert!(!harness.fire(Timer::Redial));
        harness.feed(Event::Expired(Timer::Redial));
        assert_eq!(harness.discovery_sent().len(), 2, "a PADI and a PADR");
        // Stopped, it may start again.
        harness.feed(Event::Start);
        assert_eq!(harness.discovery_sent().len(), 3);
        assert_eq!(Failure::Stopped.to_string(), "the session was stopped");
    }
}

/// A renewal, one path for the one the engine schedules before the
/// provider's deadline and the one a person asks for; and what a session
/// says of its age and its round trip (the PPPoE experience report, §4.1).
mod renewal {
    use super::{
        AC, Code, Duration, Event, Fact, Failure, HOST, Harness, IPCP, IPV6CP, LCP, Protocol,
        SESSION, Timer, authenticated, code, confirmation, ipv4_up, offer, option_written,
        settings, termination,
    };

    /// The discovery packets sent since `from`: destination and code.
    fn discovery_since(
        harness: &Harness,
        from: usize,
    ) -> Vec<(atomos_packet::ethernet::Address, Code)> {
        harness.discovery_sent()[from..]
            .iter()
            .map(|(to, code, _, _)| (*to, *code))
            .collect()
    }

    #[test]
    fn a_renewal_sends_one_terminate_request_then_the_padt_and_a_padi_at_once() {
        let mut harness = authenticated();
        ipv4_up(&mut harness);
        harness.wait(Duration::from_secs(3600));
        let sent = harness.discovery.len();
        harness.feed(Event::Renew);
        assert_eq!(harness.last(LCP).0, code::TERMINATE_REQUEST);
        // Two round trips and a little: the round trip measured nought.
        assert_eq!(
            harness.armed_for(Timer::Restart(Protocol::Lcp)),
            Some(Duration::from_millis(100))
        );
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        assert_eq!(
            discovery_since(&harness, sent),
            [
                (AC, Code::Termination),
                (atomos_packet::ethernet::BROADCAST, Code::Initiation)
            ]
        );
        assert!(harness.facts.contains(&Fact::Ended {
            failure: Failure::Renewed,
            redial: Some(Duration::ZERO),
            age: Some(Duration::from_secs(3600)),
        }));
        assert!(harness.facts.contains(&Fact::Withdrawn));
        assert_eq!(harness.armed_for(Timer::Redial), None);
        assert_eq!(Failure::Renewed.to_string(), "the session was renewed");
        // The concentrator that carried IP is asked at once, without the
        // window for others' offers.
        let uniq = harness.host_uniq();
        let sent = harness.discovery.len();
        harness.discovered(&offer(AC, &uniq, &[]));
        assert_eq!(harness.armed_for(Timer::Offers), None);
        assert_eq!(discovery_since(&harness, sent), [(AC, Code::Request)]);

        // A concentrator that does not answer is not waited for again.
        let mut harness = authenticated();
        let sent = harness.discovery.len();
        harness.feed(Event::Renew);
        assert!(harness.fire(Timer::Restart(Protocol::Lcp)));
        assert_eq!(
            harness
                .sent(LCP, 0)
                .iter()
                .filter(|(code, ..)| *code == code::TERMINATE_REQUEST)
                .count(),
            1
        );
        assert_eq!(
            discovery_since(&harness, sent),
            [
                (AC, Code::Termination),
                (atomos_packet::ethernet::BROADCAST, Code::Initiation)
            ]
        );
    }

    #[test]
    fn a_renewal_while_discovering_or_waiting_begins_again_now_and_otherwise_does_nothing() {
        let mut harness = Harness::new(settings());
        assert_eq!(harness.feed(Event::Renew), []);
        harness.feed(Event::Start);
        let uniq = harness.host_uniq();
        harness.discovered(&offer(AC, &uniq, &[]));
        harness.feed(Event::Renew);
        assert_eq!(harness.armed_for(Timer::Offers), None);
        assert_ne!(harness.host_uniq(), uniq, "a discovery of its own");
        assert_eq!(
            discovery_since(&harness, 1),
            [(atomos_packet::ethernet::BROADCAST, Code::Initiation)]
        );
        // Waiting to dial again.
        let mut harness = Harness::confirmed(settings());
        harness.discovered(&termination(AC, SESSION.get()));
        harness.discovered(&termination(AC, SESSION.get()));
        let sent = harness.discovery.len();
        harness.feed(Event::Renew);
        assert_eq!(harness.armed_for(Timer::Redial), None);
        assert_eq!(
            discovery_since(&harness, sent),
            [(atomos_packet::ethernet::BROADCAST, Code::Initiation)]
        );
        // Stopped: it stays so.
        harness.feed(Event::Stop);
        assert_eq!(harness.feed(Event::Renew), []);
    }

    #[test]
    fn the_restart_timer_begins_at_two_round_trips_and_doubles_to_three_seconds() {
        let mut harness = Harness::new(settings());
        harness.feed(Event::Start);
        let uniq = harness.host_uniq();
        // The offer comes 400 ms after the PADI.
        harness.wait(Duration::from_millis(400));
        harness.discovered(&offer(AC, &uniq, &[]));
        assert!(harness.fire(Timer::Offers));
        harness.discovered(&confirmation(AC, SESSION.get(), &uniq, &[]));
        assert!(matches!(
            harness.facts.last(),
            Some(Fact::Discovered(established)) if established.round_trip == Duration::from_millis(400)
                && established.left_behind() == atomos_network_pppoe::LeftBehind { session: SESSION, concentrator: AC }
        ));
        let mut periods = Vec::new();
        while let Some(period) = harness.armed_for(Timer::Restart(Protocol::Lcp)) {
            periods.push(period);
            assert!(harness.fire(Timer::Restart(Protocol::Lcp)));
        }
        assert_eq!(
            periods,
            [900, 1800, 3000, 3000, 3000, 3000, 3000, 3000, 3000, 3000].map(Duration::from_millis)
        );
        assert_eq!(
            harness.sent(LCP, 0).len(),
            10,
            "Max-Configure keeps its count"
        );
    }

    #[test]
    fn a_padt_ends_the_session_in_every_phase() {
        // LCP negotiating.
        let mut harness = Harness::confirmed(settings());
        harness.discovered(&termination(AC, SESSION.get()));
        assert_eq!(
            harness.ended().map(|(failure, _)| failure),
            Some(Failure::EndedByConcentrator)
        );
        // Waiting for the method.
        let mut harness = Harness::established(settings(), Some(super::CHAP_MD5));
        harness.discovered(&termination(AC, SESSION.get()));
        assert_eq!(
            harness.ended().map(|(failure, _)| failure),
            Some(Failure::EndedByConcentrator)
        );
        assert_eq!(harness.armed_for(Timer::Authentication), None);
        // In the network phase.
        let mut harness = authenticated();
        harness.discovered(&termination(AC, SESSION.get()));
        assert_eq!(
            harness.ended().map(|(failure, _)| failure),
            Some(Failure::EndedByConcentrator)
        );
        assert_eq!(harness.armed_for(Timer::Restart(Protocol::Ipcp)), None);
        let _ = HOST;
    }

    #[test]
    fn a_line_that_refuses_ipv4_and_offers_ipv6_is_named_ds_lite_and_waited_for_half_an_hour() {
        let mut harness = authenticated();
        harness.control(
            IPV6CP,
            code::CONFIGURE_REQUEST,
            0x50,
            &option_written(1, &[2, 0, 0, 0xff, 0xfe, 0, 0, 0xfe]),
        );
        assert_eq!(harness.last(LCP).0, code::PROTOCOL_REJECT);
        harness.control(
            LCP,
            code::PROTOCOL_REJECT,
            0x70,
            &IPCP.number().to_be_bytes(),
        );
        assert_eq!(harness.last(LCP).0, code::TERMINATE_REQUEST);
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        let (failure, redial) = harness.ended().expect("ended");
        assert_eq!(failure, Failure::Ipv6Only);
        assert!(super::spread(
            redial.expect("a redial"),
            Duration::from_mins(30),
            20
        ));
        assert!(failure.to_string().contains("DS-Lite"));
        // Dialled again after the wait, as any line.
        let sent = harness.discovery.len();
        assert!(harness.fire(Timer::Redial));
        assert_eq!(
            discovery_since(&harness, sent),
            [(atomos_packet::ethernet::BROADCAST, Code::Initiation)]
        );
    }
}
