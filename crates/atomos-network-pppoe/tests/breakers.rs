// SPDX-License-Identifier: Apache-2.0

//! What the client must withstand: a rogue concentrator, a forged PADT, a
//! downgrade of CHAP, an LCP that never converges, a looped-back link; what
//! two independent reviews found, each held by a test that fails without
//! its fix; and any sequence of events, which never sends the password
//! where it may not go, prints it, nor waits too long.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common;

use std::time::Duration;

use atomos_network_plan::Authentication;
use atomos_network_pppoe::{Action, Event, Fact, Failure, Notice, Protocol, Timer};
use atomos_packet::ethernet;
use atomos_pppoe::discovery::{Code, Tag, tag};
use atomos_pppoe::ppp::control::code;
use atomos_pppoe::ppp::protocol::{CHAP, IPCP, LCP, PAP};
use atomos_pppoe::ppp::{Method, chap, pap};

use crate::common::{
    AC, CHAP_MD5, EAP_METHOD, HOST, Harness, MS_CHAP_V1, MS_CHAP_V2, PAP_METHOD, PASSWORD, ROGUE,
    SESSION, authenticated, challenge, concentrator_request, confirmation, ipv4_up, offer,
    option_written, settings, spread, termination,
};

/// How `bytes` print inside a byte vector's `Debug`: what a printed action
/// would show of a password it carried.
fn printed(bytes: &[u8]) -> String {
    let all = format!("{bytes:?}");
    all[1..all.len() - 1].to_owned()
}

/// What the client must withstand: a concentrator that is not the one
/// asked for, a PADT forged to end the session, a concentrator talking the
/// method down, an LCP that never agrees, and a line that is looped back.
/// What an independent review of the client found, each held by a test
/// that fails without its fix.
mod reviewed {
    use super::{
        AC, Authentication, CHAP, CHAP_MD5, Code, Duration, Event, Fact, Failure, Harness, IPCP,
        LCP, Method, PAP, PAP_METHOD, Protocol, Tag, Timer, authenticated, chap, code,
        confirmation, ipv4_up, offer, option_written, pap, settings, spread, tag,
    };

    #[test]
    fn a_stop_while_the_link_closes_ends_it_stopped_and_dials_nothing() {
        // While a renewal closes the link.
        let mut harness = authenticated();
        ipv4_up(&mut harness);
        harness.feed(Event::Renew);
        harness.feed(Event::Stop);
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        assert_eq!(harness.ended(), Some((Failure::Stopped, None)));
        let (_, last, _, _) = harness.discovery_sent().pop().expect("sent");
        assert_eq!(last, Code::Termination, "no PADI after a Stop");
        // While the concentrator's Terminate-Request closes it.
        let mut harness = authenticated();
        ipv4_up(&mut harness);
        harness.control(LCP, code::TERMINATE_REQUEST, 0x77, b"night");
        harness.feed(Event::Stop);
        assert!(harness.fire(Timer::Restart(Protocol::Lcp)));
        assert_eq!(harness.ended(), Some((Failure::Stopped, None)));
        assert_eq!(harness.armed_for(Timer::Redial), None);
    }

    #[test]
    fn a_terminate_request_while_lcp_negotiates_is_answered_and_ends_nothing() {
        let mut harness = Harness::confirmed(settings());
        let (_, ours, data) = harness.last(LCP);
        harness.control(LCP, code::TERMINATE_REQUEST, 0x31, b"not yet");
        assert_eq!(harness.last(LCP), (code::TERMINATE_ACK, 0x31, Vec::new()));
        // The negotiation goes on, and what ends the session later is what
        // it ended by: a refused password, waited out for half a minute.
        harness.control(LCP, code::CONFIGURE_ACK, ours, &data);
        let request = [option_written(5, b"ATOM"), option_written(3, CHAP_MD5)].concat();
        harness.control(LCP, code::CONFIGURE_REQUEST, 0x40, &request);
        super::challenge(&mut harness, 0x21);
        harness.control(CHAP, chap::code::FAILURE, 0x21, b"E=691");
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        let (failure, redial) = harness.ended().expect("ended");
        assert_eq!(
            failure,
            Failure::AuthenticationRefused {
                method: Method::ChapMd5,
                message: "E=691".to_owned()
            }
        );
        assert!(spread(
            redial.expect("a redial"),
            Duration::from_secs(30),
            20
        ));
    }

    #[test]
    fn an_identification_after_an_expiry_says_the_concentrator_listens() {
        let mut harness = Harness::confirmed(settings());
        assert!(harness.fire(Timer::Restart(Protocol::Lcp)));
        let requests = |harness: &Harness| {
            harness
                .sent(LCP, 0)
                .iter()
                .filter(|(code, ..)| *code == code::CONFIGURE_REQUEST)
                .count()
        };
        let before = requests(&harness);
        harness.control(LCP, code::IDENTIFICATION, 0x30, b"\0\0\0\0BNG");
        let request = [option_written(5, b"ATOM"), option_written(3, CHAP_MD5)].concat();
        harness.control(LCP, code::CONFIGURE_REQUEST, 0x40, &request);
        assert_eq!(harness.last(LCP).0, code::CONFIGURE_ACK);
        assert_eq!(requests(&harness), before, "no request of ours early");
        // Without it, the concentrator's request brings ours again at once.
        let mut harness = Harness::confirmed(settings());
        assert!(harness.fire(Timer::Restart(Protocol::Lcp)));
        let before = requests(&harness);
        harness.control(LCP, code::CONFIGURE_REQUEST, 0x40, &request);
        assert_eq!(requests(&harness), before + 1);
    }

    #[test]
    fn a_stray_answer_to_a_request_in_opened_tears_nothing_down() {
        let mut harness = authenticated();
        ipv4_up(&mut harness);
        let (facts, sent) = (harness.facts.len(), harness.ppp.len());
        harness.control(LCP, code::CONFIGURE_ACK, 0x99, b"");
        harness.control(
            LCP,
            code::CONFIGURE_NAK,
            0x99,
            &option_written(1, &[5, 212]),
        );
        harness.control(IPCP, code::CONFIGURE_REJECT, 0x99, b"");
        assert_eq!(harness.facts.len(), facts, "{:?}", &harness.facts[facts..]);
        assert_eq!(harness.ppp.len(), sent);
        assert!(!harness.facts.contains(&Fact::Withdrawn));
    }

    #[test]
    fn a_late_authentication_timer_after_pap_succeeded_sends_no_password() {
        let mut settings = settings();
        settings.authentication = Authentication::ChapAndPap;
        let mut harness = Harness::established(settings, Some(PAP_METHOD));
        // Naked once, asked again: agreed.
        let (_, ours, data) = harness.last(LCP);
        harness.control(LCP, code::CONFIGURE_ACK, ours, &data);
        let request = [option_written(5, b"ATOM"), option_written(3, PAP_METHOD)].concat();
        harness.control(LCP, code::CONFIGURE_REQUEST, 0x42, &request);
        let (_, identifier, _) = harness.last(PAP);
        harness.control(
            PAP,
            pap::code::ACK,
            identifier,
            &pap::write_message(pap::Field::fixed(b"ok")),
        );
        let requests = harness.sent(PAP, 0).len();
        harness.feed(Event::Expired(Timer::Authentication));
        assert_eq!(harness.sent(PAP, 0).len(), requests);
        assert_eq!(harness.armed_for(Timer::Authentication), None);
    }

    #[test]
    fn acknowledged_pap_given_up_by_the_concentrator_is_no_refusal_of_the_policy() {
        let mut settings = settings();
        settings.authentication = Authentication::ChapAndPap;
        let mut harness = Harness::established(settings, Some(PAP_METHOD));
        // PAP Naked once, CHAP suggested; the concentrator says no more.
        let (nak, _, _) = harness.last(LCP);
        assert_eq!(nak, code::CONFIGURE_NAK);
        while harness.fire(Timer::Restart(Protocol::Lcp)) {}
        let (failure, _) = harness.ended().expect("ended");
        assert_eq!(
            failure,
            Failure::Unanswered {
                protocol: Protocol::Lcp
            }
        );
        // Of two methods agreed in one request, CHAP.
        let mut settings = super::settings();
        settings.authentication = Authentication::ChapAndPap;
        let mut harness = Harness::established(settings, Some(PAP_METHOD));
        let both = [
            option_written(5, b"ATOM"),
            option_written(3, PAP_METHOD),
            option_written(3, CHAP_MD5),
            option_written(3, PAP_METHOD),
        ]
        .concat();
        harness.control(LCP, code::CONFIGURE_REQUEST, 0x43, &both);
        assert_eq!(harness.last(LCP).0, code::CONFIGURE_ACK);
        super::challenge(&mut harness, 0x23);
        assert_eq!(harness.last(CHAP).0, chap::code::RESPONSE);
        assert_eq!(harness.sent(PAP, 0).len(), 0, "no PAP request");
    }

    /// Verifies: REQ-NET-129, REQ-NET-132. Technique: boundary. Oracle:
    /// specification. A PADS confirms a session only by an identifier that
    /// names one; nought or 0xffff without an error tag is a refusal, said
    /// with the value: the two values the session type refuses (RFC 2516
    /// sections 4 and 5.4).
    #[test]
    fn a_pads_of_no_session_or_the_reserved_one_is_refused_and_dialled_again_after_a_refusal_s_wait()
     {
        for (session, said) in [(u16::MAX, "0xffff"), (0, "a PADS of session 0")] {
            let mut harness = Harness::new(settings());
            harness.feed(Event::Start);
            let uniq = harness.host_uniq();
            harness.discovered(&offer(AC, &uniq, &[]));
            assert!(harness.fire(Timer::Offers));
            harness.discovered(&confirmation(AC, session, &uniq, &[]));
            assert!(harness.facts.iter().any(|fact| matches!(
                fact,
                Fact::Noted(atomos_network_pppoe::Notice::Refused { text, .. })
                    if text.contains(said)
            )));
            let (failure, redial) = harness.ended().expect("ended");
            assert!(
                matches!(failure, Failure::SessionRefused { .. }),
                "{failure:?}"
            );
            assert!(spread(
                redial.expect("dialled again"),
                Duration::from_secs(30),
                20
            ));
            assert!(
                !harness
                    .facts
                    .iter()
                    .any(|fact| matches!(fact, Fact::Discovered(_)))
            );
            assert!(harness.fire(Timer::Redial));
            let (_, last, _, _) = harness.discovery_sent().pop().expect("sent");
            assert_eq!(last, Code::Initiation);
        }
    }

    #[test]
    fn offers_in_the_window_are_one_a_concentrator_and_bounded() {
        // A larger payload asked for: an offer that agrees to it is chosen
        // over the first, where it was kept.
        let payload = 1500_u16.to_be_bytes();
        let agreeing = [Tag {
            kind: tag::PPP_MAX_PAYLOAD,
            value: &payload,
        }];
        let other = |last: u8| [2, 0, 0, 0, 1, last];
        let chosen = |repeated: usize, others: u8| {
            let mut settings = settings();
            settings.larger_payload = true;
            let mut harness = Harness::new(settings);
            harness.feed(Event::Start);
            let uniq = harness.host_uniq();
            for _ in 0..repeated {
                harness.discovered(&offer(AC, &uniq, &[]));
            }
            for last in 0..others {
                harness.discovered(&offer(other(last), &uniq, &[]));
            }
            harness.discovered(&offer(other(0xff), &uniq, &agreeing));
            assert!(harness.fire(Timer::Offers));
            let (to, code, _, _) = harness.discovery_sent().pop().expect("sent");
            assert_eq!(code, Code::Request);
            to
        };
        // One concentrator's fifty offers are one: the agreeing offer, the
        // sixteenth concentrator's, is kept and chosen.
        assert_eq!(chosen(50, 14), other(0xff));
        // Past sixteen concentrators, no more are kept.
        assert_eq!(chosen(1, 15), AC);
    }
}

/// What the independent review of 2026-12-21 found, each held by a test
/// that fails without its fix. IPCP given up on a dual-stack line is held
/// by `client.rs`'s `network` tests.
mod reviewed_again {
    use std::collections::BTreeSet;

    use super::{
        AC, Action, Authentication, CHAP, CHAP_MD5, Code, Duration, Event, Fact, Failure, HOST,
        Harness, LCP, Notice, PAP, PAP_METHOD, PASSWORD, SESSION, Tag, Timer, challenge, chap,
        code, concentrator_request, confirmation, ipv4_up, offer, option_written, printed,
        settings, tag, termination,
    };

    /// A session `AC` confirmed for settings that offer a larger payload,
    /// its offers carrying `tags`, brought to carrying IP.
    fn carrying(tags: &[Tag<'_>]) -> Harness {
        let mut settings = settings();
        settings.larger_payload = true;
        let mut harness = Harness::new(settings);
        harness.feed(Event::Start);
        let uniq = harness.host_uniq();
        harness.discovered(&offer(AC, &uniq, tags));
        assert!(harness.fire(Timer::Offers));
        harness.discovered(&confirmation(AC, SESSION.get(), &uniq, tags));
        harness.lcp_open(Some(CHAP_MD5));
        challenge(&mut harness, 0x21);
        harness.control(CHAP, chap::code::SUCCESS, 0x21, b"");
        ipv4_up(&mut harness);
        harness
    }

    /// The session renewed, and `AC` offering again with `tags`: whether
    /// the client waited for others' offers.
    fn renewed_waits(harness: &mut Harness, tags: &[Tag<'_>]) -> bool {
        harness.feed(Event::Renew);
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        let uniq = harness.host_uniq();
        harness.discovered(&offer(AC, &uniq, tags));
        harness.armed_for(Timer::Offers).is_some()
    }

    #[test]
    fn a_preferred_concentrator_that_refuses_a_larger_payload_is_said_and_asked_at_once() {
        // A line whose concentrator never agrees to RFC 4638: said at its
        // session, and its renewal waits for no one.
        let mut harness = carrying(&[]);
        assert!(
            harness
                .facts
                .contains(&Fact::Noted(Notice::LargerPayloadRefused))
        );
        assert!(!renewed_waits(&mut harness, &[]), "no window at a renewal");
        let (to, code, _, _) = harness.discovery_sent().pop().expect("sent");
        assert_eq!((to, code), (AC, Code::Request));
        // One that agreed, and no longer does: still asked at once, and the
        // refusal said at its new session.
        let payload = 1500_u16.to_be_bytes();
        let agreeing = [Tag {
            kind: tag::PPP_MAX_PAYLOAD,
            value: &payload,
        }];
        let mut harness = carrying(&agreeing);
        assert!(
            !harness
                .facts
                .contains(&Fact::Noted(Notice::LargerPayloadRefused))
        );
        assert!(!renewed_waits(&mut harness, &[]));
        let uniq = harness.host_uniq();
        harness.discovered(&confirmation(AC, SESSION.get(), &uniq, &[]));
        assert_eq!(
            harness.facts.last(),
            Some(&Fact::Noted(Notice::LargerPayloadRefused))
        );
    }

    /// The review's finding 4: answered, not fixed -- LCP leaving Opened
    /// forgets the refusal (`renegotiated`) before the ending is named;
    /// held here, should that change.
    #[test]
    fn a_method_refused_on_the_way_to_an_open_lcp_names_no_later_ending() {
        let mut harness = Harness::confirmed(settings());
        let (_, identifier, data) = harness.last(LCP);
        harness.control(LCP, code::CONFIGURE_ACK, identifier, &data);
        // Unacknowledged PAP, insisted on: Naked, then Rejected; the
        // concentrator asks for no method at all, and LCP opens.
        let pap = concentrator_request(&option_written(3, PAP_METHOD));
        for identifier in 0..6 {
            harness.control(LCP, code::CONFIGURE_REQUEST, identifier, &pap);
        }
        assert_eq!(harness.last(LCP).0, code::CONFIGURE_REJECT);
        harness.control(LCP, code::CONFIGURE_REQUEST, 7, &concentrator_request(&[]));
        assert_eq!(harness.last(LCP).0, code::CONFIGURE_ACK);
        ipv4_up(&mut harness);
        assert!(matches!(harness.facts.last(), Some(Fact::Ipv4(_))));
        // A day later, the concentrator's PADT: its own ending, dialled
        // again at once -- not a refusal, waited for half a minute.
        harness.wait(Duration::from_hours(24));
        harness.discovered(&termination(AC, SESSION.get()));
        assert_eq!(
            harness.ended(),
            Some((Failure::EndedByConcentrator, Some(Duration::ZERO)))
        );
    }

    #[test]
    fn a_pap_request_is_sent_and_never_printed_with_its_password() {
        let mut settings = settings();
        settings.authentication = Authentication::ChapAndPap;
        let mut harness = Harness::established(settings, Some(PAP_METHOD));
        // Asked again after the Nak: agreed, LCP opens, the request goes.
        let pap = concentrator_request(&option_written(3, PAP_METHOD));
        let actions = harness.control(LCP, code::CONFIGURE_REQUEST, 0x41, &pap);
        let request = actions
            .iter()
            .find_map(|action| match action {
                Action::SendPpp(packet)
                    if packet.bytes().starts_with(&PAP.number().to_be_bytes()) =>
                {
                    Some(packet)
                }
                _ => None,
            })
            .expect("the PAP request");
        assert!(
            request
                .bytes()
                .windows(PASSWORD.len())
                .any(|window| window == PASSWORD)
        );
        let said = format!("{actions:?}");
        assert!(!said.contains(&printed(PASSWORD)), "{said}");
        assert!(
            said.contains("Packet { protocol: 0xc023, length: "),
            "{said}"
        );
        // Sent again on its timer: printed as little.
        let actions = harness.feed(Event::Expired(Timer::Authentication));
        assert!(!format!("{actions:?}").contains(&printed(PASSWORD)));
    }

    #[test]
    fn a_client_is_printed_with_its_password_withheld() {
        // Requirement: a password is never printed (decision 0156), the
        // client's bounded credentials included. Technique: partition (the
        // client as made from settings); oracle: specification -- the
        // account printed, the password's bytes nowhere.
        let client = atomos_network_pppoe::Client::new(settings()).expect("a client");
        let said = format!("{client:?}");
        assert!(!said.contains(&printed(PASSWORD)), "{said}");
        assert!(said.contains("withheld"), "{said}");
    }

    #[test]
    fn refusals_in_discovery_are_said_once_a_concentrator_and_a_bounded_few_a_round() {
        let mut harness = Harness::new(settings());
        harness.feed(Event::Start);
        let uniq = harness.host_uniq();
        let busy = [Tag {
            kind: tag::GENERIC_ERROR,
            value: b"busy",
        }];
        let refusals = |harness: &Harness| {
            harness
                .facts
                .iter()
                .filter(|fact| matches!(fact, Fact::Noted(Notice::Refused { .. })))
                .count()
        };
        for _ in 0..50 {
            harness.discovered(&offer(AC, &uniq, &busy));
        }
        assert_eq!(refusals(&harness), 1, "one concentrator, said once");
        for last in 0..40 {
            harness.discovered(&offer([2, 0, 0, 0, 2, last], &uniq, &busy));
        }
        assert_eq!(refusals(&harness), 16, "a bounded few a round");
        // A new round -- the PADR unanswered, a fresh Host-Uniq -- says a
        // refusal again.
        harness.discovered(&offer([2, 0, 0, 0, 3, 1], &uniq, &[]));
        assert!(harness.fire(Timer::Offers));
        while harness.fire(Timer::Discovery) {
            if harness.host_uniq() != uniq {
                break;
            }
        }
        let fresh = harness.host_uniq();
        assert_ne!(fresh, uniq);
        harness.discovered(&offer(AC, &fresh, &busy));
        assert_eq!(refusals(&harness), 17);
        let _ = HOST;
    }

    #[test]
    fn every_round_of_a_long_discovery_draws_a_host_uniq_never_seen_before() {
        let mut harness = Harness::new(settings());
        harness.feed(Event::Start);
        let mut seen = BTreeSet::new();
        for _ in 0..64 {
            let uniq = harness.host_uniq();
            assert!(seen.insert(uniq.clone()), "{uniq:02x?} again");
            harness.discovered(&offer(AC, &uniq, &[]));
            assert!(harness.fire(Timer::Offers));
            // Three PADRs unanswered: discovery begun again.
            for _ in 0..3 {
                assert!(harness.fire(Timer::Discovery));
            }
        }
        assert_eq!(seen.len(), 64);
    }
}

/// What the self-review of the second review's fixes found, each held by a
/// test that fails without its fix. A refusing PADS is held by
/// `client.rs`'s discovery tests and by `reviewed`'s reserved session; the
/// preferred concentrator taken whatever it agrees to, by `reviewed_again`.
mod self_reviewed {
    use super::{
        AC, Authentication, Code, Duration, Event, Fact, Failure, Harness, IPCP, LCP, PAP_METHOD,
        Tag, Timer, authenticated, code, concentrator_request, ipv4_up, option_written, settings,
        tag,
    };

    #[test]
    fn acknowledged_pap_s_one_nak_is_spent_only_when_a_nak_is_sent() {
        let mut settings = settings();
        settings.authentication = Authentication::ChapAndPap;
        let mut harness = Harness::confirmed(settings);
        let (_, identifier, data) = harness.last(LCP);
        harness.control(LCP, code::CONFIGURE_ACK, identifier, &data);
        // PAP beside an option that is Rejected: the Reject suggests
        // nothing, so PAP asked alone next is Naked toward CHAP.
        let both =
            concentrator_request(&[option_written(8, &[]), option_written(3, PAP_METHOD)].concat());
        harness.control(LCP, code::CONFIGURE_REQUEST, 1, &both);
        assert_eq!(
            harness.last(LCP),
            (code::CONFIGURE_REJECT, 1, option_written(8, &[]))
        );
        let pap = concentrator_request(&option_written(3, PAP_METHOD));
        harness.control(LCP, code::CONFIGURE_REQUEST, 2, &pap);
        assert_eq!(
            harness.last(LCP).0,
            code::CONFIGURE_NAK,
            "CHAP offered first"
        );
        harness.control(LCP, code::CONFIGURE_REQUEST, 3, &pap);
        assert_eq!(harness.last(LCP).0, code::CONFIGURE_ACK);
    }

    #[test]
    fn an_offer_carrying_the_service_in_any_of_its_service_name_tags_is_taken() {
        let mut settings = settings();
        settings.service = b"internet".to_vec();
        let mut harness = Harness::new(settings);
        harness.feed(Event::Start);
        let uniq = harness.host_uniq();
        let offer = super::common::from_concentrator(
            AC,
            Code::Offer,
            0,
            &[
                Tag {
                    kind: tag::AC_NAME,
                    value: b"BNG-1",
                },
                Tag {
                    kind: tag::SERVICE_NAME,
                    value: b"voip",
                },
                Tag {
                    kind: tag::SERVICE_NAME,
                    value: b"internet",
                },
                Tag {
                    kind: tag::HOST_UNIQ,
                    value: &uniq,
                },
            ],
        );
        harness.discovered(&offer);
        assert!(harness.armed_for(Timer::Offers).is_some());
    }

    #[test]
    fn a_start_while_a_stopped_session_closes_dials_once_it_has_closed() {
        let mut harness = authenticated();
        ipv4_up(&mut harness);
        harness.feed(Event::Stop);
        harness.feed(Event::Start);
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        assert_eq!(
            harness.ended(),
            Some((Failure::Stopped, Some(Duration::ZERO)))
        );
        let (_, last, _, _) = harness.discovery_sent().pop().expect("sent");
        assert_eq!(last, Code::Initiation);
        // A Stop after the Start is the last word: stopped.
        let mut harness = authenticated();
        harness.feed(Event::Stop);
        harness.feed(Event::Start);
        harness.feed(Event::Stop);
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        assert_eq!(harness.ended(), Some((Failure::Stopped, None)));
    }

    #[test]
    fn a_renewal_while_lcp_negotiates_a_refused_method_dials_again_at_once() {
        let mut harness = Harness::confirmed(settings());
        let (_, identifier, data) = harness.last(LCP);
        harness.control(LCP, code::CONFIGURE_ACK, identifier, &data);
        let pap = concentrator_request(&option_written(3, PAP_METHOD));
        harness.control(LCP, code::CONFIGURE_REQUEST, 1, &pap);
        assert_eq!(harness.last(LCP).0, code::CONFIGURE_NAK);
        harness.feed(Event::Renew);
        assert_eq!(harness.last(LCP).0, code::TERMINATE_REQUEST);
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        assert_eq!(
            harness.ended(),
            Some((Failure::Renewed, Some(Duration::ZERO)))
        );
    }

    #[test]
    fn a_name_server_naked_to_nothing_after_one_was_suggested_is_not_said() {
        let mut harness = authenticated();
        let (_, identifier, _) = harness.last(IPCP);
        let suggested = [
            option_written(3, &[203, 0, 113, 2]),
            option_written(129, &[198, 51, 100, 53]),
        ]
        .concat();
        harness.control(IPCP, code::CONFIGURE_NAK, identifier, &suggested);
        let (_, identifier, _) = harness.last(IPCP);
        harness.control(
            IPCP,
            code::CONFIGURE_NAK,
            identifier,
            &option_written(129, &[0; 4]),
        );
        let (_, identifier, data) = harness.last(IPCP);
        harness.control(IPCP, code::CONFIGURE_ACK, identifier, &data);
        harness.control(
            IPCP,
            code::CONFIGURE_REQUEST,
            0x50,
            &option_written(3, &[203, 0, 113, 1]),
        );
        let Some(Fact::Ipv4(agreed)) = harness.facts.last() else {
            panic!("IPv4 up: {:?}", harness.facts.last());
        };
        assert!(agreed.name_servers.is_empty(), "{agreed:?}");
    }

    #[test]
    fn rejects_quote_no_more_than_the_concentrator_s_mru() {
        let mut harness = Harness::confirmed(settings());
        let (_, identifier, data) = harness.last(LCP);
        harness.control(LCP, code::CONFIGURE_ACK, identifier, &data);
        let small = concentrator_request(&option_written(1, &600_u16.to_be_bytes()));
        harness.control(LCP, code::CONFIGURE_REQUEST, 1, &small);
        assert_eq!(harness.last(LCP).0, code::CONFIGURE_ACK);
        let long = vec![0x55; 1400];
        harness.feed(Event::Ppp(&atomos_pppoe::ppp::write(
            atomos_pppoe::ppp::Protocol::fixed::<0x4021>(),
            &long,
        )));
        let (code, _, data) = harness.last(LCP);
        assert_eq!((code, data.len()), (code::PROTOCOL_REJECT, 600 - 4));
        harness.control(LCP, atomos_pppoe::ppp::control::Code::new(0x0f), 7, &long);
        let (code, _, data) = harness.last(LCP);
        assert_eq!((code, data.len()), (code::CODE_REJECT, 600 - 4));
    }
}

mod breakers {
    use super::{
        AC, CHAP, CHAP_MD5, Code, Event, Fact, Failure, HOST, Harness, IPCP, LCP, MS_CHAP_V1,
        Method, PAP, PAP_METHOD, ROGUE, SESSION, Tag, Timer, authenticated, code,
        concentrator_request, confirmation, ethernet, offer, option_written, pap, settings, tag,
        termination,
    };

    #[test]
    fn a_rogue_concentrator_is_not_taken_where_another_is_named_or_was_chosen() {
        let mut settings = settings();
        settings.concentrator = Some(b"BNG-1".to_vec());
        let mut harness = Harness::new(settings);
        harness.feed(Event::Start);
        let uniq = harness.host_uniq();
        // It saw the PADI -- a broadcast -- and offers first, under its own
        // name: passed by.
        let named = |name: &'static [u8]| {
            super::common::from_concentrator(
                ROGUE,
                Code::Offer,
                0,
                &[
                    Tag {
                        kind: tag::AC_NAME,
                        value: name,
                    },
                    Tag {
                        kind: tag::HOST_UNIQ,
                        value: &uniq,
                    },
                ],
            )
        };
        harness.discovered(&named(b"EVIL"));
        assert_eq!(harness.armed_for(Timer::Offers), None);
        harness.discovered(&offer(AC, &uniq, &[]));
        assert!(harness.fire(Timer::Offers));
        // A PADS from it, or one with another Host-Uniq: passed by.
        harness.discovered(&confirmation(ROGUE, 0x99, &uniq, &[]));
        harness.discovered(&confirmation(AC, 0x99, b"guessed!", &[]));
        assert!(
            !harness
                .facts
                .iter()
                .any(|fact| matches!(fact, Fact::Discovered(_)))
        );
        harness.discovered(&confirmation(AC, SESSION.get(), &uniq, &[]));
        assert!(matches!(
            harness.facts.last(),
            Some(Fact::Discovered(established)) if established.concentrator == AC
                && established.session == SESSION
        ));
        // In the session, its frames are not the concentrator's: the
        // driver passes them by, and its PADT ends nothing.
        harness.discovered(&termination(ROGUE, SESSION.get()));
        assert_eq!(harness.ended(), None);
    }

    #[test]
    fn a_forged_padt_ends_nothing_and_only_the_concentrators_own_ends_the_session() {
        let mut harness = authenticated();
        let forged = |to: ethernet::Address, from, session| {
            ethernet::write(
                to,
                from,
                ethernet::PPPOE_DISCOVERY,
                &atomos_pppoe::discovery::write(Code::Termination, session, &[]),
            )
        };
        for frame in [
            forged(HOST, ROGUE, SESSION.get()),
            forged(HOST, AC, SESSION.get() + 1),
            forged(ethernet::BROADCAST, AC, SESSION.get()),
            forged([0x52, 0x54, 0, 0, 3, 2], AC, SESSION.get()),
            ethernet::write(
                HOST,
                AC,
                ethernet::PPPOE_SESSION,
                &atomos_pppoe::discovery::write(Code::Termination, SESSION.get(), &[]),
            ),
            super::common::from_concentrator(AC, Code::Offer, SESSION.get(), &[]),
            ethernet::write(HOST, AC, ethernet::PPPOE_DISCOVERY, b"\x11\xa7"),
            vec![0; 3],
        ] {
            harness.discovered(&frame);
            assert_eq!(harness.ended(), None, "{frame:02x?}");
        }
        harness.discovered(&termination(AC, SESSION.get()));
        assert_eq!(
            harness.ended().map(|(failure, _)| failure),
            Some(Failure::EndedByConcentrator)
        );
    }

    #[test]
    fn a_concentrator_cannot_talk_chap_down_to_pap_or_ms_chap_or_past_the_method() {
        let mut harness = authenticated();
        super::ipv4_up(&mut harness);
        // LCP again, asking for PAP and then MS-CHAPv1: CHAP suggested each
        // time, and the password never sent.
        for method in [PAP_METHOD, MS_CHAP_V1, PAP_METHOD] {
            harness.control(
                LCP,
                code::CONFIGURE_REQUEST,
                0x41,
                &concentrator_request(&option_written(3, method)),
            );
            let (code, _, data) = harness.last(LCP);
            assert_eq!(
                (code, data),
                (code::CONFIGURE_NAK, option_written(3, CHAP_MD5))
            );
        }
        assert_eq!(harness.sent(PAP, 0), []);
        // The method agreed is CHAP: a PAP Ack, an IPCP request before the
        // CHAP Success, open nothing.
        let mut harness = super::Harness::established(settings(), Some(CHAP_MD5));
        harness.control(
            PAP,
            pap::code::ACK,
            0,
            &pap::write_message(pap::Field::fixed(b"in")),
        );
        harness.control(
            IPCP,
            code::CONFIGURE_REQUEST,
            1,
            &option_written(3, &[203, 0, 113, 1]),
        );
        harness.control(IPCP, code::CONFIGURE_ACK, 1, &[]);
        assert_eq!(harness.sent(IPCP, 0), []);
        assert!(
            !harness
                .facts
                .iter()
                .any(|fact| matches!(fact, Fact::Authenticated { .. }))
        );
        // A Success before any challenge is no success either.
        harness.control(CHAP, super::chap::code::SUCCESS, 0, b"in");
        assert_eq!(harness.sent(IPCP, 0), []);
        // A failed session names the method it was refused by.
        assert!(
            Failure::MethodRefused {
                method: Method::MsChapV1
            }
            .to_string()
            .contains("MS-CHAPv1 is never agreed to")
        );
    }

    #[test]
    fn an_lcp_that_never_agrees_is_given_up_after_its_bound() {
        // The concentrator Naks our every request with another MRU.
        let mut harness = Harness::confirmed(settings());
        for round in 0..40_u16 {
            if harness.ended().is_some() {
                break;
            }
            let (_, identifier, _) = harness.last(LCP);
            let mru = 1300 + round % 2 * 100;
            harness.control(
                LCP,
                code::CONFIGURE_NAK,
                identifier,
                &option_written(1, &mru.to_be_bytes()),
            );
        }
        while harness.fire(Timer::Restart(super::Protocol::Lcp)) {}
        let (failure, _) = harness.ended().expect("given up");
        assert_eq!(
            failure,
            Failure::Unconverged {
                protocol: super::Protocol::Lcp
            }
        );
        assert_eq!(
            failure.to_string(),
            "LCP did not agree within 30 requests and refusals"
        );
        assert!(harness.sent(LCP, 0).len() <= 40);

        // It asks for what we Nak, over and over: Rejected after five, and
        // given up all the same.
        let mut harness = Harness::confirmed(settings());
        let mut answers = Vec::new();
        for identifier in 0..40 {
            if harness.ended().is_some() {
                break;
            }
            harness.control(
                LCP,
                code::CONFIGURE_REQUEST,
                identifier,
                &option_written(1, &[0x10, 0]),
            );
            answers.push(harness.last(LCP).0);
        }
        while harness.fire(Timer::Restart(super::Protocol::Lcp)) {}
        let (nak, reject) = (code::CONFIGURE_NAK, code::CONFIGURE_REJECT);
        assert_eq!(answers[..6], [nak, nak, nak, nak, nak, reject]);
        assert!(harness.ended().is_some_and(|(failure, _)| failure
            == Failure::Unconverged {
                protocol: super::Protocol::Lcp
            }));
    }

    #[test]
    fn a_looped_back_line_is_found_by_its_magic_number_and_ended() {
        // Every packet the client sends comes back to it.
        let mut harness = Harness::confirmed(settings());
        let mut fed = 0;
        while harness.ended().is_none() && fed < harness.ppp.len().min(40) {
            let packet = harness.ppp[fed].clone();
            fed += 1;
            harness.feed(Event::Ppp(&packet));
        }
        let (failure, _) = harness.ended().expect("ended");
        assert_eq!(failure, Failure::LoopedBack);
        assert_eq!(
            failure.to_string(),
            "the link is looped back: our own magic number came back"
        );

        // Open, its echoes come back with our magic number: as replies, and
        // as requests -- found before the watch's patience, here ten echoes,
        // runs out.
        let mut settings = settings();
        settings.watch.failures = 10;
        let mut harness = Harness::established(settings, Some(CHAP_MD5));
        super::challenge(&mut harness, 0x21);
        harness.control(CHAP, super::chap::code::SUCCESS, 0x21, b"");
        for round in 0..5 {
            assert_eq!(harness.ended(), None);
            assert!(harness.fire(Timer::Echo));
            let (_, identifier, data) = harness.last(LCP);
            let looped = if round % 2 == 0 {
                code::ECHO_REPLY
            } else {
                code::ECHO_REQUEST
            };
            harness.control(LCP, looped, identifier, &data);
        }
        assert_eq!(harness.last(LCP).0, code::TERMINATE_REQUEST);
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        assert_eq!(
            harness.ended().map(|(failure, _)| failure),
            Some(Failure::LoopedBack)
        );
    }
}

/// Whatever a concentrator sends and whenever the timers expire, the client
/// holds to what it may never do.
mod properties {
    use atomos_network_plan::Authentication;
    use atomos_network_pppoe::{Event, Fact, Failure, Timer};
    use proptest::collection::vec;
    use proptest::prelude::{any, proptest};
    use proptest::sample::select;

    use super::{
        AC, CHAP, CHAP_MD5, Code, Duration, EAP_METHOD, HOST, Harness, IPCP, LCP, MS_CHAP_V1,
        MS_CHAP_V2, PAP, PAP_METHOD, PASSWORD, Tag, chap, code, ethernet, option_written, pap,
        printed, settings, tag,
    };

    /// The timers an event may expire.
    const TIMERS: [Timer; 9] = [
        Timer::Discovery,
        Timer::Offers,
        Timer::Restart(super::Protocol::Lcp),
        Timer::Restart(super::Protocol::Ipcp),
        Timer::Authentication,
        Timer::Echo,
        Timer::Probe,
        Timer::Stable,
        Timer::Redial,
    ];

    /// The kinds of event, a concentrator's steps that carry a session on
    /// weighted above the rest, so that sequences reach the method and
    /// IPCP rather than end in discovery.
    const KINDS: [u8; 25] = [
        0, 1, 2, 3, 3, 4, 4, 5, 6, 7, 8, 8, 8, 9, 9, 9, 10, 10, 11, 11, 12, 13, 13, 13, 14,
    ];

    /// The methods a concentrator's request may ask for.
    const METHODS: [&[u8]; 5] = [CHAP_MD5, PAP_METHOD, MS_CHAP_V1, MS_CHAP_V2, EAP_METHOD];

    /// The last Configure-Request of `protocol` the client sent, where it
    /// sent one: its identifier and options.
    fn requested(
        harness: &Harness,
        protocol: atomos_pppoe::ppp::Protocol,
    ) -> Option<(u8, Vec<u8>)> {
        harness
            .sent(protocol, 0)
            .into_iter()
            .rev()
            .find(|(code, ..)| *code == code::CONFIGURE_REQUEST)
            .map(|(_, identifier, data)| (identifier, data))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Events of every kind in any order, a concentrator's answers
        /// among them that carry a session through LCP, the method and
        /// IPCP: never a panic; the password only in a PAP request, and
        /// only where PAP is acknowledged, and never in what an action
        /// prints; never a wait longer than five minutes, or the half hour
        /// and its spread after a DS-Lite line.
        #[test]
        fn no_sequence_of_events_sends_the_password_or_waits_too_long(
            acknowledged in any::<bool>(),
            events in vec((select(KINDS.to_vec()), any::<u8>(), vec(any::<u8>(), 0..24)), 0..64)
        ) {
            let mut settings = settings();
            settings.authentication = if acknowledged {
                Authentication::ChapAndPap
            } else {
                Authentication::Chap
            };
            let mut harness = Harness::new(settings);
            let (mut seen, mut sent) = (0, 0);
            harness.feed(Event::Start);
            for (kind, argument, body) in events {
                // The Host-Uniq of the last PADI or PADR: a PADT, sent last
                // when the session ended, carries none.
                let uniq = harness
                    .discovery_sent()
                    .into_iter()
                    .rev()
                    .find_map(|(_, _, _, tags)| {
                        tags.into_iter()
                            .find(|(kind, _)| *kind == tag::HOST_UNIQ)
                            .map(|(_, value)| value)
                    })
                    .expect("a PADI was sent first");
                match kind {
                    0 => {
                        harness.feed(Event::Expired(TIMERS[usize::from(argument) % TIMERS.len()]));
                    }
                    1 => {
                        harness.feed(Event::EchoDue {
                            received_idle: Duration::from_secs(u64::from(argument)),
                        });
                    }
                    2 => {
                        harness.feed(Event::Ppp(&body));
                    }
                    3 | 4 => {
                        let code = if kind == 3 { Code::Offer } else { Code::Confirmation };
                        let tags = [
                            Tag { kind: tag::AC_NAME, value: b"BNG" },
                            Tag { kind: tag::HOST_UNIQ, value: &uniq },
                        ];
                        // Mostly the session a concentrator would give.
                        let session = if argument < 200 { super::SESSION.get() } else { u16::from(argument) };
                        let packet = atomos_pppoe::discovery::write(code, session, &tags);
                        let frame = ethernet::write(HOST, AC, ethernet::PPPOE_DISCOVERY, &packet);
                        harness.discovered(&frame);
                    }
                    5 => {
                        harness.feed(Event::Stop);
                    }
                    6 => {
                        harness.feed(Event::Start);
                    }
                    7 => {
                        harness.feed(Event::Renew);
                    }
                    8 => {
                        // The concentrator acknowledges our last request.
                        let protocol = if argument % 2 == 0 { LCP } else { IPCP };
                        if let Some((identifier, data)) = requested(&harness, protocol) {
                            harness.control(protocol, code::CONFIGURE_ACK, identifier, &data);
                        }
                    }
                    9 => {
                        // The concentrator's own LCP request, asking for a
                        // method.
                        let method = METHODS[usize::from(argument) % METHODS.len()];
                        let request = [option_written(5, b"ATOM"), option_written(3, method)].concat();
                        harness.control(LCP, code::CONFIGURE_REQUEST, argument, &request);
                    }
                    10 => {
                        let value = [argument; 16];
                        let data = chap::write(chap::Value::fixed(&value), chap::Name::fixed(b"BNG"));
                        harness.control(CHAP, chap::code::CHALLENGE, argument, &data);
                    }
                    11 => {
                        let (answer, message) = if argument % 2 == 0 {
                            (chap::code::SUCCESS, b"ok".to_vec())
                        } else {
                            (pap::code::ACK, pap::write_message(pap::Field::fixed(b"ok")))
                        };
                        let protocol = if argument % 4 < 2 { CHAP } else { PAP };
                        harness.control(protocol, answer, argument, &message);
                    }
                    12 => {
                        // The concentrator's IPCP request, its address.
                        let address = option_written(3, &[203, 0, 113, 1]);
                        harness.control(IPCP, code::CONFIGURE_REQUEST, argument, &address);
                    }
                    13 => {
                        // The window for offers, or the method's wait, over.
                        let timer = if argument % 2 == 0 { Timer::Offers } else { Timer::Authentication };
                        harness.fire(timer);
                    }
                    _ => {
                        // The concentrator's IPv6CP request, or its refusal
                        // of IPCP.
                        if argument % 2 == 0 {
                            harness.control(atomos_pppoe::ppp::protocol::IPV6CP, code::CONFIGURE_REQUEST, argument, &body);
                        } else {
                            harness.control(LCP, code::PROTOCOL_REJECT, argument, &IPCP.number().to_be_bytes());
                        }
                    }
                }
                assert!(!harness.printed.contains(&printed(PASSWORD)), "the password printed");
                for fact in &harness.facts[seen..] {
                    if let Fact::Ended { failure, redial: Some(redial), .. } = fact {
                        let most = if *failure == Failure::Ipv6Only {
                            Duration::from_mins(36)
                        } else {
                            Duration::from_mins(5)
                        };
                        assert!(*redial <= most, "{failure:?} {redial:?}");
                    }
                }
                seen = harness.facts.len();
                for packet in &harness.ppp[sent..] {
                    if packet.windows(PASSWORD.len()).any(|window| window == PASSWORD) {
                        let read = atomos_pppoe::ppp::read(packet).expect("a PPP packet");
                        assert_eq!(read.protocol, PAP);
                        assert!(acknowledged, "the password in an unacknowledged PAP request");
                    }
                }
                sent = harness.ppp.len();
            }
        }
    }
}
