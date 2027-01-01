// SPDX-License-Identifier: Apache-2.0

//! The client through its public face, event by event, against a
//! concentrator these tests play frame by frame: the settings it refuses,
//! discovery and its choices, the owner's policy for the method (A-7,
//! M4.29), LCP, the watch, the probe of a larger payload, IPCP, and IPv6CP
//! refused.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_cryptography::chap as md5;
use atomos_network_plan::{Authentication, PAP_ACKNOWLEDGEMENT};
use atomos_network_pppoe::{
    Client, Error, Established, Event, Fact, Failure, Ipv4, Notice, Protocol, STABLE, Timer, Watch,
};
use atomos_packet::ethernet;
use atomos_pppoe::discovery::{Code, Tag, tag};
use atomos_pppoe::ppp::control::code;
use atomos_pppoe::ppp::protocol::{CHAP, EAP, IPCP, IPV6CP, LCP, PAP};
use atomos_pppoe::ppp::{Method, chap, options, pap};

use crate::common::{
    AC, ACCOUNT, CHAP_MD5, EAP_METHOD, HOST, Harness, MS_CHAP_V1, MS_CHAP_V2, PAP_METHOD, PASSWORD,
    ROGUE, SESSION, authenticated, challenge, concentrator_request, confirmation, control_write,
    interval, ipv4_up, left_behind, offer, option_written, settings, spread, termination,
};

/// The Compression Control Protocol (RFC 1962), which a session refuses as
/// any protocol it does not speak.
const CCP: atomos_pppoe::ppp::Protocol = atomos_pppoe::ppp::Protocol::fixed::<0x80fd>();

mod settings_refused {
    use super::{Client, Duration, Error, Watch, settings};

    #[test]
    fn settings_no_session_can_be_dialled_with_are_refused_saying_why() {
        let refused = |change: fn(&mut atomos_network_pppoe::Settings)| {
            let mut settings = settings();
            change(&mut settings);
            Client::new(settings).err()
        };
        assert_eq!(
            refused(|settings| settings.account = vec![b'a'; 256]),
            Some(Error::Account { length: 256 })
        );
        assert_eq!(
            refused(|settings| settings.password = atomos_secret::bytes(&[b'p'; 300])),
            Some(Error::Password { length: 300 })
        );
        assert_eq!(
            refused(|settings| settings.service = vec![b's'; 1401]),
            Some(Error::Service { length: 1401 })
        );
        let watch = |interval, failures| {
            let mut settings = settings();
            settings.watch = Watch { interval, failures };
            Client::new(settings).err()
        };
        assert!(matches!(
            watch(Duration::ZERO, 3),
            Some(Error::Watch { .. })
        ));
        assert!(matches!(
            watch(Duration::from_secs(30), 0),
            Some(Error::Watch { .. })
        ));
        // The longest account and password PAP's length bytes say are
        // dialled with (RFC 1334 section 2.2.1): boundary, 255 and 256.
        assert!(refused(|settings| settings.account = vec![b'a'; 255]).is_none());
        assert!(
            refused(|settings| settings.password = atomos_secret::bytes(&[b'p'; 255])).is_none()
        );
        assert_eq!(
            refused(|settings| settings.password = atomos_secret::bytes(&[b'p'; 256])),
            Some(Error::Password { length: 256 })
        );
        for (error, said) in [
            (
                Error::Account { length: 256 },
                "a PPPoE account of 256 bytes: a session carries 255 at the most",
            ),
            (
                Error::Password { length: 300 },
                "a PPPoE password of 300 bytes: a session carries 255 at the most",
            ),
            (
                Error::Service { length: 1401 },
                "a PPPoE service name of 1401 bytes: a PADI holds 1400 at the most",
            ),
            (
                Error::Watch {
                    interval: Duration::ZERO,
                    failures: 0,
                },
                "a PPP link watched every 0ns and dead after 0 unanswered echoes: at least a \
                 second, and at least one",
            ),
        ] {
            assert_eq!(error.to_string(), said);
        }
    }
}

mod discovery {
    use super::{
        AC, Code, Duration, Event, Fact, Failure, HOST, Harness, Notice, ROGUE, SESSION, Tag,
        Timer, confirmation, ethernet, left_behind, offer, settings, spread, tag, termination,
    };

    #[test]
    fn a_padi_asks_for_any_service_with_a_fresh_host_uniq_and_waits_twice_as_long_each_time() {
        let mut harness = Harness::new(settings());
        harness.feed(Event::Start);
        // Started twice is started once.
        harness.feed(Event::Start);
        let sent = harness.discovery_sent();
        assert_eq!(sent.len(), 1);
        let (to, code, session, tags) = &sent[0];
        assert_eq!(
            (*to, *code, *session),
            (ethernet::BROADCAST, Code::Initiation, 0)
        );
        assert_eq!(tags[0], (tag::SERVICE_NAME, Vec::new()));
        assert_eq!((tags[1].0, tags[1].1.len()), (tag::HOST_UNIQ, 8));
        assert_eq!(tags.len(), 2, "no PPP-Max-Payload where none is offered");
        let uniq = harness.host_uniq();
        let mut waits = Vec::new();
        for _ in 0..7 {
            waits.push(harness.armed_for(Timer::Discovery).expect("a wait"));
            assert!(harness.fire(Timer::Discovery));
            assert_eq!(harness.host_uniq(), uniq, "one discovery, one Host-Uniq");
        }
        for (wait, around) in waits.iter().zip([1, 2, 4, 8, 16, 30, 30]) {
            assert!(
                spread(*wait, Duration::from_secs(around), 10),
                "{wait:?} for {around}"
            );
        }
    }

    #[test]
    fn of_the_offers_gathered_the_preferred_then_the_larger_payload_then_the_first_is_asked() {
        let cookie = Tag {
            kind: tag::AC_COOKIE,
            value: b"cookie",
        };
        let relay = Tag {
            kind: tag::RELAY_SESSION_ID,
            value: b"relay",
        };
        let payload = Tag {
            kind: tag::PPP_MAX_PAYLOAD,
            value: &1500_u16.to_be_bytes(),
        };
        // The preferred concentrator is asked the moment it offers (quirk
        // Q-1), whatever payload it agrees to; otherwise the offers are
        // gathered for 300 ms.
        for (preferred, larger, chosen, at_once) in [
            (None, false, AC, false),
            (Some(ROGUE), false, ROGUE, true),
            (None, true, ROGUE, false),
            (Some(AC), true, AC, true),
        ] {
            let mut settings = settings();
            settings.preferred = preferred;
            settings.larger_payload = larger;
            let mut harness = Harness::new(settings);
            harness.feed(Event::Start);
            let uniq = harness.host_uniq();
            harness.discovered(&offer(AC, &uniq, &[]));
            let window = (preferred != Some(AC)).then_some(Duration::from_millis(300));
            assert_eq!(harness.armed_for(Timer::Offers), window);
            harness.discovered(&offer(ROGUE, &uniq, &[cookie, relay, payload]));
            assert_eq!(
                harness.fire(Timer::Offers),
                !at_once,
                "{preferred:?} {larger}"
            );
            let (to, code, _, tags) = harness.discovery_sent().pop().expect("a PADR");
            assert_eq!(
                (to, code),
                (chosen, Code::Request),
                "{preferred:?} {larger}"
            );
            let has = |kind| tags.iter().any(|(found, _)| *found == kind);
            assert_eq!(has(tag::AC_COOKIE), chosen == ROGUE, "the cookie echoed");
            assert_eq!(has(tag::RELAY_SESSION_ID), chosen == ROGUE);
            assert_eq!(
                has(tag::PPP_MAX_PAYLOAD),
                larger,
                "the payload offered again"
            );
            assert!(has(tag::SERVICE_NAME) && has(tag::HOST_UNIQ));
        }
    }

    #[test]
    fn an_offer_not_for_us_or_that_names_no_concentrator_or_the_wrong_service_is_passed_by() {
        let mut settings = settings();
        settings.service = b"internet".to_vec();
        settings.concentrator = Some(b"BNG-1".to_vec());
        let mut harness = Harness::new(settings);
        harness.feed(Event::Start);
        let uniq = harness.host_uniq();
        let named = |name: &'static [u8], service: &'static [u8]| {
            super::common::from_concentrator(
                AC,
                Code::Offer,
                0,
                &[
                    Tag {
                        kind: tag::AC_NAME,
                        value: name,
                    },
                    Tag {
                        kind: tag::SERVICE_NAME,
                        value: service,
                    },
                    Tag {
                        kind: tag::HOST_UNIQ,
                        value: &uniq,
                    },
                ],
            )
        };
        let mut elsewhere = named(b"BNG-1", b"internet");
        elsewhere[..6].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
        let mut grouped = named(b"BNG-1", b"internet");
        grouped[6] = 0x01;
        let nameless = super::common::from_concentrator(
            AC,
            Code::Offer,
            0,
            &[Tag {
                kind: tag::HOST_UNIQ,
                value: &uniq,
            }],
        );
        for frame in [
            offer(AC, b"not ours", &[]),
            elsewhere,
            grouped,
            nameless,
            named(b"BNG-2", b"internet"),
            named(b"BNG-1", b"iptv"),
            confirmation(AC, SESSION.get(), &uniq, &[]),
            ethernet::write(HOST, AC, ethernet::PPPOE_SESSION, b""),
            ethernet::write(HOST, AC, ethernet::PPPOE_DISCOVERY, b"\x11"),
            vec![0; 5],
        ] {
            harness.discovered(&frame);
            assert_eq!(harness.armed_for(Timer::Offers), None, "{frame:02x?}");
        }
        harness.discovered(&named(b"BNG-1", b"internet"));
        assert!(harness.armed_for(Timer::Offers).is_some());
    }

    #[test]
    fn a_refusal_in_an_offer_is_said_and_one_in_a_confirmation_waits_as_a_refusal_does() {
        let mut harness = Harness::new(settings());
        harness.feed(Event::Start);
        let uniq = harness.host_uniq();
        let error = |kind| Tag {
            kind,
            value: b"busy\x07",
        };
        harness.discovered(&offer(AC, &uniq, &[error(tag::AC_SYSTEM_ERROR)]));
        assert_eq!(
            harness.facts.last(),
            Some(&Fact::Noted(Notice::Refused {
                concentrator: AC,
                error: "AC-System-Error",
                text: "busy\\x07".to_owned(),
            }))
        );
        harness.discovered(&offer(AC, &uniq, &[]));
        assert!(harness.fire(Timer::Offers));
        // A PADS of somebody else's is passed by.
        harness.discovered(&confirmation(ROGUE, SESSION.get(), &uniq, &[]));
        assert_eq!(harness.discovery_sent().len(), 2);
        // A refusing PADS ends the attempt, said, as a refusal: dialled
        // again after 30 s doubling, not at once, with a fresh Host-Uniq --
        // an answer to the round given up is none to it.
        let mut uniq = uniq;
        for (refusal, said, wait) in [
            (Some(tag::SERVICE_NAME_ERROR), "Service-Name-Error", 30),
            (Some(tag::GENERIC_ERROR), "Generic-Error", 60),
            (None, "Generic-Error", 120),
        ] {
            let tags: Vec<Tag<'_>> = refusal.map(error).into_iter().collect();
            let session = if refusal.is_some() { SESSION.get() } else { 0 };
            let sent = harness.discovery.len();
            harness.discovered(&confirmation(AC, session, &uniq, &tags));
            assert_eq!(
                harness.discovery.len(),
                sent,
                "nothing sent at once: {said}"
            );
            assert!(harness.facts.iter().rev().take(2).any(|fact| matches!(
                fact,
                Fact::Noted(Notice::Refused { error, .. }) if *error == said
            )));
            let (failure, redial) = harness.ended().expect("ended");
            assert!(
                matches!(&failure, Failure::SessionRefused { error, .. } if *error == said),
                "{failure:?}"
            );
            let redial = redial.expect("dialled again");
            assert!(spread(redial, Duration::from_secs(wait), 20), "{redial:?}");
            assert!(harness.fire(Timer::Redial));
            let stale = std::mem::replace(&mut uniq, harness.host_uniq());
            assert_ne!(stale, uniq, "{said}");
            harness.discovered(&offer(AC, &stale, &[]));
            assert_eq!(harness.armed_for(Timer::Offers), None, "{said}");
            harness.discovered(&offer(AC, &uniq, &[]));
            assert!(harness.fire(Timer::Offers));
        }
        assert_eq!(
            Failure::SessionRefused {
                error: "AC-System-Error",
                text: "busy".to_owned()
            }
            .to_string(),
            "the access concentrator refused the session: AC-System-Error \"busy\""
        );
    }

    #[test]
    fn a_padr_unanswered_three_times_starts_discovery_over() {
        let mut harness = Harness::new(settings());
        harness.feed(Event::Start);
        let uniq = harness.host_uniq();
        harness.discovered(&offer(AC, &uniq, &[]));
        assert!(harness.fire(Timer::Offers));
        assert!(harness.fire(Timer::Discovery));
        assert!(harness.fire(Timer::Discovery));
        let codes: Vec<Code> = harness
            .discovery_sent()
            .iter()
            .map(|(_, code, _, _)| *code)
            .collect();
        assert_eq!(
            codes,
            [
                Code::Initiation,
                Code::Request,
                Code::Request,
                Code::Request
            ]
        );
        assert!(spread(
            harness.armed_for(Timer::Discovery).expect("armed"),
            Duration::from_secs(4),
            10
        ));
        assert!(harness.fire(Timer::Discovery));
        let (_, code, _, _) = harness.discovery_sent().pop().expect("sent");
        assert_eq!(code, Code::Initiation);
        // A timer of another phase changes nothing.
        assert!(!harness.fire(Timer::Offers));
        harness.feed(Event::Expired(Timer::Offers));
        assert_eq!(harness.discovery_sent().len(), 5);
    }

    #[test]
    fn a_session_left_behind_is_ended_before_the_first_padi_and_only_then() {
        let mut settings = settings();
        settings.left_behind = Some(left_behind());
        let mut harness = Harness::new(settings);
        harness.feed(Event::Start);
        let sent = harness.discovery_sent();
        assert_eq!(
            (sent[0].0, sent[0].1, sent[0].2),
            (AC, Code::Termination, 0x77)
        );
        assert_eq!(sent[1].1, Code::Initiation);
        assert_eq!(
            harness.facts[0],
            Fact::Noted(Notice::LeftBehindEnded {
                session: atomos_pppoe::session::Id::fixed::<0x77>()
            })
        );
        harness.feed(Event::Stop);
        harness.feed(Event::Start);
        let (_, code, _, _) = harness.discovery_sent().pop().expect("sent");
        assert_eq!(code, Code::Initiation);
        assert_eq!(
            harness
                .discovery_sent()
                .iter()
                .filter(|(_, code, _, _)| *code == Code::Termination)
                .count(),
            1
        );
        // A PADT ends nothing while there is no session.
        harness.discovered(&termination(AC, 0x77));
        assert_eq!(
            harness.ended().map(|(failure, _)| failure),
            Some(Failure::Stopped)
        );
    }
}

mod resumed {
    use atomos_network_pppoe::LEAST_RESTART;

    use super::{
        AC, Code, Duration, Established, Event, Fact, Failure, Harness, LCP, Protocol, SESSION,
        Timer, code, left_behind, settings,
    };

    fn established() -> Established {
        Established {
            session: SESSION,
            concentrator: AC,
            name: "BNG-1".to_owned(),
            larger_payload: false,
            round_trip: Duration::ZERO,
        }
    }

    // State transition (decision 0145, item 5; RFC 1661 section 4.3): a
    // session the kernel still carries is taken up with no PADT and no
    // PADI -- the session left behind is the one resumed --, by LCP's
    // Configure-Request on it, its Restart timer begun as after a
    // discovery.
    #[test]
    fn a_resumed_session_negotiates_its_link_anew_with_no_discovery() {
        let mut settings = settings();
        settings.left_behind = Some(left_behind());
        let mut harness = Harness::new(settings);
        harness.resume(established());
        assert_eq!(harness.facts, [Fact::Discovered(established())]);
        assert!(harness.discovery.is_empty(), "no PADT, no PADI");
        let (sent, _, _) = harness.last(LCP);
        assert_eq!(sent, code::CONFIGURE_REQUEST);
        assert_eq!(
            harness.armed_for(Timer::Restart(Protocol::Lcp)),
            Some(LEAST_RESTART),
            "two round trips and a little, at least its least"
        );
        // Only a client that has not dialled resumes.
        let requests = harness.ppp.len();
        assert!(
            harness.resume(established()).is_empty(),
            "a client that dialled resumes nothing"
        );
        harness.feed(Event::Start);
        assert_eq!(harness.ppp.len(), requests);
        assert!(harness.discovery.is_empty(), "and dials nothing anew");
    }

    // State transition: a concentrator that no longer knows the session
    // answers nothing, and the session ends as any unanswered one does --
    // with its PADT, then dialled again after a failure's wait.
    #[test]
    fn a_resumed_session_left_unanswered_ends_with_its_padt() {
        let mut harness = Harness::new(settings());
        harness.resume(established());
        while harness.ended().is_none() {
            assert!(
                harness.fire(Timer::Restart(Protocol::Lcp)),
                "the timer runs"
            );
        }
        assert_eq!(
            harness.ended().map(|(failure, _)| failure),
            Some(Failure::Unanswered {
                protocol: Protocol::Lcp
            })
        );
        let sent = harness.discovery_sent();
        assert_eq!(
            (sent[0].0, sent[0].1, sent[0].2),
            (AC, Code::Termination, SESSION.get())
        );
        assert!(harness.armed_for(Timer::Redial).is_some());
    }

    // A fresh client that dialled cannot resume: its discovery goes on.
    #[test]
    fn a_client_that_dialled_does_not_resume() {
        let mut harness = Harness::new(settings());
        harness.feed(Event::Start);
        let frames = harness.discovery.len();
        assert!(harness.resume(established()).is_empty(), "nothing resumed");
        assert_eq!(harness.discovery.len(), frames);
        assert!(harness.facts.is_empty(), "nothing told");
    }
}

mod policy {
    use super::{
        ACCOUNT, Authentication, CHAP, CHAP_MD5, Duration, EAP_METHOD, Fact, Failure, Harness,
        IPCP, LCP, MS_CHAP_V1, MS_CHAP_V2, Method, PAP, PAP_ACKNOWLEDGEMENT, PAP_METHOD, PASSWORD,
        Timer, authenticated, challenge, code, concentrator_request, md5, option_written, options,
        pap, settings, spread,
    };

    /// What the client answers a concentrator asking for `method` with:
    /// the code and the Authentication-Protocol option of its answer.
    fn answered(
        harness: &mut Harness,
        identifier: u8,
        method: &[u8],
    ) -> (atomos_pppoe::ppp::control::Code, Vec<u8>) {
        let request = concentrator_request(&option_written(3, method));
        harness.control(LCP, code::CONFIGURE_REQUEST, identifier, &request);
        let (code, answered, data) = harness.last(LCP);
        assert_eq!(answered, identifier);
        let method = options::read(&data)
            .expect("options")
            .into_iter()
            .find(|option| option.kind == 3)
            .map_or_else(Vec::new, |option| option.value.slice().to_vec());
        (code, method)
    }

    #[test]
    fn chap_with_md5_is_agreed_and_a_challenge_answered_with_md5_of_its_identifier_the_secret_and_it()
     {
        let mut harness = Harness::established(settings(), Some(CHAP_MD5));
        assert!(harness.facts.contains(&Fact::Link {
            mru: 1492,
            mtu: 1492
        }));
        assert_eq!(
            harness.armed_for(Timer::Authentication),
            Some(Duration::from_secs(30))
        );
        let value = challenge(&mut harness, 0x21);
        let (code, identifier, data) = harness.last(CHAP);
        assert_eq!((code, identifier), (super::chap::code::RESPONSE, 0x21));
        let expected = md5::response(0x21, &atomos_secret::bytes(PASSWORD), &value).expect("MD5");
        assert_eq!(data[0], 16);
        assert_eq!(&data[1..17], expected);
        assert_eq!(&data[17..], ACCOUNT);
        harness.control(CHAP, super::chap::code::SUCCESS, 0x21, b"welcome");
        assert!(harness.facts.contains(&Fact::Authenticated {
            method: Some(Method::ChapMd5),
            message: "welcome".to_owned(),
        }));
        // The network phase: IPCP asks for an address and two name
        // servers, all nought; IPv6CP is not opened.
        let (code, _, data) = harness.last(IPCP);
        assert_eq!(code, code::CONFIGURE_REQUEST);
        assert_eq!(
            data,
            [
                option_written(3, &[0; 4]),
                option_written(129, &[0; 4]),
                option_written(131, &[0; 4])
            ]
            .concat()
        );
        assert_eq!(harness.sent(super::IPV6CP, 0), []);
        assert_eq!(harness.armed_for(Timer::Authentication), None);
    }

    #[test]
    fn pap_is_naked_for_chap_and_a_concentrator_that_insists_fails_naming_the_acknowledgement() {
        let mut harness = Harness::confirmed(settings());
        for round in 0..5 {
            assert_eq!(
                answered(&mut harness, round, PAP_METHOD),
                (code::CONFIGURE_NAK, CHAP_MD5.to_vec()),
                "round {round}"
            );
        }
        // After Max-Failure Naks, the option is Rejected as it came.
        assert_eq!(
            answered(&mut harness, 9, PAP_METHOD),
            (code::CONFIGURE_REJECT, PAP_METHOD.to_vec())
        );
        // The concentrator gives up; the session ends naming PAP and the
        // acknowledgement -- and the password never went out in the clear.
        harness.control(LCP, code::TERMINATE_REQUEST, 10, b"PAP required");
        harness.discovered(&super::termination(super::AC, super::SESSION.get()));
        let (failure, redial) = harness.ended().expect("ended");
        assert_eq!(
            failure,
            Failure::MethodRefused {
                method: Method::Pap
            }
        );
        let said = failure.to_string();
        assert!(said.contains("insists on PAP"), "{said}");
        assert!(said.contains(PAP_ACKNOWLEDGEMENT), "{said}");
        assert!(spread(
            redial.expect("dialled again"),
            Duration::from_secs(30),
            20
        ));
        assert_eq!(harness.sent(PAP, 0), []);
        assert!(harness.ppp.iter().all(|packet| {
            !packet
                .windows(PASSWORD.len())
                .any(|window| window == PASSWORD)
        }));
    }

    #[test]
    fn pap_acknowledged_is_agreed_once_asked_again_and_its_request_sent_until_answered() {
        let mut settings = settings();
        settings.authentication = Authentication::ChapAndPap;
        let mut harness = Harness::established(settings, Some(PAP_METHOD));
        // The first request for PAP was Naked; asked again, it is agreed.
        let (code, identifier, _) = harness.sent(LCP, 0)[1].clone();
        assert_eq!((code, identifier), (code::CONFIGURE_NAK, 0x40));
        assert_eq!(
            answered(&mut harness, 0x41, PAP_METHOD),
            (code::CONFIGURE_ACK, PAP_METHOD.to_vec())
        );
        let (code, first, data) = harness.last(PAP);
        assert_eq!(code, pap::code::REQUEST);
        assert_eq!(
            pap::read(&data).expect("a request"),
            pap::Request {
                account: pap::Field::new(ACCOUNT).expect("an account"),
                password: pap::Field::new(PASSWORD).expect("a password")
            }
        );
        // Sent again after the Restart timer's first period, two round
        // trips and a little, at least 200 ms, doubling to three seconds.
        let mut periods = Vec::new();
        for _ in 1..10 {
            periods.extend(harness.armed_for(Timer::Authentication));
            assert!(harness.fire(Timer::Authentication));
        }
        assert_eq!(
            periods,
            [200, 400, 800, 1600, 3000, 3000, 3000, 3000, 3000].map(Duration::from_millis)
        );
        let requests = harness.sent(PAP, 0);
        assert_eq!(requests.len(), 10);
        assert_ne!(requests[1].1, first);
        // An answer to an earlier request is none; the last one's Nak is a
        // refusal of the password, waited out for half a minute.
        harness.control(
            PAP,
            pap::code::ACK,
            first,
            &pap::write_message(pap::Field::fixed(b"late")),
        );
        assert_eq!(harness.ended(), None);
        let (_, last, _) = harness.last(PAP);
        harness.control(
            PAP,
            pap::code::NAK,
            last,
            &pap::write_message(pap::Field::fixed(b"wrong password")),
        );
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        let (failure, redial) = harness.ended().expect("ended");
        assert_eq!(
            failure,
            Failure::AuthenticationRefused {
                method: Method::Pap,
                message: "wrong password".to_owned()
            }
        );
        assert!(spread(
            redial.expect("dialled again"),
            Duration::from_secs(30),
            20
        ));
    }

    #[test]
    fn pap_acknowledged_and_accepted_opens_the_network_and_unanswered_pap_ends_it() {
        let mut settings = settings();
        settings.authentication = Authentication::ChapAndPap;
        let mut harness = Harness::established(settings, Some(PAP_METHOD));
        answered(&mut harness, 0x41, PAP_METHOD);
        let (_, identifier, _) = harness.last(PAP);
        // A PAP answer of an unknown code is none.
        harness.control(
            PAP,
            atomos_pppoe::ppp::control::Code::new(9),
            identifier,
            b"",
        );
        harness.control(
            PAP,
            pap::code::ACK,
            identifier,
            &pap::write_message(pap::Field::fixed(b"welcome")),
        );
        assert!(harness.facts.contains(&Fact::Authenticated {
            method: Some(Method::Pap),
            message: "welcome".to_owned(),
        }));
        assert_eq!(harness.last(IPCP).0, code::CONFIGURE_REQUEST);

        let mut settings = super::settings();
        settings.authentication = Authentication::ChapAndPap;
        let mut harness = Harness::established(settings, Some(PAP_METHOD));
        answered(&mut harness, 0x41, PAP_METHOD);
        while harness.fire(Timer::Authentication) {}
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        assert_eq!(
            harness.ended().map(|(failure, _)| failure),
            Some(Failure::AuthenticationUnanswered {
                method: Method::Pap
            })
        );
    }

    #[test]
    fn ms_chap_eap_and_every_other_method_are_never_agreed_and_said_why() {
        for (method, read, words) in [
            (MS_CHAP_V1, Method::MsChapV1, "M4.29"),
            (EAP_METHOD, Method::Eap, "M4.29"),
            (MS_CHAP_V2, Method::MsChapV2, "Q-547"),
            (&[0xc2, 0x23, 0x06][..], Method::Chap(6), "not spoken here"),
            (&[0xc0, 0x25][..], Method::Other(0xc025), "not spoken here"),
        ] {
            let mut harness = Harness::established(settings(), None);
            assert_eq!(
                answered(&mut harness, 0x41, method),
                (code::CONFIGURE_NAK, CHAP_MD5.to_vec()),
                "{read}"
            );
            let said = Failure::MethodRefused { method: read }.to_string();
            assert!(said.contains(words), "{said}");
        }
        // A method option no method has is rejected.
        let mut harness = Harness::established(settings(), None);
        assert_eq!(
            answered(&mut harness, 0x41, &[0xc2]).0,
            code::CONFIGURE_REJECT
        );
        // CHAP with MD5 itself, said as a failure, is not spoken otherwise.
        assert!(
            Failure::MethodRefused {
                method: Method::ChapMd5
            }
            .to_string()
            .contains("not spoken here")
        );
    }

    #[test]
    fn a_concentrator_that_asks_for_no_proof_has_the_network_opened_at_once() {
        let harness = Harness::established(settings(), None);
        assert!(harness.facts.contains(&Fact::Authenticated {
            method: None,
            message: String::new(),
        }));
        assert_eq!(harness.last(IPCP).0, code::CONFIGURE_REQUEST);
        assert_eq!(harness.armed_for(Timer::Authentication), None);
    }

    #[test]
    fn a_challenge_again_is_answered_again_and_a_failure_ends_the_session() {
        let mut harness = Harness::established(settings(), Some(CHAP_MD5));
        challenge(&mut harness, 0x21);
        let first = harness.last(CHAP);
        // The same challenge again: our response, lost, sent again.
        challenge(&mut harness, 0x21);
        assert_eq!(harness.last(CHAP), first);
        assert_eq!(harness.sent(CHAP, 0).len(), 2);
        // A Success of another identifier answers nothing of ours; a
        // challenge that cannot be read, and a code CHAP has not, nothing.
        harness.control(CHAP, super::chap::code::SUCCESS, 0x22, b"");
        harness.control(CHAP, super::chap::code::CHALLENGE, 0x23, &[0]);
        harness.control(CHAP, atomos_pppoe::ppp::control::Code::new(9), 0x21, b"");
        assert!(
            !harness
                .facts
                .iter()
                .any(|fact| matches!(fact, Fact::Authenticated { .. }))
        );
        harness.control(CHAP, super::chap::code::FAILURE, 0x21, b"E=691 R=0");
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        let (failure, _) = harness.ended().expect("ended");
        assert_eq!(
            failure,
            Failure::AuthenticationRefused {
                method: Method::ChapMd5,
                message: "E=691 R=0".to_owned()
            }
        );
        assert_eq!(
            failure.to_string(),
            "the access concentrator refused the account by CHAP with MD5: \"E=691 R=0\""
        );
    }

    #[test]
    fn a_rechallenge_is_answered_in_the_network_phase_and_a_silent_authenticator_ends_it() {
        let mut harness = authenticated();
        let authenticated = |harness: &Harness| {
            harness
                .facts
                .iter()
                .filter(|fact| matches!(fact, Fact::Authenticated { .. }))
                .count()
        };
        assert_eq!(authenticated(&harness), 1);
        challenge(&mut harness, 0x30);
        assert_eq!(harness.last(CHAP).1, 0x30);
        harness.control(CHAP, super::chap::code::SUCCESS, 0x30, b"again");
        harness.control(CHAP, super::chap::code::SUCCESS, 0x30, b"twice");
        assert_eq!(authenticated(&harness), 1, "said once");
        assert_eq!(harness.armed_for(Timer::Authentication), None);

        let mut harness = Harness::established(settings(), Some(CHAP_MD5));
        assert!(harness.fire(Timer::Authentication));
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        let (failure, _) = harness.ended().expect("ended");
        assert_eq!(
            failure,
            Failure::AuthenticationUnanswered {
                method: Method::ChapMd5
            }
        );
        assert_eq!(
            failure.to_string(),
            "the access concentrator never answered CHAP with MD5 within 30 seconds"
        );
    }
}

mod link {
    use super::{
        AC, CCP, CHAP, CHAP_MD5, Code, Duration, EAP, Event, Fact, Failure, Harness, LCP, Notice,
        PAP, Protocol, SESSION, Tag, Timer, authenticated, code, concentrator_request,
        confirmation, offer, option_written, options, pap, settings, spread, tag,
    };

    /// What the client answers the concentrator's LCP request of
    /// `options`: the code and the options.
    fn answered(
        harness: &mut Harness,
        identifier: u8,
        requested: &[u8],
    ) -> (atomos_pppoe::ppp::control::Code, Vec<u8>) {
        harness.control(LCP, code::CONFIGURE_REQUEST, identifier, requested);
        let (code, answered, data) = harness.last(LCP);
        assert_eq!(answered, identifier);
        (code, data)
    }

    #[test]
    fn the_concentrators_mru_is_held_between_576_and_ours_and_what_rfc_2516_forbids_rejected() {
        let mut harness = Harness::confirmed(settings());
        let (code, _, data) = harness.last(LCP);
        assert_eq!(code, code::CONFIGURE_REQUEST);
        let ours = options::read(&data).expect("options");
        assert_eq!(
            (ours[0].kind, ours[0].value.slice()),
            (1, &1492_u16.to_be_bytes()[..])
        );
        assert_eq!((ours[1].kind, ours[1].value.slice().len()), (5, 4));
        assert_eq!(
            answered(&mut harness, 1, &option_written(1, &1500_u16.to_be_bytes())),
            (
                code::CONFIGURE_NAK,
                option_written(1, &1492_u16.to_be_bytes())
            )
        );
        assert_eq!(
            answered(&mut harness, 2, &option_written(1, &575_u16.to_be_bytes())),
            (
                code::CONFIGURE_NAK,
                option_written(1, &576_u16.to_be_bytes())
            )
        );
        // The control character map, compression of the protocol field,
        // an MRU of three bytes: rejected, whatever else is asked.
        for option in [
            option_written(2, &[0; 4]),
            option_written(7, &[]),
            option_written(1, &[5, 0, 0]),
            option_written(5, &[1, 2]),
        ] {
            let requested = [option_written(1, &1500_u16.to_be_bytes()), option.clone()].concat();
            assert_eq!(
                answered(&mut harness, 3, &requested),
                (code::CONFIGURE_REJECT, option)
            );
        }
        // A magic number of nought: Naked, a fresh one suggested.
        let (code, data) = answered(&mut harness, 4, &option_written(5, &[0; 4]));
        assert_eq!(code, code::CONFIGURE_NAK);
        assert_ne!(
            options::read(&data).expect("options")[0].value.slice(),
            [0; 4]
        );
        // An MRU in bounds: agreed, and what the link sends.
        let mut harness = Harness::confirmed(settings());
        let (_, identifier, data) = harness.last(LCP);
        harness.control(LCP, code::CONFIGURE_ACK, identifier, &data);
        let requested = concentrator_request(&option_written(1, &1400_u16.to_be_bytes()));
        assert_eq!(answered(&mut harness, 5, &requested).0, code::CONFIGURE_ACK);
        assert!(harness.facts.contains(&Fact::Link {
            mru: 1492,
            mtu: 1400
        }));
    }

    #[test]
    fn a_nak_of_our_mru_to_less_is_taken_one_below_576_is_not_and_a_reject_drops_both() {
        let mut harness = Harness::confirmed(settings());
        let option = |data: &[u8], kind| {
            options::read(data)
                .expect("options")
                .into_iter()
                .find(|option| option.kind == kind)
                .map(|option| option.value.slice().to_vec())
        };
        for (suggested, asked) in [(1400_u16, 1400_u16), (500, 1400), (1480, 1480)] {
            let (_, identifier, _) = harness.last(LCP);
            let nak = option_written(1, &suggested.to_be_bytes());
            harness.control(LCP, code::CONFIGURE_NAK, identifier, &nak);
            let (code, _, data) = harness.last(LCP);
            assert_eq!(code, code::CONFIGURE_REQUEST);
            assert_eq!(
                option(&data, 1),
                Some(asked.to_be_bytes().to_vec()),
                "{suggested}"
            );
        }
        // A Nak of an identifier we did not send is none.
        let before = harness.ppp.len();
        harness.control(LCP, code::CONFIGURE_NAK, 0xee, &option_written(1, &[5, 0]));
        assert_eq!(harness.ppp.len(), before);
        let (_, identifier, data) = harness.last(LCP);
        harness.control(LCP, code::CONFIGURE_REJECT, identifier, &data);
        let (_, identifier, data) = harness.last(LCP);
        assert!(
            data.is_empty(),
            "neither the MRU nor the magic number asked again"
        );
        harness.control(LCP, code::CONFIGURE_ACK, identifier, &data);
        harness.control(LCP, code::CONFIGURE_REQUEST, 9, &[]);
        assert!(harness.facts.contains(&Fact::Link {
            mru: 1500,
            mtu: 1492
        }));
        // With no magic number, no echo can tell a loop: none is sent with
        // one of nought, and the watch runs all the same.
        assert!(harness.fire(Timer::Echo));
        let (code, _, data) = harness.last(LCP);
        assert_eq!((code, data), (code::ECHO_REQUEST, vec![0; 4]));
    }

    /// A session where both sides offered a payload of 1500 (RFC 4638), LCP
    /// open with the concentrator's MRU `theirs`.
    fn larger(theirs: u16) -> Harness {
        let mut settings = settings();
        settings.larger_payload = true;
        let mut harness = Harness::new(settings);
        harness.feed(Event::Start);
        let uniq = harness.host_uniq();
        let payload = Tag {
            kind: tag::PPP_MAX_PAYLOAD,
            value: &1500_u16.to_be_bytes(),
        };
        harness.discovered(&offer(AC, &uniq, &[payload]));
        assert!(harness.fire(Timer::Offers));
        harness.discovered(&confirmation(AC, SESSION.get(), &uniq, &[payload]));
        assert!(matches!(
            &harness.facts[..],
            [Fact::Discovered(established)] if established.larger_payload && established.name == "BNG-1"
        ));
        let (_, identifier, data) = harness.last(LCP);
        assert_eq!(
            options::read(&data).expect("options")[0].value.slice(),
            1500_u16.to_be_bytes()
        );
        harness.control(LCP, code::CONFIGURE_ACK, identifier, &data);
        let requested = concentrator_request(&option_written(1, &theirs.to_be_bytes()));
        harness.control(LCP, code::CONFIGURE_REQUEST, 0x40, &requested);
        harness
    }

    #[test]
    fn a_larger_payload_is_used_only_once_an_echo_of_its_full_size_came_back() {
        let mut harness = larger(1500);
        assert!(harness.facts.contains(&Fact::Link {
            mru: 1500,
            mtu: 1492
        }));
        let (code, identifier, data) = harness.last(LCP);
        assert_eq!((code, data.len()), (code::ECHO_REQUEST, 1496));
        assert_eq!(
            harness.armed_for(Timer::Probe),
            Some(Duration::from_secs(3))
        );
        // A reply of another length, or to another request, is no answer.
        let reply = [&b"ATOM"[..], &data[4..]].concat();
        harness.control(LCP, code::ECHO_REPLY, identifier, &reply[..100]);
        harness.control(LCP, code::ECHO_REPLY, identifier.wrapping_add(9), &reply);
        assert!(!harness.facts.contains(&Fact::Link {
            mru: 1500,
            mtu: 1500
        }));
        harness.control(LCP, code::ECHO_REPLY, identifier, &reply);
        assert_eq!(
            harness.facts.last(),
            Some(&Fact::Link {
                mru: 1500,
                mtu: 1500
            })
        );
        assert_eq!(harness.armed_for(Timer::Probe), None);

        let mut harness = larger(1500);
        assert!(harness.fire(Timer::Probe));
        assert!(harness.fire(Timer::Probe));
        assert!(harness.fire(Timer::Probe));
        assert_eq!(
            harness
                .sent(LCP, 0)
                .iter()
                .filter(|(code, _, data)| *code == code::ECHO_REQUEST && data.len() == 1496)
                .count(),
            3
        );
        assert_eq!(
            harness.facts.last(),
            Some(&Fact::Noted(Notice::LargerPayloadRefused))
        );
        assert!(!harness.fire(Timer::Probe));
        // A concentrator's MRU of 1492: nothing to probe.
        let harness = larger(1492);
        assert!(harness.facts.contains(&Fact::Link {
            mru: 1500,
            mtu: 1492
        }));
        assert_eq!(harness.armed_for(Timer::Probe), None);
    }

    #[test]
    fn an_mru_of_1500_naked_to_1492_is_taken() {
        let mut settings = settings();
        settings.larger_payload = true;
        let mut harness = Harness::new(settings);
        harness.feed(Event::Start);
        let uniq = harness.host_uniq();
        let payload = Tag {
            kind: tag::PPP_MAX_PAYLOAD,
            value: &1500_u16.to_be_bytes(),
        };
        harness.discovered(&offer(AC, &uniq, &[]));
        assert!(harness.fire(Timer::Offers));
        // The PADS agrees where the PADO did not.
        harness.discovered(&confirmation(AC, SESSION.get(), &uniq, &[payload]));
        let (_, identifier, _) = harness.last(LCP);
        harness.control(
            LCP,
            code::CONFIGURE_NAK,
            identifier,
            &option_written(1, &1492_u16.to_be_bytes()),
        );
        let (_, identifier, data) = harness.last(LCP);
        assert_eq!(
            options::read(&data).expect("options")[0].value.slice(),
            1492_u16.to_be_bytes()
        );
        harness.control(LCP, code::CONFIGURE_ACK, identifier, &data);
        harness.control(
            LCP,
            code::CONFIGURE_REQUEST,
            0x40,
            &concentrator_request(&[]),
        );
        assert!(harness.facts.contains(&Fact::Link {
            mru: 1492,
            mtu: 1492
        }));
    }

    #[test]
    fn the_watch_sends_echoes_when_idle_and_finds_the_line_dead_after_its_failures() {
        let mut harness = authenticated();
        assert_eq!(harness.armed_for(Timer::Echo), Some(super::interval()));
        for _ in 0..3 {
            assert!(harness.fire(Timer::Echo));
            let (code, _, data) = harness.last(LCP);
            assert_eq!((code, data.len()), (code::ECHO_REQUEST, 4));
        }
        assert!(harness.fire(Timer::Echo));
        let (failure, redial) = harness.ended().expect("ended");
        assert_eq!(failure, Failure::LineDead);
        assert!(redial.is_some());
        assert_eq!(
            harness
                .discovery_sent()
                .pop()
                .map(|(to, code, session, _)| (to, code, session)),
            Some((AC, Code::Termination, SESSION.get()))
        );
        assert_eq!(harness.armed_for(Timer::Echo), None);
    }

    #[test]
    fn an_answered_echo_or_traffic_resets_the_watch_and_unanswered_echoes_with_traffic_stop_it() {
        let mut harness = authenticated();
        assert!(harness.fire(Timer::Echo));
        assert!(harness.fire(Timer::Echo));
        let (_, identifier, _) = harness.last(LCP);
        harness.control(LCP, code::ECHO_REPLY, identifier, b"ATOM");
        for _ in 0..3 {
            assert!(harness.fire(Timer::Echo));
        }
        assert_eq!(harness.ended(), None, "the count began again");
        // Traffic within the interval: no echo, the count reset.
        let sent = harness.ppp.len();
        harness.feed(Event::EchoDue {
            received_idle: Duration::from_secs(1),
        });
        assert_eq!(harness.ppp.len(), sent);
        assert_eq!(harness.armed_for(Timer::Echo), Some(super::interval()));
        for _ in 0..3 {
            assert!(harness.fire(Timer::Echo));
        }
        assert_eq!(harness.ended(), None);

        // One reply lost, then traffic: no sign of Q-9, the watch goes on.
        let mut harness = authenticated();
        assert!(harness.fire(Timer::Echo));
        harness.feed(Event::EchoDue {
            received_idle: Duration::from_secs(1),
        });
        assert!(
            !harness
                .facts
                .contains(&Fact::Noted(Notice::EchoesUnanswered))
        );
        assert_eq!(harness.armed_for(Timer::Echo), Some(super::interval()));

        // As many echoes as declare a line dead, never answered, each in
        // an idle spell that traffic ended: the watch is off (Q-9).
        let mut harness = authenticated();
        for spell in 0..3 {
            assert!(
                !harness
                    .facts
                    .contains(&Fact::Noted(Notice::EchoesUnanswered)),
                "{spell}"
            );
            assert!(harness.fire(Timer::Echo));
            harness.feed(Event::EchoDue {
                received_idle: Duration::from_secs(1),
            });
        }
        assert_eq!(
            harness.facts.last(),
            Some(&Fact::Noted(Notice::EchoesUnanswered))
        );
        assert_eq!(harness.armed_for(Timer::Echo), None);
        harness.feed(Event::EchoDue {
            received_idle: Duration::MAX,
        });
        assert_eq!(harness.ended(), None);

        // Code-Rejected: off.
        let mut harness = authenticated();
        assert!(harness.fire(Timer::Echo));
        let (_, identifier, data) = harness.last(LCP);
        let rejected = super::control_write(code::ECHO_REQUEST, identifier, &data);
        harness.control(LCP, code::CODE_REJECT, 0x60, &rejected);
        assert_eq!(
            harness.facts.last(),
            Some(&Fact::Noted(Notice::EchoRejected))
        );
        assert!(!harness.fire(Timer::Echo));
        harness.feed(Event::Expired(Timer::Echo));
        assert_eq!(harness.ended(), None);
    }

    #[test]
    fn the_concentrators_lcp_codes_are_answered_or_said_and_other_protocols_rejected() {
        let mut harness = authenticated();
        harness.control(LCP, code::ECHO_REQUEST, 0x61, b"ATOMdata");
        let (code, identifier, data) = harness.last(LCP);
        assert_eq!(
            (code, identifier, &data[4..]),
            (code::ECHO_REPLY, 0x61, &b"data"[..])
        );
        assert_ne!(&data[..4], b"ATOM");
        harness.control(LCP, code::IDENTIFICATION, 0x62, b"ATOMBNG-1 \x1b[31m");
        assert_eq!(
            harness.facts.last(),
            Some(&Fact::Noted(Notice::Identification {
                message: "BNG-1 \\x1b[31m".to_owned()
            }))
        );
        // An hour and a half into the session: its deadline is in an hour.
        harness.wait(Duration::from_mins(90));
        harness.control(
            LCP,
            code::TIME_REMAINING,
            0x63,
            b"ATOM\x00\x00\x0e\x10an hour",
        );
        assert_eq!(
            harness.facts.last(),
            Some(&Fact::Noted(Notice::TimeRemaining {
                age: Duration::from_mins(90),
                seconds: 3600,
                message: "an hour".to_owned()
            }))
        );
        let (facts, sent) = (harness.facts.len(), harness.ppp.len());
        harness.control(LCP, code::TIME_REMAINING, 0x64, b"ATOM\x00");
        harness.control(LCP, code::DISCARD_REQUEST, 0x65, b"ATOM");
        harness.control(LCP, code::PROTOCOL_REJECT, 0x66, b"\x00");
        harness.control(LCP, code::PROTOCOL_REJECT, 0x66, &0x8281_u16.to_be_bytes());
        harness.feed(Event::Ppp(b"\x00"));
        harness.feed(Event::Ppp(&atomos_pppoe::ppp::write(
            atomos_pppoe::ppp::protocol::IPV4,
            b"an IP packet",
        )));
        harness.feed(Event::Ppp(&atomos_pppoe::ppp::write(LCP, b"\x01")));
        assert_eq!((harness.facts.len(), harness.ppp.len()), (facts, sent));
        // CCP and EAP: rejected by protocol, unread.
        for protocol in [CCP, EAP, atomos_pppoe::ppp::Protocol::fixed::<0x8281>()] {
            harness.feed(Event::Ppp(&atomos_pppoe::ppp::write(
                protocol,
                b"\x01\x01\x00\x04",
            )));
            let (code, _, data) = harness.last(LCP);
            assert_eq!(code, code::PROTOCOL_REJECT);
            assert_eq!(
                data,
                [&protocol.number().to_be_bytes()[..], b"\x01\x01\x00\x04"].concat()
            );
        }
        // A protocol field no protocol can have -- even, and its first
        // byte odd: an unrecognised protocol (RFC 1661 section 2),
        // rejected as it came.
        for unassignable in [&b"\xc0\x22\x01\x01\x00\x04"[..], b"\xc1\x21"] {
            harness.feed(Event::Ppp(unassignable));
            let (code, _, data) = harness.last(LCP);
            assert_eq!(
                (code, data.as_slice()),
                (code::PROTOCOL_REJECT, unassignable)
            );
        }
        // PAP where CHAP was agreed: passed by.
        let sent = harness.ppp.len();
        harness.control(
            PAP,
            pap::code::ACK,
            1,
            &pap::write_message(pap::Field::fixed(b"in")),
        );
        assert_eq!(harness.ppp.len(), sent);
    }

    #[test]
    fn lcp_codes_before_lcp_is_open_are_discarded() {
        let mut harness = Harness::confirmed(settings());
        let sent = harness.ppp.len();
        for code in [
            code::PROTOCOL_REJECT,
            code::ECHO_REQUEST,
            code::ECHO_REPLY,
            code::DISCARD_REQUEST,
            code::IDENTIFICATION,
            code::TIME_REMAINING,
        ] {
            harness.control(LCP, code, 1, b"ATOM\x00\x00\x00\x01");
        }
        harness.feed(Event::Ppp(&atomos_pppoe::ppp::write(
            CCP,
            b"\x01\x01\x00\x04",
        )));
        harness.control(CHAP, atomos_pppoe::ppp::chap::code::CHALLENGE, 1, &[16; 17]);
        harness.feed(Event::Ppp(b"\xc0\x22\x01\x01\x00\x04"));
        assert_eq!(harness.ppp.len(), sent);
        // A code LCP has not: Code-Rejected.
        harness.control(LCP, atomos_pppoe::ppp::control::Code::new(0x42), 7, b"what");
        let (code, _, data) = harness.last(LCP);
        assert_eq!((code, &data[..2]), (code::CODE_REJECT, &[0x42, 7][..]));
    }

    #[test]
    fn ipv6cp_is_protocol_rejected_noted_once_and_ipv4_runs_alone() {
        let mut harness = authenticated();
        let sent = harness.ppp.len();
        for identifier in [0x50, 0x51] {
            harness.control(
                super::IPV6CP,
                code::CONFIGURE_REQUEST,
                identifier,
                &option_written(1, &[2, 0, 0, 0xff, 0xfe, 0, 0, 1]),
            );
            let (code, _, data) = harness.last(LCP);
            assert_eq!(code, code::PROTOCOL_REJECT);
            assert_eq!(data[..2], super::IPV6CP.number().to_be_bytes());
        }
        assert!(
            harness.sent(super::IPV6CP, sent).is_empty(),
            "never answered"
        );
        let offered = harness
            .facts
            .iter()
            .filter(|fact| **fact == Fact::Noted(Notice::Ipv6Offered))
            .count();
        assert_eq!(offered, 1, "noted once a session");
        super::ipv4_up(&mut harness);
        assert!(matches!(harness.facts.last(), Some(Fact::Ipv4(_))));
        assert_eq!(harness.ended(), None);
    }

    #[test]
    fn ipcp_protocol_rejected_ends_the_link_as_ipv4_refused_or_as_ds_lite_where_ipv6_was_offered() {
        for offered in [false, true] {
            let mut harness = authenticated();
            if offered {
                harness.control(super::IPV6CP, code::CONFIGURE_REQUEST, 0x50, &[]);
            }
            harness.control(
                LCP,
                code::PROTOCOL_REJECT,
                0x71,
                &super::IPCP.number().to_be_bytes(),
            );
            assert_eq!(harness.last(LCP).0, code::TERMINATE_REQUEST);
            harness.control(LCP, code::TERMINATE_ACK, 0, b"");
            let (failure, redial) = harness.ended().expect("ended");
            if offered {
                assert_eq!(failure, Failure::Ipv6Only);
                let redial = redial.expect("dialled again");
                assert!(spread(redial, Duration::from_mins(30), 20), "{redial:?}");
            } else {
                assert_eq!(
                    failure,
                    Failure::Rejected {
                        protocol: Protocol::Ipcp
                    }
                );
            }
        }
        assert_eq!(
            Failure::Ipv6Only.to_string(),
            "the access concentrator refused IPv4 and offered IPv6: a DS-Lite line, which atomos, \
             IPv4 inside and outside, does not carry"
        );
    }

    #[test]
    fn ipv6cp_offered_while_the_link_closes_still_names_a_ds_lite_line() {
        let mut harness = authenticated();
        harness.control(
            LCP,
            code::PROTOCOL_REJECT,
            0x71,
            &super::IPCP.number().to_be_bytes(),
        );
        assert_eq!(harness.last(LCP).0, code::TERMINATE_REQUEST);
        // A concentrator that sends its IPv6CP request after refusing IPCP:
        // not answered, as LCP is closing, and heard all the same.
        let sent = harness.ppp.len();
        harness.control(super::IPV6CP, code::CONFIGURE_REQUEST, 0x50, &[]);
        assert_eq!(harness.ppp.len(), sent);
        harness.control(LCP, code::TERMINATE_ACK, 0, b"");
        assert_eq!(
            harness.ended().map(|(failure, _)| failure),
            Some(Failure::Ipv6Only)
        );
    }

    #[test]
    fn a_protocol_reject_of_lcp_ends_the_link_as_rejected() {
        let mut harness = authenticated();
        harness.control(
            LCP,
            code::PROTOCOL_REJECT,
            0x70,
            &LCP.number().to_be_bytes(),
        );
        let (code, _, _) = harness.last(LCP);
        assert_eq!(code, code::TERMINATE_REQUEST);
        while harness.fire(Timer::Restart(super::Protocol::Lcp)) {}
        let (failure, _) = harness.ended().expect("ended");
        assert_eq!(
            failure,
            Failure::Rejected {
                protocol: super::Protocol::Lcp
            }
        );
        assert_eq!(
            failure.to_string(),
            "the access concentrator rejected what LCP cannot do without"
        );
    }

    #[test]
    fn a_new_lcp_negotiation_withdraws_the_networks_and_opens_them_again() {
        let mut harness = authenticated();
        super::ipv4_up(&mut harness);
        harness.control(
            LCP,
            code::CONFIGURE_REQUEST,
            0x41,
            &concentrator_request(&option_written(3, CHAP_MD5)),
        );
        assert!(harness.facts.contains(&Fact::Withdrawn));
        assert_eq!(harness.armed_for(Timer::Echo), None);
        let (_, identifier, data) = harness
            .sent(LCP, 0)
            .into_iter()
            .rfind(|(code, _, _)| *code == code::CONFIGURE_REQUEST)
            .expect("our request");
        harness.control(LCP, code::CONFIGURE_ACK, identifier, &data);
        assert_eq!(
            harness.armed_for(Timer::Authentication),
            Some(Duration::from_secs(30))
        );
        // IPCP is passed by until the method proved us again.
        let sent = harness.ppp.len();
        harness.control(super::IPCP, code::CONFIGURE_REQUEST, 1, &[]);
        assert_eq!(harness.ppp.len(), sent);
        super::challenge(&mut harness, 0x22);
        harness.control(CHAP, super::chap::code::SUCCESS, 0x22, b"");
        assert_eq!(harness.last(super::IPCP).0, code::CONFIGURE_REQUEST);
    }
}

mod network {
    use super::{
        CHAP, CHAP_MD5, Duration, Event, Fact, Failure, Harness, IPCP, IPV6CP, Ipv4, Ipv4Addr, LCP,
        Protocol, Timer, authenticated, challenge, chap, code, ipv4_up, option_written, settings,
        spread,
    };

    #[test]
    fn ipcp_takes_the_address_and_name_servers_the_concentrator_suggests() {
        let mut harness = authenticated();
        ipv4_up(&mut harness);
        assert_eq!(
            harness.facts.last(),
            Some(&Fact::Ipv4(Ipv4 {
                local: Ipv4Addr::new(203, 0, 113, 2),
                peer: Some(Ipv4Addr::new(203, 0, 113, 1)),
                name_servers: vec![
                    Ipv4Addr::new(198, 51, 100, 53),
                    Ipv4Addr::new(198, 51, 100, 54)
                ],
            }))
        );
        assert_eq!(harness.armed_for(Timer::Stable), Some(super::STABLE));
    }

    #[test]
    fn name_servers_rejected_or_naked_to_nothing_are_not_asked_again_and_bad_addresses_ignored() {
        let mut harness = authenticated();
        let (_, identifier, _) = harness.last(IPCP);
        harness.control(
            IPCP,
            code::CONFIGURE_REJECT,
            identifier,
            &option_written(129, &[0; 4]),
        );
        let (_, identifier, data) = harness.last(IPCP);
        assert_eq!(
            data,
            [option_written(3, &[0; 4]), option_written(131, &[0; 4])].concat()
        );
        // The address Naked to the broadcast, the name server to nought: the
        // one ignored, the other not asked again.
        let nak = [
            option_written(3, &[255; 4]),
            option_written(131, &[0; 4]),
            option_written(9, &[]),
        ]
        .concat();
        harness.control(IPCP, code::CONFIGURE_NAK, identifier, &nak);
        let (_, identifier, data) = harness.last(IPCP);
        assert_eq!(data, option_written(3, &[0; 4]));
        harness.control(
            IPCP,
            code::CONFIGURE_NAK,
            identifier,
            &[
                option_written(3, &[203, 0, 113, 9]),
                option_written(129, &[127, 0, 0, 1]),
                option_written(129, &[1, 2]),
            ]
            .concat(),
        );
        let (_, identifier, data) = harness.last(IPCP);
        assert_eq!(data, option_written(3, &[203, 0, 113, 9]));
        // The concentrator asking for an address to be given, compression,
        // or a group's address: rejected.
        for option in [
            option_written(3, &[0; 4]),
            option_written(3, &[224, 0, 0, 1]),
            option_written(2, &[0, 0x2d, 15, 1]),
        ] {
            harness.control(IPCP, code::CONFIGURE_REQUEST, 0x50, &option);
            assert_eq!(harness.last(IPCP), (code::CONFIGURE_REJECT, 0x50, option));
        }
        harness.control(IPCP, code::CONFIGURE_ACK, identifier, &data);
        harness.control(IPCP, code::CONFIGURE_REQUEST, 0x51, &[]);
        assert_eq!(
            harness.facts.last(),
            Some(&Fact::Ipv4(Ipv4 {
                local: Ipv4Addr::new(203, 0, 113, 9),
                peer: None,
                name_servers: Vec::new(),
            }))
        );
    }

    #[test]
    fn an_ipcp_that_agreed_no_address_closes_without_saying_ipv4() {
        let mut harness = authenticated();
        let (_, identifier, data) = harness.last(IPCP);
        harness.control(IPCP, code::CONFIGURE_ACK, identifier, &data);
        harness.control(IPCP, code::CONFIGURE_REQUEST, 0x50, &[]);
        assert_eq!(harness.last(IPCP).0, code::TERMINATE_REQUEST);
        assert!(
            !harness
                .facts
                .iter()
                .any(|fact| matches!(fact, Fact::Ipv4(_) | Fact::Withdrawn))
        );
    }

    #[test]
    fn the_ip_address_configure_rejected_ends_the_link_as_ipv4_refused_or_ds_lite() {
        for offered in [false, true] {
            let mut harness = authenticated();
            if offered {
                harness.control(IPV6CP, code::CONFIGURE_REQUEST, 0x50, &[]);
            }
            let (_, identifier, _) = harness.last(IPCP);
            harness.control(
                IPCP,
                code::CONFIGURE_REJECT,
                identifier,
                &option_written(3, &[0; 4]),
            );
            assert_eq!(harness.last(LCP).0, code::TERMINATE_REQUEST);
            harness.control(LCP, code::TERMINATE_ACK, 0, &[]);
            let expected = if offered {
                Failure::Ipv6Only
            } else {
                Failure::Rejected {
                    protocol: Protocol::Ipcp,
                }
            };
            assert_eq!(harness.ended().map(|(failure, _)| failure), Some(expected));
        }
    }

    #[test]
    fn ipcp_never_answered_is_given_up_as_unanswered_though_ipv6cp_was_offered() {
        // A dual-stack line whose concentrator lost its address pool, or
        // its RADIUS: IPv6CP offered, IPCP unanswered. No DS-Lite line: the
        // waits of a failure, not half an hour.
        let mut harness = authenticated();
        harness.control(IPV6CP, code::CONFIGURE_REQUEST, 0x50, &[]);
        for _ in 0..10 {
            assert!(harness.fire(Timer::Restart(Protocol::Ipcp)));
        }
        assert!(!harness.fire(Timer::Restart(Protocol::Ipcp)));
        assert_eq!(harness.last(LCP).0, code::TERMINATE_REQUEST);
        harness.control(LCP, code::TERMINATE_ACK, 0, &[]);
        let (failure, redial) = harness.ended().expect("ended");
        assert_eq!(
            failure,
            Failure::Unanswered {
                protocol: Protocol::Ipcp
            }
        );
        let redial = redial.expect("dialled again");
        assert!(spread(redial, Duration::from_secs(1), 20), "{redial:?}");
        assert_eq!(
            failure.to_string(),
            "the access concentrator answered none of 10 IPCP Configure-Requests"
        );
    }

    #[test]
    fn an_ipcp_closed_for_want_of_an_address_ends_the_link_with_no_network() {
        let mut harness = authenticated();
        let (_, identifier, data) = harness.last(IPCP);
        harness.control(IPCP, code::CONFIGURE_ACK, identifier, &data);
        harness.control(IPCP, code::CONFIGURE_REQUEST, 0x50, &[]);
        assert_eq!(harness.last(IPCP).0, code::TERMINATE_REQUEST);
        harness.control(IPCP, code::TERMINATE_ACK, 0, &[]);
        assert_eq!(harness.last(LCP).0, code::TERMINATE_REQUEST);
        harness.control(LCP, code::TERMINATE_ACK, 0, &[]);
        assert_eq!(
            harness.ended().map(|(failure, _)| failure),
            Some(Failure::NoNetwork)
        );
        assert_eq!(
            Failure::NoNetwork.to_string(),
            "the access concentrator agreed no IPv4 address a host can have"
        );
    }

    #[test]
    fn an_ipcp_that_never_agrees_is_given_up_after_its_bound() {
        // The concentrator Naks our every request with another address.
        let mut harness = authenticated();
        for round in 0..40_u8 {
            if harness.last(LCP).0 == code::TERMINATE_REQUEST {
                break;
            }
            let (_, identifier, _) = harness.last(IPCP);
            harness.control(
                IPCP,
                code::CONFIGURE_NAK,
                identifier,
                &option_written(3, &[203, 0, 113, 2 + round % 2]),
            );
        }
        assert_eq!(harness.last(LCP).0, code::TERMINATE_REQUEST);
        assert!(harness.sent(IPCP, 0).len() <= 40);
        harness.control(LCP, code::TERMINATE_ACK, 0, &[]);
        let (failure, _) = harness.ended().expect("given up");
        assert_eq!(
            failure,
            Failure::Unconverged {
                protocol: Protocol::Ipcp
            }
        );
        assert_eq!(
            failure.to_string(),
            "IPCP did not agree within 30 requests and refusals"
        );
    }

    #[test]
    fn a_malformed_packet_of_the_method_or_of_ipcp_is_dropped_and_the_negotiation_goes_on() {
        // A length beyond the packet: unreadable, and answered by nothing.
        let malformed = |protocol| atomos_pppoe::ppp::write(protocol, b"\x01\x21\x00\x40");
        let mut harness = Harness::established(settings(), Some(CHAP_MD5));
        let sent = harness.ppp.len();
        assert_eq!(harness.feed(Event::Ppp(&malformed(CHAP))), []);
        assert_eq!(harness.ppp.len(), sent);
        challenge(&mut harness, 0x21);
        assert_eq!(harness.last(CHAP).0, chap::code::RESPONSE);
        harness.control(CHAP, chap::code::SUCCESS, 0x21, b"welcome");
        let sent = harness.ppp.len();
        assert_eq!(harness.feed(Event::Ppp(&malformed(IPCP))), []);
        assert_eq!(harness.ppp.len(), sent);
        ipv4_up(&mut harness);
        assert!(matches!(harness.facts.last(), Some(Fact::Ipv4(_))));
    }
}
