// SPDX-License-Identifier: Apache-2.0

//! The client over a wire of real frames, in real time, against the
//! provider simulator: a session up by CHAP, a concentrator moved off PAP
//! and the refused methods, a hang-up and a renewal dialled again (and
//! timed, measurement 0134), a silent line found dead; frames passed by;
//! and a machine without MD5 or randomness.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common;

use std::time::Duration;

use atomos_network_plan::Authentication;
use atomos_network_pppoe::{Client, Event, Fact, Failure, Ipv4, Notice, Timer, Watch};
use atomos_pppoe::ppp::control::code;
use atomos_pppoe::ppp::protocol::{CHAP, IPCP, LCP};
use atomos_pppoe::ppp::{Method, options};

use crate::common::{
    AC, ACCOUNT, CHAP_MD5, HOST, Harness, PASSWORD, SESSION, SeededRandomness, authenticated,
    challenge, concentrator_request, control_write, ipv4_up, offer, option_written, settings,
    spread, termination,
};

/// The client against the concentrator `atomos test` dials, over its
/// datagram wire, in real time: the sans-IO core and the small driver
/// together.
mod end_to_end {
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_provider_simulator::{BEYOND, Concentrator, MACHINE, PROVIDER, Proof, Terms};
    use atomos_qemu::directory::Directory;
    use atomos_qemu::machine::Network;
    use atomos_secret::SecretBox;
    use atomos_statistics::Sample;
    use atomos_testkit::timeout::Timeout;

    use super::common::driver::{Driver, Wire};
    use super::{
        ACCOUNT, Authentication, Client, Duration, Event, Fact, Failure, HOST, Ipv4, Method,
        PASSWORD, SeededRandomness, Watch, settings,
    };

    /// The card's end of the concentrator's wire.
    struct Card {
        socket: UnixDatagram,
        remote: PathBuf,
    }

    impl Wire for Card {
        #[expect(
            clippy::disallowed_methods,
            reason = "the test's wire sends a frame to the provider simulator's card (ci/datagram-senders.tsv)"
        )]
        fn send(&mut self, frame: &[u8]) {
            self.socket.send_to(frame, &self.remote).expect("sent");
        }

        fn receive(&mut self, within: Duration) -> Option<Vec<u8>> {
            let mut frame = [0; 2048];
            let length = Uninterrupted::new(&self.socket, within)
                .received(|socket| socket.recv(&mut frame))
                .ok()?;
            Some(frame[..length].to_vec())
        }
    }

    /// A concentrator on `proof`, and a client of `authentication` driven over its
    /// wire, whose watch looks every second.
    struct Line {
        concentrator: Concentrator,
        driver: Driver<Card, SeededRandomness>,
        _open: Directory,
        _directory: tempfile::TempDir,
    }

    impl Line {
        fn new(proof: Proof, authentication: Authentication) -> Self {
            let directory = tempfile::Builder::new()
                .prefix("atomos-pppoe-client-")
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory");
            let deep = atomos_testkit::shallow::deeper_than_an_address(directory.path());
            let open = Directory::open(&deep).expect("the directory opened");
            let terms = Terms {
                account: String::from_utf8(ACCOUNT.to_vec()).expect("an account"),
                password: SecretBox::new(Box::from(PASSWORD)),
                proof,
                beyond: false,
            };
            let concentrator = Concentrator::start(open.path(), terms).expect("started");
            let Network::Datagram { local, remote } = concentrator.card() else {
                panic!("a concentrator's card is on a datagram network");
            };
            let address = |socket: &std::path::Path| open.address(socket).expect("an address");
            let card = Card {
                socket: UnixDatagram::bind(address(local)).expect("the card's end"),
                remote: address(remote),
            };
            let mut settings = settings();
            settings.authentication = authentication;
            settings.watch = Watch {
                interval: Duration::from_secs(1),
                failures: 2,
            };
            let client = Client::new(settings).expect("a client");
            Self {
                concentrator,
                driver: Driver::new(client, SeededRandomness::new(11), HOST, card),
                _open: open,
                _directory: directory,
            }
        }

        /// Until the session carries IPv4: what it was given.
        fn up(&mut self) -> Ipv4 {
            let from = self.driver.facts.len();
            assert!(
                self.driver.until(Timeout::Answer.duration(), |facts| {
                    facts[from..]
                        .iter()
                        .any(|fact| matches!(fact, Fact::Ipv4(_)))
                }),
                "no IPv4: {:?}; the concentrator saw {:?}",
                self.driver.facts,
                self.concentrator.seen()
            );
            self.driver.facts[from..]
                .iter()
                .find_map(|fact| match fact {
                    Fact::Ipv4(ipv4) => Some(ipv4.clone()),
                    _ => None,
                })
                .expect("IPv4")
        }

        /// Until the session ended: why.
        fn ended(&mut self) -> (Failure, Option<Duration>) {
            let from = self.driver.facts.len();
            assert!(
                self.driver.until(Timeout::Answer.duration(), |facts| {
                    facts[from..]
                        .iter()
                        .any(|fact| matches!(fact, Fact::Ended { .. }))
                }),
                "not ended: {:?}",
                self.driver.facts
            );
            self.driver.facts[from..]
                .iter()
                .find_map(|fact| match fact {
                    Fact::Ended {
                        failure, redial, ..
                    } => Some((failure.clone(), *redial)),
                    _ => None,
                })
                .expect("ended")
        }

        fn authenticated(&self) -> Option<Method> {
            self.driver.facts.iter().find_map(|fact| match fact {
                Fact::Authenticated { method, .. } => *method,
                _ => None,
            })
        }
    }

    #[test]
    fn a_session_comes_up_by_chap_against_the_test_concentrator_with_ipv4_alone() {
        let mut line = Line::new(Proof::Chap, Authentication::Chap);
        line.driver.handle(Event::Start);
        let ipv4 = line.up();
        assert_eq!(
            ipv4,
            Ipv4 {
                local: MACHINE,
                peer: Some(PROVIDER),
                name_servers: vec![BEYOND, BEYOND],
            }
        );
        assert_eq!(line.authenticated(), Some(Method::ChapMd5));
        assert!(line.driver.facts.contains(&Fact::Link {
            mru: 1492,
            mtu: 1492
        }));
        let seen = line.concentrator.seen();
        assert!(seen.iter().any(|line| line == "CHAP accepted"), "{seen:?}");
        // Stopped: LCP terminated, and the session ended.
        line.driver.handle(Event::Stop);
        assert_eq!(line.ended(), (Failure::Stopped, None));
    }

    #[test]
    fn a_concentrator_asking_for_pap_or_a_refused_method_first_is_moved_to_chap() {
        for (proof, authentication, said) in [
            (
                Proof::Pap,
                Authentication::Chap,
                "LCP asked for CHAP instead",
            ),
            (
                Proof::Pap,
                Authentication::ChapAndPap,
                "LCP asked for CHAP instead",
            ),
            (
                Proof::MsChapV1,
                Authentication::Chap,
                "LCP declined MS-CHAPv1",
            ),
            (Proof::EapMd5, Authentication::Chap, "LCP declined EAP-MD5"),
        ] {
            let mut line = Line::new(proof, authentication);
            line.driver.handle(Event::Start);
            line.up();
            assert_eq!(line.authenticated(), Some(Method::ChapMd5), "{proof}");
            let seen = line.concentrator.seen();
            assert!(seen.iter().any(|line| line == said), "{proof}: {seen:?}");
            assert!(
                !seen
                    .iter()
                    .any(|line| line.starts_with("LCP: the machine agreed to")),
                "{seen:?}"
            );
        }
    }

    #[test]
    fn hung_up_the_session_is_dialled_again_and_given_the_next_address() {
        let mut line = Line::new(Proof::Chap, Authentication::Chap);
        line.driver.handle(Event::Start);
        assert_eq!(line.up().local, MACHINE);
        line.concentrator.hang_up();
        let (failure, redial) = line.ended();
        assert_eq!(
            failure,
            Failure::Terminated {
                message: String::new()
            }
        );
        assert!(redial.is_some_and(|redial| redial <= Duration::from_millis(1200)));
        let next = line.up();
        assert_eq!(next.local, std::net::Ipv4Addr::new(203, 0, 113, 3));
        assert!(line.driver.facts.contains(&Fact::Withdrawn));
    }

    #[test]
    fn renewed_the_session_is_dialled_again_at_once_and_given_the_next_address() {
        let mut line = Line::new(Proof::Chap, Authentication::Chap);
        line.driver.handle(Event::Start);
        assert_eq!(line.up().local, MACHINE);
        line.driver.handle(Event::Renew);
        let (failure, redial) = line.ended();
        assert_eq!((failure, redial), (Failure::Renewed, Some(Duration::ZERO)));
        let next = line.up();
        assert_eq!(next.local, std::net::Ipv4Addr::new(203, 0, 113, 3));
        let seen = line.concentrator.seen();
        assert!(
            seen.iter().any(|line| line.contains("PADT")),
            "the concentrator was told the session ended: {seen:?}"
        );
    }

    /// How long from an ending to IPv4 again, `rounds` times: by the
    /// client's own renewal, on one line; or by the concentrator's hang-up,
    /// on a fresh line each time -- a provider ending a session twice
    /// within the minute that makes it stable is redialled after a backoff
    /// the second time, and a provider's nightly ending comes once.
    fn renewals(renew: bool, rounds: usize) -> Vec<Duration> {
        let mut line = Line::new(Proof::Chap, Authentication::Chap);
        line.driver.handle(Event::Start);
        line.up();
        (0..rounds)
            .map(|_| {
                if !renew {
                    line = Line::new(Proof::Chap, Authentication::Chap);
                    line.driver.handle(Event::Start);
                    line.up();
                }
                let began = std::time::Instant::now();
                if renew {
                    line.driver.handle(Event::Renew);
                } else {
                    line.concentrator.hang_up();
                }
                line.up();
                began.elapsed()
            })
            .collect()
    }

    #[test]
    #[ignore = "a measurement: run it with --ignored when the renewal's timing changes (measurement 0134)"]
    fn from_an_ending_to_ipv4_again_takes_at_most_half_a_second_against_the_simulator() {
        for renew in [false, true] {
            let mut taken = renewals(renew, 20);
            taken.sort_unstable();
            let by = if renew {
                "Renew"
            } else {
                "the concentrator's Terminate"
            };
            let nanoseconds: Vec<i64> = taken
                .iter()
                .map(|time| i64::try_from(time.as_nanos()).expect("nanoseconds within i64"))
                .collect();
            let median = Sample::of_integers(&nanoseconds)
                .expect("renewals")
                .median_rounded();
            println!(
                "{by} to IPv4: least {:?}, median {:?}, most {:?}",
                taken[0],
                Duration::from_nanos(u64::try_from(median).expect("a time no less than nought")),
                taken[taken.len() - 1]
            );
            assert!(
                taken[taken.len() - 1] <= Duration::from_millis(500),
                "{by}: {taken:?}"
            );
        }
    }

    /// What a session `fact` says that no clock and no draw changes: the
    /// round trip, a session's age and the redial's spread left out.
    fn transcribed(fact: &Fact) -> String {
        match fact {
            Fact::Discovered(established) => format!(
                "discovered session {} of {:?}, larger payload {}",
                established.session.get(),
                established.name,
                established.larger_payload
            ),
            Fact::Ended {
                failure, redial, ..
            } => format!("ended: {failure:?}, dialled again {}", redial.is_some()),
            other => format!("{other:?}"),
        }
    }

    /// What the concentrator says of a packet a machine sends again when
    /// its timer runs out before the answer arrives: the lines a loaded
    /// machine's retransmission can repeat.
    const SENT_AGAIN: [&str; 4] = [
        "concentrator: PADI",
        "concentrator: LCP request",
        "concentrator: PAP accepted",
        "concentrator: CHAP accepted",
    ];

    /// `transcript` without what a packet sent again adds: a line of
    /// [`SENT_AGAIN`] the concentrator said before in the same session --
    /// since the last provider's header, PADR or hang-up -- is left out,
    /// so that a request a loaded machine sent again reads as the one it
    /// was; every other line stays, however often it comes. The note's
    /// lines, beginning with `#`, are left out too.
    fn once_each(transcript: &str) -> String {
        let mut session = std::collections::BTreeSet::new();
        let mut kept = String::new();
        for line in transcript.lines().filter(|line| !line.starts_with('#')) {
            if line.starts_with("== ")
                || line.starts_with("concentrator: PADR")
                || line.starts_with("concentrator: hung up")
            {
                session.clear();
            }
            if SENT_AGAIN.contains(&line) && !session.insert(line) {
                continue;
            }
            kept.push_str(line);
            kept.push('\n');
        }
        kept
    }

    /// Verifies: REQ-PPPOE-7. Technique: differential. Oracle: reference.
    /// The simulator moved onto the shared automaton behaves towards a client
    /// as it did before: what it saw of each session and what the client was
    /// told, for every scripted provider, through a hang-up and a session
    /// dialled again. Its inputs: differential (the hand-written simulator is
    /// the reference); decided by the transcripts recorded from develop
    /// 7f8c2a9a2b's simulator, with its hand-written LCP and IPCP, before the
    /// change (`fixtures/transcripts/hand-written-simulator.txt`), never
    /// written by the code under test; asked by M21.34.
    #[test]
    fn every_scripted_provider_s_sessions_read_as_they_did_before_the_shared_automaton() {
        use std::fmt::Write as _;

        let mut transcript = String::new();
        for (proof, authentication, then) in [
            (Proof::Pap, Authentication::Chap, Some(Proof::EapMd5)),
            (Proof::Pap, Authentication::ChapAndPap, None),
            (Proof::Chap, Authentication::Chap, Some(Proof::Pap)),
            (Proof::MsChapV1, Authentication::Chap, Some(Proof::Chap)),
            (Proof::EapMd5, Authentication::Chap, Some(Proof::MsChapV1)),
        ] {
            let mut line = Line::new(proof, authentication);
            line.driver.handle(Event::Start);
            line.up();
            match then {
                Some(then) => line.concentrator.hang_up_asking(then),
                None => line.concentrator.hang_up(),
            }
            line.ended();
            line.up();
            let then = then.map_or_else(|| "as it settled".to_owned(), |then| then.to_string());
            // The recording names PAP as the setting before the method set
            // named it: refused, or acknowledged beside CHAP.
            let pap = if authentication.admits_pap() {
                "Acknowledged"
            } else {
                "Refused"
            };
            writeln!(transcript, "== {proof}, PAP {pap}, then {then}").expect("written");
            for seen in line.concentrator.seen() {
                writeln!(transcript, "concentrator: {seen}").expect("written");
            }
            for fact in &line.driver.facts {
                writeln!(transcript, "client: {}", transcribed(fact)).expect("written");
            }
        }
        let recorded = once_each(include_str!(
            "fixtures/transcripts/hand-written-simulator.txt"
        ));
        assert_eq!(
            once_each(&transcript),
            recorded,
            "the transcripts, as they are now:\n{transcript}"
        );
    }

    #[test]
    fn a_line_gone_silent_is_found_dead_by_the_watch() {
        let mut line = Line::new(Proof::Chap, Authentication::Chap);
        line.driver.handle(Event::Start);
        line.up();
        line.concentrator.go_silent();
        let (failure, redial) = line.ended();
        assert_eq!(failure, Failure::LineDead);
        assert!(redial.is_some());
        let seen = line.concentrator.seen();
        assert!(
            seen.iter().any(|line| line.contains("LCP echo")),
            "{seen:?}"
        );
    }
}

/// What a concentrator sends that the client has no use for, and timers a
/// driver let expire after they were stopped: passed by, nothing changed.
mod passed_by {
    use super::{
        AC, CHAP, CHAP_MD5, Duration, Event, Fact, Failure, Harness, IPCP, LCP, Notice, SESSION,
        Timer, authenticated, code, ipv4_up, offer, option_written, options, settings, termination,
    };

    #[test]
    fn a_nak_suggesting_what_was_not_asked_or_unreadable_changes_nothing() {
        let mut harness = Harness::confirmed(settings());
        let (_, identifier, asked) = harness.last(LCP);
        harness.control(LCP, code::CONFIGURE_NAK, identifier, &[1, 9]);
        assert_eq!(
            harness.last(LCP),
            (code::CONFIGURE_REQUEST, identifier, asked.clone())
        );
        harness.control(
            LCP,
            code::CONFIGURE_NAK,
            identifier,
            &option_written(3, CHAP_MD5),
        );
        let (code, identifier, data) = harness.last(LCP);
        assert_eq!((code, data), (code::CONFIGURE_REQUEST, asked));
        // Without a magic number, a Nak of one is not taken up.
        harness.control(LCP, code::CONFIGURE_REJECT, identifier, &[]);
        let (_, identifier, data) = harness.last(LCP);
        let magic = options::read(&data).expect("options")[1]
            .value
            .slice()
            .to_vec();
        harness.control(
            LCP,
            code::CONFIGURE_REJECT,
            identifier,
            &option_written(5, &magic),
        );
        let (_, identifier, data) = harness.last(LCP);
        assert_eq!(data, option_written(1, &1492_u16.to_be_bytes()));
        harness.control(
            LCP,
            code::CONFIGURE_NAK,
            identifier,
            &option_written(5, &[1, 2, 3, 4]),
        );
        assert_eq!(harness.last(LCP).2, data);
    }

    #[test]
    fn ipcp_rejecting_a_name_server_or_the_address_asks_the_rest_again() {
        let mut harness = authenticated();
        let (_, identifier, _) = harness.last(IPCP);
        harness.control(
            IPCP,
            code::CONFIGURE_REJECT,
            identifier,
            &option_written(131, &[0; 4]),
        );
        let (_, identifier, data) = harness.last(IPCP);
        let asked = [option_written(3, &[0; 4]), option_written(129, &[0; 4])].concat();
        assert_eq!(data, asked);
        // The address itself: asked again, until the negotiation's bound.
        harness.control(
            IPCP,
            code::CONFIGURE_REJECT,
            identifier,
            &option_written(3, &[0; 4]),
        );
        assert_eq!(harness.last(IPCP).2, asked);
        // A packet that is no control packet.
        let sent = harness.ppp.len();
        harness.feed(Event::Ppp(&atomos_pppoe::ppp::write(IPCP, b"\x01")));
        harness.feed(Event::Ppp(&atomos_pppoe::ppp::write(CHAP, b"\x01")));
        assert_eq!(harness.ppp.len(), sent);
    }

    #[test]
    fn a_session_without_a_method_passes_challenges_and_its_timers_by() {
        let mut harness = Harness::established(settings(), None);
        let sent = harness.ppp.len();
        super::challenge(&mut harness, 0x21);
        harness.feed(Event::Expired(Timer::Authentication));
        harness.feed(Event::Expired(Timer::Probe));
        harness.feed(Event::Expired(Timer::Offers));
        harness.feed(Event::Expired(Timer::Redial));
        harness.discovered(&offer(AC, b"stale", &[]));
        assert_eq!(harness.ppp.len(), sent);
        assert_eq!(harness.ended(), None);
        // CHAP's wait in the network phase, a rechallenge unanswered by the
        // concentrator: nothing either.
        let mut harness = authenticated();
        super::challenge(&mut harness, 0x30);
        harness.feed(Event::Expired(Timer::Authentication));
        assert_eq!(harness.ended(), None);
    }

    #[test]
    fn echoes_off_stay_off_when_lcp_negotiates_again() {
        let mut harness = authenticated();
        harness.control(
            LCP,
            code::CODE_REJECT,
            0x60,
            &super::control_write(code::ECHO_REQUEST, 1, b"ATOM"),
        );
        harness.control(
            LCP,
            code::CONFIGURE_REQUEST,
            0x41,
            &super::concentrator_request(&option_written(3, CHAP_MD5)),
        );
        let (_, identifier, data) = harness
            .sent(LCP, 0)
            .into_iter()
            .rfind(|(code, _, _)| *code == code::CONFIGURE_REQUEST)
            .expect("our request");
        harness.control(LCP, code::CONFIGURE_ACK, identifier, &data);
        assert!(harness.armed_for(Timer::Authentication).is_some());
        assert_eq!(harness.armed_for(Timer::Echo), None);
    }

    #[test]
    fn a_stable_session_that_failed_waits_as_a_failure_does_and_frames_while_waiting_are_passed_by()
    {
        let mut harness = authenticated();
        ipv4_up(&mut harness);
        assert!(harness.fire(Timer::Stable));
        for _ in 0..4 {
            harness.feed(Event::EchoDue {
                received_idle: Duration::MAX,
            });
        }
        let (failure, redial) = harness.ended().expect("ended");
        assert_eq!(failure, Failure::LineDead);
        assert_eq!(
            failure.to_string(),
            "the line is dead: Echo-Requests went unanswered while nothing else came"
        );
        assert!(super::spread(
            redial.expect("a redial"),
            Duration::from_secs(1),
            20
        ));
        let (facts, sent) = (harness.facts.len(), harness.discovery.len());
        harness.discovered(&termination(AC, SESSION.get()));
        harness.discovered(&offer(AC, b"stale", &[]));
        harness.feed(Event::Expired(Timer::Stable));
        assert_eq!(
            (harness.facts.len(), harness.discovery.len()),
            (facts, sent)
        );
        assert!(
            !harness
                .facts
                .contains(&Fact::Noted(Notice::EchoesUnanswered))
        );
    }
}

/// Where OpenSSL serves no MD5 -- configured to fetch only what a FIPS
/// provider has, and none is loaded -- the session says so: run in a child
/// of the test's own, as OpenSSL reads its configuration once a process.
mod unserved {
    use std::process::Stdio;

    use super::{CHAP_MD5, Failure, Harness, LCP, code, settings};

    /// The directory a child runs in, and leaves its word in.
    const CHILD: &str = "ATOMOS_PPPOE_TEST_UNSERVED";

    /// OpenSSL's configuration: every algorithm fetched from a FIPS
    /// provider.
    const CONFIGURATION: &str = "openssl_conf = openssl_init\n\
                                 [openssl_init]\n\
                                 alg_section = properties\n\
                                 [properties]\n\
                                 default_properties = \"fips=yes\"\n";

    #[test]
    fn without_md5_chap_ends_the_session_saying_so() {
        if let Some(directory) = std::env::var_os(CHILD) {
            let mut harness = Harness::established(settings(), Some(CHAP_MD5));
            super::challenge(&mut harness, 0x21);
            assert_eq!(harness.last(LCP).0, code::TERMINATE_REQUEST);
            harness.control(LCP, code::TERMINATE_ACK, 0, b"");
            assert_eq!(
                harness.ended().map(|(failure, _)| failure),
                Some(Failure::NoMd5)
            );
            std::fs::write(std::path::Path::new(&directory).join("done"), b"").expect("said");
            return;
        }
        let directory = tempfile::Builder::new()
            .prefix("atomos-pppoe-unserved-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory");
        let configuration = directory.path().join("openssl.cnf");
        std::fs::write(&configuration, CONFIGURATION).expect("written");
        let status = atomos_testkit::run::command(std::env::current_exe().expect("this test"))
            .args([
                "--exact",
                "unserved::without_md5_chap_ends_the_session_saying_so",
                "--test-threads=1",
            ])
            .env(CHILD, directory.path())
            .env("OPENSSL_CONF", &configuration)
            .stdout(Stdio::null())
            .status()
            .expect("the child ran");
        assert!(status.success(), "{status}");
        assert!(
            directory.path().join("done").exists(),
            "the child ran the test"
        );
        assert_eq!(
            Failure::NoMd5.to_string(),
            "OpenSSL would not compute MD5, which CHAP's response is (RFC 1994)"
        );
    }
}
