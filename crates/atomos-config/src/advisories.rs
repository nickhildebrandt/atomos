// SPDX-License-Identifier: Apache-2.0

//! What the check step can see from here, and will not fail a build over.
//!
//! [`crate::inputs`] is level three and it is strict: every path the
//! configuration names is resolved and looked at, and a missing one is an
//! error. That works because a file the build needs is a file on *this*
//! machine.
//!
//! Some things are not like that. Whether a resolver answers depends on the
//! network the *target* will be on, and the build machine is somewhere else —
//! behind a different firewall, on a different uplink, in a different country.
//! A build that failed because the machine that ran it could not reach a
//! resolver would be a build that refuses to produce an image for a network it
//! was never on.
//!
//! So this is the third kind of answer, beside "valid" and "invalid": **what
//! this machine noticed**, information of the catalogue (decision 0154's
//! `note[<id>]`, Q-479's info). It is printed, it is never an error, and the same
//! question is asked again as an expectation on the machine that will actually
//! use it — where the answer means something (§7, level four).
//!
//! A timezone is the other case (Q-105). Whether a zone exists is the image's
//! own zoneinfo's to say, and the build asks it; the copy of tzdata in this
//! crate can be older than that, so a name it does not have is said, not
//! refused — sooner than the build would find a misspelling, after the base
//! image and the packages.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;

use crate::schema::Config;
use crate::schema::dns::CLEAR_PORT;
use crate::warnings::{self, Warning};

/// How long to wait for a resolver before saying nothing came back.
///
/// Short: this runs on somebody's build machine while they wait, and a
/// resolver that takes longer than this to answer a query about the root
/// servers is one worth hearing about anyway.
const PATIENCE: Duration = Duration::from_millis(1500);

/// Everything this machine noticed about the configuration.
///
/// Never an error, whatever happens: a network that cannot be reached from
/// here is the normal case for a build machine that is not the target.
#[must_use]
pub fn gather(config: &Config) -> Vec<Warning> {
    let mut noticed: Vec<Warning> = an_unknown_timezone(config).into_iter().collect();
    noticed.extend(resolvers_that_do_not_answer(config, answers));
    noticed
}

/// A timezone the copy of tzdata in this crate does not have.
fn an_unknown_timezone(config: &Config) -> Option<Warning> {
    let zone = &config.timezone;
    if crate::country::is_a_known_zone(&zone.value) {
        return None;
    }
    Some(
        Warning::new(
            &warnings::ZONE_UNKNOWN_TO_THE_BUNDLED_TZDATA,
            format!(
                "{} is not a zone tzdata {} has: a zone newer than that copy is real, and the \
                 build decides against the image's own zoneinfo -- after the packages are \
                 installed. A name is spelled the way the zone directory spells it: \
                 Europe/Berlin, America/Sao_Paulo",
                zone.value,
                crate::country::tzdata_release()
            ),
        )
        .at("timezone", crate::schema::at(zone)),
    )
}

/// The resolvers this machine asked and heard nothing from, each asked by
/// `answering` -- [`answers`], over the network.
fn resolvers_that_do_not_answer(
    config: &Config,
    answering: impl Fn(SocketAddr) -> bool + Sync,
) -> Vec<Warning> {
    let Some(dns) = config.forwards_to().map(|dns| &dns.value) else {
        return Vec::new();
    };

    // All of them at once: each one that does not answer costs the whole of
    // its patience, and they do not depend on each other (§13: both paths).
    // Joined in the order they are written, so what is said is in that order.
    let answered: Vec<bool> = std::thread::scope(|scope| {
        let asking: Vec<_> = dns
            .upstream
            .iter()
            .map(|resolver| {
                let answering = &answering;
                scope.spawn(move || {
                    resolver
                        .value
                        .parse::<IpAddr>()
                        .is_ok_and(|address| answering(SocketAddr::new(address, CLEAR_PORT)))
                })
            })
            .collect();
        asking
            .into_iter()
            .map(|asked| asked.join().unwrap_or(false))
            .collect()
    });

    dns.upstream
        .iter()
        .zip(answered)
        .filter_map(|(resolver, answered)| {
            // An address that does not parse is the check step's to refuse, not
            // this one's to report.
            resolver.value.parse::<IpAddr>().ok()?;
            if answered {
                return None;
            }
            Some(
                Warning::new(
                    &warnings::RESOLVER_SILENT_FROM_HERE,
                    format!(
                        "{} did not answer from this machine: the machine that boots this \
                         image is on a different network than the one that built it, so this \
                         is worth knowing and not worth stopping for. The image claims it can \
                         reach this resolver, and that claim is checked on the machine itself",
                        resolver.value
                    ),
                )
                .at("dns.upstream", crate::schema::at(resolver)),
            )
        })
        .collect()
}

/// Whether something is listening where a resolver should be.
///
/// A TCP connection to port 53 and one query over it. DNS over TCP is part of
/// the protocol rather than an extra — every resolver has to answer a
/// truncated reply over it — so a resolver that refuses one is a resolver
/// worth asking about.
fn answers(at: SocketAddr) -> bool {
    #[expect(
        clippy::disallowed_methods,
        reason = "a resolver that does not answer the connection within PATIENCE is taken as none, the advice's own patience with it"
    )]
    let Ok(stream) = TcpStream::connect_timeout(&at, PATIENCE) else {
        return false;
    };
    // A signal -- `Ctrl-Z` and `fg` on the build -- is no resolver missing.
    // A timeout the kernel refused, which was ignored before and left the
    // exchange unbounded, is now said at the first write: no answer.
    answered(&mut Uninterrupted::new(stream, PATIENCE))
}

/// Whether what `stream` answers the query with is a resolver's answer.
///
/// Two bytes of length and the first bytes of the header are enough: what
/// is being asked is whether a resolver is there, not what it thinks. They
/// are read whole, however TCP hands them over: one read is no message,
/// and a resolver whose length came apart from its header -- two writes,
/// or a segment cut short -- was read as no resolver. Asking and hearing
/// are one step, because a failure at either is the same answer.
fn answered(stream: &mut (impl Read + Write)) -> bool {
    let mut answer = [0u8; 6];
    if stream
        .write_all(&query())
        .and_then(|()| stream.read_exact(&mut answer))
        .is_err()
    {
        return false;
    }
    // The identifier comes back in the first two bytes after the length, and a
    // reply has the response bit set. Both, so that something else listening
    // on 53 does not read as a resolver.
    answer[2..4] == QUERY_ID && answer[4] & 0x80 != 0
}

/// The identifier the query carries and the answer has to echo.
///
/// Fixed rather than random: this is one query to one address over a
/// connection nobody else can write into, and a build that behaved differently
/// from run to run would be one nobody could reason about (§13).
const QUERY_ID: [u8; 2] = [0xa7, 0x05];

/// A DNS query for the root, over TCP: two bytes of length, then the message.
fn query() -> Vec<u8> {
    let mut message = Vec::with_capacity(20);
    message.extend_from_slice(&QUERY_ID);
    // Standard query, recursion desired.
    message.extend_from_slice(&[0x01, 0x00]);
    // One question, no answers, no authority, no additional.
    message.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    // The root, which is one empty label: every resolver in the world has an
    // answer for it and none of them has to look anything up.
    message.push(0x00);
    // NS, IN.
    message.extend_from_slice(&[0x00, 0x02, 0x00, 0x01]);

    let mut framed = Vec::with_capacity(message.len() + 2);
    framed.extend_from_slice(&u16::try_from(message.len()).unwrap_or(0).to_be_bytes());
    framed.extend_from_slice(&message);
    framed
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};

    use atomos_testkit::port::Port;

    use super::{
        CLEAR_PORT, QUERY_ID, answered, answers, gather, query, resolvers_that_do_not_answer,
    };

    /// Something that listens on a port of its own and answers the way the
    /// test tells it to. A real resolver is not needed to find out whether a
    /// reply is read as one.
    fn listening(reply: Option<Vec<u8>>) -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port of its own");
        let at = Port::of_listener(&listener).expect("its port").address();

        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut asked = [0u8; 64];
            let _ = stream.read(&mut asked);
            if let Some(reply) = reply {
                let _ = stream.write_all(&reply);
            }
        });
        at
    }

    /// What a resolver sends back: a length, the identifier it was asked
    /// with, and the response bit.
    fn reply(id: [u8; 2], response: bool) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(&id);
        message.extend_from_slice(&[if response { 0x81 } else { 0x01 }, 0x80]);
        message.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
        let mut framed = vec![0, u8::try_from(message.len()).expect("a short reply")];
        framed.extend_from_slice(&message);
        framed
    }

    #[test]
    fn something_that_answers_like_a_resolver_reads_as_one() {
        assert!(answers(listening(Some(reply(QUERY_ID, true)))));
    }

    /// A stream that hands over what it holds a byte at a time, as TCP may
    /// cut an answer anywhere, and takes whatever is written.
    struct Trickle(std::collections::VecDeque<u8>);

    impl std::io::Read for Trickle {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            match (self.0.pop_front(), buffer.first_mut()) {
                (Some(byte), Some(first)) => {
                    *first = byte;
                    Ok(1)
                }
                _ => Ok(0),
            }
        }
    }

    impl std::io::Write for Trickle {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_answer_handed_over_a_byte_at_a_time_is_read_whole() {
        // Read by one read, this answer was its length's first byte alone,
        // and no resolver.
        let mut whole = Trickle(reply(QUERY_ID, true).into());
        assert!(answered(&mut whole));
        // What it was written it holds nothing of: there is nothing to send.
        assert!(std::io::Write::flush(&mut whole).is_ok());
        assert!(!answered(&mut Trickle(reply(QUERY_ID, false).into())));
        // An answer that ends before its header is none.
        assert!(!answered(&mut Trickle(
            reply(QUERY_ID, true)[..5].to_vec().into()
        )));
    }

    #[test]
    fn something_else_listening_on_the_port_does_not() {
        // A reply to a question nobody asked, and a reply that is a question:
        // both are things on a port, and neither is a resolver.
        assert!(!answers(listening(Some(reply([0x00, 0x01], true)))));
        assert!(!answers(listening(Some(reply(QUERY_ID, false)))));
    }

    /// Something that accepts the connection and then holds it open without
    /// ever answering, which is the case a timeout is for: not a refusal, not
    /// an end of stream, just silence.
    fn listening_silently() -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port of its own");
        let at = Port::of_listener(&listener).expect("its port").address();

        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            // Held rather than dropped until the asker hangs up: dropping it
            // would be an answer of sorts, and this is the one that is not.
            // What it asks is read and left unanswered.
            let _ = std::io::copy(&mut stream, &mut std::io::sink());
        });
        at
    }

    /// Boundary of the patience: a resolver that takes the connection and
    /// never says a word is no answer, and is given up on rather than
    /// waited for for ever. Oracle: the specification of `answers` -- the
    /// connection and each read of the exchange bounded by `PATIENCE` -- so
    /// the asking thread spends less than twice it. Counted in that
    /// thread's own time, the clock less its wait for a processor: the wait
    /// for the silent resolver is its own, a loaded machine's run queue is
    /// not, so no load reaches the bound (§5d rule 45).
    #[test]
    fn silence_runs_out_rather_than_waiting_for_ever() {
        // The wait is short on purpose: this runs on somebody's build machine
        // while they watch.
        let at = listening_silently();
        let (answered, took) = atomos_testkit::own_time::own_time(|| answers(at));
        assert!(!answered);
        assert!(
            took < super::PATIENCE * 2,
            "it waited {took:?}, which is longer than it said it would"
        );
    }

    #[test]
    fn something_that_says_nothing_at_all_is_no_answer() {
        // It accepted the connection and then stopped: the wait ends and the
        // answer is the same as if nothing had been there.
        assert!(!answers(listening(Some(Vec::new()))));
    }

    #[test]
    fn nothing_listening_is_no_answer() {
        assert!(!answers(listening(None)));

        // The local end of a connection the test holds: nothing listens on
        // it, and nothing else can take it while the connection lasts.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let bound = Port::of_listener(&listener).expect("its port");
        let held = std::net::TcpStream::connect(bound.address()).expect("a connection");
        assert!(!answers(held.local_addr().expect("its end")));
    }

    #[test]
    fn a_timezone_tzdata_does_not_have_is_noticed_and_not_refused() {
        // Q-105: a misspelling, said before the build finds it -- and only
        // said, because a zone newer than the copy is real.
        let sited = |zone: &str| {
            crate::recommended::on(
                &format!("sites:\n  - name: here\n    timezone: {zone}\n"),
                "",
            )
        };
        let config = sited("Europe/Berlinn").expect("a note, never a refusal");
        let noticed = gather(&config);
        assert_eq!(noticed.len(), 1, "{noticed:?}");
        assert_eq!(noticed[0].id(), "zone-unknown-to-the-bundled-tzdata");
        assert!(noticed[0].is_information());
        let (field, location) = noticed[0].at.as_ref().expect("said at its line");
        assert_eq!(field, "timezone");
        // The site's line of the project file.
        assert_eq!(location.line, 3);
        assert!(
            noticed[0]
                .text
                .starts_with("Europe/Berlinn is not a zone tzdata 20"),
            "{}",
            noticed[0].text
        );

        // A zone with a country, one without, a link, and the default.
        for zone in ["Europe/Berlin", "Etc/GMT+1", "Europe/Kiev", "UTC"] {
            let config = sited(zone).expect("it parses");
            assert_eq!(gather(&config), Vec::new(), "{zone}");
        }
    }

    #[test]
    fn a_configuration_with_no_resolvers_has_nothing_to_notice() {
        let config = crate::recommended::alone("gw.atomos.yaml", "gw", "").expect("it parses");
        assert_eq!(gather(&config), Vec::new());
    }

    #[test]
    fn a_resolver_that_does_not_answer_is_noticed_and_not_refused() {
        // Each resolver asked at its port, and none over the network: the
        // first answers, the second and third do not. The addresses are of
        // the range set aside for documentation (RFC 5737).
        let config = crate::recommended::on(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
             vlan: 10\n  - name: wan\n    internet: exposed\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n  \
             - network: wan\ndns:\n  upstream: [192.0.2.1, 192.0.2.2, 192.0.2.3]\n  \
             tls_name: none\n",
        )
        .expect("it parses");
        let asked = std::sync::Mutex::new(Vec::new());

        let noticed = resolvers_that_do_not_answer(&config, |at| {
            asked.lock().expect("not poisoned").push(at);
            at.ip() == IpAddr::from([192, 0, 2, 1])
        });
        let mut asked = asked.into_inner().expect("not poisoned");
        asked.sort();
        assert_eq!(
            asked,
            [1, 2, 3].map(|last| SocketAddr::from(([192, 0, 2, last], CLEAR_PORT)))
        );
        assert_eq!(noticed.len(), 2, "{noticed:?}");
        assert!(
            noticed
                .iter()
                .all(|warning| warning.id() == "resolver-silent-from-here"
                    && warning.is_information()
                    && warning.at.as_ref().map(|(field, _)| field.as_str())
                        == Some("dns.upstream"))
        );
        assert!(
            noticed[0]
                .text
                .starts_with("192.0.2.2 did not answer from this machine"),
            "{noticed:?}"
        );
        assert!(
            noticed[1]
                .text
                .starts_with("192.0.2.3 did not answer from this machine"),
            "{noticed:?}"
        );
        assert!(noticed[0].text.contains("different network"), "{noticed:?}");
    }

    #[test]
    fn the_query_is_a_dns_message_with_a_length_in_front_of_it() {
        let framed = query();
        let length = u16::from_be_bytes([framed[0], framed[1]]) as usize;
        assert_eq!(length, framed.len() - 2, "the length is the message's");

        let message = &framed[2..];
        assert_eq!(message[..2], QUERY_ID, "the identifier an answer echoes");
        assert_eq!(message[2..4], [0x01, 0x00], "a standard query");
        assert_eq!(message[4..6], [0x00, 0x01], "with one question in it");
        assert_eq!(*message.last().unwrap(), 0x01, "in the internet class");
    }

    #[test]
    fn the_question_is_the_root_which_nobody_has_to_look_up() {
        let framed = query();
        let message = &framed[2..];
        // Twelve bytes of header, then the name: one empty label.
        assert_eq!(message[12], 0x00);
        assert_eq!(message[13..15], [0x00, 0x02], "asking for its name servers");
    }
}
