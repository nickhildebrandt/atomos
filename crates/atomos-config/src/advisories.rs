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

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use atomos_dns::message::{CLASS_IN, Flag, Flags, Message, Question, TYPE_NS};
use atomos_dns::name::Name;

use crate::schema::Config;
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
        let asking: Vec<_> =
            dns.upstream
                .iter()
                .map(|resolver| {
                    let answering = &answering;
                    scope.spawn(move || {
                        resolver.value.parse::<IpAddr>().is_ok_and(|address| {
                            answering(SocketAddr::new(address, atomos_dns::PORT))
                        })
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
/// One query over TCP, in one bounded exchange (`atomos-dns-exchange`):
/// DNS over TCP is part of the protocol rather than an extra -- every
/// resolver has to answer a truncated reply over it (RFC 7766 section 5)
/// -- so a resolver that refuses one is a resolver worth asking about.
/// What is being asked is whether a resolver is there, not what it thinks:
/// any answer to the query is one, its code whatever it is, and something
/// else listening on the port -- an answer to another query, a query sent
/// back, bytes that are no DNS message, silence -- is none. The connection
/// and every read and write end within a second and a half (`PATIENCE`),
/// and a signal -- `Ctrl-Z` and `fg` on the build -- is no resolver
/// missing. Public so that the world's resolver of `atomos-testd` is held
/// to it in that crate's tests, as the build meets a resolver.
#[must_use]
pub fn answers(at: SocketAddr) -> bool {
    query().is_ok_and(|query| {
        atomos_dns_exchange::ask_over_tcp(at, &query, Instant::now() + PATIENCE).is_ok()
    })
}

/// The identifier the query carries and the answer has to echo.
///
/// Fixed rather than random: this is one query to one address over a
/// connection nobody else can write into, and a build that behaved differently
/// from run to run would be one nobody could reason about (§13).
const QUERY_ID: u16 = 0xa705;

/// A DNS query for the root's name servers, recursion desired: every
/// resolver in the world has an answer for it and none of them has to look
/// anything up.
fn query() -> Result<Vec<u8>, atomos_dns::Error> {
    Message {
        id: QUERY_ID,
        flags: Flags::default().with(Flag::RecursionDesired, true),
        questions: vec![Question {
            name: Name::root(),
            kind: TYPE_NS,
            class: CLASS_IN,
        }],
        ..Message::default()
    }
    .bytes()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};

    use atomos_dns::message::{self, Flag, Message};
    use atomos_testkit::port::Port;

    use super::{QUERY_ID, answers, gather, query, resolvers_that_do_not_answer};

    /// Something that listens on a port of its own and answers the first
    /// query of its first connection with what `reply` makes of it --
    /// written as it is, length and all. A real resolver
    /// is not needed to find out whether a reply is read as one.
    fn listening(reply: fn(&[u8]) -> Vec<u8>) -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port of its own");
        let at = Port::of_listener(&listener).expect("its port").address();

        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let Ok(Some(asked)) = atomos_dns::tcp::read(&mut stream) else {
                return;
            };
            let _ = std::io::Write::write_all(&mut stream, &reply(&asked));
        });
        at
    }

    /// `message` after its two octets of length, as DNS over TCP carries
    /// it.
    fn framed(message: &Message) -> Vec<u8> {
        let mut out = Vec::new();
        atomos_dns::tcp::write(&mut out, &message.bytes().expect("a message")).expect("framed");
        out
    }

    /// A resolver's answer to `asked`: its id and question, the response
    /// bit ([`Message::reply_to`]).
    fn answer(asked: &[u8]) -> Vec<u8> {
        framed(&Message::reply_to(&message::read(asked).expect("a query")))
    }

    #[test]
    fn something_that_answers_like_a_resolver_reads_as_one() {
        assert!(answers(listening(answer)));
        // Its code is its own: a resolver that refuses is one.
        assert!(answers(listening(|asked| {
            let mut refusal = Message::reply_to(&message::read(asked).expect("a query"));
            refusal.flags = refusal.flags.with_rcode(message::RCODE_REFUSED);
            framed(&refusal)
        })));
    }

    #[test]
    fn something_else_listening_on_the_port_does_not() {
        // A reply to a question nobody asked, a reply that is a question,
        // and bytes that are no DNS message: each is something on a port,
        // and none is a resolver.
        assert!(!answers(listening(|asked| {
            let mut other = Message::reply_to(&message::read(asked).expect("a query"));
            other.id = 1;
            framed(&other)
        })));
        assert!(!answers(listening(|asked| {
            let mut query = message::read(asked).expect("a query");
            query.flags = query.flags.with(Flag::Response, false);
            framed(&query)
        })));
        assert!(!answers(listening(|_| b"\x00\x0cHTTP/1.1 400".to_vec())));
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
        assert!(!answers(listening(|_| Vec::new())));
    }

    #[test]
    fn nothing_listening_is_no_answer() {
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
            [1, 2, 3].map(|last| SocketAddr::from(([192, 0, 2, last], atomos_dns::PORT)))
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
    fn the_query_asks_for_the_root_s_name_servers_which_nobody_has_to_look_up() {
        let asked = message::read(&query().expect("a query")).expect("a message");
        assert_eq!(asked.id, QUERY_ID, "the identifier an answer echoes");
        assert!(asked.flags.has(Flag::RecursionDesired), "a standard query");
        assert_eq!(asked.flags.opcode(), message::OPCODE_QUERY);
        assert_eq!(asked.questions.len(), 1, "with one question in it");
        let question = &asked.questions[0];
        assert!(question.name.is_root());
        assert_eq!(
            (question.kind, question.class),
            (message::TYPE_NS, message::CLASS_IN),
            "asking for its name servers, in the internet class"
        );
    }
}
