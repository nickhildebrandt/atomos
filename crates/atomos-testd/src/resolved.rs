// SPDX-License-Identifier: Apache-2.0

//! A name asked as a program of this machine asks it, by the daemon itself
//! with atomos's own DNS messages (decision 0271) -- no program started, so
//! that no program's words are read for an answer (D-20261227-1526-3):
//!
//! - `resolved-here <name> <addresses>`: of the resolver `/etc/resolv.conf`
//!   names first, in one datagram to its port 53, as the C library asks it;
//! - `resolved-over-tls <address> <proven> <name> <addresses>`: of the
//!   resolver at the address over TLS on port 853 (RFC 7858), its
//!   certificate verified against the machine's store for the name
//!   `proven` before a question is sent.
//!
//! The claim holds where the answer holds an IPv4 address among the
//! comma-separated `addresses`. Every step is bounded by [`WITHIN`], and
//! none is asked again here: the daemon's patience asks a claim again. How
//! it failed is said as the asker met it -- nothing within the bound
//! ([`Outcome::Silent`]), turned away by a refusal or a certificate that
//! proves nothing ([`Outcome::Refused`]), or answered otherwise
//! ([`Outcome::Otherwise`]).

use std::fmt::Display;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{Client, Socket, Uninterrupted};
use atomos_dns::message::{self, CLASS_IN, Data, Flag, Flags, Message, Question, TYPE_A};
use atomos_error::said;

use crate::answer::{Answer, Failing, Outcome, value};

/// The kind of a name asked of the resolver the machine is told.
const HERE: &str = "resolved-here";
/// The kind of a name asked of a resolver over TLS.
const OVER_TLS: &str = "resolved-over-tls";
/// Where the machine is told its resolver, as the C library reads it.
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// The bound of each step: a connection, a handshake, a question answered.
const WITHIN: Duration = Duration::from_secs(5);
/// The identifier of every question asked here, which its answer repeats.
const ASKED: u16 = 0x7465;

/// `resolved-here` and `resolved-over-tls` asked with `fields`: none for
/// another kind, or fields that are not the kind's.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (HERE, [name, among]) => Some(here(Path::new(RESOLV_CONF), name, among)),
        (OVER_TLS, [address, proven, name, among]) => Some(
            match Client::machine(Checked::Not(Unchecked::TestAuthority)) {
                Ok(client) => over_tls(
                    &client,
                    (address, atomos_dns::TLS_PORT),
                    proven,
                    name,
                    among,
                ),
                Err(error) => Answer::Failed(format!(
                    "no client of the machine's store: {}",
                    said(&error)
                )),
            },
        ),
        _ => None,
    }
}

/// `name` asked of the resolver `told` names first, in one datagram.
fn here(told: &Path, name: &str, among: &str) -> Answer {
    let text = match std::fs::read_to_string(told) {
        Ok(text) => text,
        Err(error) => return Answer::Failed(format!("{}: {}", told.display(), said(&error))),
    };
    let Some(resolver) = first_nameserver(&text) else {
        return Answer::Failed(format!("{} names no resolver", told.display()));
    };
    asked_in_a_datagram(SocketAddr::new(resolver, atomos_dns::PORT), name, among)
        .unwrap_or_else(Failing::answer)
}

/// The address of the first `nameserver` line of `text`, as resolv.conf(5)
/// writes it.
fn first_nameserver(text: &str) -> Option<IpAddr> {
    text.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("nameserver"))
            .then(|| words.next()?.parse().ok())
            .flatten()
    })
}

/// `name` asked of `resolver` in one datagram, and its answer judged.
fn asked_in_a_datagram(resolver: SocketAddr, name: &str, among: &str) -> Result<Answer, Failing> {
    let query = question(name)?;
    let unbound = if resolver.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0_u16; 8], 0))
    };
    let failing = |error: &std::io::Error| {
        Failing::of(Some(error.kind()), format!("{resolver}: {}", said(error)))
    };
    let socket = UdpSocket::bind(unbound).map_err(|error| failing(&error))?;
    socket.connect(resolver).map_err(|error| failing(&error))?;
    let mut waiting = Uninterrupted::new(&socket, WITHIN);
    waiting.set_deadline(Some(Instant::now() + WITHIN));
    socket.send(&query).map_err(|error| failing(&error))?;
    let mut reply = vec![0; 65_535];
    let length = waiting
        .received(|socket| socket.recv(&mut reply))
        .map_err(|error| {
            let silent = matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut);
            Failing::of(
                Some(error.kind()),
                if silent {
                    format!(
                        "{resolver} did not answer `{name}` within {}s",
                        WITHIN.as_secs()
                    )
                } else {
                    format!("{resolver}: {}", said(&error))
                },
            )
        })?;
    reply.truncate(length);
    Ok(judged(name, among, &reply))
}

/// `name` asked of the resolver at `at` over TLS, proving `proven` by the
/// roots `client` trusts, and its answer judged.
fn over_tls(client: &Client, at: (&str, u16), proven: &str, name: &str, among: &str) -> Answer {
    asked_over_tls(client, at, proven, name, among).unwrap_or_else(Failing::answer)
}

/// [`over_tls`], failing as the asker met it.
fn asked_over_tls(
    client: &Client,
    (address, port): (&str, u16),
    proven: &str,
    name: &str,
    among: &str,
) -> Result<Answer, Failing> {
    let address: IpAddr = address
        .parse()
        .map_err(|_| Failing::from(format!("`{address}` is no address")))?;
    let at = SocketAddr::new(address, port);
    let stream = TcpStream::connect_timeout(&at, WITHIN).map_err(|error| {
        Failing::of(
            Some(error.kind()),
            format!("no connection to {at}: {}", said(&error)),
        )
    })?;
    spoken(client, stream, at, proven, name, among)
}

/// `name` asked over TLS on `stream`, connected to the resolver at `at`,
/// proving `proven` by the roots `client` trusts, and its answer judged.
fn spoken<S: Socket + Read + Write>(
    client: &Client,
    stream: S,
    at: impl Display,
    proven: &str,
    name: &str,
    among: &str,
) -> Result<Answer, Failing> {
    let query = question(name)?;
    let mut bounded = Uninterrupted::new(stream, WITHIN);
    let started = Instant::now();
    bounded.set_deadline(Some(started + WITHIN));
    let mut tls = client.connect(proven, bounded).map_err(|error| {
        // A handshake the bound ended met nothing; any other ended in a
        // refusal -- the server's, or its certificate's of `proven`.
        let outcome = if started.elapsed() >= WITHIN {
            Outcome::Silent
        } else {
            Outcome::Refused
        };
        Failing::new(
            outcome,
            format!("TLS with {at} as {proven}: {}", said(&error)),
        )
    })?;
    let stepping = |error: &std::io::Error| {
        Failing::of(
            Some(error.kind()),
            format!("{at} over TLS: {}", said(error)),
        )
    };
    let unanswered = |how: &str| {
        Failing::new(
            Outcome::Refused,
            format!("{at} over TLS {how} the connection without an answer to `{name}`"),
        )
    };
    atomos_dns::tcp::write(&mut tls, &query).map_err(|error| stepping(&error))?;
    // A server that ends the connection after the question before one byte
    // of an answer, closed or cut short without its `close_notify`, refused
    // to answer it: a front whose resolver behind it is stopped cuts it so.
    // An answer cut within stays a failure of its own.
    let mut counted = Counted {
        stream: &mut tls,
        read: 0,
    };
    let reply = atomos_dns::tcp::read(&mut counted);
    let answered = counted.read;
    let reply = reply
        .map_err(|error| {
            if error.kind() == ErrorKind::UnexpectedEof && answered == 0 {
                unanswered("cut")
            } else {
                stepping(&error)
            }
        })?
        .ok_or_else(|| unanswered("closed"))?;
    Ok(judged(name, among, &reply))
}

/// `stream` read, counting the bytes it gave: whether an answer began.
struct Counted<'a, R> {
    stream: &'a mut R,
    read: usize,
}

impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.stream.read(buffer)?;
        self.read = self.read.saturating_add(read);
        Ok(read)
    }
}

/// A question for `name`'s IPv4 addresses, recursion desired, as a stub
/// resolver asks it.
fn question(name: &str) -> Result<Vec<u8>, Failing> {
    let name = name
        .parse()
        .map_err(|error: atomos_dns::Error| Failing::from(format!("`{name}`: {}", said(&error))))?;
    Message {
        id: ASKED,
        flags: Flags::default().with(Flag::RecursionDesired, true),
        questions: vec![Question {
            name,
            kind: TYPE_A,
            class: CLASS_IN,
        }],
        ..Message::default()
    }
    .bytes()
    .map_err(|error| Failing::from(format!("the question: {}", said(&error))))
}

/// Whether `reply` answers `name` with an IPv4 address among the
/// comma-separated `among`: held with the addresses it gave, or failed
/// with what it said instead.
fn judged(name: &str, among: &str, reply: &[u8]) -> Answer {
    let reply = match message::read(reply) {
        Ok(reply) => reply,
        Err(error) => return Answer::Failed(format!("the answer to `{name}`: {}", said(&error))),
    };
    if reply.id != ASKED || !reply.flags.has(Flag::Response) {
        return Answer::Failed(format!(
            "the answer to `{name}` is no answer to its question"
        ));
    }
    let addresses: Vec<String> = reply
        .answers
        .iter()
        .filter_map(|record| match record.data {
            Data::Address4(address) => Some(address.to_string()),
            _ => None,
        })
        .collect();
    let wanted: Vec<&str> = among
        .split(',')
        .filter(|address| !address.is_empty())
        .collect();
    if addresses
        .iter()
        .any(|address| wanted.contains(&address.as_str()))
    {
        return Answer::Ok(value(addresses.join(",")));
    }
    Answer::Failed(if addresses.is_empty() {
        format!(
            "`{name}` was answered with no address (response code {})",
            reply.flags.rcode()
        )
    } else {
        format!(
            "`{name}` was answered with {}, none of {among}",
            addresses.join(",")
        )
    })
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    use atomos_cryptography::tls::revocation::{Authority, Checked, Unchecked};
    use atomos_cryptography::tls::{Client, Server};
    use atomos_dns::message::{self, CLASS_IN, Data, Message, Record};

    use super::{Answer, Failing, first_nameserver};

    /// The name a test's resolver over TLS proves, as a project's router's.
    const PROVEN: &str = "gw.lan.office.example.com";

    /// `query` answered with `addresses`, each an IPv4 record of the name
    /// asked.
    fn replied(query: &[u8], addresses: &[Ipv4Addr]) -> Vec<u8> {
        let query = message::read(query).expect("a question");
        let asked = query.questions[0].name.clone();
        Message {
            answers: addresses
                .iter()
                .map(|address| Record {
                    name: asked.clone(),
                    class: CLASS_IN,
                    ttl: 60,
                    data: Data::Address4(*address),
                })
                .collect(),
            ..Message::reply_to(&query)
        }
        .bytes()
        .expect("an answer")
    }

    /// A resolver on the loopback that answers one datagram with
    /// `addresses`, or none where `silent`: its address.
    fn datagram_resolver(addresses: Vec<Ipv4Addr>, silent: bool) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a port");
        let at = socket.local_addr().expect("its address");
        std::thread::spawn(move || {
            let mut query = vec![0; 512];
            let (length, from) = socket.recv_from(&mut query).expect("a question");
            if !silent {
                socket
                    .send_to(&replied(&query[..length], &addresses), from)
                    .expect("answered");
            }
            // Where silent, the socket closes unanswered: the one datagram
            // asked was taken, so no refusal comes back for it.
        });
        at
    }

    /// A resolver's server over TLS, proving [`PROVEN`] by the test world's
    /// authority, and a client that trusts that authority alone.
    fn resolver_over_tls() -> (Arc<Server>, Client) {
        let world = atomos_engine::world::signed_naming(
            std::time::SystemTime::now(),
            &[],
            &[],
            &[PROVEN.to_owned()],
        )
        .expect("signed");
        let key = world
            .clock
            .find("-----BEGIN PRIVATE KEY-----")
            .expect("its key after it");
        let server = Arc::new(
            Server::presenting(
                &world.clock.as_bytes()[..key],
                &world.clock.as_bytes()[key..],
            )
            .expect("a server"),
        );
        let authority = atomos_engine::world::authority().expect("the world's authority");
        let client = Client::trusting_only(
            authority.as_bytes(),
            Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        (server, client)
    }

    /// The asker's end of a stream whose other end `server` serves over
    /// TLS, answering one question with `addresses`.
    fn answering(server: &Arc<Server>, addresses: Vec<Ipv4Addr>) -> UnixStream {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let server = Arc::clone(server);
        std::thread::spawn(move || {
            let Ok(mut tls) = server.accept(theirs) else {
                return;
            };
            if let Ok(Some(query)) = atomos_dns::tcp::read(&mut tls) {
                let _ = atomos_dns::tcp::write(&mut tls, &replied(&query, &addresses));
            }
        });
        ours
    }

    /// How a test's server ends a connection after the question.
    #[derive(Debug, Clone, Copy)]
    enum Ended {
        /// With its `close_notify`, no answer sent.
        Closed,
        /// Cut short without it, no answer sent.
        Cut,
        /// Cut short within an answer: its length sent, nothing after.
        CutWithin,
    }

    /// The asker's end of a stream whose other end `server` serves over
    /// TLS, taking one question and ending the connection as `ended`.
    fn unanswering(server: &Arc<Server>, ended: Ended) -> UnixStream {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let server = Arc::clone(server);
        std::thread::spawn(move || {
            let Ok(mut tls) = server.accept(theirs) else {
                return;
            };
            let _ = atomos_dns::tcp::read(&mut tls);
            match ended {
                Ended::Closed => tls.close(),
                Ended::Cut => {}
                Ended::CutWithin => {
                    let _ = std::io::Write::write_all(&mut tls, &[0, 40]);
                    let _ = std::io::Write::flush(&mut tls);
                }
            }
        });
        ours
    }

    /// Technique: partition of resolv.conf(5)'s lines. Oracle: resolv.conf(5)
    /// -- the first `nameserver` line is the resolver asked first.
    #[test]
    fn the_resolver_told_is_the_first_nameserver_line_s() {
        assert_eq!(
            first_nameserver(
                "# written by NetworkManager\nsearch lan\nnameserver 127.0.0.1\nnameserver 192.168.10.1\n"
            ),
            Some("127.0.0.1".parse().expect("an address"))
        );
        assert_eq!(
            first_nameserver("nameserver ::1\n"),
            Some("::1".parse().expect("an address"))
        );
        assert_eq!(
            first_nameserver("search lan\nnameservers 127.0.0.1\n"),
            None
        );
    }

    /// Technique: partition -- a file that names no resolver, one that is not
    /// there. Oracle: docs/boot/testd.md (`resolved-here`): nothing asked,
    /// said why.
    #[test]
    fn a_machine_told_no_resolver_fails_the_claim_saying_so() {
        let directory = tempfile::tempdir().expect("a directory");
        let told = directory.path().join("resolv.conf");
        std::fs::write(&told, "search lan\n").expect("written");
        assert!(
            matches!(super::here(&told, "gw.lan", "192.168.10.1"), Answer::Failed(why)
                if why.ends_with("names no resolver")),
        );
        assert!(matches!(
            super::here(&directory.path().join("none"), "gw.lan", "192.168.10.1"),
            Answer::Failed(_)
        ));
    }

    /// Technique: partition of the answers -- an address among those named,
    /// only others, none within the bound, a port nobody answers on.
    /// Oracle: docs/boot/testd.md (`resolved-here`) and the outcomes of
    /// M3.226. Escape: ESC-119.
    #[test]
    fn a_name_asked_in_a_datagram_holds_only_with_an_address_named() {
        let gateway = Ipv4Addr::new(192, 168, 10, 1);
        let asked =
            |at: SocketAddr| super::asked_in_a_datagram(at, PROVEN, "192.168.20.1,192.168.10.1");
        let held = asked(datagram_resolver(
            vec![Ipv4Addr::new(10, 0, 0, 9), gateway],
            false,
        ));
        assert!(matches!(&held, Ok(Answer::Ok(_))), "{held:?}");
        let other = asked(datagram_resolver(vec![Ipv4Addr::new(10, 0, 0, 9)], false));
        assert!(
            matches!(&other, Ok(Answer::Failed(why)) if why.contains("10.0.0.9, none of")),
            "{other:?}"
        );
        let silent = asked(datagram_resolver(Vec::new(), true)).expect_err("no answer");
        assert_eq!(silent.outcome, super::Outcome::Silent, "{silent:?}");
        // A port nobody answers on, held for the test so that no other
        // program takes it meanwhile: the kernel's refusal comes back.
        let (_held, at) = atomos_testkit::listening::refusing_datagrams();
        let refused = asked(SocketAddr::V4(at)).expect_err("refused");
        assert_eq!(refused.outcome, super::Outcome::Refused, "{refused:?}");
    }

    /// Technique: partition -- the name proven and answered, the name
    /// answered with another address, a certificate that proves another
    /// name, a port nobody listens on. Oracle: RFC 7858 section 4.2 (the
    /// client authenticates the server) and docs/boot/testd.md
    /// (`resolved-over-tls`). Escape: ESC-119.
    #[test]
    fn a_name_asked_over_tls_holds_only_of_the_name_proven_and_an_address_named() {
        let gateway = Ipv4Addr::new(192, 168, 10, 1);
        let (server, client) = resolver_over_tls();
        let asked = |proven: &str, among: &str| {
            super::spoken(
                &client,
                answering(&server, vec![gateway]),
                "a test's resolver",
                proven,
                PROVEN,
                among,
            )
            .unwrap_or_else(Failing::answer)
        };
        let held = asked(PROVEN, "192.168.10.1");
        assert!(matches!(&held, Answer::Ok(_)), "{held:?}");
        let other = asked(PROVEN, "192.168.10.2");
        assert!(matches!(&other, Answer::Failed(_)), "{other:?}");
        let unproven = asked("dns.google", "192.168.10.1");
        assert!(matches!(&unproven, Answer::Refused(_)), "{unproven:?}");
        // A port nobody listens on, held for the test -- bound and never
        // listening, so that the kernel resets a connection to it and no
        // other program takes it meanwhile.
        let (_held, nobody) = atomos_testkit::listening::refusing();
        let refused = super::over_tls(
            &client,
            ("127.0.0.1", nobody.port()),
            PROVEN,
            PROVEN,
            "192.168.10.1",
        );
        assert!(matches!(&refused, Answer::Refused(_)), "{refused:?}");
    }

    /// Technique: partition of the ends after the question -- closed with
    /// the server's `close_notify`, cut short without it before an answer,
    /// cut within one. Oracle: the outcomes of M3.226 (a server that will
    /// not answer refuses) and decision 0261 (a cut is an `UnexpectedEof`,
    /// no closure): a front whose resolver is stopped cuts the connection,
    /// and its breaker plans a refusal; an answer begun and cut is none.
    #[test]
    fn a_question_over_tls_ended_before_an_answer_is_refused_and_within_one_fails() {
        let (server, client) = resolver_over_tls();
        for (ended, outcome) in [
            (Ended::Closed, super::Outcome::Refused),
            (Ended::Cut, super::Outcome::Refused),
            (Ended::CutWithin, super::Outcome::Otherwise),
        ] {
            let failing = super::spoken(
                &client,
                unanswering(&server, ended),
                "a test's resolver",
                PROVEN,
                PROVEN,
                "192.168.10.1",
            )
            .expect_err("no answer");
            assert_eq!(failing.outcome, outcome, "{ended:?}: {failing:?}");
        }
    }
}
