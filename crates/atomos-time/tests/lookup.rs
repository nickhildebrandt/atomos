// SPDX-License-Identifier: Apache-2.0

//! A time server's addresses asked of a resolver the test stands up on the
//! loopback (decision 0207): over UDP, over TCP where the answer came
//! truncated, over TLS where the project's resolvers are asked so (names
//! over TLS), with checking disabled, and every way a resolver can fail.

use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, UdpSocket};
use std::thread::JoinHandle;
use std::time::Instant;

use atomos_cryptography::certificate::Certificate;
use atomos_cryptography::random::Unavailable;
use atomos_cryptography::tls::{
    Dates, Ends, NtsServer, ResolverClient, ResolverServer, Uninterrupted, Validity,
};
use atomos_dns::message::{self, CLASS_IN, Data, Flags, Message, Record};
use atomos_testkit::timeout::Timeout;
use atomos_time::lookup::{Error, Looked, Malformed, OverTls, addresses, look, over_tls};

/// `asked` answered with `flags` and an address record of each of
/// `addresses` whose type is the one asked for: the reply a resolver makes
/// ([`Message::reply_to`]), its flags the test's.
fn answer(asked: &[u8], flags: [u8; 2], given: &[IpAddr]) -> Vec<u8> {
    let query = message::read(asked).expect("a query");
    let mut reply = Message::reply_to(&query);
    reply.flags = Flags::from_bits(u16::from_be_bytes(flags));
    let question = &query.questions[0];
    for address in given {
        let data = match address {
            IpAddr::V4(address) => Data::Address4(*address),
            IpAddr::V6(address) => Data::Address6(*address),
        };
        if data.kind() != question.kind {
            continue;
        }
        reply.answers.push(Record {
            name: question.name.clone(),
            class: CLASS_IN,
            ttl: 60,
            data,
        });
    }
    reply.bytes().expect("an answer")
}

/// A resolver on a port of the loopback's, bound to port 0 and held
/// (§5d rule 37), answering `queries` questions each with `reply` of the
/// question's bytes, and the questions it was asked.
fn resolver(
    queries: usize,
    reply: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
) -> (SocketAddr, JoinHandle<Vec<Vec<u8>>>) {
    resolver_on(IpAddr::V4(Ipv4Addr::LOCALHOST), queries, reply)
}

/// [`resolver`] on the loopback's address `loopback`.
fn resolver_on(
    loopback: IpAddr,
    queries: usize,
    reply: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
) -> (SocketAddr, JoinHandle<Vec<Vec<u8>>>) {
    let socket = UdpSocket::bind((loopback, 0)).expect("a port of the loopback");
    let address = socket.local_addr().expect("its address");
    let answering = std::thread::spawn(move || {
        let mut asked = Vec::new();
        for _ in 0..queries {
            let mut question = [0_u8; 512];
            let (length, from) = socket.recv_from(&mut question).expect("a question");
            for datagram in reply(&question[..length]) {
                socket.send_to(&datagram, from).expect("answered");
            }
            asked.push(question[..length].to_vec());
        }
        asked
    });
    (address, answering)
}

fn counting() -> impl FnMut() -> Result<u16, Unavailable> {
    let mut next = 0x4000_u16;
    move || {
        next += 1;
        Ok(next)
    }
}

/// Verifies: REQ-TIME-195. Technique: partition. Oracle: specification.
#[test]
fn an_address_is_its_own_address_and_asks_nobody() {
    let found = addresses(
        "192.0.2.7",
        &[],
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .expect("an address");
    assert_eq!(found, [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]);
}

/// Verifies: REQ-TIME-251. Technique: partition. Oracle: specification.
#[test]
fn no_resolver_named_is_said_so() {
    let error = addresses(
        "nts.example",
        &[],
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .expect_err("nobody to ask");
    assert!(matches!(error, Error::Unnamed));
    assert!(
        error
            .to_string()
            .contains("no resolver is named in /etc/resolv.conf")
    );
}

/// Verifies: REQ-TIME-46, REQ-TIME-195. Technique: scenario. Oracle: specification.
#[test]
fn both_families_are_asked_with_checking_disabled() {
    let given = [
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    ];
    let (address, answering) = resolver(2, move |asked| vec![answer(asked, [0x81, 0x80], &given)]);
    let found = addresses(
        "nts.example",
        &[address],
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .expect("addresses");
    assert_eq!(found, given);
    let asked = answering.join().expect("asked");
    for question in asked {
        // Recursion desired, checking disabled (RFC 4035 §3.2.2).
        assert_eq!(question[2..4], [0x01, 0x10]);
    }
}

/// Verifies: REQ-TIME-169. Technique: fault-injection. Oracle: specification.
#[test]
fn an_answer_to_another_question_is_passed_over() {
    let given = [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))];
    let (address, answering) = resolver(2, move |asked| {
        let mut stray = answer(
            asked,
            [0x81, 0x80],
            &[IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6))],
        );
        stray[1] ^= 0xff;
        vec![stray, answer(asked, [0x81, 0x80], &given)]
    });
    let found = addresses(
        "nts.example",
        &[address],
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .expect("addresses");
    assert_eq!(found, given);
    assert_eq!(answering.join().expect("asked").len(), 2);
}

/// Verifies: REQ-TIME-171. Technique: scenario. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_truncated_answer_is_asked_again_over_tcp() {
    // The resolver's UDP and TCP on one port number, as a resolver has
    // them: a port the UDP socket holds, which TCP binds too where it can.
    let (socket, listener) = loop {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port");
        let port = socket.local_addr().expect("its address").port();
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
            break (socket, listener);
        }
    };
    let address = socket.local_addr().expect("its address");
    let given = [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4))];
    let answering = std::thread::spawn(move || {
        for _ in 0..2 {
            let mut question = [0_u8; 512];
            let (length, from) = socket.recv_from(&mut question).expect("a question");
            let asked = &question[..length];
            socket
                .send_to(&answer(asked, [0x83, 0x80], &[]), from)
                .expect("truncated");
            let (mut stream, _) = listener.accept().expect("a connection");
            let again = atomos_dns::tcp::read(&mut stream)
                .expect("the question")
                .expect("one");
            assert_eq!(again, asked);
            atomos_dns::tcp::write(&mut stream, &answer(asked, [0x81, 0x80], &given))
                .expect("answered");
        }
    });
    let found = addresses(
        "nts.example",
        &[address],
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .expect("addresses");
    assert_eq!(found, given);
    answering.join().expect("answered");
}

/// Verifies: REQ-TIME-251. Technique: partition. Oracle: specification.
#[test]
fn a_refusal_from_every_resolver_is_said_and_an_empty_answer_too() {
    let (refusing, answering) = resolver(2, |asked| vec![answer(asked, [0x81, 0x83], &[])]);
    let error = addresses(
        "nts.example",
        &[refusing],
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .expect_err("NXDOMAIN");
    assert!(
        matches!(error, Error::Malformed(Malformed::Refused(3))),
        "{}",
        atomos_error::said(&error)
    );
    answering.join().expect("asked");
    let (empty, answering) = resolver(2, |asked| vec![answer(asked, [0x81, 0x80], &[])]);
    let error = addresses(
        "nts.example",
        &[empty],
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .expect_err("no address");
    assert!(
        error.to_string().contains("nts.example has no address"),
        "{}",
        atomos_error::said(&error)
    );
    answering.join().expect("asked");
}

/// Verifies: REQ-TIME-172. Technique: fault-injection. Oracle: specification.
#[test]
fn the_next_resolver_is_asked_where_one_refuses_the_datagram() {
    let (_held, refused) = atomos_testkit::listening::refusing_datagrams();
    let given = [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))];
    let (address, answering) = resolver(2, move |asked| vec![answer(asked, [0x81, 0x80], &given)]);
    let found = addresses(
        "nts.example",
        &[SocketAddr::V4(refused), address],
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .expect("the second answers");
    assert_eq!(found, given);
    answering.join().expect("asked");
    let error = addresses(
        "nts.example",
        &[SocketAddr::V4(refused)],
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .expect_err("refused");
    assert!(
        matches!(error, Error::Unanswered(_)),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-TIME-252. Technique: partition. Oracle: specification.
#[test]
fn a_name_dns_cannot_carry_is_not_asked() {
    // Refused before anybody is asked: the resolver named is never sent to.
    let nobody = SocketAddr::from(([127, 0, 0, 1], 9));
    let error = addresses(
        "a..b",
        &[nobody],
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .expect_err("no name");
    assert!(
        matches!(error, Error::Malformed(Malformed::Name(_))),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-TIME-172. Technique: partition. Oracle: specification.
#[test]
fn a_resolver_of_the_other_family_is_asked_from_its_own() {
    let given = [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))];
    let (address, answering) = resolver_on(IpAddr::V6(Ipv6Addr::LOCALHOST), 2, move |asked| {
        vec![answer(asked, [0x81, 0x80], &given)]
    });
    let found = addresses(
        "nts.example",
        &[address],
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .expect("an address");
    assert_eq!(found, given);
    assert_eq!(answering.join().expect("answered").len(), 2);
}

/// Verifies: REQ-TIME-168, REQ-TIME-169. Technique: fault-injection. Oracle: invariant.
#[test]
fn strays_that_keep_coming_end_the_wait_at_its_bound() {
    let within = Timeout::Answer.duration() / 100;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let address = socket.local_addr().expect("its address");
    // A sender that answers nothing asked, a datagram each quarter of the
    // bound, for ten bounds.
    let straying = std::thread::spawn(move || {
        let mut question = [0_u8; 512];
        let (length, from) = Uninterrupted::new(&socket, Timeout::Answer.duration())
            .received(|socket| socket.recv_from(&mut question))
            .expect("a question");
        let mut stray = answer(&question[..length], [0x81, 0x80], &[]);
        stray[1] ^= 0xff;
        for _ in 0..40 {
            let _ = socket.send_to(&stray, from);
            #[expect(
                clippy::disallowed_methods,
                reason = "the subject is a while: the stray answers spaced a quarter of the client's patience apart, across its whole wait"
            )]
            std::thread::sleep(within / 4);
        }
    });
    let started = Instant::now();
    let error =
        addresses("nts.example", &[address], within, &mut counting()).expect_err("no answer");
    let took = started.elapsed();
    assert!(
        matches!(error, Error::Unanswered(_)),
        "{}",
        atomos_error::said(&error)
    );
    // The lookup's one bound ended it, not the strays' end: ten bounds.
    assert!(took < within * 6, "{took:?}");
    straying.join().expect("strayed");
}

/// The questions waiting at `socket`, read without waiting: what was
/// asked of it, once the asking ended.
fn questions(socket: &UdpSocket) -> usize {
    socket.set_nonblocking(true).expect("not waiting");
    let mut question = [0_u8; 512];
    std::iter::from_fn(|| socket.recv(&mut question).ok()).count()
}

/// Verifies: REQ-TIME-168. Technique: fault-injection, boundary. Oracle: specification.
///
/// One bound for the whole lookup, each resolver's questions counted by
/// what reached it: 1, two resolvers that answer nothing -- the first
/// holds the IPv4 question until the bound is up, after which nothing more
/// is asked, neither the IPv6 question nor the second resolver; 2, a first
/// resolver that refuses at once (its port closed) -- time is left, so the
/// second is asked, and holds its IPv4 question to the bound's end, its
/// IPv6 question then never asked, where a bound of each try's own would
/// ask it.
#[test]
fn a_lookup_ends_whole_at_its_one_bound_and_asks_nothing_after_it() {
    let within = Timeout::Answer.duration() / 100;
    let silent = || {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let address = socket.local_addr().expect("its address");
        (socket, address)
    };
    for (row, refusing, heard) in [
        ("1: both silent", false, (1, 0)),
        ("2: the first refuses", true, (0, 1)),
    ] {
        let (first, at_first) = silent();
        let (second, at_second) = silent();
        // A port closed: the loopback refuses a datagram to it at once.
        let first = (!refusing).then_some(first);
        let error = addresses(
            "nts.example",
            &[at_first, at_second],
            within,
            &mut counting(),
        )
        .expect_err("no answer");
        assert!(
            matches!(
                &error,
                Error::Unanswered(atomos_dns_exchange::Unanswered::Unreached(error))
                    if error.kind() == std::io::ErrorKind::TimedOut
            ),
            "{row}: {}",
            atomos_error::said(&error)
        );
        let at_first = first.as_ref().map_or(0, questions);
        assert_eq!((at_first, questions(&second)), heard, "{row}");
    }
}

/// Verifies: REQ-TIME-170. Technique: fault-injection. Oracle: specification.
///
/// No identifier drawn, no question asked: the lookup fails saying so, and
/// the resolver named hears nothing -- never a query under an identifier
/// that could be foretold.
#[test]
fn no_randomness_asks_nothing_and_says_so() {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let address = socket.local_addr().expect("its address");
    let error = addresses(
        "nts.example",
        &[address],
        Timeout::Answer.duration(),
        &mut || {
            // What OpenSSL says, as the cryptography passes it on.
            let why =
                atomos_cryptography::key::PublicKey::read_pem(b"no key").expect_err("refused");
            Err(Unavailable { why })
        },
    )
    .expect_err("no identifier");
    assert!(
        matches!(error, Error::Unrandom(_)),
        "{}",
        atomos_error::said(&error)
    );
    // Said whole, each cause once.
    let said = atomos_error::said(&error);
    assert!(
        said.starts_with("no query was asked: this machine would not produce randomness: "),
        "{said}"
    );
    assert_eq!(
        said.matches("would not produce randomness").count(),
        1,
        "{said}"
    );
    assert_eq!(questions(&socket), 0);
}

/// A resolver over TLS on a port of the loopback's, bound to port 0 and
/// held (§5d rule 37), presenting a certificate for `name` its own key
/// signs and answering every question of one connection with the records
/// of `given` of the type asked: its address, the certificate a client
/// trusts it by, and the questions it was asked.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn over_tls_on_the_loopback(
    name: &str,
    given: Vec<IpAddr>,
) -> (SocketAddr, String, JoinHandle<Vec<Vec<u8>>>) {
    let (certificate, key) = NtsServer::self_certified(name).expect("credentials");
    let server = ResolverServer::presenting(certificate.as_bytes(), key.expose_secret().as_bytes())
        .expect("a resolver");
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let address = listener.local_addr().expect("its address");
    let answering = std::thread::spawn(move || {
        let (accepted, _) = listener.accept().expect("a connection");
        let mut asked = Vec::new();
        let Ok(mut stream) =
            server.accept(Uninterrupted::new(accepted, Timeout::Answer.duration()))
        else {
            return asked;
        };
        // Each message after its length (RFC 7858 section 3.3), until the
        // client ends the connection.
        while let Ok(Some(question)) = atomos_dns::tcp::read(&mut stream) {
            atomos_dns::tcp::write(&mut stream, &answer(&question, [0x81, 0x80], &given))
                .expect("answered");
            asked.push(question);
        }
        asked
    });
    (address, certificate, answering)
}

/// The dates of a machine whose image is of 1970 and whose clock is set,
/// or not.
const fn of_an_image_of_1970(unsynchronised: bool) -> Dates {
    Dates {
        floor: 0,
        unsynchronised,
    }
}

/// Verifies: REQ-TIME-282. Technique: scenario. Oracle: specification.
///
/// The project's resolver asked over TLS under its name: both families
/// asked with checking disabled, over the one connection, and how its
/// chain was taken said -- current by a clock that is set, within its
/// window by one that is not.
#[test]
fn both_families_are_asked_of_the_project_s_resolver_over_tls() {
    let given = vec![
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    ];
    for (unsynchronised, current) in [(false, true), (true, false)] {
        let (address, certificate, answering) = over_tls_on_the_loopback("gw.test", given.clone());
        let over = OverTls::new(
            vec![(address, "gw.test".to_owned())],
            ResolverClient::trusting_only(certificate.as_bytes()).expect("a client"),
        );
        let (found, validity) = over_tls(
            "nts.example",
            &over,
            of_an_image_of_1970(unsynchronised),
            Timeout::Answer.duration(),
            &mut counting(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(found, given);
        assert_eq!(validity == Validity::Current, current, "{validity:?}");
        assert!(matches!(
            validity,
            Validity::Current | Validity::Within { .. }
        ));
        let asked = answering.join().expect("asked");
        assert_eq!(asked.len(), 2);
        for question in asked {
            // Recursion desired, checking disabled (RFC 4035 §3.2.2).
            assert_eq!(question[2..4], [0x01, 0x10]);
        }
    }
    // An address is itself, and asks nobody.
    let (certificate, _) = NtsServer::self_certified("gw.test").expect("credentials");
    let nobody = OverTls::new(
        Vec::new(),
        ResolverClient::trusting_only(certificate.as_bytes()).expect("a client"),
    );
    assert_eq!(
        over_tls(
            "192.0.2.7",
            &nobody,
            of_an_image_of_1970(true),
            Timeout::Answer.duration(),
            &mut counting(),
        )
        .expect("an address"),
        (
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))],
            Validity::Current
        )
    );
}

/// Verifies: REQ-TIME-284, REQ-TIME-285. Technique: fault-injection. Oracle: specification.
///
/// A resolver that takes no connection, and one whose certificate is not
/// the trusted one's, are each said by name and address -- and the next
/// is asked in turn, which answers; asked alone, each fails the lookup.
#[test]
fn a_resolver_over_tls_that_does_not_answer_or_is_not_proven_is_said_and_the_next_asked() {
    let given = vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))];
    let (_held, refusing) = atomos_testkit::listening::refusing();
    let (address, certificate, answering) = over_tls_on_the_loopback("gw.test", given.clone());
    let (impostor, _, refused) = over_tls_on_the_loopback("gw.test", given.clone());
    let client = || ResolverClient::trusting_only(certificate.as_bytes()).expect("a client");
    let over = OverTls::new(
        vec![
            (SocketAddr::V4(refusing), "gw.test".to_owned()),
            (impostor, "gw.test".to_owned()),
            (address, "gw.test".to_owned()),
        ],
        client(),
    );
    let (found, _) = over_tls(
        "nts.example",
        &over,
        of_an_image_of_1970(true),
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(found, given);
    assert_eq!(answering.join().expect("asked").len(), 2);
    // The impostor's certificate was refused before anything was asked.
    assert_eq!(refused.join().expect("refused"), Vec::<Vec<u8>>::new());
    let silent = OverTls::new(
        vec![(SocketAddr::V4(refusing), "gw.test".to_owned())],
        client(),
    );
    let error = over_tls(
        "nts.example",
        &silent,
        of_an_image_of_1970(true),
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .expect_err("nobody answers");
    assert!(
        matches!(error, Error::Unreached { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        format!("the resolver gw.test at {refusing} did not answer over TLS")
    );
    let (impostor, _, _) = over_tls_on_the_loopback("gw.test", given);
    let unproven = OverTls::new(vec![(impostor, "gw.test".to_owned())], client());
    let error = over_tls(
        "nts.example",
        &unproven,
        of_an_image_of_1970(true),
        Timeout::Answer.duration(),
        &mut counting(),
    )
    .expect_err("another certificate");
    assert!(
        matches!(error, Error::Unproven { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        atomos_error::said(&error).contains("certificate verify failed"),
        "{}",
        atomos_error::said(&error)
    );
}

/// A front on a port of the loopback's, bound to port 0 and held (§5d rule
/// 37), that takes one connection and closes its side of it before any
/// handshake -- as a router's front does once its certificate is out of
/// its time (decision 0392) -- then waits for the client to close its own:
/// its address.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn closing_on_the_loopback() -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let address = listener.local_addr().expect("its address");
    std::thread::spawn(move || {
        if let Ok((mut accepted, _)) = listener.accept() {
            let _ = accepted.shutdown(Shutdown::Write);
            let _ = accepted.set_read_timeout(Some(Timeout::Answer.duration()));
            let _ = accepted.read_to_end(&mut Vec::new());
        }
    });
    address
}

/// Verifies: REQ-TIME-287, REQ-TIME-288. Technique: partition. Oracle: specification.
///
/// The daily look at the project's resolvers is the handshake alone, no
/// question asked: a front in its time is presented with the end of its
/// certificate -- here its own root, so its issuer's end is its own -- a
/// front that closes before its handshake is closed, and one that presents
/// a certificate this machine does not trust failed, never out of its
/// time. The breaker: a closed front read as any failure, which would say
/// nothing of a router whose certificate ended, or a refusal of another
/// certificate read as one of the dates.
#[test]
fn a_look_tells_a_front_presented_closed_or_refused_apart() {
    let (address, certificate, answering) = over_tls_on_the_loopback("gw.test", Vec::new());
    let (impostor, _, _) = over_tls_on_the_loopback("gw.test", Vec::new());
    let closing = closing_on_the_loopback();
    let over = OverTls::new(
        vec![
            (address, "gw.test".to_owned()),
            (closing, "gw.test".to_owned()),
            (impostor, "gw.test".to_owned()),
        ],
        ResolverClient::trusting_only(certificate.as_bytes()).expect("a client"),
    );
    let found = look(
        &over,
        of_an_image_of_1970(false),
        Timeout::Answer.duration(),
    );
    let ends = Certificate::read_pem(certificate.as_bytes())
        .and_then(|certificate| certificate.not_after())
        .expect("its end");
    let looked: Vec<(SocketAddr, &str, &Looked)> = found
        .iter()
        .map(|(at, name, looked)| (*at, name.as_str(), looked))
        .collect();
    assert_eq!(
        looked[..2],
        [
            (
                address,
                "gw.test",
                &Looked::Presented(Ends {
                    own: ends,
                    issuer: ends,
                })
            ),
            (closing, "gw.test", &Looked::Closed),
        ]
    );
    assert!(
        matches!(looked[2], (at, _, Looked::Failed(why))
            if at == impostor && why.contains("certificate verify failed")),
        "{looked:?}"
    );
    // Nothing was asked of the front that answered.
    assert_eq!(answering.join().expect("asked"), Vec::<Vec<u8>>::new());
}
