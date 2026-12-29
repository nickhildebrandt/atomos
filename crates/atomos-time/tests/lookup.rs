// SPDX-License-Identifier: Apache-2.0

//! A time server's addresses asked of a resolver the test stands up on the
//! loopback (decision 0207): over UDP, over TCP where the answer came
//! truncated, with checking disabled, and every way a resolver can fail.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::thread::JoinHandle;
use std::time::Instant;

use atomos_cryptography::random::Unavailable;
use atomos_cryptography::tls::Uninterrupted;
use atomos_testkit::timeout::Timeout;
use atomos_time::lookup::{Error, Malformed, addresses};

/// `asked` answered with `flags` and an address record of each of
/// `addresses` whose type is the one asked for.
fn answer(asked: &[u8], flags: [u8; 2], given: &[IpAddr]) -> Vec<u8> {
    let mut out = asked.to_vec();
    out[2] = flags[0];
    out[3] = flags[1];
    let wanted = u16::from_be_bytes([asked[asked.len() - 4], asked[asked.len() - 3]]);
    let mut count = 0_u16;
    for address in given {
        let (record_type, data) = match address {
            IpAddr::V4(address) => (1_u16, address.octets().to_vec()),
            IpAddr::V6(address) => (28, address.octets().to_vec()),
        };
        if record_type != wanted {
            continue;
        }
        count += 1;
        out.extend_from_slice(&[0xc0, 12]);
        out.extend_from_slice(&record_type.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        out.extend_from_slice(&u16::try_from(data.len()).expect("short").to_be_bytes());
        out.extend_from_slice(&data);
    }
    out[6..8].copy_from_slice(&count.to_be_bytes());
    out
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
    let address = atomos_testkit::port::Port::of_datagrams(&socket)
        .expect("its address")
        .address();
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
fn a_truncated_answer_is_asked_again_over_tcp() {
    // The resolver's UDP and TCP on one port number, as a resolver has
    // them: a port the UDP socket holds, which TCP binds too where it can.
    let (socket, listener) = loop {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port");
        let port = atomos_testkit::port::Port::of_datagrams(&socket)
            .expect("its address")
            .address()
            .port();
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
            break (socket, listener);
        }
    };
    let address = atomos_testkit::port::Port::of_datagrams(&socket)
        .expect("its address")
        .address();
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
            let mut size = [0_u8; 2];
            stream.read_exact(&mut size).expect("its length");
            let mut again = vec![0_u8; usize::from(u16::from_be_bytes(size))];
            stream.read_exact(&mut again).expect("the question");
            assert_eq!(again, asked);
            let whole = answer(asked, [0x81, 0x80], &given);
            let mut framed = u16::try_from(whole.len())
                .expect("short")
                .to_be_bytes()
                .to_vec();
            framed.extend_from_slice(&whole);
            stream.write_all(&framed).expect("answered");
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
        matches!(error, Error::Unasked(_)),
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
    let address = atomos_testkit::port::Port::of_datagrams(&socket)
        .expect("its address")
        .address();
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
        matches!(error, Error::Unasked(_)),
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
        let address = atomos_testkit::port::Port::of_datagrams(&socket)
            .expect("its address")
            .address();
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
            matches!(&error, Error::Unasked(error) if error.kind() == std::io::ErrorKind::TimedOut),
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
    let address = atomos_testkit::port::Port::of_datagrams(&socket)
        .expect("its address")
        .address();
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
