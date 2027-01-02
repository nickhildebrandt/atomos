// SPDX-License-Identifier: Apache-2.0

//! The synchronising process against a world the test stands up on the
//! loopback (decision 0207): a resolver that names the server, an NTS key
//! exchange over TLS 1.3 with `ntske/1` that hands cookies and names the
//! port the time is asked on, and an NTP server that opens each request
//! with the key the exchange drew and answers it sealed (RFC 8915 §5.7) --
//! until the server's offset is measured and recorded.

mod common;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::thread::JoinHandle;
use std::time::Instant;

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{NTS_PROTOCOL, NtsClient, Server, Uninterrupted};
use atomos_dns::message::{self, CLASS_IN, Data, Flag, Message, Record, TYPE_A};
use atomos_journal::message::time::NTS_KEYS_AGREED;
use atomos_journal::{Priority, Recording};
use atomos_ntp::identifiers::ReferenceId;
use atomos_ntp::key_exchange::{self, Direction};
use atomos_ntp::packet::{self, Answer, NtpLeapIndicator};
use atomos_ntp::time::NtpDuration;
use atomos_syscall::ptp::Reading;
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_testkit::timeout::Timeout;
use atomos_time::configuration::{self, Configuration};
use atomos_time::hypervisor::{Reads, Unread};
use atomos_time::lookup::Asked;
use atomos_time::program::{self, Context};
use atomos_time::synchronise::{Resolvers, Synchroniser, timestamp};
use atomos_time_record::State;

use common::nts::record;

/// A resolver on the loopback naming every name 127.0.0.1 and nothing
/// else, bound to port 0 and held (§5d rule 37), answering until it has
/// been silent for a while.
fn naming_the_loopback() -> SocketAddr {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let address = socket.local_addr().expect("its address");
    std::thread::spawn(move || {
        let mut question = [0_u8; 512];
        let mut bounded = Uninterrupted::new(&socket, Timeout::Answer.duration());
        while let Ok((length, from)) = bounded.received(|socket| socket.recv_from(&mut question)) {
            let asked = message::read(&question[..length]).expect("a query");
            let mut answer = Message::reply_to(&asked);
            answer.flags = answer.flags.with(Flag::RecursionAvailable, true);
            let wanted = &asked.questions[0];
            if wanted.kind == TYPE_A {
                answer.answers.push(Record {
                    name: wanted.name.clone(),
                    class: CLASS_IN,
                    ttl: 60,
                    data: Data::Address4(Ipv4Addr::LOCALHOST),
                });
            }
            socket
                .send_to(&answer.bytes().expect("an answer"), from)
                .expect("answered");
        }
    });
    address
}

/// A key exchange's server on the loopback for one exchange, bound to port
/// 0 and held: the request read, an answer agreeing `NTPv4` and
/// AES-SIV-CMAC-256 with eight cookies that names `port` to ask the time
/// on -- and another server to ask it of, where `named` -- and the two
/// keys the exchange drew handed back.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn exchanging(server: Server, port: u16, named: bool) -> (u16, JoinHandle<(Key, Key)>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let at = listener.local_addr().expect("its address").port();
    let serving = std::thread::spawn(move || {
        let (accepted, _) = listener.accept().expect("a connection");
        let mut tls = server
            .accept(Uninterrupted::new(accepted, Timeout::Answer.duration()))
            .expect("TLS agreed");
        let request = key_exchange::request().expect("written");
        let mut asked = vec![0_u8; request.len()];
        tls.read_exact(&mut asked).expect("the request");
        assert_eq!(asked, request);
        let mut answer = record(true, 1, &[0, 0]);
        answer.extend(record(true, 4, &15_u16.to_be_bytes()));
        for cookie in 0..8_u8 {
            answer.extend(record(false, 5, &[cookie; 24]));
        }
        if named {
            answer.extend(record(true, 6, b"ntp.localhost"));
        }
        answer.extend(record(true, 7, &port.to_be_bytes()));
        answer.extend(record(true, 0, &[]));
        tls.write_all(&answer).expect("answered");
        let drawn = |direction| {
            let bytes = tls
                .exported(
                    key_exchange::EXPORTER_LABEL,
                    &key_exchange::context(Algorithm::SivCmac256, direction),
                    32,
                )
                .expect("drawn");
            Key::new(Algorithm::SivCmac256, bytes).expect("a key")
        };
        let keys = (
            drawn(Direction::ClientToServer),
            drawn(Direction::ServerToClient),
        );
        tls.close();
        keys
    });
    (at, serving)
}

/// No hypervisor's clock: never read.
struct Bare;

impl Reads for Bare {
    fn read(&mut self) -> Result<Reading, Unread> {
        panic!("a machine without a hypervisor's clock reads none")
    }
}

/// Verifies: REQ-TIME-66, REQ-TIME-194, REQ-TIME-46, REQ-TIME-45. Technique: scenario. Oracle: specification.
#[test]
fn a_server_named_by_the_resolver_is_exchanged_with_asked_and_recorded() {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let server =
        Server::self_certified_speaking("localhost", Some(NTS_PROTOCOL)).expect("a server");
    let client = NtsClient::trusting_only(
        server.certificate().as_bytes(),
        atomos_cryptography::tls::revocation::Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("a client");
    let ntp = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let (key_exchange, exchanged) =
        exchanging(server, ntp.local_addr().expect("its address").port(), true);
    let context = Context {
        configuration: directory.path().join("time.yaml"),
        status: directory.path().join("status"),
        socket: directory.path().join("steer"),
        resolvers: directory.path().join("resolv.conf"),
        suffixes: PathBuf::from(atomos_publicsuffix::DEBIAN),
        key_exchange,
        saved: directory.path().join("clock"),
        granted: directory.path().join("granted"),
    };
    let configuration = Configuration {
        servers: vec![configuration::Server {
            name: "localhost".to_owned(),
            nearby: false,
        }],
        hypervisor: None,
        epoch: 0,
        names_over_tls: None,
    };
    let suffixes = program::suffixes(&context.suffixes)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut synchroniser = Synchroniser::new(
        &configuration,
        &suffixes,
        client,
        Resolvers::new(|| vec![naming_the_loopback()]),
        &context,
        0.0,
    );
    let mut journal = Recording::default();
    let deadline = Instant::now() + Timeout::Answer.duration();

    // The NTP server answers the first request the moment it comes, with
    // the keys the exchange drew.
    let answering = std::thread::spawn(move || {
        let (opening, sealing) = exchanged.join().expect("exchanged");
        let mut request = [0_u8; 2048];
        let (length, from) = Uninterrupted::new(&ntp, Timeout::Answer.duration())
            .received(|socket| socket.recv_from(&mut request))
            .expect("a request");
        let now = timestamp(clock_gettime(ClockId::Realtime).expect("the time"));
        // The request is sealed with the key the exchange drew.
        let request = packet::read(&request[..length], &opening).expect("an authentic request");
        let answer = request
            .answer(
                &Answer {
                    leap: NtpLeapIndicator::NoWarning,
                    stratum: 1,
                    precision: -20,
                    root_delay: NtpDuration::ZERO,
                    root_dispersion: NtpDuration::ZERO,
                    reference_id: ReferenceId::from_bytes(*b"PTB\0"),
                    reference_timestamp: now,
                    receive: now,
                    transmit: now,
                },
                &[vec![8; 24]],
                &sealing,
            )
            .expect("an answer");
        ntp.send_to(&answer, from).expect("answered");
    });

    // Rounds until the answer is measured and the record written.
    let recorded = loop {
        assert!(Instant::now() < deadline, "{journal:?}");
        synchroniser.round(&mut Bare, Timeout::Answer.duration() / 100, &mut journal);
        let record = std::fs::read_to_string(&context.status).expect("the record");
        let record = atomos_time_record::Status::read(&record).expect("a record");
        if record.sources[0].state != State::Unreached {
            break record;
        }
    };
    answering.join().expect("answered");
    let [agreed] = journal.of(&NTS_KEYS_AGREED)[..] else {
        panic!("keys agreed once: {journal:?}");
    };
    assert_eq!(agreed.priority, Priority::Info);
    assert_eq!(
        agreed.fields,
        [("ATOMOS_TIME_SERVER".to_owned(), "localhost".to_owned())]
    );
    let source = &recorded.sources[0];
    // `localhost` is a name of no known operator: none to count, its own
    // agreement enough.
    assert_eq!(recorded.quorum, 0);
    assert_eq!(
        (source.name.as_str(), source.operator.as_deref()),
        ("localhost", None)
    );
    assert_ne!(source.state, State::Unreached);
    let offset = source.offset.expect("measured");
    assert!(
        offset.abs() < 100_000_000,
        "{offset} ns off over the loopback"
    );
}

/// A key exchange's server on the loopback for one exchange, bound to port
/// 0 and held: the request read, `answer` written whatever it says, and the
/// two keys the exchange drew handed back -- none where TLS was not agreed.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn answering(server: Server, answer: Vec<u8>) -> (u16, JoinHandle<Option<(Key, Key)>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let at = listener.local_addr().expect("its address").port();
    let serving = std::thread::spawn(move || {
        let (accepted, _) = listener.accept().ok()?;
        let mut tls = server
            .accept(Uninterrupted::new(accepted, Timeout::Answer.duration()))
            .ok()?;
        let mut asked = vec![0_u8; key_exchange::request().expect("written").len()];
        tls.read_exact(&mut asked).ok()?;
        tls.write_all(&answer).ok()?;
        tls.flush().ok()?;
        let drawn = |direction| {
            let bytes = tls
                .exported(
                    key_exchange::EXPORTER_LABEL,
                    &key_exchange::context(Algorithm::SivCmac256, direction),
                    32,
                )
                .ok()?;
            Key::new(Algorithm::SivCmac256, bytes).ok()
        };
        let keys = (
            drawn(Direction::ClientToServer)?,
            drawn(Direction::ServerToClient)?,
        );
        tls.close();
        Some(keys)
    });
    (at, serving)
}

/// Verifies: REQ-TIME-66. Technique: decision-table, fault-injection. Oracle: specification.
///
/// Every key exchange answer names the port of an NTP server the test
/// holds; faults are injected into the answer, one at a time. Conditions:
/// P, the answer agrees `NTPv4` (otherwise a protocol the client did not
/// offer); A, it agrees AES-SIV-CMAC-256 (otherwise an algorithm none is);
/// C, it hands cookies (otherwise none); E, it says no error (otherwise
/// error 1, a bad request, RFC 8915 section 4.1.3). Outcomes: the server
/// asked at the port named, every request sealed with the key the exchange
/// drew (RFC 8915 section 5.7); or no keys agreed, said, and nothing sent
/// to the port named -- no request in plain NTP, though the answer told
/// where its server is.
///
/// | row | P | A | C | E | outcome            |
/// |   1 | T | T | T | T | asked over NTS     |
/// |   2 | F | T | T | T | nothing sent there |
/// |   3 | T | F | T | T | nothing sent there |
/// |   4 | T | T | F | T | nothing sent there |
/// |   5 | T | T | T | F | nothing sent there |
///
/// MC/DC: each condition decides alone by row 1 and its own row -- P by 1
/// and 2, A by 1 and 3, C by 1 and 4, E by 1 and 5. Rows with two faults
/// add nothing: one is enough to refuse.
#[test]
fn a_server_is_asked_only_over_the_keys_an_nts_exchange_agreed() {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    for (row, protocol, algorithm, cookies, no_error, asked) in [
        (1, true, true, true, true, true),
        (2, false, true, true, true, false),
        (3, true, false, true, true, false),
        (4, true, true, false, true, false),
        (5, true, true, true, false, false),
    ] {
        let ntp = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        ntp.set_nonblocking(true).expect("non-blocking");
        let port = ntp.local_addr().expect("its address").port();
        // `NTPv4` is protocol 0; 0x8000 is none this client offers.
        let next: &[u8] = if protocol { &[0, 0] } else { &[0x80, 0] };
        let mut answer = record(true, 1, next);
        let aead: u16 = if algorithm { 15 } else { 0x7FFF };
        answer.extend(record(true, 4, &aead.to_be_bytes()));
        if cookies {
            for cookie in 0..8_u8 {
                answer.extend(record(false, 5, &[cookie; 24]));
            }
        }
        answer.extend(record(true, 7, &port.to_be_bytes()));
        if !no_error {
            answer.extend(record(true, 2, &1_u16.to_be_bytes()));
        }
        answer.extend(record(true, 0, &[]));
        let server =
            Server::self_certified_speaking("localhost", Some(NTS_PROTOCOL)).expect("a server");
        let client = NtsClient::trusting_only(
            server.certificate().as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        let (key_exchange, exchanged) = answering(server, answer);
        let place = directory.path().join(format!("row{row}"));
        std::fs::create_dir(&place).expect("a directory");
        let context = Context {
            configuration: place.join("time.yaml"),
            status: place.join("status"),
            socket: place.join("steer"),
            resolvers: place.join("resolv.conf"),
            suffixes: PathBuf::from(atomos_publicsuffix::DEBIAN),
            key_exchange,
            saved: place.join("clock"),
            granted: place.join("granted"),
        };
        let configuration = Configuration {
            servers: vec![configuration::Server {
                name: "localhost".to_owned(),
                nearby: false,
            }],
            hypervisor: None,
            epoch: 0,
            names_over_tls: None,
        };
        let suffixes = program::suffixes(&context.suffixes)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut synchroniser = Synchroniser::new(
            &configuration,
            &suffixes,
            client,
            Resolvers::new(|| vec![naming_the_loopback()]),
            &context,
            0.0,
        );
        let mut journal = Vec::new();
        let deadline = Instant::now() + Timeout::Answer.duration();
        let mut request = [0_u8; 2048];
        // Rounds until a request comes to the port named, or the exchange
        // is said to have agreed no keys -- and then once more what came.
        let heard = loop {
            assert!(
                Instant::now() < deadline,
                "row {row}: {}",
                String::from_utf8_lossy(&journal)
            );
            synchroniser.round(&mut Bare, Timeout::Answer.duration() / 100, &mut journal);
            if let Ok((length, _)) = ntp.recv_from(&mut request) {
                break Some(length);
            }
            if String::from_utf8_lossy(&journal).contains("no keys agreed with localhost") {
                break ntp.recv_from(&mut request).ok().map(|(length, _)| length);
            }
        };
        let keys = exchanged.join().expect("the exchange ends");
        let said = String::from_utf8_lossy(&journal);
        if let Some(length) = heard {
            assert!(asked, "row {row}: asked: {said}");
            let (opening, _) = keys.expect("the keys drawn");
            // Sealed with the key the exchange drew: never plain NTP's
            // 48 bytes alone.
            assert!(length > 48, "row {row}: {length} bytes");
            packet::read(&request[..length], &opening).expect("an authentic request");
        } else {
            assert!(!asked, "row {row}: nothing asked: {said}");
            assert!(
                said.contains("no keys agreed with localhost"),
                "row {row}: {said}"
            );
        }
    }
}

/// Verifies: REQ-TIME-194. Technique: partition. Oracle: specification.
#[test]
fn an_answer_that_names_no_server_is_asked_at_the_exchange_s_own_address() {
    let server =
        Server::self_certified_speaking("localhost", Some(NTS_PROTOCOL)).expect("a server");
    let client = NtsClient::trusting_only(
        server.certificate().as_bytes(),
        atomos_cryptography::tls::revocation::Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("a client");
    let (key_exchange, exchanged) = exchanging(server, 1123, false);
    let (agreed, address) = atomos_time::synchronise::exchanged(
        &client,
        "localhost",
        false,
        &Asked::Machine(vec![naming_the_loopback()]),
        key_exchange,
        atomos_cryptography::tls::Dates {
            floor: 0,
            unsynchronised: true,
        },
    )
    .expect("exchanged");
    exchanged.join().expect("exchanged");
    assert_eq!(agreed.server, "localhost");
    assert_eq!(agreed.cookies.len(), 8);
    assert_eq!(address, SocketAddr::from(([127, 0, 0, 1], 1123)));
}
