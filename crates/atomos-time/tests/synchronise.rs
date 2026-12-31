// SPDX-License-Identifier: Apache-2.0

//! The synchronising process against a world the test stands up on the
//! loopback (decision 0207): a resolver that names the server, an NTS key
//! exchange over TLS 1.3 with `ntske/1` that hands cookies and names the
//! port the time is asked on, and an NTP server that opens each request
//! with the key the exchange drew and answers it sealed (RFC 8915 §5.7) --
//! until the server's offset is measured and recorded.

mod common;

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::thread::JoinHandle;
use std::time::Instant;

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_cryptography::tls::{Dates, NTS_PROTOCOL, NtsClient, Server, Uninterrupted};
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
use atomos_time::program::{self, Context};
use atomos_time::synchronise::{Resolvers, Synchroniser, Unexchanged, Unnamed, timestamp};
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
            let asked = &question[..length];
            let mut answer = asked.to_vec();
            answer[2] = 0x81;
            answer[3] = 0x80;
            let wanted = u16::from_be_bytes([asked[length - 4], asked[length - 3]]);
            if wanted == 1 {
                answer[7] = 1;
                answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            }
            socket.send_to(&answer, from).expect("answered");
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
    let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
    let ntp = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let (key_exchange, exchanged) =
        exchanging(server, ntp.local_addr().expect("its address").port(), true);
    let context = Context {
        configuration: directory.path().join("time.yaml"),
        status: directory.path().join("status"),
        socket: directory.path().join("steer"),
        resolvers: directory.path().join("resolv.conf"),
        suffixes: PathBuf::from(atomos_publicsuffix::LIST),
        key_exchange,
        saved: directory.path().join("clock"),
    };
    let configuration = Configuration {
        servers: vec![configuration::Server {
            name: "localhost".to_owned(),
            nearby: false,
            addresses: Vec::new(),
        }],
        hypervisor: None,
        epoch: 0,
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
        let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
        let (key_exchange, exchanged) = answering(server, answer);
        let place = directory.path().join(format!("row{row}"));
        std::fs::create_dir(&place).expect("a directory");
        let context = Context {
            configuration: place.join("time.yaml"),
            status: place.join("status"),
            socket: place.join("steer"),
            resolvers: place.join("resolv.conf"),
            suffixes: PathBuf::from(atomos_publicsuffix::LIST),
            key_exchange,
            saved: place.join("clock"),
        };
        let configuration = Configuration {
            servers: vec![configuration::Server {
                name: "localhost".to_owned(),
                nearby: false,
                addresses: Vec::new(),
            }],
            hypervisor: None,
            epoch: 0,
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
    let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
    let (key_exchange, exchanged) = exchanging(server, 1123, false);
    let agreement = atomos_time::synchronise::exchanged(
        &client,
        ("localhost", false, &[]),
        &[naming_the_loopback()],
        key_exchange,
        unset(),
    )
    .expect("exchanged");
    exchanged.join().expect("exchanged");
    assert_eq!(agreement.agreed.server, "localhost");
    assert_eq!(agreement.agreed.cookies.len(), 8);
    assert_eq!(agreement.at, SocketAddr::from(([127, 0, 0, 1], 1123)));
    assert!(agreement.hinted.is_none());
}

/// The dates of a machine whose clock is not set yet: the one state in
/// which a name may not resolve for its resolver's certificate's sake.
fn unset() -> Dates {
    Dates {
        floor: 0,
        unsynchronised: true,
    }
}

/// What a client wrote first on a connection: the bytes a key exchange's
/// server read before its handshake ended, its client's hello among them.
#[derive(Debug)]
struct Overheard {
    stream: TcpStream,
    heard: Vec<u8>,
}

impl Read for Overheard {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        let read = self.stream.read(into)?;
        self.heard.extend_from_slice(&into[..read]);
        Ok(read)
    }
}

impl Write for Overheard {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// A key exchange's server for one exchange at `address` and `port` -- port
/// 0 for one of the kernel's, bound and held -- answering as [`exchanging`]
/// does with the time asked at port 1123, of the host `named` where it
/// names one (RFC 8915's server negotiation), its keys none where TLS was
/// not agreed; and what its client wrote before the answer, which holds the
/// name its hello asked for.
fn overhearing(
    server: Server,
    (address, port): ([u8; 4], u16),
    named: Option<&'static str>,
) -> (u16, JoinHandle<(bool, Vec<u8>)>) {
    let listener = TcpListener::bind((std::net::Ipv4Addr::from(address), port))
        .expect("a port of the loopback");
    let at = listener.local_addr().expect("its address").port();
    let serving = std::thread::spawn(move || answered(&server, &listener, named));
    (at, serving)
}

/// One key exchange `server` makes with the connection `listener` accepts,
/// as [`overhearing`] says it: whether TLS was agreed, and what was heard.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn answered(server: &Server, listener: &TcpListener, named: Option<&str>) -> (bool, Vec<u8>) {
    let (accepted, _) = listener.accept().expect("a connection");
    accepted
        .set_read_timeout(Some(Timeout::Answer.duration()))
        .expect("bounded");
    let mut overheard = Overheard {
        stream: accepted,
        heard: Vec::new(),
    };
    let Ok(mut tls) = server.accept(&mut overheard) else {
        return (false, overheard.heard);
    };
    let request = key_exchange::request().expect("written");
    let mut asked = vec![0_u8; request.len()];
    tls.read_exact(&mut asked).expect("the request");
    let mut answer = record(true, 1, &[0, 0]);
    answer.extend(record(true, 4, &15_u16.to_be_bytes()));
    for cookie in 0..8_u8 {
        answer.extend(record(false, 5, &[cookie; 24]));
    }
    if let Some(named) = named {
        answer.extend(record(true, 6, named.as_bytes()));
    }
    answer.extend(record(true, 7, &1123_u16.to_be_bytes()));
    answer.extend(record(true, 0, &[]));
    tls.write_all(&answer).expect("answered");
    tls.close();
    (true, overheard.heard)
}

/// The `server_name` extension's list (RFC 6066 section 3) naming `name`
/// alone, as a client's hello carries it: its length, the type of a host
/// name, the name's length and the name.
fn asked_for(name: &str) -> Vec<u8> {
    let length = u16::try_from(name.len()).expect("a short name");
    let mut list = (length + 3).to_be_bytes().to_vec();
    list.push(0);
    list.extend_from_slice(&length.to_be_bytes());
    list.extend_from_slice(name.as_bytes());
    list
}

/// Verifies: REQ-TIME-275, REQ-TIME-276. Technique: scenario. Oracle: specification.
/// A server whose name does not resolve is asked at the address shipped beside it, by its name --
/// the name its client's hello asks for and its certificate carries, never the address -- and the
/// time at the address that agreed (the brief clockhints; attack-security F15).
#[test]
fn a_server_whose_name_does_not_resolve_is_asked_at_its_hint_by_its_name() {
    let server =
        Server::self_certified_speaking("localhost", Some(NTS_PROTOCOL)).expect("a server");
    let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
    let (key_exchange, serving) = overhearing(server, ([127, 0, 0, 1], 0), None);
    let hint = IpAddr::from([127, 0, 0, 1]);
    // No resolver at all: the name gives no address.
    let agreement = atomos_time::synchronise::exchanged(
        &client,
        ("localhost", false, &[hint]),
        &[],
        key_exchange,
        unset(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (agreed, heard) = serving.join().expect("served");
    assert!(agreed);
    let hinted = agreement.hinted.expect("reached by its hint");
    assert_eq!((hinted.address, hinted.why), (hint, Unnamed::Unresolved));
    assert!(
        matches!(hinted.named, Unexchanged::Unresolved { ref name, .. } if name == "localhost"),
        "{:?}",
        hinted.named
    );
    assert_eq!(
        hinted.reason("localhost"),
        "asked localhost by its hint 127.0.0.1: the name did not resolve"
    );
    assert_eq!(agreement.agreed.server, "localhost");
    assert_eq!(agreement.at, SocketAddr::from(([127, 0, 0, 1], 1123)));
    // The hello asked for the name.
    let asked = asked_for("localhost");
    assert!(
        heard.windows(asked.len()).any(|window| window == asked),
        "the hello asks for localhost: {heard:02x?}"
    );
}

/// Verifies: REQ-TIME-275. Technique: scenario. Oracle: specification.
/// A server whose name gives addresses none of which agrees keys is asked at the address shipped
/// beside it that the name did not give (the brief clockhints).
#[test]
fn a_server_whose_addresses_agree_nothing_is_asked_at_its_hint() {
    let server =
        Server::self_certified_speaking("localhost", Some(NTS_PROTOCOL)).expect("a server");
    let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
    // The server stands at 127.0.0.2; the name gives 127.0.0.1, where
    // nothing listens on its port.
    let (key_exchange, serving) = overhearing(server, ([127, 0, 0, 2], 0), None);
    let hint = IpAddr::from([127, 0, 0, 2]);
    let agreement = atomos_time::synchronise::exchanged(
        &client,
        ("localhost", false, &[hint]),
        &[naming_the_loopback()],
        key_exchange,
        unset(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(serving.join().expect("served").0);
    let hinted = agreement.hinted.expect("reached by its hint");
    assert_eq!((hinted.address, hinted.why), (hint, Unnamed::Unagreed));
    assert!(
        matches!(hinted.named, Unexchanged::Exchange(_)),
        "{:?}",
        hinted.named
    );
    assert_eq!(agreement.at, SocketAddr::from(([127, 0, 0, 2], 1123)));
}

/// Verifies: REQ-TIME-275. Technique: decision-table. Oracle: specification.
/// The name is asked first, and an address shipped beside it is asked only where the name gave none
/// that agreed: a hint the name gave too is not asked again.
///
/// | row | the name gives  | its server at | hint      | outcome                         |
/// |   1 | 127.0.0.1       | 127.0.0.1     | 127.0.0.2 | agreed by the name, no hint     |
/// |   2 | 127.0.0.1       | nowhere       | 127.0.0.1 | the name's failure, hint unasked |
///
/// In row 1 the hint listens too, and is never connected to: the name was
/// asked first, not after the hint.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own listener, asked whether its client connected (decision 0381)"
)]
fn the_name_is_asked_first_and_a_hint_it_gave_is_not_asked_again() {
    // Row 1.
    let server =
        Server::self_certified_speaking("localhost", Some(NTS_PROTOCOL)).expect("a server");
    let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
    let (key_exchange, serving) = overhearing(server, ([127, 0, 0, 1], 0), None);
    let hint = TcpListener::bind(("127.0.0.2", key_exchange)).expect("the hint's port");
    hint.set_nonblocking(true).expect("asked without waiting");
    let agreement = atomos_time::synchronise::exchanged(
        &client,
        ("localhost", false, &[IpAddr::from([127, 0, 0, 2])]),
        &[naming_the_loopback()],
        key_exchange,
        unset(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(serving.join().expect("served").0);
    assert!(agreement.hinted.is_none());
    assert_eq!(agreement.at, SocketAddr::from(([127, 0, 0, 1], 1123)));
    assert_eq!(
        hint.accept().map(|_| ()).map_err(|error| error.kind()),
        Err(std::io::ErrorKind::WouldBlock),
        "the hint was asked though the name agreed"
    );
    // Row 2: a port that refuses, held while the test runs, the hint the
    // name's own address.
    let (_held, refusing) = atomos_testkit::listening::refusing();
    let port = refusing.port();
    let error = atomos_time::synchronise::exchanged(
        &client,
        ("localhost", false, &[IpAddr::from([127, 0, 0, 1])]),
        &[naming_the_loopback()],
        port,
        unset(),
    )
    .expect_err("nothing answers");
    assert!(
        matches!(error, Unexchanged::Exchange(_)),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-TIME-276. Technique: fault-injection. Oracle: specification.
/// The breaker of a hint as a proof -- an address shipped beside a name that answers with another
/// name's certificate agrees nothing, whether the clock is set or not: the name is what the
/// certificate is judged by, never the address (the brief clockhints; attack-security F15).
#[test]
fn a_hint_that_answers_with_another_name_s_certificate_agrees_nothing() {
    for unsynchronised in [true, false] {
        let server =
            Server::self_certified_speaking("other.test", Some(NTS_PROTOCOL)).expect("a server");
        // The client trusts the certificate: only its name is wrong.
        let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
        let (key_exchange, serving) = overhearing(server, ([127, 0, 0, 1], 0), None);
        let error = atomos_time::synchronise::exchanged(
            &client,
            ("localhost", false, &[IpAddr::from([127, 0, 0, 1])]),
            &[],
            key_exchange,
            Dates {
                floor: 0,
                unsynchronised,
            },
        )
        .expect_err("another name's certificate");
        assert!(!serving.join().expect("served").0);
        let Unexchanged::Unhinted { name, why, source } = &error else {
            panic!("{}", atomos_error::said(&error));
        };
        assert_eq!((name.as_str(), *why), ("localhost", Unnamed::Unresolved));
        assert!(
            matches!(
                **source,
                Unexchanged::Exchange(atomos_time::key_exchange::Error::Tls(_))
            ),
            "{}",
            atomos_error::said(&error)
        );
        let said = atomos_error::said(&error);
        assert!(
            said.starts_with(
                "localhost: the name did not resolve, and no address shipped beside it agreed \
                 keys either"
            ),
            "{said}"
        );
    }
}

/// Verifies: REQ-TIME-276. Technique: fault-injection. Oracle: specification.
/// The breaker of the address as a proof -- a hint that answers with a certificate for the
/// address it was asked at, and for no name, agrees nothing, whether the clock is set or not: a
/// client that took the address it connected to for the name, or either for the other, would
/// agree here, and the name is the one judged (attack-security F15).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_hint_that_answers_with_its_address_s_certificate_agrees_nothing() {
    use atomos_cryptography::certificate::Issuer;
    use atomos_cryptography::key::PrivateKey;
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_cryptography::tls::NtsServer;
    use atomos_pki::profile::{self, Profile};

    // A key exchange at the hint 127.0.0.1 by the name `localhost`, its
    // server's certificate naming `names` alone -- an address as an
    // `iPAddress`, a name as a `dNSName` --, each certificate made by its
    // profile of the test world (decision 0346): whether TLS was agreed,
    // and what the exchange came to.
    let asked = |names: &[&str], unsynchronised: bool| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let now = i64::try_from(now).expect("a time certificates write");
        let (from, until) = (now - 60, now + 86_400);
        let signer = PrivateKey::made(KeyKind::TestServer).expect("a key");
        let authority = profile::issue(
            &Profile::WorldAuthority {
                name: "a time server's authority",
            },
            &signer.public().expect("its public half"),
            Issuer::Itself(&signer),
            from,
            until,
        )
        .expect("an authority");
        let key = PrivateKey::made(KeyKind::TestServer).expect("a key");
        let issued = profile::issue(
            &Profile::WorldServer {
                name: "a time server",
                names,
            },
            &key.public().expect("its public half"),
            Issuer::Authority(&authority, &signer),
            from,
            until,
        )
        .expect("issued");
        let pem = issued.pem().expect("its text");
        let written = key.pem().expect("the key's text");
        let server = NtsServer::presenting(pem.as_bytes(), written.expose_secret().as_bytes())
            .expect("a server");
        // The client trusts the authority alone: only what the certificate
        // names can be wrong.
        let trusted = authority.pem().expect("its text");
        let client = NtsClient::trusting_only(trusted.as_bytes()).expect("a client");
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let port = listener.local_addr().expect("its address").port();
        let serving = std::thread::spawn(move || {
            let (accepted, _) = listener.accept().expect("a connection");
            accepted
                .set_read_timeout(Some(Timeout::Answer.duration()))
                .expect("bounded");
            // Agreed or not, nothing is answered: the exchange then fails
            // either way, and only the handshake tells them apart.
            server.accept(accepted).is_ok()
        });
        let exchanged = atomos_time::synchronise::exchanged(
            &client,
            ("localhost", false, &[IpAddr::from([127, 0, 0, 1])]),
            &[],
            port,
            Dates {
                floor: 0,
                unsynchronised,
            },
        );
        (serving.join().expect("served"), exchanged)
    };
    for unsynchronised in [true, false] {
        // The control: the same certificate naming the name is agreed.
        let (agreed, _) = asked(&["localhost"], unsynchronised);
        assert!(agreed, "a certificate for the name was refused");
        // The breaker: naming the address alone, it is not.
        let (agreed, exchanged) = asked(&["127.0.0.1"], unsynchronised);
        assert!(!agreed, "TLS was agreed by the address");
        let error = exchanged.expect_err("a certificate for the address alone");
        let Unexchanged::Unhinted { why, source, .. } = &error else {
            panic!("{}", atomos_error::said(&error));
        };
        assert_eq!(*why, Unnamed::Unresolved);
        assert!(
            matches!(
                **source,
                Unexchanged::Exchange(atomos_time::key_exchange::Error::Tls(_))
            ),
            "{}",
            atomos_error::said(&error)
        );
    }
}

/// Verifies: REQ-TIME-275. Technique: decision-table. Oracle: specification.
/// An address beside a name whose key exchange names another host for the time is asked there
/// where that host is an address, as Netnod's servers name theirs (probe of 2026-12-31), and
/// where it is a name that gives no address -- DNS is what failed -- served nothing: the next
/// address beside the name is asked, and the last one's reason is said where none served.
///
/// | row | first hint names   | second hint | outcome                                     |
/// |   1 | 127.0.0.4 (address) | --          | the time asked at 127.0.0.4:1123             |
/// |   2 | a name, unresolved | serves      | the second hint's agreement                  |
/// |   3 | a name, unresolved | --          | Unhinted, its source the named host unresolved |
#[test]
fn a_hint_whose_answer_names_a_host_without_an_address_gives_way_to_the_next() {
    // One server, and its one certificate the client trusts, behind every
    // address.
    let server =
        Server::self_certified_speaking("localhost", Some(NTS_PROTOCOL)).expect("a server");
    let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
    let server = std::sync::Arc::new(server);
    let (one, two) = (IpAddr::from([127, 0, 0, 2]), IpAddr::from([127, 0, 0, 3]));
    let listening = |address: [u8; 4], port: u16| {
        let listener =
            TcpListener::bind((std::net::Ipv4Addr::from(address), port)).expect("a loopback port");
        let at = listener.local_addr().expect("its address").port();
        (listener, at)
    };
    // Row 1: an address named, which needs no DNS.
    let (listener, port) = listening([127, 0, 0, 2], 0);
    let serving = {
        let server = std::sync::Arc::clone(&server);
        std::thread::spawn(move || answered(&server, &listener, Some("127.0.0.4")))
    };
    let agreement = atomos_time::synchronise::exchanged(
        &client,
        ("localhost", false, &[one]),
        &[],
        port,
        unset(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(serving.join().expect("served").0);
    assert_eq!(agreement.at, SocketAddr::from(([127, 0, 0, 4], 1123)));
    assert_eq!(agreement.hinted.map(|hinted| hinted.address), Some(one));
    // Row 2: a name named, which no resolver answers; the second serves,
    // at the same port.
    let (named_away, port) = listening([127, 0, 0, 2], 0);
    let (serving_itself, _) = listening([127, 0, 0, 3], port);
    let serving = {
        let server = std::sync::Arc::clone(&server);
        std::thread::spawn(move || {
            (
                answered(&server, &named_away, Some("ntp.localhost")),
                answered(&server, &serving_itself, None),
            )
        })
    };
    let agreement = atomos_time::synchronise::exchanged(
        &client,
        ("localhost", false, &[one, two]),
        &[],
        port,
        unset(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (first_hint, second_hint) = serving.join().expect("served");
    assert!(first_hint.0, "the first hint's handshake");
    assert!(second_hint.0, "the second hint's handshake");
    assert_eq!(agreement.at, SocketAddr::from(([127, 0, 0, 3], 1123)));
    assert_eq!(agreement.hinted.map(|hinted| hinted.address), Some(two));
    // Row 3: the name named alone, nothing after it.
    let (listener, port) = listening([127, 0, 0, 2], 0);
    let serving = std::thread::spawn(move || answered(&server, &listener, Some("ntp.localhost")));
    let error = atomos_time::synchronise::exchanged(
        &client,
        ("localhost", false, &[one]),
        &[],
        port,
        unset(),
    )
    .expect_err("no address served");
    assert!(serving.join().expect("served").0);
    let Unexchanged::Unhinted { source, .. } = &error else {
        panic!("{}", atomos_error::said(&error));
    };
    assert!(
        matches!(**source, Unexchanged::Unresolved { ref name, .. } if name == "ntp.localhost"),
        "{}",
        atomos_error::said(&error)
    );
}
