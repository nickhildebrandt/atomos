// SPDX-License-Identifier: Apache-2.0

//! The synchronising process against a world the test stands up on the
//! loopback (decision 0207): a resolver that names the server, an NTS key
//! exchange over TLS 1.3 with `ntske/1` that hands cookies and names the
//! port the time is asked on, and an NTP server that opens each request
//! with the key the exchange drew and answers it sealed (RFC 8915 §5.7) --
//! until the server's offset is measured and said.

mod common;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::thread::JoinHandle;
use std::time::Instant;

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_cryptography::tls::{NTS_PROTOCOL, NtsClient, Server, Uninterrupted};
use atomos_dns::message::{self, CLASS_IN, Data, Flag, Message, Record, TYPE_A};
use atomos_ntp::identifiers::ReferenceId;
use atomos_ntp::key_exchange::{self, Direction};
use atomos_ntp::packet::{self, Answer, LeapIndicator};
use atomos_ntp::time::SignedDuration;
use atomos_syscall::ptp::Reading;
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_testkit::timeout::Timeout;
use atomos_time::configuration::{self, Configuration};
use atomos_time::hypervisor::{Reads, Unread};
use atomos_time::program::{self, Context};
use atomos_time::synchronise::{Resolvers, Synchroniser, timestamp};
use atomos_time_interface::State;

use common::nts::record;

/// A resolver on the loopback naming every name 127.0.0.1 and nothing
/// else, bound to port 0 and held (§5d rule 37), answering until it has
/// been silent for a while.
fn naming_the_loopback() -> SocketAddr {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let address = atomos_testkit::port::Port::of_datagrams(&socket)
        .expect("its address")
        .address();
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
fn exchanging(server: Server, port: u16, named: bool) -> (u16, JoinHandle<(Key, Key)>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let at = atomos_testkit::port::Port::of_listener(&listener)
        .expect("its address")
        .address()
        .port();
    let serving = std::thread::spawn(move || {
        let (accepted, _) = listener.accept().expect("a connection");
        let mut tls = server
            .accept(Uninterrupted::new(accepted, Timeout::Answer.duration()))
            .expect("TLS agreed");
        let request = key_exchange::request();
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

#[test]
fn a_server_named_by_the_resolver_is_exchanged_with_asked_and_recorded() {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let server =
        Server::self_certified_speaking("localhost", Some(NTS_PROTOCOL)).expect("a server");
    let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
    let ntp = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let ntp_port = atomos_testkit::port::Port::of_datagrams(&ntp).expect("its port");
    let (key_exchange, exchanged) = exchanging(server, ntp_port.number(), true);
    let context = Context {
        configuration: directory.path().join("time.yaml"),
        runtime: directory.path().to_owned(),
        interface: directory.path().join(atomos_time_interface::INTERFACE),
        socket: directory.path().join("steer"),
        resolvers: directory.path().join("resolv.conf"),
        suffixes: PathBuf::from(atomos_publicsuffix::DEBIAN),
        key_exchange,
        saved: directory.path().join("clock"),
    };
    let configuration = Configuration {
        servers: vec![configuration::Server {
            name: "localhost".to_owned(),
            nearby: false,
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
                    leap: LeapIndicator::NoWarning,
                    stratum: 1,
                    precision: -20,
                    root_delay: SignedDuration::ZERO,
                    root_dispersion: SignedDuration::ZERO,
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

    // Rounds until the answer is measured.
    let recorded = loop {
        assert!(
            Instant::now() < deadline,
            "{}",
            String::from_utf8_lossy(&journal)
        );
        synchroniser.round(&mut Bare, Timeout::Answer.duration() / 100, &mut journal);
        let record = synchroniser.synchronisation(false);
        if record.sources[0].state != State::Unreached {
            break record;
        }
    };
    answering.join().expect("answered");
    let said = String::from_utf8(journal).expect("text");
    assert!(
        said.contains(
            "<6>atomos-time: keys agreed with localhost, 8 cookie(s); asking the time at 127.0.0.1:"
        ),
        "{said}"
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

#[test]
fn an_answer_that_names_no_server_is_asked_at_the_exchange_s_own_address() {
    let server =
        Server::self_certified_speaking("localhost", Some(NTS_PROTOCOL)).expect("a server");
    let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
    let (key_exchange, exchanged) = exchanging(server, 1123, false);
    let (agreed, address) = atomos_time::synchronise::exchanged(
        &client,
        "localhost",
        &[naming_the_loopback()],
        key_exchange,
        atomos_cryptography::tls::Dates {
            epoch: 0,
            unsynchronised: true,
        },
    )
    .expect("exchanged");
    exchanged.join().expect("exchanged");
    assert_eq!(agreed.server, "localhost");
    assert_eq!(agreed.cookies.len(), 8);
    assert_eq!(address, SocketAddr::from(([127, 0, 0, 1], 1123)));
}
