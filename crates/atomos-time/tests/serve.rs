// SPDX-License-Identifier: Apache-2.0

//! `atomos-time serve` on sockets of the loopback, as systemd hands them,
//! its certificate and key read from the credentials' directory as systemd
//! names it -- asked by the time service's own NTS client: its key exchange
//! ([`atomos_time::key_exchange`]) and its NTS source
//! ([`atomos_ntp::source::Source`], the synchroniser's), and by a device
//! that speaks plain NTP. The proof that atomos's client and atomos's server
//! speak RFC 8915 to each other: keys agreed over TLS 1.3 with `ntske/1`,
//! and the time answered sealed under them, as the time service's interface
//! says the clock is -- the machine's own, so that RFC 5905's offset is
//! near nought.
//!
//! The child test of this binary takes what systemd would hand it: a
//! process takes what it inherited once, so only the child, started as
//! systemd starts the program, takes anything.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_cryptography::tls::{Dates, NtsClient, NtsServer, Uninterrupted, Validity};
use atomos_ntp::algorithm::kalman::AlgorithmConfiguration;
use atomos_ntp::configuration::{SourceConfiguration, SourceId, Synchronisation};
use atomos_ntp::identifiers::ReferenceId;
use atomos_ntp::key_exchange;
use atomos_ntp::packet::{self, AssociationMode, LeapIndicator, Packet};
use atomos_ntp::server::cookie::{KeySet, ROTATED_EVERY};
use atomos_ntp::source::{NtsSession, SourceAction, Unselectable};
use atomos_ntp::system::System;
use atomos_ntp::time::{MonotonicInstant, PollInterval, Timestamp};
use atomos_syscall::net::{Shutdown, shutdown};
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_time::key_exchange::{Agreed, exchange};
use atomos_time::serve::{self, CERTIFICATE, Error, Journal, KEY};
use atomos_time::synchronise::timestamp;
use atomos_time_interface::server::Product;
use atomos_time_interface::serving::Serving;
use atomos_time_interface::{INTERFACE, LeapSecond, Standing, Synchronisation as Said};

/// A writer whose bytes a test reads back: the server's journal, which
/// tells a test waiting on it of every write.
#[derive(Clone, Default)]
struct Shared(Arc<(Mutex<Vec<u8>>, Condvar)>);

impl Write for Shared {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let (written, told) = &*self.0;
        written
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        told.notify_all();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Shared {
    /// What was said so far.
    fn said(&self) -> String {
        String::from_utf8(
            self.0
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
        .expect("text")
    }

    /// Whether `text` was said within `within`, each write waited for.
    fn said_within(&self, text: &str, within: Timeout) -> bool {
        let (written, told) = &*self.0;
        let unsaid = |bytes: &mut Vec<u8>| !String::from_utf8_lossy(bytes).contains(text);
        let (_said, waited) = atomos_testkit::waited::notified(
            told,
            written.lock().unwrap_or_else(PoisonError::into_inner),
            within,
            unsaid,
        )
        .unwrap_or_else(PoisonError::into_inner);
        !waited.timed_out()
    }
}

/// The wall clock now, in nanoseconds since 1970.
fn unix_now() -> i64 {
    let now = clock_gettime(ClockId::Realtime).expect("the clock");
    now.tv_sec * 1_000_000_000 + now.tv_nsec
}

/// The wall clock now, as NTP counts it.
fn ntp_now() -> Timestamp {
    timestamp(clock_gettime(ClockId::Realtime).expect("the clock"))
}

/// A synchronised clock of stratum 2, its synchronisation taken `ago`
/// nanoseconds before now, its root dispersion 3 ms then.
fn keeping(ago: i64) -> Said {
    Said {
        standing: Standing::Synchronised,
        quorum: 2,
        stratum: 2,
        reference: 0xc000_0201,
        root_delay: Some(12_000_000),
        root_dispersion: Some(3_000_000),
        updated: Some(unix_now() - ago),
        leap: LeapSecond::None,
        ..Said::default()
    }
}

/// The time service's interface served in a directory of its own -- the
/// system's temporary one, as a socket's address holds 108 bytes (§5d
/// rule 31) -- answering with `said`.
fn interfaced(said: &Said) -> (tempfile::TempDir, PathBuf, Serving) {
    let place = tempfile::tempdir().expect("a directory");
    let path = place.path().join(INTERFACE);
    let serving = Serving::started(
        std::os::unix::net::UnixListener::bind(&path).expect("bound"),
        Product {
            name: "a test",
            version: "0",
        },
        said.clone(),
        Box::new(drop),
    )
    .expect("served");
    (place, path, serving)
}

/// A server on the loopback, and what the test asks it with.
struct World {
    /// The credentials.
    directory: tempfile::TempDir,
    /// The time service's interface it follows, its directory and its
    /// server: none once the test took it away.
    interface: (tempfile::TempDir, Option<Serving>),
    /// Where NTP is asked.
    ntp: SocketAddr,
    /// Where keys are agreed.
    key_exchange: SocketAddr,
    /// Its certificate, which its clients trust alone.
    certificate: String,
    /// What it said.
    journal: Shared,
    /// A copy of each of its sockets, shut down to end it.
    sockets: (UdpSocket, TcpListener),
    /// It, serving.
    serving: JoinHandle<ExitCode>,
}

impl World {
    /// A server answering with what the time service says, `said`, its cookies'
    /// keys turned over `every` so long: its sockets bound to port 0 of the
    /// loopback and held (§5d rule 37), handed as systemd hands them, its
    /// certificate and key read from the credentials' directory.
    fn new(said: &Said, every: Duration) -> Self {
        Self::on(IpAddr::from(Ipv4Addr::LOCALHOST), said, every)
    }

    /// As [`World::new`], on the `loopback` address given.
    fn on(loopback: IpAddr, said: &Said, every: Duration) -> Self {
        let directory =
            tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
        let (place, path, interface) = interfaced(said);
        let (certificate, key) = NtsServer::self_certified("localhost").expect("credentials");
        std::fs::write(directory.path().join(CERTIFICATE), &certificate).expect("written");
        std::fs::write(directory.path().join(KEY), key.expose_secret()).expect("written");
        let server = serve::credentialed(Some(directory.path()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .expect("given");
        let datagrams = UdpSocket::bind((loopback, 0)).expect("a port of the loopback");
        let streams = TcpListener::bind((loopback, 0)).expect("a port of the loopback");
        let ntp = atomos_testkit::port::Port::of_datagrams(&datagrams)
            .expect("its address")
            .address();
        let key_exchange = atomos_testkit::port::Port::of_listener(&streams)
            .expect("its address")
            .address();
        let copies = (
            datagrams.try_clone().expect("a copy"),
            streams.try_clone().expect("a copy"),
        );
        let sockets = serve::sorted(vec![OwnedFd::from(datagrams), OwnedFd::from(streams)])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let keys = KeySet::new(Instant::now(), every).expect("keys");
        let journal = Shared::default();
        let shared = Arc::new(Journal::new(Box::new(journal.clone())));
        let serving = {
            let path = path.clone();
            std::thread::spawn(move || serve::serve(sockets, Some(server), keys, &path, &shared))
        };
        let world = Self {
            directory,
            interface: (place, Some(interface)),
            ntp,
            key_exchange,
            certificate,
            journal,
            sockets: copies,
            serving,
        };
        // Answering once it follows the service, which answers at once.
        world.until_said("following the time service at ");
        world
    }

    /// `said` published by the time service it follows.
    fn publish(&self, said: &Said) {
        self.interface
            .1
            .as_ref()
            .expect("the interface served")
            .publish(said.clone());
    }

    /// Its client: the time service's, trusting its certificate alone.
    fn client(&self) -> NtsClient {
        NtsClient::trusting_only(self.certificate.as_bytes()).expect("a client")
    }

    /// Keys agreed with it, as the time service agrees them.
    fn agreed(&self) -> Agreed {
        exchange(
            &self.client(),
            "localhost",
            self.key_exchange,
            Dates {
                epoch: 0,
                unsynchronised: false,
            },
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// `request` sent to its NTP socket from a socket of the test's: what
    /// came back, and the moments it left and came.
    fn asked(&self, request: &[u8]) -> (Vec<u8>, Timestamp, Timestamp) {
        asked_at(self.ntp, request)
    }

    /// Waits until its journal says `text`.
    fn until_said(&self, text: &str) {
        assert!(
            self.journal.said_within(text, Timeout::Answer),
            "{}",
            self.journal.said()
        );
    }

    /// Its sockets shut down, and so it ended: how, and what it said.
    fn ended(self) -> (ExitCode, String) {
        // An unconnected datagram socket is shut down all the same: the
        // kernel says `ENOTCONN` and marks it.
        let _ = shutdown(&self.sockets.0, Shutdown::Read);
        let _ = shutdown(&self.sockets.1, Shutdown::Read);
        let code = self.serving.join().expect("it ended");
        drop(self.directory);
        (code, self.journal.said())
    }
}

/// `request` sent to the NTP socket at `ntp` from a socket of the test's:
/// what came back, and the moments it left and came.
fn asked_at(ntp: SocketAddr, request: &[u8]) -> (Vec<u8>, Timestamp, Timestamp) {
    let socket = UdpSocket::bind((ntp.ip(), 0)).expect("a port");
    socket.connect(ntp).expect("connected");
    let sent = ntp_now();
    socket.send(request).expect("sent");
    let mut answer = vec![0_u8; 4096];
    let length = Uninterrupted::new(&socket, Timeout::Answer.duration())
        .received(|socket| socket.recv(&mut answer))
        .expect("an answer");
    let came = ntp_now();
    answer.truncate(length);
    (answer, sent, came)
}

/// RFC 5905's offset of an answer whose request left at `sent` and which
/// came at `came`: half of the server's time ahead on each leg, in seconds.
fn offset(answer: &Packet, sent: Timestamp, came: Timestamp) -> f64 {
    ((answer.receive_timestamp() - sent) + (answer.transmit_timestamp() - came)).to_seconds() / 2.0
}

/// Verifies: REQ-TIME-61, REQ-TIME-62, REQ-TIME-218. Technique: scenario. Oracle: specification.
#[test]
fn our_client_agrees_keys_with_our_server_and_takes_its_time_authenticated() {
    let world = World::new(&keeping(0), ROTATED_EVERY);
    let agreed = world.agreed();
    // RFC 8915 section 4: eight cookies, the time asked where the keys were
    // agreed, on NTP's port -- no Server or Port Negotiation record.
    assert_eq!(agreed.cookies.len(), 8);
    assert_eq!((agreed.server.as_str(), agreed.port), ("localhost", 123));
    assert_eq!(agreed.validity, Validity::Current);

    // One request as the client writes it, with two placeholders.
    let (request, identifier) =
        Packet::nts_request(agreed.cookies[0].clone(), 2, PollInterval::default())
            .expect("randomness");
    let bytes = request
        .write(Some(&agreed.client_to_server))
        .expect("sealed");
    let (answer, sent, came) = world.asked(&bytes);
    // Never longer than the request (section 5.7), and sealed under S2C.
    assert!(answer.len() <= bytes.len());
    let packet = packet::read(&answer, &agreed.server_to_client).expect("authenticated");
    assert!(packet.answers(&identifier));
    assert_eq!(packet.new_cookies().count(), 3);
    assert_eq!(packet.mode(), AssociationMode::Server);
    assert_eq!(packet.leap(), LeapIndicator::NoWarning);
    assert_eq!(packet.stratum(), 2);
    assert_eq!(
        packet.reference_id(),
        ReferenceId::from_bytes([192, 0, 2, 1])
    );
    // 3 ms in NTP's short format, 2^-16 s its unit, cut down: 196 units.
    assert!(packet.root_dispersion().to_seconds() >= 196.0 / 65536.0);
    // The server's clock is this machine's, which the service says it
    // keeps: RFC 5905's offset is near nought.
    let offset = offset(&packet, sent, came);
    assert!(offset.abs() < 0.05, "{offset} s off over the loopback");

    // The synchroniser's own source, with the cookies left.
    let mut system = System::new(
        Synchronisation::default(),
        AlgorithmConfiguration::default(),
        0.0,
    );
    let (mut source, _) = system.create_ntp_source(
        SourceId(0),
        (None, agreed.validity),
        SourceConfiguration::default(),
        (IpAddr::from(Ipv4Addr::LOCALHOST), world.ntp),
        NtsSession::new(
            agreed.client_to_server,
            agreed.server_to_client,
            agreed.cookies[1..].to_vec(),
        ),
    );
    let actions = source
        .handle_timer(MonotonicInstant::now())
        .expect("a request");
    let Some(SourceAction::Send(request)) = actions.first() else {
        panic!("a request first: {actions:?}");
    };
    let (answer, sent, came) = world.asked(request);
    let actions = source.handle_incoming(&answer, MonotonicInstant::now(), sent, came);
    let update = actions
        .iter()
        .find_map(|action| match action {
            SourceAction::UpdateSystem(update) => Some(update),
            _ => None,
        })
        .unwrap_or_else(|| panic!("a measurement: {actions:?}"));
    assert_eq!(update.snapshot.stratum, 2);
    assert!(update.message.is_some());
    // The cookie spent is replaced, with one for each gap it asked for.
    assert_eq!(source.observe().nts_cookies, 8);

    let (code, said) = world.ended();
    assert_eq!(code, ExitCode::FAILURE);
    for line in [
        "<6>atomos-time: answering NTP at 127.0.0.1:",
        "<6>atomos-time: agreeing NTS keys at 127.0.0.1:",
        "<6>atomos-time: serving the time ",
        "; serving ends\n",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
}

/// Verifies: REQ-TIME-64. Technique: partition. Oracle: specification.
#[test]
fn our_client_takes_a_server_following_it_over_ipv6_for_a_loop_and_one_following_another_not() {
    // RFC 5905 section 7.3: a server following this machine names the
    // address this machine asks from as its reference -- over IPv6 the
    // first four bytes of its SHA-256, atomos's at both ends.
    let loopback = IpAddr::from(Ipv6Addr::LOCALHOST);
    for (reference, looped) in [
        (ReferenceId::of_address(loopback), true),
        (ReferenceId::from_bytes([192, 0, 2, 1]), false),
    ] {
        let said = Said {
            reference: u32::from_be_bytes(reference.to_bytes()),
            ..keeping(0)
        };
        let world = World::on(loopback, &said, ROTATED_EVERY);
        let agreed = world.agreed();
        let mut system = System::new(
            Synchronisation::default(),
            AlgorithmConfiguration::default(),
            0.0,
        );
        let (mut source, _) = system.create_ntp_source(
            SourceId(0),
            (None, agreed.validity),
            SourceConfiguration::default(),
            (loopback, world.ntp),
            NtsSession::new(
                agreed.client_to_server,
                agreed.server_to_client,
                agreed.cookies,
            ),
        );
        let actions = source
            .handle_timer(MonotonicInstant::now())
            .expect("a request");
        let Some(SourceAction::Send(request)) = actions.first() else {
            panic!("a request first: {actions:?}");
        };
        let (answer, sent, came) = world.asked(request);
        let actions = source.handle_incoming(&answer, MonotonicInstant::now(), sent, came);
        let update = actions
            .iter()
            .find_map(|action| match action {
                SourceAction::UpdateSystem(update) => Some(update),
                _ => None,
            })
            .unwrap_or_else(|| panic!("an update: {actions:?}"));
        assert_eq!(update.snapshot.reference_id, reference);
        assert_eq!(update.snapshot.looped, looped, "{reference:?}");
        assert_eq!(update.message.is_some(), !looped, "{reference:?}");
        assert_eq!(
            update.snapshot.accept_synchronisation(),
            if looped {
                Err(Unselectable::Loop)
            } else {
                Ok(())
            }
        );
        assert_eq!(world.ended().0, ExitCode::FAILURE);
    }
}

/// Verifies: REQ-TIME-65. Technique: partition. Oracle: specification.
#[test]
fn a_plain_request_is_answered_unsigned_with_its_transmit_as_the_origin() {
    let world = World::new(&keeping(0), ROTATED_EVERY);
    for version in [4_u8, 3] {
        // Not a request -- a server's mode, then a request: only the
        // request is answered (Q-263's fallback, RFC 5905 section 8).
        let mut server = vec![0_u8; 48];
        server[0] = (version << 3) | 4;
        let mut request = vec![0_u8; 48];
        request[0] = (version << 3) | 3;
        request[40..48].copy_from_slice(&[9, 8, 7, 6, 5, 4, 3, 2]);
        let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port");
        socket.connect(world.ntp).expect("connected");
        socket.send(&server).expect("sent");
        socket.send(&request).expect("sent");
        let mut answer = vec![0_u8; 4096];
        let length = Uninterrupted::new(&socket, Timeout::Answer.duration())
            .received(|socket| socket.recv(&mut answer))
            .expect("an answer");
        assert_eq!(length, 48);
        let answer = &answer[..48];
        assert_eq!(answer[0], (version << 3) | 4);
        assert_eq!(answer[1], 2);
        assert_eq!(answer[24..32], [9, 8, 7, 6, 5, 4, 3, 2]);
        assert_eq!(answer[12..16], [192, 0, 2, 1]);
    }
    let (_, said) = world.ended();
    assert!(said.contains("dropped: a packet of mode Server"), "{said}");
}

/// Verifies: REQ-TIME-56, REQ-TIME-57, REQ-TIME-206, REQ-TIME-208. Technique: state-transition, scenario. Oracle: specification.
#[test]
fn a_clock_that_keeps_no_time_is_answered_with_the_alarm_and_each_change_followed() {
    let unsynchronised = Said {
        standing: Standing::Holdover,
        ..keeping(0)
    };
    let mut world = World::new(&unsynchronised, ROTATED_EVERY);
    let plain = |world: &World| {
        let mut request = vec![0_u8; 48];
        request[0] = (4 << 3) | 3;
        packet::read_unopened(&world.asked(&request).0).expect("a packet")
    };
    // Each request answered as the newest the service said: followed as it
    // is published, within an answer's bound.
    let until = |world: &World, answered: &dyn Fn(&Packet) -> bool| {
        let deadline = Instant::now() + Timeout::Answer.duration();
        loop {
            let answer = plain(world);
            if answered(&answer) {
                return answer;
            }
            assert!(Instant::now() < deadline, "{}", world.journal.said());
            std::thread::yield_now();
        }
    };
    let alarm = plain(&world);
    assert_eq!(alarm.leap(), LeapIndicator::Unsynchronised);
    assert_eq!(alarm.stratum(), 0);
    // Published anew: 1000 s old, its dispersion grown by 15 ppm of them,
    // 15 ms.
    world.publish(&keeping(1_000_000_000_000));
    let answer = until(&world, &|answer| answer.stratum() == 2);
    let dispersion = answer.root_dispersion().to_seconds();
    assert!((0.0179..0.0182).contains(&dispersion), "{dispersion}");
    // Older than serve takes: the alarm again; and so is nothing said, the
    // service gone.
    world.publish(&keeping(3_000_000_000_000));
    until(&world, &|answer| answer.stratum() == 0);
    world.publish(&keeping(0));
    until(&world, &|answer| answer.stratum() == 2);
    world.interface.1 = None;
    until(&world, &|answer| {
        answer.leap() == LeapIndicator::Unsynchronised
    });
    world.until_said("said nothing more; answering with the alarm: ");
    // The service started again at its socket: followed again, asked by
    // the next request, and its word served.
    let path = world.interface.0.path().join(INTERFACE);
    std::fs::remove_file(&path).expect("the gone service's socket taken away");
    world.interface.1 = Some(
        Serving::started(
            std::os::unix::net::UnixListener::bind(&path).expect("bound again"),
            Product {
                name: "a test",
                version: "0",
            },
            keeping(0),
            Box::new(drop),
        )
        .expect("served again"),
    );
    until(&world, &|answer| answer.stratum() == 2);
    assert_eq!(world.ended().0, ExitCode::FAILURE);
}

/// Verifies: REQ-TIME-61. Technique: partition. Oracle: specification.
#[test]
fn a_cookie_or_a_seal_that_does_not_open_is_answered_with_ntsn() {
    let world = World::new(&keeping(0), ROTATED_EVERY);
    let agreed = world.agreed();
    // A cookie this server never made.
    let (request, identifier) =
        Packet::nts_request(vec![7; 104], 0, PollInterval::default()).expect("randomness");
    let bytes = request
        .write(Some(&agreed.client_to_server))
        .expect("sealed");
    let refusal = packet::read_unopened(&world.asked(&bytes).0).expect("a packet");
    assert!(refusal.is_kiss_ntsn() && refusal.answers(&identifier));
    // A cookie of its own, the request sealed under another key.
    let (request, identifier) =
        Packet::nts_request(agreed.cookies[0].clone(), 0, PollInterval::default())
            .expect("randomness");
    let bytes = request
        .write(Some(&agreed.server_to_client))
        .expect("sealed");
    let refusal = packet::read_unopened(&world.asked(&bytes).0).expect("a packet");
    assert!(refusal.is_kiss_ntsn() && refusal.answers(&identifier));
    let (_, said) = world.ended();
    assert!(
        said.contains("refused (NTSN): a cookie under the key"),
        "{said}"
    );
}

/// `request` sent over TLS to `world`'s key exchange: what came back.
fn exchanged_raw(world: &World, request: &[u8]) -> Vec<u8> {
    let stream = TcpStream::connect(world.key_exchange).expect("connected");
    let (mut tls, _) = world
        .client()
        .connect(
            "localhost",
            Uninterrupted::new(stream, Timeout::Answer.duration()),
            Dates {
                epoch: 0,
                unsynchronised: false,
            },
        )
        .expect("TLS");
    tls.write_all(request).expect("sent");
    let mut answer = Vec::new();
    // An answer or an Error record, then TLS's closure: read strictly.
    tls.read_to_end(&mut answer)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    answer
}

/// A record of the key exchange's: its type, critical where asked, and its
/// body.
fn record(critical: bool, record_type: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = (record_type | if critical { 0x8000 } else { 0 })
        .to_be_bytes()
        .to_vec();
    bytes.extend_from_slice(&u16::try_from(body.len()).expect("short").to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

/// Verifies: REQ-TIME-59, REQ-TIME-216, REQ-TIME-217. Technique: syntax, decision-table. Oracle: specification.
#[test]
fn a_key_exchange_s_refusals_are_its_error_records() {
    let world = World::new(&keeping(0), ROTATED_EVERY);
    let end = record(true, 0, &[]);
    let next = record(true, 1, &[0, 0]);
    let aead = record(true, 4, &[0, 15]);
    for (request, code) in [
        // An unrecognised critical record: error 0.
        (
            [
                next.clone(),
                record(true, 0x99, &[]),
                aead.clone(),
                end.clone(),
            ]
            .concat(),
            0,
        ),
        // No next protocol: error 1.
        ([aead.clone(), end.clone()].concat(), 1),
        // No algorithm this server has: error 1.
        (
            [next.clone(), record(true, 4, &[0, 30]), end.clone()].concat(),
            1,
        ),
    ] {
        let answer = exchanged_raw(&world, &request);
        let refused = key_exchange::read(&answer).expect_err("refused");
        assert!(
            matches!(refused, key_exchange::Error::Refused { code: said } if said == code),
            "{}",
            atomos_error::said(&refused)
        );
    }
    // No protocol this server speaks: an empty list, which the client
    // reads as no protocol agreed (section 4.1.2).
    let unspoken = [record(true, 1, &[0x80, 1]), end].concat();
    let refused = key_exchange::read(&exchanged_raw(&world, &unspoken)).expect_err("none");
    assert!(matches!(refused, key_exchange::Error::Protocol { .. }));
    let (_, said) = world.ended();
    assert!(said.contains("refused: refused with error 0"), "{said}");
}

/// Verifies: REQ-TIME-76. Technique: fault-injection. Oracle: specification.
///
/// Decision 0261 as amended (the coordinator's ruling of 2026-12-23
/// 22:42): the key exchange closes after a message written whole, an
/// answer or an Error record, and after nothing else. A client that closes
/// in the midst of its request is told nothing: what comes after its own
/// closure, read off the socket itself, is the end of the connection, no
/// `close_notify` before it. Judged by the ruling and RFC 8446 section 6.1.
#[test]
fn a_request_cut_short_by_the_client_s_closure_is_answered_with_no_closure() {
    let world = World::new(&keeping(0), ROTATED_EVERY);
    let stream = TcpStream::connect(world.key_exchange).expect("connected");
    let socket = stream.try_clone().expect("the socket");
    let (mut tls, _) = world
        .client()
        .connect(
            "localhost",
            Uninterrupted::new(stream, Timeout::Answer.duration()),
            Dates {
                epoch: 0,
                unsynchronised: false,
            },
        )
        .expect("TLS");
    let request = record(true, 1, &[0, 0]);
    tls.write_all(&request[..2]).expect("half a record");
    tls.close();
    let mut socket = Uninterrupted::new(socket, Timeout::Answer.duration());
    let mut after = Vec::new();
    socket
        .read_to_end(&mut after)
        .expect("the end of the connection");
    assert_eq!(
        after,
        Vec::<u8>::new(),
        "no record after the client's closure"
    );
    world.until_said("refused: the client closed before its request ended");
    assert_eq!(world.ended().0, ExitCode::FAILURE);
}

/// Verifies: REQ-TIME-76. Technique: fault-injection. Oracle: specification.
#[test]
fn a_client_that_closes_before_its_request_ends_agrees_nothing() {
    let world = World::new(&keeping(0), ROTATED_EVERY);
    let stream = TcpStream::connect(world.key_exchange).expect("connected");
    let (tls, _) = world
        .client()
        .connect(
            "localhost",
            Uninterrupted::new(stream, Timeout::Answer.duration()),
            Dates {
                epoch: 0,
                unsynchronised: false,
            },
        )
        .expect("TLS");
    tls.close();
    world.until_said("refused: the client closed before its request ended");
    assert_eq!(world.ended().0, ExitCode::FAILURE);
}

/// Verifies: REQ-TIME-67. Technique: boundary. Oracle: specification.
#[test]
fn a_key_exchange_beyond_its_address_s_share_at_once_is_closed_at_once() {
    let world = World::new(&keeping(0), ROTATED_EVERY);
    // Connections from one address that never shake hands, each holding a
    // slot: the address's share (the share of all, the server's unit tests
    // hold, needs more addresses than a test binds from).
    let idle: Vec<TcpStream> = (0..serve::PER_PEER)
        .map(|_| TcpStream::connect(world.key_exchange).expect("connected"))
        .collect();
    let mut one_more = Uninterrupted::new(
        TcpStream::connect(world.key_exchange).expect("connected"),
        Timeout::Answer.duration(),
    );
    assert_eq!(one_more.read(&mut [0; 1]).expect("closed"), 0);
    world.until_said("closed at once: 4 from 127.0.0.1 run already");
    drop(idle);
    // The slots come back: a refused exchange's end is said once its slot
    // is free, and keys are agreed again.
    world.until_said(" refused");
    exchange(
        &world.client(),
        "localhost",
        world.key_exchange,
        Dates {
            epoch: 0,
            unsynchronised: false,
        },
        Timeout::Answer.duration(),
    )
    .expect("a slot came back");
    assert_eq!(world.ended().0, ExitCode::FAILURE);
}

/// Verifies: REQ-TIME-60. Technique: state-transition. Oracle: specification.
#[test]
fn a_cookie_opens_while_its_key_is_kept_and_is_refused_once_it_is_forgotten() {
    let world = World::new(&keeping(0), Duration::from_millis(250));
    let agreed = world.agreed();
    let asked_with = |cookie: &[u8]| {
        let (request, _) =
            Packet::nts_request(cookie.to_vec(), 0, PollInterval::default()).expect("randomness");
        let bytes = request
            .write(Some(&agreed.client_to_server))
            .expect("sealed");
        packet::read_unopened(&world.asked(&bytes).0).expect("a packet")
    };
    world.until_said("from now on\n");
    assert!(!world.journal.said().contains("forgotten"));
    assert!(!asked_with(&agreed.cookies[0]).is_kiss_ntsn());
    world.until_said("forgotten, its cookies refused");
    assert!(asked_with(&agreed.cookies[1]).is_kiss_ntsn());
    assert_eq!(world.ended().0, ExitCode::FAILURE);
}

/// Verifies: REQ-TIME-175. Technique: partition. Oracle: specification.
#[test]
fn no_socket_handed_or_none_taken_ends_the_server_at_once() {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let (certificate, key) = NtsServer::self_certified("localhost").expect("credentials");
    std::fs::write(directory.path().join(CERTIFICATE), certificate).expect("written");
    std::fs::write(directory.path().join(KEY), key.expose_secret()).expect("written");
    let interface = directory.path().join(INTERFACE);
    let journal = Shared::default();
    let shared = Arc::new(Journal::new(Box::new(journal.clone())));
    assert_eq!(
        serve::run(Ok(Vec::new()), Some(directory.path()), &interface, &shared),
        ExitCode::FAILURE
    );
    assert_eq!(
        serve::run(
            Err(Error::Unhanded),
            Some(directory.path()),
            &interface,
            &shared
        ),
        ExitCode::FAILURE
    );
    let said = journal.said();
    assert!(said.contains("<3>atomos-time: systemd handed it no socket to serve\n"));
    assert!(said.ends_with(
        "<3>atomos-time: it is started by its sockets alone, and systemd handed it none\n"
    ));
}

/// Verifies: REQ-TIME-63. Technique: scenario. Oracle: specification.
#[test]
fn a_server_handed_no_stream_socket_reads_no_credentials_and_answers_ntp() {
    // A machine without a certificate -- its instance has no domain -- is
    // handed NTP's datagram socket alone and no credentials (atomos-modules'
    // unit): it serves NTP all the same.
    let (_place, interface, _serving) = interfaced(&keeping(0));
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let ntp = atomos_testkit::port::Port::of_datagrams(&socket)
        .expect("its address")
        .address();
    let copy = socket.try_clone().expect("a copy");
    let journal = Shared::default();
    let shared = Arc::new(Journal::new(Box::new(journal.clone())));
    let serving = std::thread::spawn(move || {
        serve::run(Ok(vec![OwnedFd::from(socket)]), None, &interface, &shared)
    });
    assert!(
        journal.said_within("following the time service at ", Timeout::Answer),
        "{}",
        journal.said()
    );
    // Plain, as the service says the clock is (Q-263's fallback).
    let mut plain = vec![0_u8; 48];
    plain[0] = (4 << 3) | 3;
    let answer = packet::read_unopened(&asked_at(ntp, &plain).0).expect("a packet");
    assert_eq!(answer.mode(), AssociationMode::Server);
    assert_eq!(answer.stratum(), 2);
    // Over NTS: no cookie opens under keys no key exchange ever handed
    // out, and the client is told so.
    let key = Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[7; 32])).expect("a key");
    let (request, identifier) =
        Packet::nts_request(vec![7; 104], 0, PollInterval::default()).expect("randomness");
    let bytes = request.write(Some(&key)).expect("sealed");
    let refusal = packet::read_unopened(&asked_at(ntp, &bytes).0).expect("a packet");
    assert!(refusal.is_kiss_ntsn() && refusal.answers(&identifier));
    let _ = shutdown(&copy, Shutdown::Read);
    assert_eq!(serving.join().expect("it ended"), ExitCode::FAILURE);
    let said = journal.said();
    assert!(
        said.contains("<6>atomos-time: answering NTP at 127.0.0.1:"),
        "{said}"
    );
    assert!(!said.contains("agreeing NTS keys"), "{said}");
}

/// Verifies: REQ-TIME-247. Technique: fault-injection. Oracle: specification.
#[test]
fn a_server_whose_certificate_was_not_given_closes_the_key_exchange_and_answers_ntp() {
    // Q-499: where the vault did not open, the keyring issues no
    // certificate, and systemd hands the server its unit's default for it
    // (atomos-modules' unit): it serves NTP plain, and refuses the key
    // exchange at once rather than leave a client waiting -- whatever
    // other process holds a descriptor of the key exchange's socket: here
    // a child that holds a copy as its standard input for as long as the
    // test asks, as a child forked by another thread holds every
    // descriptor until its exec. A close alone left the port taking
    // connections then (12-28, 12-29: 2 of 360 runs of this program).
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    for name in [CERTIFICATE, KEY] {
        std::fs::write(
            directory.path().join(name),
            atomos_secret::credential::NOT_GIVEN,
        )
        .expect("written");
    }
    let (_place, interface, _said) = interfaced(&keeping(0));
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let ntp = atomos_testkit::port::Port::of_datagrams(&socket)
        .expect("its address")
        .address();
    let copy = socket.try_clone().expect("a copy");
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let key_exchange = atomos_testkit::port::Port::of_listener(&listener)
        .expect("its address")
        .address();
    let held = OwnedFd::from(listener.try_clone().expect("a copy"));
    let mut holder = atomos_testkit::run::orphanless("sleep")
        .arg("600")
        .stdin(held)
        .spawn()
        .expect("a child holding the key exchange's socket");
    let journal = Shared::default();
    let shared = Arc::new(Journal::new(Box::new(journal.clone())));
    let credentials = directory.path().to_owned();
    let serving = std::thread::spawn(move || {
        serve::run(
            Ok(vec![OwnedFd::from(socket), OwnedFd::from(listener)]),
            Some(&credentials),
            &interface,
            &shared,
        )
    });
    assert!(
        journal.said_within("following the time service at ", Timeout::Answer),
        "{}",
        journal.said()
    );
    let mut plain = vec![0_u8; 48];
    plain[0] = (4 << 3) | 3;
    let answer = packet::read_unopened(&asked_at(ntp, &plain).0).expect("a packet");
    assert_eq!(answer.mode(), AssociationMode::Server);
    // Answered, so the server runs, and shut the key exchange before, its
    // copy in the child still open.
    assert!(
        !atomos_testkit::run::has_ended(&holder).expect("asked"),
        "the child holds the socket still"
    );
    let refused = TcpStream::connect(key_exchange).expect_err("shut");
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
    atomos_testkit::run::stopped(&mut holder);
    // A request over NTS is given no time: the negative acknowledgement
    // alone, a kiss-o'-death a client of NTS takes no time from (RFC 8915
    // section 5.7), so nothing sent makes it fall back to plain.
    let key = Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[7; 32])).expect("a key");
    let (request, identifier) =
        Packet::nts_request(vec![7; 104], 0, PollInterval::default()).expect("randomness");
    let bytes = request.write(Some(&key)).expect("sealed");
    let refusal = packet::read_unopened(&asked_at(ntp, &bytes).0).expect("a packet");
    assert!(refusal.is_kiss_ntsn() && refusal.answers(&identifier));
    assert_eq!(refusal.stratum(), 0);
    let _ = shutdown(&copy, Shutdown::Read);
    assert_eq!(serving.join().expect("it ended"), ExitCode::FAILURE);
    let said = journal.said();
    assert!(
        said.contains("over NTS with the negative acknowledgement alone: no certificate"),
        "{said}"
    );
    assert!(!said.contains("agreeing NTS keys"), "{said}");
}

/// Verifies: REQ-TIME-247, REQ-VAULT-339. Technique: fault-injection. Oracle: specification.
#[test]
fn a_server_given_a_certificate_it_cannot_serve_ends_and_serves_nothing() {
    // A certificate given that no TLS server can be made of is never served
    // plain: the server says why and ends with a failure, before it answers
    // anything -- a plain request and a key exchange that came before its
    // start are left unread and unaccepted.
    let (certificate, _) = NtsServer::self_certified("localhost").expect("credentials");
    let (_, another_s) = NtsServer::self_certified("localhost").expect("credentials");
    let broken = [
        ("none".to_owned(), "none".to_owned()),
        (certificate, another_s.expose_secret().to_owned()),
    ];
    for (certificate, key) in broken {
        let directory =
            tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
        std::fs::write(directory.path().join(CERTIFICATE), &certificate).expect("written");
        std::fs::write(directory.path().join(KEY), &key).expect("written");
        let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let ntp = atomos_testkit::port::Port::of_datagrams(&socket)
            .expect("its address")
            .address();
        let copy = socket.try_clone().expect("a copy");
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let key_exchange = atomos_testkit::port::Port::of_listener(&listener)
            .expect("its address")
            .address();
        let listening = listener.try_clone().expect("a copy");
        let client = UdpSocket::bind(("127.0.0.1", 0)).expect("a port");
        client.connect(ntp).expect("connected");
        let mut plain = vec![0_u8; 48];
        plain[0] = (4 << 3) | 3;
        client.send(&plain).expect("sent");
        let _asking = TcpStream::connect(key_exchange).expect("connected");
        let journal = Shared::default();
        let shared = Arc::new(Journal::new(Box::new(journal.clone())));
        let credentials = directory.path().to_owned();
        let (ended, ends) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = ended.send(serve::run(
                Ok(vec![OwnedFd::from(socket), OwnedFd::from(listener)]),
                Some(&credentials),
                Path::new("/nonexistent"),
                &shared,
            ));
        });
        let code = atomos_testkit::waited::received(&ends, Timeout::Answer)
            .expect("it ended, serving nothing");
        assert_eq!(code, ExitCode::FAILURE);
        let said = journal.said();
        assert!(
            said.starts_with(
                "<3>atomos-time: no NTS key exchange's server could be made of its certificate \
                 and key"
            ),
            "{said}"
        );
        // The plain request lies unread, and no answer came.
        let mut read = [0_u8; 64];
        let length = Uninterrupted::new(&copy, Timeout::Answer.duration())
            .received(|socket| socket.recv(&mut read))
            .expect("the request, unread");
        assert_eq!(&read[..length], &plain[..]);
        client.set_nonblocking(true).expect("non-blocking");
        let unanswered = client.recv(&mut read).expect_err("no answer");
        assert_eq!(unanswered.kind(), std::io::ErrorKind::WouldBlock);
        // The key exchange lies unaccepted.
        listening.set_nonblocking(true).expect("non-blocking");
        listening.accept().expect("the key exchange, unaccepted");
    }
}

#[test]
fn a_server_handed_a_stream_socket_and_no_credentials_ends_at_once() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let journal = Shared::default();
    let shared = Arc::new(Journal::new(Box::new(journal.clone())));
    let code = serve::run(
        Ok(vec![OwnedFd::from(listener)]),
        None,
        Path::new("/nonexistent"),
        &shared,
    );
    assert_eq!(code, ExitCode::FAILURE);
    let said = journal.said();
    assert!(
        said.starts_with("<3>atomos-time: its certificate and key are systemd's credentials"),
        "{said}"
    );
}

/// Verifies: REQ-TIME-210, REQ-TIME-175. Technique: partition, scenario. Oracle: specification.
#[test]
fn what_systemd_hands_this_process_is_taken_and_judged() {
    // The shell puts the descriptor at 3, open across the program's start,
    // as systemd does, and is the process the program then is: a file,
    // which is no socket, taken and refused.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let file = directory.path().join("handed");
    std::fs::write(&file, "").expect("a file to hand");
    let out = Run::new("sh")
        .args([
            "-c".as_ref(),
            "LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" serve /nonexistent 3<\"$1\"".as_ref(),
            env!("CARGO_BIN_EXE_atomos-time").as_ref(),
            file.as_os_str(),
        ])
        .env("LISTEN_FDS", "1")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(
        said.contains("<3>atomos-time: a socket systemd handed"),
        "{said}"
    );
}

/// Verifies: REQ-TIME-175. Technique: partition. Oracle: specification.
#[test]
fn the_program_serves_only_what_systemd_hands_it() {
    for words in [
        &["serve"][..],
        &["serve", "/run/atomos-probe/clock/de.ts13.atomos.Time"],
    ] {
        let output = Run::new(env!("CARGO_BIN_EXE_atomos-time"))
            .args(words)
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            .output()
            .expect("it ran");
        assert_eq!(output.status.code(), Some(1), "{words:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "<3>atomos-time: it is started by its sockets alone, and systemd handed it none\n"
        );
    }
}
