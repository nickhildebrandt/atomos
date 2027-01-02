// SPDX-License-Identifier: Apache-2.0

//! `atomos-time serve` on sockets of the loopback, as systemd hands them,
//! its certificate and key read from the credentials' directory as systemd
//! names it -- asked by the time service's own NTS client: its key exchange
//! ([`atomos_time::key_exchange`]) and its NTS source
//! ([`atomos_ntp::source::Source`], the synchroniser's), and by a device
//! that speaks plain NTP. The proof that atomos's client and atomos's server
//! speak RFC 8915 to each other: keys agreed over TLS 1.3 with `ntske/1`,
//! and the time answered sealed under them, as the time service's interface
//! says the clock is -- the machine's own, so that the server's moments lie between
//! the client's and RFC 5905's offset within half the round trip.
//!
//! The child test of this binary takes what systemd would hand it: a
//! process takes what it inherited once, so only the child, started as
//! systemd starts the program, takes anything.

use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::sync::{Arc, RwLock, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{Dates, NtsClient, NtsServer, Uninterrupted, Validity};
use atomos_journal::message::time::{
    NTP_DATAGRAM_DROPPED, NTS_COOKIE_KEYS_ROTATED, NTS_KEY_EXCHANGE_REFUSED,
    NTS_KEY_EXCHANGE_TURNED_AWAY, NTS_REQUEST_REFUSED, TIME_SERVICE_ENDED,
    TIME_SERVICE_NOT_STARTED, TIME_SERVING_STARTED, TIME_STATUS_UNREADABLE,
};
use atomos_journal::{Priority, Recorded, Recording, Sending};
use atomos_ntp::algorithm::kalman::AlgorithmConfiguration;
use atomos_ntp::configuration::{SourceConfiguration, SourceId, Synchronisation};
use atomos_ntp::identifiers::ReferenceId;
use atomos_ntp::key_exchange;
use atomos_ntp::packet::{self, AssociationMode, LeapIndicator, Packet};
use atomos_ntp::server::cookie::{KEPT, KeySet, ROTATED_EVERY, Unopened};
use atomos_ntp::source::{NtsSession, SourceAction, Unselectable};
use atomos_ntp::system::System;
use atomos_ntp::time::{MonotonicInstant, PollInterval, SignedDuration, Timestamp};
use atomos_revocation_reader::machine::Machine;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::{self, AddressFamily, Shutdown, SocketType, shutdown, sockopt};
use atomos_syscall::time::{ClockId, Timespec, clock_gettime};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_time::key_exchange::{Agreed, exchange};
use atomos_time::serve::{self, CERTIFICATE, Error, Journal, KEY, Refused};
use atomos_time::synchronise::timestamp;
use atomos_time_interface::server::Product;
use atomos_time_interface::serving::Serving;
use atomos_time_interface::{INTERFACE, LeapSecond, Standing, Synchronisation as Said};

/// The server's journal as a test reads it back: every entry heard as
/// whichever thread says it, and kept, so that each read is everything said
/// so far -- and a test waiting on it hears each entry as it is said.
struct Heard {
    /// Where the test hears the server's entries.
    receiver: mpsc::Receiver<Recorded>,
    /// What was heard so far.
    kept: RefCell<Recording>,
}

impl Heard {
    /// The server's journal, and what it said.
    fn journal() -> (Arc<Journal>, Self) {
        let (sender, receiver) = mpsc::channel();
        let heard = Self {
            receiver,
            kept: RefCell::default(),
        };
        (Arc::new(Journal::new(Box::new(Sending(sender)))), heard)
    }

    /// What was said so far.
    fn said(&self) -> Recording {
        let mut kept = self.kept.borrow_mut();
        kept.entries.extend(self.receiver.try_iter());
        kept.clone()
    }

    /// Whether an entry of `message` that `holds` was said within
    /// `within`, each entry waited for.
    fn said_within(
        &self,
        message: &atomos_catalogue::Entry,
        holds: &dyn Fn(&Recorded) -> bool,
        within: Duration,
    ) -> bool {
        let deadline = Instant::now() + within;
        let mut kept = self.kept.borrow_mut();
        kept.entries.extend(self.receiver.try_iter());
        while !kept.of(message).into_iter().any(holds) {
            match self
                .receiver
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(entry) => kept.entries.push(entry),
                Err(_) => return false,
            }
        }
        true
    }
}

/// Whatever entry it is.
fn any(_: &Recorded) -> bool {
    true
}

/// An entry whose text ends with `cause` as an error says it: the cause
/// by its own words, not the test's.
fn caused_by(cause: &dyn std::error::Error) -> impl Fn(&Recorded) -> bool {
    let cause = atomos_error::said(cause);
    move |entry| entry.text.ends_with(&cause)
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

/// The time service's interface served in a directory of its own --
/// reached through the test kit's short link in /tmp, as a socket's
/// address holds 108 bytes (§5d rule 31) -- answering with `said`.
fn interfaced(said: &Said) -> (atomos_testkit::shallow::Directory, PathBuf, Serving) {
    let place = atomos_testkit::shallow::directory("time-serve").expect("a directory");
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

/// Whether an entry says the server follows the time service.
fn following(entry: &Recorded) -> bool {
    entry.text.starts_with("following the time service at ")
}

/// A server on the loopback, and what the test asks it with.
struct World {
    /// The credentials.
    directory: tempfile::TempDir,
    /// The time service's interface it follows, its directory and its
    /// server: none once the test took it away.
    interface: (atomos_testkit::shallow::Directory, Option<Serving>),
    /// Where NTP is asked.
    ntp: SocketAddr,
    /// Where keys are agreed.
    key_exchange: SocketAddr,
    /// Its certificate, which its clients trust alone.
    certificate: String,
    /// What it said.
    journal: Heard,
    /// Its journal, which a turn of the test's is said in.
    shared: Arc<Journal>,
    /// Its cookies' keys, which the test turns by its own hand as well
    /// ([`World::turn`]).
    keys: Arc<RwLock<KeySet>>,
    /// How long after a turn the next is due.
    every: Duration,
    /// A copy of each of its sockets, shut down to end it.
    sockets: (UdpSocket, TcpListener),
    /// It, serving.
    serving: JoinHandle<ExitCode>,
}

impl World {
    /// A server answering with what the time service says, `said`, its
    /// cookies' keys turned over `every` so long: its sockets bound to port
    /// 0 of the loopback and held (§5d rule 37), handed as systemd hands
    /// them, its certificate and key read from the credentials' directory.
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
        let (server, _) = serve::credentialed(Some(directory.path()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .expect("given");
        let datagrams = UdpSocket::bind((loopback, 0)).expect("a port of the loopback");
        let streams = TcpListener::bind((loopback, 0)).expect("a port of the loopback");
        let ntp = datagrams.local_addr().expect("its address");
        let key_exchange = streams.local_addr().expect("its address");
        let copies = (
            datagrams.try_clone().expect("a copy"),
            streams.try_clone().expect("a copy"),
        );
        let sockets = serve::sorted(vec![OwnedFd::from(datagrams), OwnedFd::from(streams)])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let keys = Arc::new(RwLock::new(
            KeySet::new(Instant::now(), every).expect("keys"),
        ));
        let (shared, journal) = Heard::journal();
        let serving = {
            let (path, keys, shared) = (path.clone(), Arc::clone(&keys), Arc::clone(&shared));
            std::thread::spawn(move || serve::serve(sockets, Some(server), &keys, &path, &shared))
        };
        let world = Self {
            directory,
            interface: (place, Some(interface)),
            ntp,
            key_exchange,
            certificate,
            journal,
            shared,
            keys,
            every,
            sockets: copies,
            serving,
        };
        // Answering once it follows the service, which answers at once.
        world.until_said(&TIME_SERVING_STARTED, &following);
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

    /// Its cookies' keys turned over by the test's hand, as the server
    /// turns them, at the moment the set says the turn is due: so that how
    /// many turns came is a state the test sets, never a moment a loaded
    /// machine decides. The next is due a period after it.
    fn turn(&self) {
        let due = self.keys.read().expect("the keys").due();
        assert_eq!(serve::turn(&self.keys, due, &self.shared), due + self.every);
    }

    /// Its client: the time service's, trusting its certificate alone.
    fn client(&self) -> NtsClient {
        NtsClient::trusting_only(
            self.certificate.as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client")
    }

    /// Keys agreed with it, as the time service agrees them.
    fn agreed(&self) -> Agreed {
        exchange(
            &self.client(),
            "localhost",
            false,
            self.key_exchange,
            Dates {
                floor: 0,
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

    /// Waits until its journal says an entry of `message` that `holds`.
    fn until_said(&self, message: &atomos_catalogue::Entry, holds: &dyn Fn(&Recorded) -> bool) {
        assert!(
            self.journal
                .said_within(message, holds, Timeout::Answer.duration()),
            "{:?}",
            self.journal.said()
        );
    }

    /// Its sockets shut down, and so it ended: how, and what it said.
    fn ended(self) -> (ExitCode, Recording) {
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
    // keeps: its moments of the request's receipt and of the answer's
    // sending lie between the request's leaving and the answer's coming,
    // in that order, on the one clock -- RFC 5905's offset within half the
    // round trip, however long either leg took on a loaded machine.
    let (received, answered) = (packet.receive_timestamp(), packet.transmit_timestamp());
    for (leg, from, to) in [
        ("there", sent, received),
        ("at the server", received, answered),
        ("back", answered, came),
    ] {
        assert!(
            to - from >= SignedDuration::ZERO,
            "{leg}: {from:?} to {to:?}"
        );
    }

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
    // Answering NTP, agreeing NTS keys, serving the time and following the
    // time service; and then, its sockets shut, the end.
    for (message, count, priority) in [
        (&TIME_SERVING_STARTED, 4, Priority::Info),
        (&TIME_SERVICE_ENDED, 1, Priority::Error),
    ] {
        let entries = said.of(message);
        assert_eq!(entries.len(), count, "{said:?}");
        assert!(
            entries.iter().all(|entry| entry.priority == priority),
            "{said:?}"
        );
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
    assert!(!said.of(&NTP_DATAGRAM_DROPPED).is_empty(), "{said:?}");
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
            assert!(Instant::now() < deadline, "{:?}", world.journal.said());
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
    world.until_said(&TIME_STATUS_UNREADABLE, &|entry| {
        entry
            .text
            .contains("said nothing more; answering with the alarm: ")
    });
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
    assert!(!said.of(&NTS_REQUEST_REFUSED).is_empty(), "{said:?}");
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
                floor: 0,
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
        // An end of message without its critical bit: error 1.
        (
            [next.clone(), aead.clone(), record(false, 0, &[])].concat(),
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
    // No algorithm this server has: NTP version 4 and an empty list of
    // algorithms, which the client reads as none agreed (section 4.1.5).
    let unagreed = [next.clone(), record(true, 4, &[0, 30]), end.clone()].concat();
    let refused = key_exchange::read(&exchanged_raw(&world, &unagreed)).expect_err("none");
    assert!(
        matches!(&refused, key_exchange::Error::Algorithm { found } if found.is_empty()),
        "{}",
        atomos_error::said(&refused)
    );
    // No protocol this server speaks: an empty list, which the client
    // reads as no protocol agreed (section 4.1.2).
    let unspoken = [record(true, 1, &[0x80, 1]), end].concat();
    let refused = key_exchange::read(&exchanged_raw(&world, &unspoken)).expect_err("none");
    assert!(matches!(refused, key_exchange::Error::Protocol { .. }));
    let (_, said) = world.ended();
    assert!(!said.of(&NTS_KEY_EXCHANGE_REFUSED).is_empty(), "{said:?}");
}

/// Verifies: REQ-TIME-76. Technique: fault-injection. Oracle: specification.
///
/// Decision 0261 as amended (the coordinator's ruling of 2026-12-23
/// 22:42): the key exchange closes after a message written whole, an
/// answer or an Error record, and after nothing else. A client that closes
/// in the midst of its request is told nothing: what comes after its own
/// closure, read off the socket itself, is the end of the connection, no
/// `close_notify` before it. Judged by the ruling and RFC 9846 section 6.1.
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
                floor: 0,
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
    world.until_said(&NTS_KEY_EXCHANGE_REFUSED, &caused_by(&Refused::Closed));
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
                floor: 0,
                unsynchronised: false,
            },
        )
        .expect("TLS");
    tls.close();
    world.until_said(&NTS_KEY_EXCHANGE_REFUSED, &caused_by(&Refused::Closed));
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
    world.until_said(&NTS_KEY_EXCHANGE_TURNED_AWAY, &any);
    drop(idle);
    // The slots come back: a refused exchange's end is said once its slot
    // is free, and keys are agreed again.
    world.until_said(&NTS_KEY_EXCHANGE_REFUSED, &any);
    exchange(
        &world.client(),
        "localhost",
        false,
        world.key_exchange,
        Dates {
            floor: 0,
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
    // The server's own turn is a day after its start: every turn here is
    // the test's ([`World::turn`]).
    let world = World::new(&keeping(0), ROTATED_EVERY);
    let agreed = world.agreed();
    let asked_with = |cookie: &[u8]| {
        let (request, _) =
            Packet::nts_request(cookie.to_vec(), 0, PollInterval::default()).expect("randomness");
        let bytes = request
            .write(Some(&agreed.client_to_server))
            .expect("sealed");
        packet::read_unopened(&world.asked(&bytes).0).expect("a packet")
    };
    // Each cookie names the key it was sealed under first (RFC 8915 section
    // 6's format, the server's): the one key the server holds.
    let key = world.keys.read().expect("the keys").newest();
    assert!(
        agreed
            .cookies
            .iter()
            .all(|cookie| sealed_under(cookie) == key)
    );
    // Kept while it is the newest and through each of the KEPT - 1 turns
    // after it: its cookies open, one asked after each.
    let mut cookies = agreed.cookies.iter().cycle();
    let mut next = || cookies.next().expect("cookies");
    assert!(!asked_with(next()).is_kiss_ntsn(), "refused before a turn");
    for turns in 1..KEPT {
        world.turn();
        assert!(
            !asked_with(next()).is_kiss_ntsn(),
            "refused after turn {turns}"
        );
    }
    // The KEPT-th turn forgets it, each turn said with the key it made;
    // and from then on every cookie of its is refused, as one under a key
    // the server does not hold.
    world.turn();
    let said = world.journal.said();
    assert_eq!(turns_in(&said), kept_through(key), "{said:?}");
    for (place, cookie) in agreed.cookies.iter().enumerate() {
        assert!(
            asked_with(cookie).is_kiss_ntsn(),
            "cookie {place} opened after its key was forgotten"
        );
    }
    world.until_said(
        &NTS_REQUEST_REFUSED,
        &caused_by(&Unopened::Forgotten { key }),
    );
    assert_eq!(world.ended().0, ExitCode::FAILURE);
}

/// Verifies: REQ-TIME-60, REQ-TIME-153. Technique: state-transition. Oracle: specification.
#[test]
fn the_server_turns_its_cookies_keys_on_its_own_and_says_each_turn() {
    // A turn due every millisecond, on the server's own clock: whenever
    // each comes, the turns are said in their order, each key made the
    // next after the one before, and the KEPT-th forgets the key the server
    // started with. No cookie is asked, so no turn's moment matters; that a
    // turn waits until it is due is the key set's own ([`KeySet::rotated`],
    // atomos-ntp's tests).
    let world = World::new(&keeping(0), Duration::from_millis(1));
    let forgetting = |entry: &Recorded| key_in(entry, "ATOMOS_COOKIE_KEY_FORGOTTEN").is_some();
    world.until_said(&NTS_COOKIE_KEYS_ROTATED, &forgetting);
    let said = world.journal.said();
    let mut turns = turns_in(&said);
    turns.truncate(KEPT);
    let first = turns[0].0.expect("a key made").wrapping_sub(1);
    assert_eq!(turns, kept_through(first), "{said:?}");
    let started = format!("cookies sealed under key {first}");
    assert!(
        said.of(&TIME_SERVING_STARTED)
            .iter()
            .any(|entry| entry.text.ends_with(&started)),
        "{said:?}"
    );
    assert_eq!(world.ended().0, ExitCode::FAILURE);
}

/// The turns of the cookies' keys `said` says, in their order, each by the
/// key it made and the key it forgot, where it forgot one.
fn turns_in(said: &Recording) -> Vec<(Option<u32>, Option<u32>)> {
    said.of(&NTS_COOKIE_KEYS_ROTATED)
        .into_iter()
        .map(|turn| {
            (
                key_in(turn, "ATOMOS_COOKIE_KEY"),
                key_in(turn, "ATOMOS_COOKIE_KEY_FORGOTTEN"),
            )
        })
        .collect()
}

/// The first KEPT turns after the key `key` was made, as [`turns_in`]
/// reads them: each makes the key after the one before, and the last
/// forgets `key`, kept through every turn before.
fn kept_through(key: u32) -> Vec<(Option<u32>, Option<u32>)> {
    (1..=KEPT)
        .map(|count| {
            let made = key.wrapping_add(u32::try_from(count).expect("a few"));
            (Some(made), (count == KEPT).then_some(key))
        })
        .collect()
}

/// The key `cookie` was sealed under, by its number: the cookie's first
/// four bytes, big-endian (RFC 8915 section 6's format, the server's).
fn sealed_under(cookie: &[u8]) -> u32 {
    u32::from_be_bytes(*cookie.first_chunk::<4>().expect("a key's number"))
}

/// The key a turn of the cookies' keys names in its field `field`, by its
/// number, where the turn names one there.
fn key_in(entry: &Recorded, field: &str) -> Option<u32> {
    entry
        .fields
        .iter()
        .find(|(name, _)| name == field)
        .map(|(_, value)| value.parse().expect("a key's number"))
}

/// Verifies: REQ-TIME-175. Technique: partition. Oracle: specification.
#[test]
fn no_socket_handed_or_none_taken_ends_the_server_at_once() {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let (certificate, key) = NtsServer::self_certified("localhost").expect("credentials");
    std::fs::write(directory.path().join(CERTIFICATE), certificate).expect("written");
    std::fs::write(directory.path().join(KEY), key.expose_secret()).expect("written");
    let interface = directory.path().join(INTERFACE);
    let (shared, journal) = Heard::journal();
    assert_eq!(
        serve::run(
            Ok(Vec::new()),
            Some(directory.path()),
            &interface,
            &shared,
            || Machine::open(atomos_revocation::journaled)
        ),
        ExitCode::FAILURE
    );
    assert_eq!(
        serve::run(
            Err(Error::Unhanded),
            Some(directory.path()),
            &interface,
            &shared,
            || Machine::open(atomos_revocation::journaled)
        ),
        ExitCode::FAILURE
    );
    // Each run ends at once, saying so last: none handed, none taken --
    // what came before is the server's start.
    let said = journal.said();
    let [.., none, unhanded] = &said.entries[..] else {
        panic!("not two entries: {said:?}");
    };
    for ended in [none, unhanded] {
        assert_eq!(ended.message, Some(&TIME_SERVICE_NOT_STARTED), "{said:?}");
        assert_eq!(ended.priority, Priority::Error, "{said:?}");
    }
    assert_eq!(none.text, "systemd handed it no socket to serve");
    assert!(caused_by(&Error::Unhanded)(unhanded), "{said:?}");
    assert_eq!(said.of(&TIME_SERVICE_NOT_STARTED).len(), 2, "{said:?}");
}

/// Verifies: REQ-TIME-63. Technique: scenario. Oracle: specification.
#[test]
fn a_server_handed_no_stream_socket_reads_no_credentials_and_answers_ntp() {
    // A machine without a certificate -- its instance has no domain -- is
    // handed NTP's datagram socket alone and no credentials (atomos-modules'
    // unit): it serves NTP all the same.
    let (_place, interface, _serving) = interfaced(&keeping(0));
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let ntp = socket.local_addr().expect("its address");
    let copy = socket.try_clone().expect("a copy");
    let (shared, journal) = Heard::journal();
    let serving = std::thread::spawn(move || {
        serve::run(
            Ok(vec![OwnedFd::from(socket)]),
            None,
            &interface,
            &shared,
            || Machine::open(atomos_revocation::journaled),
        )
    });
    assert!(
        journal.said_within(
            &TIME_SERVING_STARTED,
            &following,
            Timeout::Answer.duration()
        ),
        "{:?}",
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
    // Answering NTP, following the time service and serving the time, and
    // agreeing no keys.
    let said = journal.said();
    assert_eq!(said.of(&TIME_SERVING_STARTED).len(), 3, "{said:?}");
}

/// Verifies: REQ-TIME-247. Technique: fault-injection. Oracle: specification.
#[test]
fn a_server_whose_certificate_was_not_given_closes_the_key_exchange_and_answers_ntp() {
    // Q-499: where the vault did not open, the keyring issues no
    // certificate, and systemd hands the server its unit's default for it
    // (atomos-modules' unit): it serves NTP plain, and refuses the key
    // exchange at once rather than leave a client waiting -- whatever
    // other descriptor of the key exchange's socket is open: here a copy
    // the test holds for as long as it asks, as a child forked by another
    // thread holds every descriptor until its exec. A close alone left the
    // port taking connections then.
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
    let ntp = socket.local_addr().expect("its address");
    let copy = socket.try_clone().expect("a copy");
    // The key exchange's port held to the test's end by a socket of its
    // own, bound and never listened on: the kernel hands no bind to port 0
    // a port a socket is bound to, so that, once the server shut its
    // listener, no listener of another test or program is at the port the
    // test connects to -- and a port bound with no listener refuses a
    // connection as a closed one does. std binds the server's listener with
    // SO_REUSEADDR, which lets it share the port with sockets that do not
    // listen.
    let held = net::socket(AddressFamily::INET, SocketType::STREAM, None).expect("a socket");
    sockopt::set_socket_reuseaddr(&held, true).expect("bound beside");
    net::bind(&held, &SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("a port of the loopback");
    let key_exchange =
        SocketAddr::try_from(net::getsockname(&held).expect("its address")).expect("IPv4's");
    let listener = TcpListener::bind(key_exchange).expect("bound beside the port's holder");
    let listening = listener.try_clone().expect("a copy");
    let (shared, journal) = Heard::journal();
    let credentials = directory.path().to_owned();
    let serving = std::thread::spawn(move || {
        serve::run(
            Ok(vec![OwnedFd::from(socket), OwnedFd::from(listener)]),
            Some(&credentials),
            &interface,
            &shared,
            || Machine::open(atomos_revocation::journaled),
        )
    });
    assert!(
        journal.said_within(
            &TIME_SERVING_STARTED,
            &following,
            Timeout::Answer.duration()
        ),
        "{:?}",
        journal.said()
    );
    let mut plain = vec![0_u8; 48];
    plain[0] = (4 << 3) | 3;
    let answer = packet::read_unopened(&asked_at(ntp, &plain).0).expect("a packet");
    assert_eq!(answer.mode(), AssociationMode::Server);
    // Answered, so the server runs, and shut the key exchange before, its
    // copy here still open.
    let refused = TcpStream::connect(key_exchange).expect_err("shut");
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
    drop(listening);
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
    let holds = |words: &str| said.entries.iter().any(|entry| entry.text.contains(words));
    assert!(
        holds("over NTS with the negative acknowledgement alone: no certificate"),
        "{said:?}"
    );
    assert!(!holds("agreeing NTS keys"), "{said:?}");
}

/// Verifies: REQ-TIME-247, REQ-VAULT-339. Technique: fault-injection. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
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
        let ntp = socket.local_addr().expect("its address");
        let copy = socket.try_clone().expect("a copy");
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let key_exchange = listener.local_addr().expect("its address");
        let listening = listener.try_clone().expect("a copy");
        let client = UdpSocket::bind(("127.0.0.1", 0)).expect("a port");
        client.connect(ntp).expect("connected");
        let mut plain = vec![0_u8; 48];
        plain[0] = (4 << 3) | 3;
        client.send(&plain).expect("sent");
        let _asking = TcpStream::connect(key_exchange).expect("connected");
        let (shared, journal) = Heard::journal();
        let credentials = directory.path().to_owned();
        let (ended, ends) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = ended.send(serve::run(
                Ok(vec![OwnedFd::from(socket), OwnedFd::from(listener)]),
                Some(&credentials),
                Path::new("/nonexistent"),
                &shared,
                || Machine::open(atomos_revocation::journaled),
            ));
        });
        let code = ends
            .recv_timeout(Timeout::Answer.duration())
            .expect("it ended, serving nothing");
        assert_eq!(code, ExitCode::FAILURE);
        let said = journal.said();
        assert_eq!(said.said(), [TIME_SERVICE_NOT_STARTED.id], "{said:?}");
        assert_eq!(said.entries[0].priority, Priority::Error);
        assert!(
            said.entries[0]
                .text
                .contains("no NTS key exchange's server could be made of its certificate and key"),
            "{said:?}"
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
        // The key exchange lies unaccepted: a listening socket is readable
        // while a connection waits in its queue, and the server, ended, took
        // none from it.
        let mut waiting = [PollFd::new(&listening, PollFlags::IN)];
        let now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert_eq!(poll(&mut waiting, Some(&now)).expect("polled"), 1);
        assert!(
            waiting[0].revents().contains(PollFlags::IN),
            "the key exchange, unaccepted"
        );
    }
}

#[test]
fn a_server_handed_a_stream_socket_and_no_credentials_ends_at_once() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let (shared, journal) = Heard::journal();
    let code = serve::run(
        Ok(vec![OwnedFd::from(listener)]),
        None,
        Path::new("/nonexistent"),
        &shared,
        || Machine::open(atomos_revocation::journaled),
    );
    assert_eq!(code, ExitCode::FAILURE);
    let said = journal.said();
    assert_eq!(said.said(), [TIME_SERVICE_NOT_STARTED.id], "{said:?}");
    assert_eq!(said.entries[0].priority, Priority::Error);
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
        said.contains("<3>[time-service-not-started] a socket systemd handed"),
        "{said}"
    );
}

/// Verifies: REQ-TIME-175. Technique: partition. Oracle: specification.
#[test]
fn the_program_serves_only_what_systemd_hands_it() {
    for words in [&["serve"][..], &["serve", "/run/atomos-probe/clock/status"]] {
        let output = Run::new(env!("CARGO_BIN_EXE_atomos-time"))
            .args(words)
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            .output()
            .expect("it ran");
        assert_eq!(output.status.code(), Some(1), "{words:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!(
                "<3>[time-service-not-started] {}\n",
                atomos_error::said(&Error::Unhanded)
            )
        );
    }
}

/// Verifies: REQ-ARG-17, M5.7. Technique: scenario --
/// the program started by its unit's start line, `serve <interface>`, as
/// systemd starts it: `LISTEN_PID` its own, `LISTEN_FDS` one, a datagram
/// socket at descriptor 3. Oracle: specification -- RFC 5905's server
/// answer, of the stratum the time service says, on the socket handed, the
/// program still serving after it.
#[test]
fn the_program_started_as_systemd_starts_it_serves_on_the_socket_handed() {
    // The time service's interface, saying the clock synchronised at
    // stratum 2, served until the test ends.
    let (_place, interface, _serving) = interfaced(&keeping(0));
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let ntp = socket.local_addr().expect("its address");
    // The port held by the test as well, until the program has ended.
    let held = socket.try_clone().expect("a copy");
    // The socket handed as the shell's standard input, which puts it at 3,
    // open across the program's start, as systemd does, and is the process
    // the program then is.
    let mut server = atomos_testkit::run::orphanless("sh")
        .args([
            "-c".as_ref(),
            "LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" serve \"$1\" 3<&0 0</dev/null".as_ref(),
            env!("CARGO_BIN_EXE_atomos-time").as_ref(),
            interface.as_os_str(),
        ])
        .env("LISTEN_FDS", "1")
        .env_remove("LISTEN_FDNAMES")
        .env_remove("CREDENTIALS_DIRECTORY")
        .stdin(Stdio::from(OwnedFd::from(socket)))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Asked once it follows the time service, as it says: before, it
    // answers as a clock nothing synchronised. Its standard error read up
    // to that line, or to its end where it ended first.
    let mut told = std::io::BufReader::new(server.stderr.take().expect("its standard error"));
    let mut said = String::new();
    while !said.contains("following the time service at ") {
        let mut line = String::new();
        if std::io::BufRead::read_line(&mut told, &mut line).expect("what it said") == 0 {
            break;
        }
        said.push_str(&line);
    }
    // Plain, as the time service says the clock is (Q-263's fallback); the
    // request waits in the socket until the program reads it.
    let mut plain = vec![0_u8; 48];
    plain[0] = (4 << 3) | 3;
    let answer = packet::read_unopened(&asked_at(ntp, &plain).0).expect("a packet");
    assert_eq!(answer.mode(), AssociationMode::Server);
    assert_eq!(answer.stratum(), 2);
    let running = server.try_wait().expect("its state");
    atomos_testkit::run::ended_with_its_group(&mut server);
    drop(held);
    told.read_to_string(&mut said).expect("what it said");
    assert!(running.is_none(), "it ended: {running:?}\n{said}");
    assert!(
        said.contains("<6>[time-serving-started] answering NTP at 127.0.0.1:"),
        "{said}"
    );
    assert!(!said.contains("handed it none"), "{said}");
}
