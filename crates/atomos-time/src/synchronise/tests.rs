// SPDX-License-Identifier: Apache-2.0

//! The synchroniser asked over its socket and its clock, against
//! servers and a steerer of the tests' own.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{
    NtsClient, ResolverClient, Server as TlsServer, Uninterrupted, Validity, Window,
};
use atomos_journal::detail::Detail;
use atomos_journal::entry::FieldName;
use atomos_journal::message::time::{
    NTS_KEYS_AGREED, NTS_KEYS_AGREED_AGAIN, NTS_KEYS_NOT_AGREED, SERVER_CERTIFICATE_LAPSED,
    SERVER_CERTIFICATE_PROVISIONAL, SERVER_SILENT, TIME_ANSWER_NOT_TAKEN, TIME_REQUEST_FAILED,
    TIME_ROUTES_UNHEARD, TIME_SERVER_LOOP, TIME_SERVER_REFUSED_CLIENT, TIME_SERVERS_ASKED_AGAIN,
    TIME_SERVICE_NOT_STARTED, TIME_SYNCHRONISATION_STARTED,
};
use atomos_journal::{Detailed, Priority, Recording};
use atomos_ntp::algorithm::kalman::ControllerMessage;
use atomos_ntp::identifiers::ReferenceId;
use atomos_ntp::packet::{self, Answer, LeapIndicator};
use atomos_ntp::source::SourceAction;
use atomos_ntp::system::SystemAction;
use atomos_ntp::time::{SignedDuration, Timestamp};
use atomos_publicsuffix::SuffixList;
use atomos_syscall::net::{
    AddressFamily, Shutdown, SocketAddrUnix, SocketType, bind, listen, shutdown, socket,
};
use atomos_syscall::ptp::Reading;
use atomos_syscall::time::{ClockId, Timespec, clock_gettime};
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;
use atomos_time_interface::{Standing as Clock, State};

use super::{
    AGREEING, ASKED, EXCHANGES_LOOKED_AT_EVERY, FIRST_RETRY, FREQUENCY, FREQUENCY_FOUND,
    LAST_RETRY, MEASURED, REFUSED_FOR, Standing, Synchroniser, TIME_SERVER, UNMEASURED,
    UNMEASURED_WHY, UNSET_AGAIN, Unexchanged, nanoseconds, retry_after, seconds, synchronise,
    timestamp,
};
use crate::configuration::{Configuration, Hypervisor, Server};
use crate::hypervisor::{Reads, Unread};
use crate::key_exchange::{self, Agreed};
use crate::lookup;
use crate::program::{self, Context};
use crate::steering::{Bounds, Change, Kernel, Moment, Steerer};

/// Nanoseconds in a second.
pub(super) const NANOSECONDS: i64 = 1_000_000_000;

/// The image's date the tests' steerer is bounded by, 2026-12-01: before
/// the model's wall clock, whose horizon is after it.
pub(super) const EPOCH: i64 = 1_796_083_200;

/// A configuration of the time servers `names`, none of them nearby, and
/// the hypervisor's clock where `hypervisor`: what the sibling modules'
/// tests build their synchroniser by.
pub(super) fn configuration(names: &[&str], hypervisor: bool) -> Configuration {
    Configuration {
        servers: names
            .iter()
            .map(|name| Server {
                name: (*name).to_owned(),
                nearby: false,
            })
            .collect(),
        hypervisor: hypervisor.then_some(Hypervisor::Kvm),
        epoch: 0,
        names_over_tls: None,
    }
}

/// The places in `directory` -- one under the system's temporary
/// directory, as the synchroniser connects to the steerer's socket by
/// its path, which a socket's address holds 108 bytes of (§5d rule
/// 31) -- and key exchanges asked on port 1, where nothing of the
/// loopback listens.
pub(super) fn context(directory: &Path) -> Context {
    Context {
        configuration: directory.join("time.yaml"),
        interface: directory.join(atomos_time_interface::INTERFACE),
        socket: directory.join("steer"),
        resolvers: directory.join("resolv.conf"),
        suffixes: PathBuf::from(atomos_publicsuffix::LIST),
        key_exchange: 1,
        saved: directory.join("clock"),
        granted: directory.join("granted"),
    }
}

/// The Public Suffix List where every image carries it, Debian's on
/// the build machine.
pub(super) fn debian_suffixes() -> SuffixList {
    program::suffixes(Path::new(atomos_publicsuffix::LIST))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Nothing judged by revocation: each test's servers are of its own
/// world, and the machine's lists are never asked in one.
pub(super) fn unchecked() -> Checked {
    Checked::Not(Unchecked::TestAuthority)
}

/// A TLS client of key exchanges that trusts a certificate of the test's
/// own alone, so that no exchange reaches a server: what the sibling
/// modules' tests hand their synchroniser.
pub(super) fn client() -> NtsClient {
    let server = TlsServer::self_certified("localhost").expect("a server");
    NtsClient::trusting_only(
        server.certificate().as_bytes(),
        atomos_cryptography::tls::revocation::Authority::Project,
        unchecked(),
    )
    .expect("a client")
}

/// A synchroniser of the time servers `names`, with the hypervisor's clock
/// where `hypervisor`, its places in `directory`: the one the sibling
/// modules' tests drive.
pub(super) fn synchroniser(names: &[&str], hypervisor: bool, directory: &Path) -> Synchroniser {
    Synchroniser::new(
        &configuration(names, hypervisor),
        &debian_suffixes(),
        client(),
        super::Resolvers::of(directory.join("resolv.conf")),
        &context(directory),
        0.0,
    )
}

/// The names of the messages `journal` was told, in order.
pub(super) fn said(journal: &Recording) -> Vec<&'static str> {
    journal.said()
}

/// Each entry `journal` was told, in order: its priority, its
/// message's name and its text.
fn told(journal: &Recording) -> Vec<(Priority, &'static str, &str)> {
    journal
        .entries
        .iter()
        .map(|entry| {
            (
                entry.priority,
                entry.message.map_or("", |message| message.id),
                entry.text.as_str(),
            )
        })
        .collect()
}

/// The fields of each debug line `line` the journal recorded, in order.
fn debug_lines(journal: &Detailed<Recording>, line: &str) -> Vec<Vec<(String, String)>> {
    journal
        .journal
        .entries
        .iter()
        .filter(|entry| entry.message.is_none() && entry.text == line)
        .map(|entry| entry.fields.clone())
        .collect()
}

/// A journal that records what is said at debug, as a machine whose
/// detail is raised says it (decision 0352).
pub(super) fn at_debug() -> Detailed<Recording> {
    Detailed {
        journal: Recording::default(),
        detail: Detail::Debug,
    }
}

/// The value of the field `name` of each debug line `line` the journal
/// recorded; a line without it panics.
fn of_debug_lines(journal: &Detailed<Recording>, line: &str, name: &FieldName) -> Vec<String> {
    debug_lines(journal, line)
        .into_iter()
        .map(|fields| {
            fields
                .into_iter()
                .find(|(field, _)| field == name.word())
                .map_or_else(|| panic!("{line}: no {}", name.word()), |(_, value)| value)
        })
        .collect()
}

/// The servers the entries of `message` in `journal` name, in order,
/// as their field [`super::TIME_SERVER`] holds them.
pub(super) fn servers(journal: &Recording, message: &atomos_catalogue::Entry) -> Vec<String> {
    journal
        .of(message)
        .iter()
        .map(|entry| {
            let [(name, server)] = entry.fields.as_slice() else {
                panic!("one field: {entry:?}");
            };
            assert_eq!(name, super::TIME_SERVER.word());
            server.clone()
        })
        .collect()
}

/// The kernel as a model, whose wall clock is `behind` the true time
/// by what the shared cell says: a step takes it off. It is `marked`
/// synchronised where a steerer before this one set it. Its boot's
/// time moves on by the steerer's hold at every reading, so that the
/// synchronising process's own asking is what a test holds it to.
#[derive(Debug)]
pub(super) struct Model {
    pub(super) behind: Arc<Mutex<i64>>,
    pub(super) changes: Vec<Change>,
    pub(super) marked: bool,
    pub(super) boot: i64,
}

impl Kernel for Model {
    fn now(&mut self) -> Result<Moment, i32> {
        Ok(Moment {
            seconds: 1_800_000_000,
            nanoseconds: 0,
        })
    }

    fn marked_synchronised(&mut self) -> Result<bool, i32> {
        Ok(self.marked)
    }

    fn boottime(&mut self) -> Result<i64, i32> {
        self.boot += crate::vouched::HELD * 1_000_000_000;
        Ok(self.boot)
    }

    fn change(&mut self, change: Change) -> Result<(), i32> {
        if let Change::Step(step) = change {
            *self.behind.lock().expect("the cell") -= step;
        }
        self.changes.push(change);
        Ok(())
    }
}

/// `work` done while a steerer over [`Model`], bounded by `epoch`,
/// answers on the socket in `directory`; what it came to, what the
/// kernel was asked, and what the steerer said. `work` must let go of
/// its connection before it ends: the steerer ends with its last.
pub(super) fn steering<T>(
    directory: &Path,
    (behind, epoch): (&Arc<Mutex<i64>>, i64),
    work: impl FnOnce() -> T + Send,
) -> (T, Vec<Change>, Recording)
where
    T: Send,
{
    steering_marked(directory, (behind, epoch, false), work)
}

/// [`steering`], over a kernel that marks the clock synchronised
/// where `marked` says: a steerer started over a clock set before.
pub(super) fn steering_marked<T>(
    directory: &Path,
    (behind, epoch, marked): (&Arc<Mutex<i64>>, i64, bool),
    work: impl FnOnce() -> T + Send,
) -> (T, Vec<Change>, Recording)
where
    T: Send,
{
    steering_keeping(directory, (behind, epoch, marked), None, work)
}

/// [`steering_marked`], the steerer keeping the time the machine
/// vouches for in `record`'s anchor, as `record`'s judgement found it
/// at the start, where one is given.
pub(super) fn steering_keeping<T>(
    directory: &Path,
    (behind, epoch, marked): (&Arc<Mutex<i64>>, i64, bool),
    record: Option<(Box<dyn crate::vouched::Anchor>, crate::vouched::Judged)>,
    work: impl FnOnce() -> T + Send,
) -> (T, Vec<Change>, Recording)
where
    T: Send,
{
    let path = directory.join("steer");
    let listener = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
    bind(&listener, &SocketAddrUnix::new(&path).expect("an address")).expect("bound");
    listen(&listener, 4).expect("listening");
    let owner = program::owner(&path).expect("the owner");
    let mut steerer = Steerer::new(
        Model {
            behind: Arc::clone(behind),
            changes: Vec::new(),
            marked,
            boot: 0,
        },
        Bounds::of_the_image(epoch),
    );
    if let Some((anchor, judged)) = record {
        steerer = steerer.keeping(anchor, &judged);
    }
    let mut journal = Recording::default();
    let done = std::thread::scope(|scope| {
        let answering =
            scope.spawn(|| program::steer(&listener, owner, &mut steerer, &mut journal));
        // The steerer ended whatever `work` came to, so that a failing
        // test fails rather than waits on it for ever.
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        shutdown(&listener, Shutdown::Both).expect("shut");
        assert_eq!(
            answering.join().expect("the steerer ends"),
            ExitCode::FAILURE
        );
        done.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    });
    (done, steerer.kernel().changes.clone(), journal)
}

/// The hypervisor's clock as a test has it: the readings prepared, in
/// turn.
pub(super) struct Prepared(pub(super) VecDeque<Result<Reading, Unread>>);

impl Reads for Prepared {
    fn read(&mut self) -> Result<Reading, Unread> {
        self.0.pop_front().expect("a reading prepared")
    }
}

/// A hypervisor whose clock is ahead of the model's wall clock by what
/// the shared cell says, read each time a second later.
pub(super) struct Ahead {
    pub(super) behind: Arc<Mutex<i64>>,
    pub(super) second: i64,
}

impl Reads for Ahead {
    fn read(&mut self) -> Result<Reading, Unread> {
        self.second += 1;
        Ok(Reading {
            offset: *self.behind.lock().expect("the cell"),
            uncertainty: 0,
            at: Timespec {
                tv_sec: 1_800_000_000 + self.second,
                tv_nsec: 0,
            },
        })
    }
}

/// A word to stop that came already: a pipe whose writing end is
/// closed, readable at once.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the program's word to stop is a result, and so is the tests'"
)]
pub(super) fn stopped() -> Result<std::os::fd::OwnedFd, Errno> {
    let (stop, _) = std::io::pipe().expect("a pipe");
    Ok(stop.into())
}

/// A socket of route netlink in no group: no route is ever announced on
/// it, whatever the machine the test runs on does.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the program's routes are a result, and so are the tests'"
)]
pub(super) fn unrouted() -> Result<std::os::fd::OwnedFd, Errno> {
    let socket = atomos_syscall::net::netlink::socket(
        atomos_syscall::net::netlink::ROUTE,
        atomos_syscall::net::Waiting::Returns,
    )
    .expect("a socket of route netlink");
    Ok(socket)
}

/// The interface's socket as systemd hands it the process, bound where
/// `context` names it and listening, in place of one a test left.
pub(super) fn listening(context: &Context) -> Result<std::os::fd::OwnedFd, std::io::Error> {
    match std::fs::remove_file(&context.interface) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    std::os::unix::net::UnixListener::bind(&context.interface).map(std::os::fd::OwnedFd::from)
}

/// The hypervisor's clock as a test has it, which says the word to
/// stop as it is read: the round that reads it is the last.
pub(super) struct Stopping {
    pub(super) readings: Prepared,
    pub(super) stopping: Option<std::io::PipeWriter>,
}

impl Reads for Stopping {
    fn read(&mut self) -> Result<Reading, Unread> {
        self.stopping = None;
        self.readings.read()
    }
}

/// The hypervisor's clock due at once.
pub(super) fn due(synchroniser: &mut Synchroniser) {
    synchroniser.guest.as_mut().expect("a guest").next = Some(Instant::now());
}

/// Verifies: REQ-TIME-244. Technique: boundary. Oracle: specification.
///
/// The wall clock's reading as the synchronising process takes it: the
/// seconds from 1970 moved to NTP's era of 1900, and the era turning in
/// 2036.
#[test]
fn a_timestamp_counts_the_seconds_from_1900_within_its_era() {
    let at = |tv_sec, tv_nsec| Timespec { tv_sec, tv_nsec };
    assert_eq!(
        timestamp(at(0, 5)),
        Timestamp::from_seconds_nanoseconds(2_208_988_800, 5)
    );
    // The era turns over in 2036.
    assert_eq!(
        timestamp(at((1 << 32) - 2_208_988_800 + 7, 0)),
        Timestamp::from_seconds_nanoseconds(7, 0)
    );
}

/// Verifies: REQ-TIME-167. Technique: boundary. Oracle: specification.
#[test]
fn a_failed_key_exchange_is_asked_again_after_a_wait_that_doubles() {
    assert_eq!(retry_after(0), FIRST_RETRY);
    assert_eq!(retry_after(1), FIRST_RETRY);
    assert_eq!(retry_after(2), FIRST_RETRY * 2);
    assert_eq!(retry_after(4), FIRST_RETRY * 8);
    assert_eq!(retry_after(9), LAST_RETRY);
    assert_eq!(retry_after(u32::MAX), LAST_RETRY);
    // Every reader of a synchronisation takes it for stale after two of
    // the longest waits between two rounds, and no sooner.
    assert_eq!(atomos_time_interface::STALE_AFTER, LAST_RETRY * 2);
}

/// Verifies: REQ-TIME-244. Technique: partition. Oracle: specification.
#[test]
fn offsets_convert_between_seconds_and_nanoseconds() {
    assert!((seconds(1_500_000_000) - 1.5).abs() < f64::EPSILON);
    assert_eq!(
        nanoseconds(SignedDuration::from_seconds(-0.25)),
        -250_000_000
    );
    assert_eq!(nanoseconds(SignedDuration::ZERO), 0);
}

/// Verifies: REQ-TIME-244. Technique: partition. Oracle: invariant.
#[test]
fn the_kernel_s_frequency_is_read_within_its_limits() {
    assert!(super::frequency().abs() <= 500e-6);
}

/// The keys of a session both ends hold: the client's sealing key and
/// the server's, made from the same bytes.
pub(super) fn keys() -> (Key, Key, Key, Key) {
    let key =
        |byte| Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[byte; 32])).expect("a key");
    (key(7), key(9), key(7), key(9))
}

/// A session agreed with a server answering at `address`, holding
/// `cookies` cookies; the server's two keys beside it.
pub(super) fn agreed(cookies: usize) -> (Agreed, Key, Key) {
    let (client_to_server, server_to_client, opening, sealing) = keys();
    (
        Agreed {
            client_to_server,
            server_to_client,
            cookies: (0..cookies)
                .map(|cookie| vec![u8::try_from(cookie).expect("few"); 16])
                .collect(),
            server: "localhost".to_owned(),
            port: 123,
            validity: Validity::Current,
        },
        opening,
        sealing,
    )
}

/// The request `responder` took, opened with `opening`, answered with
/// the wall clock's time, sealed with `sealing`, and a cookie.
pub(super) fn answered(responder: &UdpSocket, opening: &Key, sealing: &Key) {
    answered_over(responder, (opening, sealing), SignedDuration::ZERO);
}

/// [`answered`], its round trip as the client measures it `longer`
/// than the loopback's: the answer says it left that long before the
/// request came -- which no honest server says, and which the client's
/// arithmetic (RFC 5905 section 8) takes as a round trip that long
/// more, half of it each way. A path that long, without a pause.
pub(super) fn answered_over(
    responder: &UdpSocket,
    (opening, sealing): (&Key, &Key),
    longer: SignedDuration,
) {
    let mut datagram = [0_u8; 2048];
    let (length, from) = heard(responder, &mut datagram);
    // The request is the client's, sealed with its key.
    let request = packet::read(&datagram[..length], opening).expect("an authentic request");
    let now = timestamp(clock_gettime(ClockId::Realtime).expect("the time"));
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
                receive: now + longer / 2,
                transmit: now - longer / 2,
            },
            &[vec![42; 16]],
            sealing,
        )
        .expect("an answer");
    responder.send_to(&answer, from).expect("answered");
}

/// The request `responder` took, opened with `opening`, answered by a
/// server of stratum 2 that follows the machine it came from -- its
/// reference that machine's address, as RFC 5905 names it -- sealed
/// with `sealing`.
pub(super) fn answered_by_a_follower(responder: &UdpSocket, opening: &Key, sealing: &Key) {
    answered_saying(responder, (opening, sealing), |now, from| Answer {
        leap: LeapIndicator::NoWarning,
        stratum: 2,
        precision: -20,
        root_delay: SignedDuration::ZERO,
        root_dispersion: SignedDuration::ZERO,
        reference_id: ReferenceId::of_address(from),
        reference_timestamp: now,
        receive: now,
        transmit: now,
    });
}

/// The request `responder` hears, answered sealed with what `said`
/// makes of the time and the client's address.
fn answered_saying(
    responder: &UdpSocket,
    (opening, sealing): (&Key, &Key),
    said: impl FnOnce(Timestamp, IpAddr) -> Answer,
) {
    let mut datagram = [0_u8; 2048];
    let (length, from) = heard(responder, &mut datagram);
    let request = packet::read(&datagram[..length], opening).expect("an authentic request");
    let now = timestamp(clock_gettime(ClockId::Realtime).expect("the time"));
    let answer = request
        .answer(&said(now, from.ip()), &[vec![42; 16]], sealing)
        .expect("an answer");
    responder.send_to(&answer, from).expect("answered");
}

/// A responder on a port of the loopback, bound to port 0 and held.
pub(super) fn responder() -> (UdpSocket, SocketAddr) {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let address = socket.local_addr().expect("its address");
    (socket, address)
}

/// A request `responder` took, within the strictest bound.
pub(super) fn heard(responder: &UdpSocket, datagram: &mut [u8]) -> (usize, SocketAddr) {
    Uninterrupted::new(responder, Timeout::Answer.duration())
        .received(|socket| socket.recv_from(datagram))
        .expect("a request")
}

/// The timer of server `index` run out.
pub(super) fn timed_out(synchroniser: &mut Synchroniser, index: usize) {
    let Standing::Asking(asked) = &mut synchroniser.servers[index].standing else {
        panic!("server {index} is not asked");
    };
    asked.timer = Some(Instant::now());
}

/// The window of a certificate judged while the clock was not set, as
/// wide as the dates a test needs no further.
const WIDE: Window = Window {
    begins: i64::MIN,
    ends: i64::MAX,
};

/// Verifies: REQ-TIME-50, REQ-TIME-75. Technique: state-transition, partition. Oracle: specification.
#[test]
fn every_server_whose_keys_were_agreed_before_the_clock_was_set_is_asked_again_once_it_is() {
    // Three servers asked: one whose certificate had lapsed when its
    // keys were agreed, one whose certificate was current by the image's
    // dates alone, one judged by a clock that was set. Once the clock is
    // set, the first two are dropped and their keys agreed afresh, their
    // certificates judged by a clock that is set (decision 0207): a
    // session agreed before the clock was set is judged again, however
    // its certificate was taken. The third is asked on.
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let (_responder, address) = responder();
    let mut journal = Recording::default();
    let mut synchroniser = synchroniser(
        &["ptbtime1.ptb.de", "ptbtime2.ptb.de", "sth1.nts.netnod.se"],
        false,
        directory.path(),
    );
    let (mut lapsed, _, _) = agreed(8);
    lapsed.validity = Validity::Lapsed { window: WIDE };
    synchroniser.asking(0, lapsed, address, &mut journal);
    let (mut within, _, _) = agreed(8);
    within.validity = Validity::Within { window: WIDE };
    synchroniser.asking(1, within, address, &mut journal);
    let (current, _, _) = agreed(8);
    synchroniser.asking(2, current, address, &mut journal);
    assert_eq!(
        servers(&journal, &SERVER_CERTIFICATE_LAPSED),
        ["ptbtime1.ptb.de"],
        "{journal:?}"
    );
    assert_eq!(
        journal.of(&SERVER_CERTIFICATE_LAPSED)[0].priority,
        Priority::Warning
    );
    assert_eq!(
        servers(&journal, &SERVER_CERTIFICATE_PROVISIONAL),
        ["ptbtime2.ptb.de"],
        "{journal:?}"
    );
    assert_eq!(
        journal.of(&SERVER_CERTIFICATE_PROVISIONAL)[0].priority,
        Priority::Info
    );
    assert_eq!(
        servers(&journal, &NTS_KEYS_AGREED),
        ["ptbtime1.ptb.de", "ptbtime2.ptb.de", "sth1.nts.netnod.se"]
    );
    synchroniser.clock_set(&mut journal);
    assert!(synchroniser.set);
    for index in [0, 1] {
        assert!(matches!(
            synchroniser.servers[index].standing,
            Standing::Waiting(_)
        ));
        assert_eq!(
            synchroniser.servers[index].reason.as_deref(),
            Some(UNSET_AGAIN)
        );
    }
    // The breaker: a session agreed by a set clock is not asked again.
    assert!(matches!(
        synchroniser.servers[2].standing,
        Standing::Asking(_)
    ));
    assert_eq!(synchroniser.servers[2].reason, None);
    assert_eq!(
        servers(&journal, &NTS_KEYS_AGREED_AGAIN),
        ["ptbtime1.ptb.de", "ptbtime2.ptb.de"],
        "{journal:?}"
    );
}

/// Verifies: REQ-TIME-50. Technique: state-transition. Oracle: specification.
#[test]
fn keys_agreed_by_an_unset_clock_and_ended_after_it_was_set_are_judged_again() {
    // A key exchange begun while the clock was not set, ended after it
    // was: what it agreed under the image's dates is not taken, whether
    // the certificate had lapsed by them or not.
    for validity in [
        Validity::Lapsed { window: WIDE },
        Validity::Within { window: WIDE },
    ] {
        let directory =
            atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
        let (_responder, address) = responder();
        let mut journal = Recording::default();
        let mut synchroniser = synchroniser(&["ptbtime1.ptb.de"], false, directory.path());
        synchroniser.clock_set(&mut journal);
        let (mut unset, _, _) = agreed(8);
        unset.validity = validity;
        synchroniser.asking(0, unset, address, &mut journal);
        assert!(matches!(
            synchroniser.servers[0].standing,
            Standing::Waiting(_)
        ));
        assert_eq!(synchroniser.servers[0].reason.as_deref(), Some(UNSET_AGAIN));
        assert_eq!(said(&journal), ["nts-keys-agreed-again"]);
        assert_eq!(
            servers(&journal, &NTS_KEYS_AGREED_AGAIN),
            ["ptbtime1.ptb.de"]
        );
    }
}

/// Verifies: REQ-TIME-64, REQ-TIME-229, REQ-TIME-75. Technique: partition. Oracle: specification.
#[test]
fn a_server_that_follows_this_machine_is_unsynchronised_said_once_over_ipv4_and_ipv6() {
    for loopback in [
        IpAddr::from(Ipv4Addr::LOCALHOST),
        IpAddr::from(Ipv6Addr::LOCALHOST),
    ] {
        let directory =
            atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
        let responder = UdpSocket::bind((loopback, 0)).expect("a port of the loopback");
        let address = responder.local_addr().expect("its address");
        let mut journal = Recording::default();
        let mut synchroniser = synchroniser(&["localhost"], false, directory.path());
        let (agreed, opening, sealing) = agreed(8);
        synchroniser.asking(0, agreed, address, &mut journal);
        // Two answers of a follower: the loop said once, its time
        // never taken.
        for _ in 0..2 {
            timed_out(&mut synchroniser, 0);
            synchroniser.timers(&mut journal);
            answered_by_a_follower(&responder, &opening, &sealing);
            synchroniser.waited(Timeout::Answer.duration(), None, &mut journal);
        }
        let status = synchroniser.status();
        let source = &status.sources[0];
        assert_eq!(source.state, State::Unsynchronised, "{loopback}");
        assert_eq!(
            source.reason.as_deref(),
            Some("it follows this machine (a timing loop)")
        );
        assert_eq!(
            servers(&journal, &TIME_SERVER_LOOP),
            ["localhost"],
            "{journal:?}"
        );
        assert_eq!(journal.of(&TIME_SERVER_LOOP)[0].priority, Priority::Warning);
        // Following another again, the reason goes.
        synchroniser.followed(0, false, &mut journal);
        assert_eq!(synchroniser.servers[0].reason, None);
    }
}

/// Verifies: REQ-TIME-259, REQ-TIME-251. Technique: state-transition. Oracle: specification.
///
/// A server that answers with a transmit timestamp of nought: its
/// answer not taken, and why said once while it lasts -- two such
/// answers, one line --, the reason its status says; an answer of its
/// measured ends it, and the next such answer is said again.
#[test]
fn an_answer_without_a_time_is_said_once_while_it_lasts_and_again_after_one_taken() {
    let directory = tempfile::tempdir().expect("a directory");
    let (responder, address) = responder();
    let mut journal = Recording::default();
    let mut synchroniser = synchroniser(&["localhost"], false, directory.path());
    let (agreed, opening, sealing) = agreed(8);
    synchroniser.asking(0, agreed, address, &mut journal);
    let untimed = |now: Timestamp, _: IpAddr| Answer {
        leap: LeapIndicator::NoWarning,
        stratum: 1,
        precision: -20,
        root_delay: SignedDuration::ZERO,
        root_dispersion: SignedDuration::ZERO,
        reference_id: ReferenceId::from_bytes(*b"PTB\0"),
        reference_timestamp: now,
        receive: Timestamp::default(),
        transmit: Timestamp::default(),
    };
    let untimed_round = |synchroniser: &mut Synchroniser, journal: &mut Recording| {
        timed_out(synchroniser, 0);
        synchroniser.timers(journal);
        answered_saying(&responder, (&opening, &sealing), untimed);
        synchroniser.waited(Timeout::Answer.duration(), None, journal);
    };
    let reason = "it answered with a transmit timestamp of nought, which is no time";
    for _ in 0..2 {
        untimed_round(&mut synchroniser, &mut journal);
    }
    let status = synchroniser.status();
    assert_eq!(status.sources[0].reason.as_deref(), Some(reason));
    assert_eq!(
        servers(&journal, &TIME_ANSWER_NOT_TAKEN),
        ["localhost"],
        "{journal:?}"
    );
    let entries = journal.of(&TIME_ANSWER_NOT_TAKEN);
    assert_eq!(entries[0].priority, Priority::Warning);
    assert_eq!(
        entries[0].text,
        format!("localhost's answer is not taken: {reason}")
    );
    // An answer of its measured, a round of its own: the reason goes,
    // and the next answer without a time is said again.
    timed_out(&mut synchroniser, 0);
    synchroniser.timers(&mut journal);
    answered(&responder, &opening, &sealing);
    synchroniser.waited(Timeout::Answer.duration(), None, &mut journal);
    assert_eq!(synchroniser.servers[0].reason, None, "{journal:?}");
    untimed_round(&mut synchroniser, &mut journal);
    assert_eq!(
        servers(&journal, &TIME_ANSWER_NOT_TAKEN),
        ["localhost", "localhost"],
        "{journal:?}"
    );
}

/// Verifies: REQ-TIME-229, REQ-TIME-36, REQ-TIME-19. Technique: scenario. Oracle: specification.
#[test]
fn a_server_is_asked_its_answer_measured_and_its_silence_counted() {
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let behind = Arc::new(Mutex::new(0));
    let (responder, address) = responder();
    let mut journal = Recording::default();
    let ((measured, silent, reset), _, _) = steering(directory.path(), (&behind, EPOCH), || {
        // A server of no known operator and one of a known one, never
        // reached: the known operator's agreement is the quorum.
        let mut synchroniser =
            synchroniser(&["localhost", "ptbtime1.ptb.de"], false, directory.path());
        let (agreed, opening, sealing) = agreed(8);
        synchroniser.asking(0, agreed, address, &mut journal);
        // Its first request goes at once, and its timer is set anew.
        synchroniser.timers(&mut journal);
        synchroniser.timers(&mut journal);
        answered(&responder, &opening, &sealing);
        synchroniser.waited(Timeout::Answer.duration(), None, &mut journal);
        let measured = synchroniser.status();
        // A step of the clock is told to the server asked -- and to no
        // other -- whose offset moves with it.
        synchroniser.system_actions(
            vec![SystemAction::UpdateSources(ControllerMessage::Step {
                steer: 1.0,
            })],
            &mut journal,
        );
        let stepped = synchroniser.status();
        assert_eq!(stepped.sources[1].offset, None);
        let moved = stepped.sources[0].offset.expect("an offset")
            - measured.sources[0].offset.expect("an offset");
        assert!(
            (moved + NANOSECONDS).abs() < NANOSECONDS / 1000,
            "{moved} ns"
        );
        // Then eight requests unanswered: unreached.
        for _ in 0..8 {
            timed_out(&mut synchroniser, 0);
            synchroniser.timers(&mut journal);
            let mut datagram = [0_u8; 2048];
            heard(&responder, &mut datagram);
        }
        let silent = synchroniser.status();
        // Its silence said once, as it began, and not at every
        // request after.
        assert_eq!(
            servers(&journal, &SERVER_SILENT),
            ["localhost"],
            "{journal:?}"
        );
        // And the ninth time, the session is given up.
        timed_out(&mut synchroniser, 0);
        synchroniser.timers(&mut journal);
        let server = &synchroniser.servers[0];
        let reset = (
            matches!(server.standing, Standing::Waiting(_)),
            server.failures,
            server.reason.clone(),
        );
        (measured, silent, reset)
    });
    assert_eq!(
        servers(&journal, &NTS_KEYS_AGREED),
        ["localhost"],
        "{journal:?}"
    );
    let source = &measured.sources[0];
    assert_eq!(
        (source.name.as_str(), source.operator.as_deref()),
        ("localhost", None)
    );
    // Measured, and outvoted for want of the known operator's agreement.
    assert_eq!(source.state, State::Outvoted);
    assert_ne!(measured.standing, Clock::Synchronised);
    // The responder answers with the wall clock: nothing between them
    // but the loopback's moment.
    let offset = source.offset.expect("an offset measured");
    assert!(offset.abs() < NANOSECONDS / 10, "{offset} ns");
    assert_eq!(source.reason, None);
    assert_eq!(silent.sources[0].state, State::Unreached);
    assert_eq!(
        reset,
        (
            true,
            1,
            Some("its cookies or its answers ran out".to_owned())
        )
    );
}

/// Verifies: M5.250. Technique: state-transition. Oracle: specification.
///
/// A session whose first request has no answer -- the red that set the
/// clock a poll late (clockdevicewait, 2026-12-27) -- says so at its
/// second request, once while the silence lasts, and anew once an
/// answer came and the request after it is not answered either. Three
/// requests at most go while a source was never reached: its fourth
/// timer gives the session up.
#[test]
fn a_session_s_first_request_unanswered_is_said_at_its_second() {
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let (responder, address) = responder();
    let mut journal = Recording::default();
    let mut synchroniser = synchroniser(
        // A server of no known operator beside a known one never
        // reached: its answer is measured and outvoted, and sets nothing.
        &["localhost", "ptbtime1.ptb.de"],
        false,
        directory.path(),
    );
    let (agreed, opening, sealing) = agreed(8);
    synchroniser.asking(0, agreed, address, &mut journal);
    let silence = "no answer of localhost's to its last request was taken: it is asked again";
    let silences = |journal: &Recording| {
        journal
            .of(&SERVER_SILENT)
            .iter()
            .filter(|entry| entry.priority == Priority::Info && entry.text == silence)
            .count()
    };
    let mut datagram = [0_u8; 2048];
    // The first request goes, and is lost: nothing said yet.
    synchroniser.timers(&mut journal);
    heard(&responder, &mut datagram);
    assert_eq!(silences(&journal), 0);
    // The second goes: the first's loss said.
    timed_out(&mut synchroniser, 0);
    synchroniser.timers(&mut journal);
    heard(&responder, &mut datagram);
    assert_eq!(silences(&journal), 1, "{journal:?}");
    // The third goes, the silence lasting: not said again. It is
    // answered.
    timed_out(&mut synchroniser, 0);
    synchroniser.timers(&mut journal);
    answered(&responder, &opening, &sealing);
    synchroniser.waited(Timeout::Answer.duration(), None, &mut journal);
    assert_eq!(silences(&journal), 1, "{journal:?}");
    assert!(synchroniser.status().sources[0].offset.is_some());
    // The fourth goes after an answer: nothing to say. It is lost.
    timed_out(&mut synchroniser, 0);
    synchroniser.timers(&mut journal);
    heard(&responder, &mut datagram);
    assert_eq!(silences(&journal), 1, "{journal:?}");
    // The fifth: said anew; the sixth, the silence lasting: not again.
    for _ in 0..2 {
        timed_out(&mut synchroniser, 0);
        synchroniser.timers(&mut journal);
        heard(&responder, &mut datagram);
        assert_eq!(silences(&journal), 2, "{journal:?}");
    }
}

/// Verifies: REQ-TIME-262, M5.276. Technique: scenario. Oracle: specification.
///
/// Every request and what came of it, said at the debug level, so that
/// a clock set a poll later than its servers' first answers says which
/// answer it waited for (timefirstanswer, 2026-12-29): the request sent;
/// its answer measured, with the server's estimate and how many sources
/// agree -- here none, the one server of no known operator beside a
/// known one never reached; and the same answer again, measured by
/// nothing, with the source's reason.
#[test]
fn every_request_and_what_came_of_it_is_said_at_the_debug_level() {
    let directory = tempfile::tempdir().expect("a directory");
    let (responder, address) = responder();
    let mut journal = at_debug();
    let mut lone = synchroniser(&["localhost", "ptbtime1.ptb.de"], false, directory.path());
    let (session, opening, sealing) = agreed(8);
    lone.asking(0, session, address, &mut journal);
    lone.timers(&mut journal);
    assert_eq!(of_debug_lines(&journal, ASKED, &TIME_SERVER), ["localhost"]);
    // Answered over the loopback, the clock its own: measured.
    let mut datagram = [0_u8; 2048];
    let (length, from) = heard(&responder, &mut datagram);
    let request = packet::read(&datagram[..length], &opening).expect("an authentic request");
    let now = timestamp(clock_gettime(ClockId::Realtime).expect("the time"));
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
            &[vec![42; 16]],
            &sealing,
        )
        .expect("an answer");
    responder.send_to(&answer, from).expect("answered");
    lone.waited(Timeout::Answer.duration(), None, &mut journal);
    let measured = debug_lines(&journal, MEASURED);
    let [measured] = measured.as_slice() else {
        panic!("one answer measured: {journal:?}");
    };
    let names: Vec<&str> = measured.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "ATOMOS_TIME_SERVER",
            "ATOMOS_TIME_OFFSET",
            "ATOMOS_TIME_UNCERTAINTY",
            "ATOMOS_TIME_ROUND_TRIP",
            "ATOMOS_TIME_SOURCES_AGREEING"
        ],
        "{measured:?}"
    );
    assert_eq!(
        (measured[0].1.as_str(), measured[4].1.as_str()),
        ("localhost", "0")
    );
    // The same answer again: no request waits for it.
    responder.send_to(&answer, from).expect("answered again");
    lone.waited(Timeout::Answer.duration(), None, &mut journal);
    assert_eq!(
        of_debug_lines(&journal, UNMEASURED, &UNMEASURED_WHY),
        ["no request of the source's was waiting for an answer"]
    );
    assert_eq!(
        of_debug_lines(&journal, UNMEASURED, &TIME_SERVER),
        ["localhost"]
    );
    // Two known operators: the first answer measured alone agrees with
    // nobody; the second makes the two that agree -- said before the
    // controller's word is carried out.
    let mut journal = at_debug();
    let mut two = synchroniser(
        &["ptbtime1.ptb.de", "sth1.nts.netnod.se"],
        false,
        directory.path(),
    );
    let (first, opening, sealing) = agreed(8);
    two.asking(0, first, address, &mut journal);
    let (second, _, _) = agreed(8);
    two.asking(1, second, address, &mut journal);
    two.timers(&mut journal);
    for _ in 0..2 {
        answered(&responder, &opening, &sealing);
        two.waited(Timeout::Answer.duration(), None, &mut journal);
    }
    let agreeing: Vec<(String, String)> = of_debug_lines(&journal, MEASURED, &TIME_SERVER)
        .into_iter()
        .zip(of_debug_lines(&journal, MEASURED, &AGREEING))
        .collect();
    assert_eq!(
        agreeing,
        [
            ("ptbtime1.ptb.de".to_owned(), "0".to_owned()),
            ("sth1.nts.netnod.se".to_owned(), "2".to_owned()),
        ],
        "{journal:?}"
    );
}

/// Verifies: REQ-TIME-248, REQ-TIME-262. Technique: fault-injection. Oracle: specification.
///
/// What measured nothing is said once a request, by its reason: a
/// datagram longer than any answer, one that does not read, and a
/// read that failed, the server's port closed -- the rest of a flood
/// sent in the server's name not said.
#[test]
fn a_datagram_cut_short_or_none_at_all_is_passed_over() {
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let (responder, address) = responder();
    let mut synchroniser = synchroniser(&["localhost"], false, directory.path());
    let (agreed, _, _) = agreed(8);
    let mut journal = at_debug();
    synchroniser.asking(0, agreed, address, &mut journal);
    synchroniser.timers(&mut journal);
    let mut datagram = [0_u8; 2048];
    let (_, from) = heard(&responder, &mut datagram);
    // Nothing there yet: nothing to say.
    synchroniser.received(0, &mut journal);
    assert!(debug_lines(&journal, UNMEASURED).is_empty(), "{journal:?}");
    // More than an answer can be: read cut short, and dropped. What
    // follows for the same request is not said, however much.
    responder.send_to(&[0; 5000], from).expect("sent");
    synchroniser.read((&[0], false), Ok(vec![true]), &mut journal);
    for _ in 0..100 {
        responder.send_to(&[0; 5], from).expect("sent");
        synchroniser.read((&[0], false), Ok(vec![true]), &mut journal);
    }
    let unmeasured = |journal: &Detailed<Recording>| -> Vec<String> {
        of_debug_lines(journal, UNMEASURED, &UNMEASURED_WHY)
    };
    assert_eq!(
        unmeasured(&journal),
        ["it is 5000 bytes, longer than any answer, 4096"]
    );
    // The next request: what does not read is said, by why.
    timed_out(&mut synchroniser, 0);
    synchroniser.timers(&mut journal);
    heard(&responder, &mut datagram);
    responder.send_to(&[0; 5], from).expect("sent");
    synchroniser.read((&[0], false), Ok(vec![true]), &mut journal);
    assert_eq!(
        unmeasured(&journal)[1..],
        [
            "it does not read as an answer: an NTP packet cut short, or a field framed past \
             its end"
        ]
    );
    // The server's port closed: the next request's read fails, and
    // says why.
    drop(responder);
    timed_out(&mut synchroniser, 0);
    synchroniser.timers(&mut journal);
    synchroniser.waited(Timeout::Answer.duration(), None, &mut journal);
    let refused = unmeasured(&journal);
    assert!(
        refused.len() == 3 && refused[2].starts_with("its socket was not read: "),
        "{journal:?}"
    );
    // A failed wait reads nothing, and says so.
    synchroniser.read((&[0], false), Err(Errno::INTR), &mut journal);
    assert!(
        said(&journal.journal).contains(&"time-sockets-unpolled"),
        "{journal:?}"
    );
    assert!(matches!(
        synchroniser.servers[0].standing,
        Standing::Asking(_)
    ));
    assert_eq!(synchroniser.status().sources[0].offset, Some(0));
    // Never answered, it is unreached.
    assert_eq!(synchroniser.status().sources[0].state, State::Unreached);
}

/// Verifies: REQ-TIME-167, REQ-TIME-193. Technique: fault-injection, partition. Oracle: specification.
#[test]
fn a_refusal_or_a_failed_session_leaves_the_server_waiting() {
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let (responder, address) = responder();
    let mut synchroniser = synchroniser(&["localhost"], false, directory.path());
    let mut journal = Recording::default();

    // A refusal: left an hour, and what follows in the same breath is
    // not done.
    synchroniser.asking(0, agreed(8).0, address, &mut journal);
    let before = Instant::now();
    synchroniser.source_actions(
        0,
        vec![
            SourceAction::Demobilise,
            SourceAction::SetTimer(std::time::Duration::ZERO),
        ],
        &mut journal,
    );
    let Standing::Waiting(at) = synchroniser.servers[0].standing else {
        panic!("not waiting");
    };
    assert!(at >= before + REFUSED_FOR);
    assert_eq!(
        synchroniser.servers[0].reason.as_deref(),
        Some("it refused this client")
    );
    assert_eq!(
        servers(&journal, &TIME_SERVER_REFUSED_CLIENT),
        ["localhost"],
        "{journal:?}"
    );
    // A server no longer asked reads nothing, nor one with nothing come.
    synchroniser.received(0, &mut journal);
    synchroniser.read((&[0], false), Ok(vec![false]), &mut journal);
    assert!(matches!(
        synchroniser.servers[0].standing,
        Standing::Waiting(_)
    ));

    // A request that could not be made: a new session, later.
    synchroniser.asking(0, agreed(8).0, address, &mut journal);
    synchroniser.polled(0, Err(packet::Error::Length), &mut journal);
    assert!(matches!(
        synchroniser.servers[0].standing,
        Standing::Waiting(_)
    ));
    assert_eq!(synchroniser.servers[0].failures, 1);
    assert_eq!(servers(&journal, &TIME_REQUEST_FAILED), ["localhost"]);
    assert_eq!(
        synchroniser.servers[0].reason.as_deref(),
        Some("an NTP packet cut short, or a field framed past its end")
    );

    // A request that could not be sent: said of the source.
    drop(responder);
    synchroniser.asking(0, agreed(8).0, address, &mut journal);
    for _ in 0..2 {
        synchroniser.source_actions(0, vec![SourceAction::Send(vec![0; 48])], &mut journal);
    }
    assert!(
        synchroniser.servers[0]
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("refused")),
        "{:?}",
        synchroniser.servers[0].reason
    );

    // A server of the other family is asked from a socket of its own.
    let other: SocketAddr = (std::net::Ipv6Addr::LOCALHOST, 123).into();
    synchroniser.asking(0, agreed(8).0, other, &mut journal);
    let Standing::Asking(asked) = &synchroniser.servers[0].standing else {
        panic!("not asked");
    };
    assert!(asked.socket.local_addr().expect("bound").is_ipv6());

    // An address no socket may be connected to: later, too.
    let broadcast: SocketAddr = ([255, 255, 255, 255], 123).into();
    synchroniser.asking(0, agreed(8).0, broadcast, &mut journal);
    assert!(matches!(
        synchroniser.servers[0].standing,
        Standing::Waiting(_)
    ));
    assert_eq!(synchroniser.servers[0].failures, 2);
    assert!(synchroniser.servers[0].reason.is_some());
}

/// Verifies: REQ-TIME-167, REQ-TIME-35, REQ-TIME-45, REQ-TIME-159. Technique: fault-injection, partition. Oracle: specification.
#[test]
fn key_exchanges_that_fail_are_asked_again_later_and_said() {
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let mut synchroniser = synchroniser(
        &["unresolvable.example", "127.0.0.1"],
        false,
        directory.path(),
    );
    let mut journal = Recording::default();
    let deadline = Instant::now() + Timeout::Answer.duration();
    while synchroniser
        .servers
        .iter()
        .any(|server| server.failures == 0)
    {
        assert!(Instant::now() < deadline, "{journal:?}");
        synchroniser.round(
            &mut Prepared(VecDeque::new()),
            EXCHANGES_LOOKED_AT_EVERY,
            &mut journal,
        );
    }
    let mut failed = servers(&journal, &NTS_KEYS_NOT_AGREED);
    failed.sort();
    assert_eq!(failed, ["127.0.0.1", "unresolvable.example"], "{journal:?}");
    assert!(
        journal
            .of(&NTS_KEYS_NOT_AGREED)
            .iter()
            .all(|entry| entry.priority == Priority::Warning)
    );
    let status = synchroniser.status();
    assert_ne!(status.standing, Clock::Synchronised);
    assert!(
        status
            .sources
            .iter()
            .all(|source| source.state == State::Unreached && source.reason.is_some())
    );
    // A name under `example` -- reserved (RFC 2606), a top-level
    // domain the list does not know -- and an address are of no known
    // operator: none to agree.
    assert_eq!(status.quorum, 0);
    assert!(
        status
            .sources
            .iter()
            .all(|source| source.operator.is_none())
    );
}

/// Verifies: REQ-TIME-282, REQ-TIME-285. Technique: fault-injection. Oracle: specification.
///
/// Names over TLS, and a router that takes no connection: the key
/// exchange fails, said in its one line by the router's name and
/// address, and is asked again after the wait of every failed one --
/// and the machine's resolver is asked nothing meanwhile.
#[test]
fn a_router_that_does_not_answer_over_tls_is_said_and_asked_again_after_the_wait() {
    let directory = tempfile::tempdir().expect("a directory");
    // The machine's resolver, which nothing is to ask: a datagram
    // socket of the loopback's, held.
    let machine = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port of the loopback");
    let resolver = machine.local_addr().expect("its address");
    let mut synchroniser = Synchroniser::new(
        &configuration(&["nts.example"], false),
        &debian_suffixes(),
        client(),
        super::Resolvers::new(move || vec![resolver]),
        &context(directory.path()),
        0.0,
    );
    let (_held, refusing) = atomos_testkit::listening::refusing();
    let root = TlsServer::self_certified("gw.example").expect("a root");
    synchroniser.names_over_tls(lookup::OverTls::new(
        vec![(SocketAddr::V4(refusing), "gw.example".to_owned())],
        ResolverClient::trusting_only(root.certificate().as_bytes()).expect("a client"),
    ));
    let mut journal = Recording::default();
    let deadline = Instant::now() + Timeout::Answer.duration();
    while synchroniser.servers[0].failures == 0 {
        assert!(Instant::now() < deadline, "{:?}", said(&journal));
        synchroniser.round(
            &mut Prepared(VecDeque::new()),
            EXCHANGES_LOOKED_AT_EVERY,
            &mut journal,
        );
    }
    let failed = journal.of(&NTS_KEYS_NOT_AGREED);
    assert_eq!(failed.len(), 1, "{journal:?}");
    let expected = format!(
        "no keys agreed with nts.example, asked again in {} s: nts.example could not be \
         resolved: the resolver gw.example at {refusing} did not answer over TLS: ",
        FIRST_RETRY.as_secs()
    );
    assert!(failed[0].text.starts_with(&expected), "{}", failed[0].text);
    let server = &synchroniser.servers[0];
    assert!(
        matches!(server.standing, Standing::Waiting(at)
            if server.begun.is_some_and(|begun| at >= begun + FIRST_RETRY)),
        "{:?}",
        server.standing
    );
    machine.set_nonblocking(true).expect("not waiting");
    let unasked = machine.recv(&mut [0_u8; 512]).map(drop);
    assert_eq!(
        unasked.map_err(|error| error.kind()),
        Err(std::io::ErrorKind::WouldBlock)
    );
}

/// A synchroniser of one server it cannot reach, its first key
/// exchange failed and waited after, hearing the routes on the second of
/// a pair of sockets whose first is handed back.
fn failed_once(directory: &Path) -> (Synchroniser, std::os::fd::OwnedFd, Recording) {
    let mut synchroniser = synchroniser(&["unresolvable.example"], false, directory);
    let mut journal = Recording::default();
    let deadline = Instant::now() + Timeout::Answer.duration();
    while synchroniser.servers[0].failures == 0 {
        assert!(Instant::now() < deadline, "{:?}", said(&journal));
        synchroniser.round(
            &mut Prepared(VecDeque::new()),
            EXCHANGES_LOOKED_AT_EVERY,
            &mut journal,
        );
    }
    let (announcing, heard) = super::routes::tests::pair();
    synchroniser.routes_on(heard);
    (synchroniser, announcing, journal)
}

/// Verifies: REQ-UPDATE-243. Technique: state-transition. Oracle: specification.
///
/// The time service acts when the network comes: a route made has a
/// server waiting after a failure asked again without its wait, no
/// sooner than [`FIRST_RETRY`] after its last exchange began, its waits
/// started over; the kernel's announcements written as it writes them.
#[test]
fn a_route_made_has_a_server_waiting_after_a_failure_asked_without_its_wait() {
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let (mut synchroniser, announcing, _) = failed_once(directory.path());
    let Standing::Waiting(before) = synchroniser.servers[0].standing else {
        unreachable!("waiting after its failure");
    };
    assert!(before > Instant::now(), "a wait after the failure");
    // A local route says no way: the wait stands.
    atomos_syscall::net::send(
        &announcing,
        &super::routes::tests::announced(&super::routes::tests::made(super::routes::tests::LOCAL)),
    )
    .expect("announced");
    let mut journal = Recording::default();
    synchroniser.waited(Duration::ZERO, None, &mut journal);
    assert!(matches!(synchroniser.servers[0].standing, Standing::Waiting(at) if at == before));
    assert_eq!(synchroniser.servers[0].failures, 1);
    assert_eq!(synchroniser.routed, None);
    assert!(journal.entries.is_empty(), "{:?}", journal.entries);
    // A unicast route: the round's longest wait ended by it, and the
    // server, whose exchange began a moment ago and which waits the
    // longest wait, due its first wait after that exchange began -- or
    // now, where the test was held past it.
    let begun = Instant::now();
    synchroniser.servers[0].begun = Some(begun);
    synchroniser.servers[0].standing = Standing::Waiting(begun + LAST_RETRY);
    atomos_syscall::net::send(
        &announcing,
        &super::routes::tests::announced(&super::routes::tests::made(
            atomos_netlink::route::UNICAST,
        )),
    )
    .expect("announced");
    let started = Instant::now();
    synchroniser.waited(LAST_RETRY, None, &mut journal);
    assert!(started.elapsed() < Timeout::Answer.duration());
    let Standing::Waiting(at) = synchroniser.servers[0].standing else {
        unreachable!("waiting after the route");
    };
    assert!(
        at >= begun + FIRST_RETRY,
        "asked no sooner than its first wait"
    );
    assert!(at <= (begun + FIRST_RETRY).max(Instant::now()));
    assert_eq!(synchroniser.servers[0].failures, 0);
    assert!(synchroniser.routed.is_some());
    assert_eq!(
        told(&journal),
        [(
            Priority::Info,
            TIME_SERVERS_ASKED_AGAIN.id,
            "a route was made: 1 server(s) asked again without their waits"
        )]
    );
    // Another route, with no server waiting after a failure: its moment
    // kept, nothing said.
    let first = synchroniser.routed;
    atomos_syscall::net::send(
        &announcing,
        &super::routes::tests::announced(&super::routes::tests::made(
            atomos_netlink::route::UNICAST,
        )),
    )
    .expect("announced");
    let mut journal = Recording::default();
    synchroniser.waited(LAST_RETRY, None, &mut journal);
    assert!(synchroniser.routed > first);
    assert!(journal.entries.is_empty(), "{:?}", journal.entries);
    // A server failed again whose last exchange began longer ago than
    // the first wait: due now.
    let long_ago = Instant::now()
        .checked_sub(FIRST_RETRY)
        .expect("a moment the first wait ago");
    synchroniser.servers[0].begun = Some(long_ago);
    synchroniser.servers[0].failures = 3;
    synchroniser.servers[0].standing = Standing::Waiting(Instant::now() + LAST_RETRY);
    atomos_syscall::net::send(
        &announcing,
        &super::routes::tests::announced(&super::routes::tests::made(
            atomos_netlink::route::UNICAST,
        )),
    )
    .expect("announced");
    synchroniser.waited(LAST_RETRY, None, &mut journal);
    assert!(
        matches!(synchroniser.servers[0].standing, Standing::Waiting(at) if at <= Instant::now())
    );
    assert_eq!(synchroniser.servers[0].failures, 0);
    // A server that refused this client keeps its hour.
    synchroniser.servers[0].failures = 2;
    let mut journal = Recording::default();
    let (_responder, address) = responder();
    synchroniser.asking(0, agreed(8).0, address, &mut journal);
    synchroniser.source_actions(0, vec![SourceAction::Demobilise], &mut journal);
    assert_eq!(synchroniser.servers[0].failures, 0);
    let Standing::Waiting(refused) = synchroniser.servers[0].standing else {
        unreachable!("waiting after the refusal");
    };
    atomos_syscall::net::send(
        &announcing,
        &super::routes::tests::announced(&super::routes::tests::made(
            atomos_netlink::route::UNICAST,
        )),
    )
    .expect("announced");
    synchroniser.waited(LAST_RETRY, None, &mut journal);
    assert!(matches!(synchroniser.servers[0].standing, Standing::Waiting(at) if at == refused));
}

/// Verifies: REQ-UPDATE-243. Technique: state-transition. Oracle: specification.
///
/// A route made while a key exchange is under way is not lost to its
/// failure: the server is asked again without its wait, no sooner than
/// [`FIRST_RETRY`] after the exchange began, and one begun after the
/// route waits as before.
#[test]
fn a_key_exchange_begun_before_a_route_was_made_is_asked_again_without_its_wait() {
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let (mut synchroniser, _announcing, _) = failed_once(directory.path());
    // Begun at the very moment of the route: before it, as a route
    // and an exchange begun in the same instant are taken.
    let begun = Instant::now();
    synchroniser.servers[0].standing = Standing::Exchanging(begun);
    synchroniser.servers[0].begun = Some(begun);
    synchroniser.routed = Some(begun);
    let failure = Unexchanged::Unresolved {
        name: "unresolvable.example".to_owned(),
        source: lookup::Error::Addressless {
            name: "unresolvable.example".to_owned(),
        },
    };
    let mut journal = Recording::default();
    synchroniser.unexchanged(0, &failure, &mut journal);
    assert!(matches!(synchroniser.servers[0].standing,
            Standing::Waiting(at) if at >= begun + FIRST_RETRY
                && at <= (begun + FIRST_RETRY).max(Instant::now())));
    assert_eq!(synchroniser.servers[0].failures, 0);
    let not_agreed = journal.of(&NTS_KEYS_NOT_AGREED);
    let [entry] = not_agreed.as_slice() else {
        panic!("one entry of keys not agreed: {:?}", journal.entries);
    };
    assert_eq!(entry.priority, Priority::Warning);
    assert!(
        entry.text.starts_with(
            "no keys agreed with unresolvable.example, asked again without its wait, as a \
                 route was made since: unresolvable.example could not be resolved"
        ),
        "{entry:?}"
    );
    // Begun after the last route -- the first wait after it, any moment
    // after does --: its wait doubles from the first.
    synchroniser.servers[0].standing = Standing::Exchanging(begun + FIRST_RETRY);
    let mut journal = Recording::default();
    synchroniser.unexchanged(0, &failure, &mut journal);
    assert!(
        matches!(synchroniser.servers[0].standing, Standing::Waiting(at) if at > Instant::now())
    );
    assert_eq!(synchroniser.servers[0].failures, 1);
    assert!(
        journal
            .of(&NTS_KEYS_NOT_AGREED)
            .iter()
            .any(|entry| entry.text.contains("asked again in 4 s")),
        "{:?}",
        journal.entries
    );
}

/// Verifies: REQ-TIME-273. Technique: decision-table -- a certificate
/// refused while the clock is not set and judged at a time vouched for,
/// at the image's date, once the clock is set, and another failure.
/// Oracle: specification: only the first names the time vouched for
/// and the one way to lower it, in the entry and in the status.
#[test]
fn a_certificate_refused_at_a_time_vouched_for_names_the_way_back() {
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let (mut synchroniser, _announcing, _) = failed_once(directory.path());
    let refused = Unexchanged::Exchange(key_exchange::Error::Tls(
        atomos_cryptography::tls::Error::Unmet {
            host: "ptbtime1.ptb.de".to_owned(),
            why: "certificate verify failed: certificate has expired".to_owned(),
        },
    ));
    let unresolved = Unexchanged::Unresolved {
        name: "unresolvable.example".to_owned(),
        source: lookup::Error::Addressless {
            name: "unresolvable.example".to_owned(),
        },
    };
    let image = synchroniser.image;
    for (floor, set, failure, named) in [
        (image + 86_400 * 3_650, false, &refused, true),
        (image, false, &refused, false),
        (image + 86_400 * 3_650, true, &refused, false),
        (image + 86_400 * 3_650, false, &unresolved, false),
    ] {
        synchroniser.floor = floor;
        synchroniser.set = set;
        let mut journal = Recording::default();
        synchroniser.unexchanged(0, failure, &mut journal);
        let [entry]: [_; 1] = journal
            .of(&NTS_KEYS_NOT_AGREED)
            .try_into()
            .expect("one entry of keys not agreed");
        let way_back = format!(
            "its certificate was judged at {} at the earliest, the latest time the machine \
                 vouches for",
            Moment::whole(floor)
        );
        assert_eq!(
            entry.text.contains(&way_back)
                && entry.text.contains("as root, `atomos-time vouched forget`"),
            named,
            "{floor} {set}: {entry:?}"
        );
        assert_eq!(
            synchroniser.servers[0]
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("vouched forget")),
            named
        );
    }
}

/// Verifies: REQ-UPDATE-243. Technique: fault-injection. Oracle: specification.
///
/// A socket of routes that cannot be read -- a pipe in its place -- ends
/// no round's wait for ever: the routes are heard no more, said, and
/// the server's wait is unchanged.
#[test]
fn routes_that_cannot_be_read_are_let_go_and_said() {
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let (mut synchroniser, _announcing, _) = failed_once(directory.path());
    let (pipe, writer) = std::io::pipe().expect("a pipe");
    drop(writer);
    synchroniser.routes_on(pipe.into());
    let mut journal = Recording::default();
    synchroniser.waited(Duration::ZERO, None, &mut journal);
    assert!(synchroniser.routes.is_none());
    assert_eq!(synchroniser.servers[0].failures, 1);
    assert_eq!(
        told(&journal),
        [(
            Priority::Warning,
            TIME_ROUTES_UNHEARD.id,
            "the kernel's routes could not be read, and are heard no more: a server is asked \
                 again after its wait alone: Socket operation on non-socket (os error 88)"
        )]
    );
}

/// Verifies: REQ-UPDATE-243. Technique: fault-injection. Oracle: specification.
///
/// A process that may open no socket of routes ends, said: a version
/// whose time service cannot hear the network come fails its trial
/// rather than wait out a server's doubled waits unsaid.
#[test]
fn the_program_ends_where_no_route_can_be_waited_for() {
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let context = context(directory.path());
    std::fs::write(&context.configuration, configuration(&[], false).written()).expect("written");
    let mut journal = Recording::default();
    assert_eq!(
        synchronise(
            &context,
            (
                NtsClient::machine(unchecked()),
                None,
                stopped(),
                Err(Errno::PERM),
                listening(&context)
            ),
            &mut Prepared(VecDeque::new()),
            &mut journal,
        ),
        ExitCode::FAILURE
    );
    assert!(
        journal
            .of(&TIME_SERVICE_NOT_STARTED)
            .iter()
            .any(|entry| entry.priority == Priority::Error
                && entry.text.starts_with("no route made can be waited for: ")),
        "{:?}",
        journal.entries
    );
}

/// Verifies: REQ-TIME-172. Technique: state-transition. Oracle: specification.
#[test]
fn the_resolvers_are_read_again_each_time_they_are_asked_for() {
    // A machine that joins another network asks its resolvers: the file
    // is read when a name is to be asked, never once for good.
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("resolv.conf");
    let resolvers = super::Resolvers::of(path.clone());
    assert_eq!(format!("{resolvers:?}"), "Resolvers { .. }");
    assert_eq!(resolvers.now(), Vec::<SocketAddr>::new());
    std::fs::write(&path, "nameserver 192.0.2.53\n").expect("written");
    assert_eq!(
        resolvers.now(),
        vec![SocketAddr::from(([192, 0, 2, 53], 53))]
    );
    std::fs::write(&path, "nameserver 198.51.100.53\n").expect("written");
    assert_eq!(
        resolvers.now(),
        vec![SocketAddr::from(([198, 51, 100, 53], 53))]
    );
}

/// Verifies: REQ-TIME-247. Technique: fault-injection. Oracle: specification.
#[test]
fn a_client_the_machine_s_store_cannot_make_ends_the_program() {
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let context = context(directory.path());
    std::fs::write(
        &context.configuration,
        configuration(&["ptbtime1.ptb.de"], false).written(),
    )
    .expect("written");
    let mut journal = Recording::default();
    assert_eq!(
        synchronise(
            &context,
            (
                Err(atomos_cryptography::tls::Error::Rootless),
                None,
                stopped(),
                unrouted(),
                listening(&context)
            ),
            &mut Prepared(VecDeque::new()),
            &mut journal,
        ),
        ExitCode::FAILURE
    );
    assert_eq!(said(&journal), ["time-service-not-started"]);
    assert_eq!(journal.entries[0].priority, Priority::Error);
}

/// Verifies: REQ-TIME-37, REQ-TIME-188. Technique: scenario, fault-injection. Oracle: specification.
#[test]
fn the_program_reads_its_configuration_and_then_keeps_the_clock() {
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let context = context(directory.path());
    let mut journal = Recording::default();
    let mut hypervisor = Prepared(VecDeque::new());
    let handed = |context| {
        (
            NtsClient::machine(unchecked()),
            None,
            stopped(),
            unrouted(),
            listening(context),
        )
    };
    // No configuration.
    assert_eq!(
        synchronise(&context, handed(&context), &mut hypervisor, &mut journal),
        ExitCode::FAILURE
    );
    assert_eq!(said(&journal), ["time-configuration-unreadable"]);
    // No Public Suffix List to tell operators by.
    let written = configuration(&["ptbtime1.ptb.de"], false);
    std::fs::write(&context.configuration, written.written()).expect("written");
    let mut listless = context.clone();
    listless.suffixes = directory.path().join("missing.dat");
    let mut journal = Recording::default();
    assert_eq!(
        synchronise(&listless, handed(&listless), &mut hypervisor, &mut journal),
        ExitCode::FAILURE
    );
    assert_eq!(said(&journal), ["time-configuration-unreadable"]);
    // Servers alone: the kernel released and told unsynchronised --
    // here asked of a steerer that is not there -- and no round.
    std::fs::write(
        &context.configuration,
        configuration(&["ptbtime1.ptb.de"], false).written(),
    )
    .expect("written");
    let mut journal = at_debug();
    assert_eq!(
        synchronise(&context, handed(&context), &mut hypervisor, &mut journal),
        ExitCode::SUCCESS
    );
    // The frequency it starts from, the kernel's, said first at debug, for
    // a replay of the filter (M5.239).
    let [found, ..] = &journal.journal.entries[..] else {
        panic!("nothing said: {journal:?}");
    };
    assert_eq!(found.text, FREQUENCY_FOUND, "{journal:?}");
    let frequencies = of_debug_lines(&journal, FREQUENCY_FOUND, &FREQUENCY);
    let [frequency] = frequencies.as_slice() else {
        panic!("one frequency found: {journal:?}");
    };
    assert!(
        frequency.starts_with("a frequency correction of ") && frequency.ends_with(" ppm"),
        "{journal:?}"
    );
    // Neither the release nor the status could be asked -- nor the
    // floor, where the clock is not set -- and then the keeping begins.
    // The test machine's kernel may mark its clock set: found so, or
    // not, as it says.
    let found_set = said(&journal.journal).contains(&"clock-found-set");
    // A debug line is no message of the catalogue: said as `-`.
    let told: Vec<&str> = said(&journal.journal)
        .into_iter()
        .filter(|name| !["clock-found-set", "-"].contains(name))
        .collect();
    let floor_asked = usize::from(!found_set);
    assert_eq!(
        told,
        [
            &["steerer-not-asked"; 2][..],
            &["steerer-not-asked"; 1][..floor_asked],
            &["time-synchronisation-started"][..],
        ]
        .concat(),
        "{journal:?}"
    );

    // And the hypervisor's clock: one round, which reads it.
    std::fs::write(&context.configuration, configuration(&[], true).written()).expect("written");
    let (stop, stopping) = std::io::pipe().expect("a pipe");
    let mut hypervisor = Stopping {
        readings: Prepared(VecDeque::from([Err(Unread::Unnamed)])),
        stopping: Some(stopping),
    };
    let mut journal = Recording::default();
    assert_eq!(
        synchronise(
            &context,
            (
                NtsClient::machine(unchecked()),
                None,
                Ok(stop.into()),
                unrouted(),
                listening(&context)
            ),
            &mut hypervisor,
            &mut journal,
        ),
        ExitCode::SUCCESS
    );
    assert_eq!(hypervisor.readings.0.len(), 0);
    assert_eq!(
        journal.of(&TIME_SYNCHRONISATION_STARTED).len(),
        1,
        "{journal:?}"
    );
}

/// Verifies: REQ-TIME-45. Technique: boundary, scenario. Oracle: specification.
#[test]
fn the_interface_answers_from_the_start_with_nothing_to_keep_the_clock_by() {
    // `atomos-time status` answers from the moment the time service
    // runs (the claim `time:kept`) -- on a machine with no server it
    // reaches and no hypervisor's clock, whose first round waits
    // `LAST_RETRY`, as anywhere: the installed machines of the QEMU
    // tier, on a network the internet is not on (2026-12-23). The
    // input: a boundary -- no source at all, and no round ended. Judged
    // by what the interface answers within that first wait: nothing can
    // set the clock, and no source. The word to stop comes once it answered.
    let directory = atomos_testkit::shallow::directory("time-synchronise").expect("a directory");
    let context = context(directory.path());
    std::fs::write(&context.configuration, configuration(&[], false).written()).expect("written");
    let handed = listening(&context);
    let (stop, stopping) = std::io::pipe().expect("a pipe");
    let path = context.interface.clone();
    let asking = std::thread::spawn(move || {
        let answer = atomos_time_interface::client::Client::connect(&path)
            .and_then(|mut client| client.status(Timeout::Answer.duration()));
        drop(stopping);
        answer
    });
    let mut journal = Recording::default();
    assert_eq!(
        synchronise(
            &context,
            (
                NtsClient::machine(unchecked()),
                None,
                Ok(stop.into()),
                unrouted(),
                handed
            ),
            &mut Prepared(VecDeque::new()),
            &mut journal,
        ),
        ExitCode::SUCCESS
    );
    let answer = asking
        .join()
        .expect("asked")
        .unwrap_or_else(|error| panic!("no answer: {}\n{journal:?}", atomos_error::said(&error)));
    assert_eq!(
        answer.standing,
        Clock::Unsettable {
            reason: "no server to ask, and no hypervisor's clock".to_owned()
        },
        "{answer:?}"
    );
    assert!(answer.sources.is_empty(), "{answer:?}");
}

/// Verifies: REQ-TIME-45. Technique: fault-injection, partition. Oracle: specification.
///
/// What systemd hands the process is served only where it is a
/// listening stream socket of the Unix domain; anything else -- none
/// handed, a descriptor that is no socket, a socket of another kind or
/// one not listening -- is refused, and the process ends saying why,
/// never serving nothing and saying nothing.
#[test]
fn only_a_listening_stream_socket_of_the_unix_domain_is_served() {
    let directory = atomos_testkit::shallow::directory("time-serve").expect("a directory");
    let context = context(directory.path());
    let (pipe, _writer) = std::io::pipe().expect("a pipe");
    assert!(matches!(
        super::listened(pipe.into()),
        Err(super::Refused::Socket(_))
    ));
    let datagrams = socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("a socket");
    assert!(matches!(
        super::listened(datagrams),
        Err(super::Refused::Kind)
    ));
    let unlistening = socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("a socket");
    assert!(matches!(
        super::listened(unlistening),
        Err(super::Refused::Kind)
    ));
    let datagrams = socket(AddressFamily::INET, SocketType::DGRAM, None).expect("a socket");
    assert!(matches!(
        super::listened(datagrams),
        Err(super::Refused::Kind)
    ));
    assert!(super::listened(listening(&context).expect("bound")).is_ok());
    // None handed: the process ends at once, saying so.
    std::fs::write(&context.configuration, configuration(&[], false).written()).expect("written");
    let mut journal = Recording::default();
    assert_eq!(
        synchronise(
            &context,
            (
                NtsClient::machine(unchecked()),
                None,
                stopped(),
                unrouted(),
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            ),
            &mut Prepared(VecDeque::new()),
            &mut journal,
        ),
        ExitCode::FAILURE
    );
    assert_eq!(said(&journal), ["time-interface-unserved"], "{journal:?}");
    assert_eq!(journal.entries[0].priority, Priority::Error);
}
