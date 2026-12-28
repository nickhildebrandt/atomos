// SPDX-License-Identifier: Apache-2.0

//! The broker on a socket of its own: a person's alarm service connects,
//! asks for a wake, is answered and held; a timer that expires spends it;
//! and every way around the caller check is refused (rulebook R22.52), each
//! with a control that shows what the check stopped.
//!
//! The test process is the alarm service: the files the broker reads who
//! asks by -- a control group's `cgroup.procs` and logind's record -- are
//! the test's own directories, which say that this process runs in the
//! alarm service of a person logged in, or that it does not. What the kernel says -- the user,
//! the pidfd and whether its process is still there -- is the kernel's.

use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_peer::{Roots, judged_process};
use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType};
use atomos_syscall::time::{
    ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
    timerfd_settime,
};
use atomos_testkit::peers::{own_uid, readable, waiting, written};
use atomos_testkit::run::test_started;
use atomos_testkit::timeout::Timeout;
use atomos_wake::peer::UNIT;
use atomos_wake::serving::Broker;
use atomos_wake::wakes::{CONNECTIONS_A_MINUTE, REQUESTS_A_MINUTE};
use atomos_wake_interface::protocol::{Answer, Request};

/// The variable that makes this test binary a client that connects to the
/// socket it names and ends at once: a process that connected and is gone.
const CHILD: &str = "ATOMOS_WAKE_SERVING_CHILD";

/// The test that is the child's part.
const CONNECTING: &str = "a_connecting_child_connects_and_ends_when_it_is_one";

/// A test's socket and files. The directory is a shallow directory under
/// `/tmp`, not under `CARGO_TARGET_TMPDIR` (§5d rule 31): a child connects
/// to the socket by its path, which a deeper directory could make longer
/// than an address holds (`sun_path`, 108 bytes).
struct Place {
    /// The directory.
    directory: tempfile::TempDir,
}

impl Place {
    /// A new place.
    fn new() -> Self {
        Self {
            directory: atomos_testkit::shallow::directory("wake").expect("a directory"),
        }
    }

    /// The socket's path.
    fn socket(&self) -> PathBuf {
        self.directory.path().join("socket")
    }

    /// A listening socket of the broker's kind, at [`Place::socket`].
    fn listening(&self) -> OwnedFd {
        let socket = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None)
            .expect("a socket");
        let address = SocketAddrUnix::new(self.socket()).expect("an address");
        atomos_syscall::net::bind(&socket, &address).expect("bound");
        atomos_syscall::net::listen(&socket, 8).expect("listening");
        socket
    }

    /// Roots that say process `pid` runs in `group`, and that the person
    /// `uid` is in `state` (no record for `None`).
    fn roots(&self, uid: u32, pid: u32, group: &str, state: Option<&str>) -> Roots {
        let written = written(self.directory.path(), (uid, pid), &[group], state);
        Roots {
            groups: written.groups,
            users: written.users,
            sessions: written.sessions,
        }
    }

    /// A broker on a socket of its own whose roots say this process is the
    /// alarm service of a person logged in, its timers on `clock`.
    fn broker(&self, clock: TimerfdClockId) -> Broker {
        let uid = own_uid();
        let roots = self.roots(uid, std::process::id(), &service_group(uid), Some("active"));
        Broker::new(self.listening(), roots, clock)
    }
}

/// A connection to the socket at `path`.
fn connected(path: &Path) -> UnixStream {
    let socket = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None)
        .expect("a socket");
    let address = SocketAddrUnix::new(path).expect("an address");
    atomos_syscall::net::connect(&socket, &address).expect("connected");
    // No timeout on its reads: the broker serves in this process, so every
    // answer, and every end, is there before the test reads it.
    UnixStream::from(socket)
}

/// The service leaves: its socket shut down both ways, which is what its
/// end does to the broker. Not by a close: a child another test of this
/// binary forks ([`Place::connecting_child`]) holds a copy of every
/// descriptor until it executes its program, and a socket ends only with
/// its last descriptor -- the broker then answered a service that had
/// left (measurement 0163).
fn left(client: UnixStream) {
    client.shutdown(Shutdown::Both).expect("shut down");
    drop(client);
}

/// The control group of user `uid`'s alarm service, the one unit the broker
/// allows.
fn service_group(uid: u32) -> String {
    atomos_peer::group_of(uid, &UNIT)
}

/// The boot clock now, plus `later`.
fn boot_in(later: Duration) -> Duration {
    let now = atomos_syscall::time::clock_gettime(ClockId::Boottime).expect("the boot clock");
    Duration::new(
        u64::try_from(now.tv_sec).expect("after the boot"),
        u32::try_from(now.tv_nsec).expect("below a second"),
    ) + later
}

/// Returns once the boot clock has passed `at`, the moment a wake is due:
/// a timer of the test's own, set for that moment on the clock the
/// broker's timers count, expired -- in the same run of the kernel's
/// timers as the broker's own, armed before it for the same moment.
fn passed(at: Duration) {
    let timer = timerfd_create(TimerfdClockId::Boottime, TimerfdFlags::CLOEXEC).expect("a timer");
    let setting = Itimerspec {
        it_interval: Timespec::from(Duration::ZERO),
        it_value: Timespec::from(at),
    };
    timerfd_settime(&timer, TimerfdTimerFlags::ABSTIME, &setting).expect("set");
    assert!(
        readable(&timer, Timeout::Answer),
        "the boot clock never passed {at:?}"
    );
}

/// What the broker said, as text.
fn text(journal: &[u8]) -> String {
    String::from_utf8_lossy(journal).into_owned()
}

/// Reads the one-byte answer on `client`.
fn answer(client: &mut UnixStream) -> Option<Answer> {
    let mut answer = [0_u8; 1];
    match client.read(&mut answer) {
        Ok(1) => Answer::read(answer[0]),
        _ => None,
    }
}

/// Sends `record`, has the broker serve it, and reads the answer.
fn asked(client: &mut UnixStream, broker: &mut Broker, record: &[u8]) -> Option<Answer> {
    client.write_all(record).expect("sent");
    broker.serve_once(&mut Vec::new(), None).expect("served");
    answer(client)
}

/// Whether the broker ended `client`: it reads the end of the connection.
/// A connection closed with records unread ends in a reset rather than its
/// end (`unix_release_sock`): the records were never read, and so never
/// answered.
fn ended(client: &mut UnixStream) -> bool {
    match client.read(&mut [0_u8; 1]) {
        Ok(read) => read == 0,
        Err(error) => error.kind() == std::io::ErrorKind::ConnectionReset,
    }
}

/// Whether the broker holds the wake of this process, running as `uid`,
/// where the files say it runs in `group` and the person is in `state`:
/// the whole broker, check and all, on a place of its own.
fn held_where(uid: u32, group: &str, state: Option<&str>) -> bool {
    let place = Place::new();
    let roots = place.roots(uid, std::process::id(), group, state);
    let mut broker = Broker::new(place.listening(), roots, TimerfdClockId::Boottime);
    let mut client = connected(&place.socket());
    let mut journal = Vec::new();
    broker.serve_once(&mut journal, None).expect("judged");
    if text(&journal).contains("a connection is refused") {
        return false;
    }
    let at = boot_in(Duration::from_mins(1));
    asked(&mut client, &mut broker, &Request::Wake(at).encoded()) == Some(Answer::Held)
        && broker.held(uid) == Some(at)
}

/// The child's part: connect to the socket its variable names, and end.
#[test]
fn a_connecting_child_connects_and_ends_when_it_is_one() {
    if let Some(path) = std::env::var_os(CHILD) {
        drop(connected(Path::new(&path)));
        std::process::exit(0);
    }
}

#[test]
fn the_alarm_service_of_a_logged_in_person_is_held_to_its_wake_until_it_rings() {
    let place = Place::new();
    let uid = own_uid();
    let mut broker = place.broker(TimerfdClockId::Boottime);
    let mut client = connected(&place.socket());
    let mut journal = Vec::new();
    broker.serve_once(&mut journal, None).expect("accepted");
    assert_eq!(
        text(&journal),
        format!("<6>atomos-wake: user {uid}'s alarm service connected\n")
    );

    let at = boot_in(Duration::from_hours(1));
    client
        .write_all(&Request::Wake(at).encoded())
        .expect("sent");
    let mut journal = Vec::new();
    broker.serve_once(&mut journal, None).expect("served");
    let said = text(&journal);
    assert!(
        said.starts_with(&format!(
            "<6>atomos-wake: user {uid}'s alarm service asks to wake the machine at {:.3} s of \
             the boot clock, 3",
            at.as_secs_f64()
        )),
        "{said}"
    );
    assert_eq!(answer(&mut client), Some(Answer::Held));
    assert_eq!(broker.held(uid), Some(at));
    assert!(broker.armed(uid));

    assert_eq!(
        asked(&mut client, &mut broker, &Request::Nothing.encoded()),
        Some(Answer::Held)
    );
    assert_eq!(broker.held(uid), None);
    assert!(!broker.armed(uid), "given up, the timer is closed");

    // A wake a moment away: the loop waits for it, and it is spent.
    let soon = boot_in(Duration::from_millis(50));
    assert_eq!(
        asked(&mut client, &mut broker, &Request::Wake(soon).encoded()),
        Some(Answer::Held)
    );
    let mut journal = Vec::new();
    broker.serve_once(&mut journal, None).expect("the timer");
    assert_eq!(
        text(&journal),
        format!("<6>atomos-wake: user {uid}'s wake is due\n")
    );
    assert_eq!(broker.held(uid), None);
    assert!(!broker.armed(uid));
}

#[test]
fn a_refused_request_changes_nothing_and_a_malformed_one_ends_the_connection_and_its_wake() {
    let place = Place::new();
    let uid = own_uid();
    let mut broker = place.broker(TimerfdClockId::Boottime);
    let mut client = connected(&place.socket());
    broker.serve_once(&mut Vec::new(), None).expect("accepted");
    let at = boot_in(Duration::from_mins(1));
    assert_eq!(
        asked(&mut client, &mut broker, &Request::Wake(at).encoded()),
        Some(Answer::Held)
    );

    client
        .write_all(&Request::Wake(Duration::from_secs(1)).encoded())
        .expect("sent");
    let mut journal = Vec::new();
    broker.serve_once(&mut journal, None).expect("served");
    assert_eq!(
        text(&journal),
        "<5>atomos-wake: a request is refused, as the moment has passed\n"
    );
    assert_eq!(answer(&mut client), Some(Answer::Past));
    assert_eq!(
        asked(
            &mut client,
            &mut broker,
            &Request::Wake(boot_in(Duration::from_hours(9 * 24))).encoded()
        ),
        Some(Answer::BeyondHorizon)
    );
    assert_eq!(
        broker.held(uid),
        Some(at),
        "a refused request changes nothing"
    );
    assert!(broker.armed(uid));

    // Sixteen bytes: longer than any request, and than the broker's buffer.
    assert_eq!(
        asked(&mut client, &mut broker, &[1; 16]),
        Some(Answer::Malformed)
    );
    assert!(ended(&mut client));
    assert_eq!(broker.held(uid), None);
    assert!(!broker.armed(uid));
}

#[test]
fn a_service_that_asks_too_often_is_ended_with_its_wake() {
    let place = Place::new();
    let uid = own_uid();
    let mut broker = place.broker(TimerfdClockId::Boottime);
    let mut client = connected(&place.socket());
    broker.serve_once(&mut Vec::new(), None).expect("accepted");
    let at = boot_in(Duration::from_mins(1));
    let mut answers = Vec::new();
    for _ in 0..=REQUESTS_A_MINUTE {
        answers.push(asked(
            &mut client,
            &mut broker,
            &Request::Wake(at).encoded(),
        ));
    }
    assert_eq!(answers.len(), REQUESTS_A_MINUTE + 1);
    assert!(
        answers[..REQUESTS_A_MINUTE]
            .iter()
            .all(|answer| *answer == Some(Answer::Held))
    );
    assert_eq!(answers[REQUESTS_A_MINUTE], Some(Answer::TooOften));
    assert!(ended(&mut client));
    assert_eq!(broker.held(uid), None);
    assert!(!broker.armed(uid));
}

#[test]
fn a_service_that_goes_away_takes_its_wake_with_it() {
    let place = Place::new();
    let uid = own_uid();
    let mut broker = place.broker(TimerfdClockId::Boottime);
    let mut client = connected(&place.socket());
    broker.serve_once(&mut Vec::new(), None).expect("accepted");
    assert_eq!(
        asked(
            &mut client,
            &mut broker,
            &Request::Wake(boot_in(Duration::from_mins(1))).encoded(),
        ),
        Some(Answer::Held)
    );
    left(client);
    broker.serve_once(&mut Vec::new(), None).expect("its end");
    assert_eq!(broker.held(uid), None);
    assert!(!broker.armed(uid));
}

#[test]
fn a_second_connection_of_the_person_ends_the_first_and_its_wake() {
    let place = Place::new();
    let uid = own_uid();
    let mut broker = place.broker(TimerfdClockId::Boottime);
    let mut first = connected(&place.socket());
    broker.serve_once(&mut Vec::new(), None).expect("accepted");
    assert_eq!(
        asked(
            &mut first,
            &mut broker,
            &Request::Wake(boot_in(Duration::from_mins(1))).encoded(),
        ),
        Some(Answer::Held)
    );
    let mut second = connected(&place.socket());
    broker.serve_once(&mut Vec::new(), None).expect("accepted");
    assert!(ended(&mut first));
    assert_eq!(broker.held(uid), None);
    assert!(!broker.armed(uid));
    assert_eq!(
        asked(&mut second, &mut broker, &Request::Nothing.encoded()),
        Some(Answer::Held)
    );
}

#[test]
fn a_wake_the_kernel_will_not_set_is_answered_unset_and_none_is_held() {
    // The machine's clock: without CAP_WAKE_ALARM, as the tests run, the
    // kernel refuses the timer that wakes the machine. The broker says so
    // in the journal and answers that no wake is held -- never `Held` of a
    // wake the kernel does not hold.
    let place = Place::new();
    let uid = own_uid();
    let mut broker = place.broker(TimerfdClockId::BoottimeAlarm);
    let mut client = connected(&place.socket());
    broker.serve_once(&mut Vec::new(), None).expect("accepted");
    let at = boot_in(Duration::from_hours(1));
    client
        .write_all(&Request::Wake(at).encoded())
        .expect("sent");
    let mut journal = Vec::new();
    broker.serve_once(&mut journal, None).expect("served");
    let said = text(&journal);
    if broker.armed(uid) {
        // A test run with the capability: the timer is the machine's.
        assert!(said.contains("asks to wake the machine"), "{said}");
        assert_eq!(answer(&mut client), Some(Answer::Held));
        assert_eq!(broker.held(uid), Some(at));
    } else {
        assert_eq!(
            said,
            format!(
                "<3>atomos-wake: user {uid}'s wake could not be set: Operation not permitted (os error 1)\n\
                 <5>atomos-wake: a request is not set, as the kernel would not set the timer\n"
            )
        );
        assert_eq!(answer(&mut client), Some(Answer::Unset));
        assert_eq!(broker.held(uid), None);
        // The connection stays: the service may ask again.
        assert_eq!(
            asked(&mut client, &mut broker, &Request::Nothing.encoded()),
            Some(Answer::Held)
        );
    }
}

#[test]
fn another_unit_another_person_s_service_or_a_person_not_logged_in_is_refused() {
    let uid = own_uid();
    let pid = std::process::id();
    let impostor =
        format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/impostor.service");
    let other = service_group(uid + 1);
    // Each case, and its control: the same but for the one thing the check
    // refuses -- the process moved into the person's own service, or the
    // person logged in.
    for (group, state, why, control) in [
        (
            impostor.clone(),
            Some("active"),
            format!("process {pid} of user {uid} is in none of the units that may ask"),
            (service_group(uid), Some("active")),
        ),
        (
            other.clone(),
            Some("active"),
            format!("process {pid} of user {uid} is in none of the units that may ask"),
            (service_group(uid), Some("active")),
        ),
        (
            service_group(uid),
            Some("lingering"),
            format!("user {uid} is not logged in: logind says lingering"),
            (service_group(uid), Some("active")),
        ),
        (
            service_group(uid),
            None,
            format!("user {uid} is not logged in: logind says offline"),
            (service_group(uid), Some("online")),
        ),
    ] {
        let place = Place::new();
        let roots = place.roots(uid, pid, &group, state);
        let mut broker = Broker::new(place.listening(), roots, TimerfdClockId::Boottime);
        let mut client = connected(&place.socket());
        let mut journal = Vec::new();
        broker.serve_once(&mut journal, None).expect("judged");
        assert_eq!(
            text(&journal),
            format!("<4>atomos-wake: a connection is refused: {why}\n")
        );
        assert!(ended(&mut client), "{why}");
        assert_eq!(broker.held(uid), None);
        // The case is refused for the one thing its control changes.
        assert!(!held_where(uid, &group, state), "{why}");
        assert!(held_where(uid, &control.0, control.1), "{why}: the control");
    }
}

#[test]
fn a_process_that_connected_and_ended_is_refused_though_its_number_passes() {
    // The child connects and ends before the broker accepts. Its number
    // may be another process's by then, and the files under the roots say
    // that number is the alarm service: only the pidfd, which names the
    // process that connected, tells the two apart.
    let place = Place::new();
    let listener = place.listening();
    let uid = own_uid();
    // Started, not run to its end: unwaited until it is judged.
    let mut child = test_started(CONNECTING, CHILD, place.socket()).expect("started");
    let pid = child.id();
    // Ended and not yet waited for, the child is a zombie.
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Start).expect("waited for"),
        "the child ended"
    );
    assert!(waiting(&listener), "the child connected");
    let roots = place.roots(uid, pid, &service_group(uid), Some("active"));
    // The control: by its number, the process is the alarm service, and
    // the table would hold its wake.
    assert!(judged_process(uid, pid, &roots, &[UNIT]).is_ok());
    let mut broker = Broker::new(listener, roots, TimerfdClockId::Boottime);
    let mut journal = Vec::new();
    broker.serve_once(&mut journal, None).expect("judged");
    assert_eq!(
        text(&journal),
        "<4>atomos-wake: a connection is refused: the process that connected ended while it was judged\n"
    );
    assert_eq!(broker.held(uid), None);
    assert!(child.wait().expect("waited for").success());
}

#[test]
fn a_person_who_connects_too_often_is_refused_until_the_minute_is_over() {
    let place = Place::new();
    let uid = own_uid();
    let mut broker = place.broker(TimerfdClockId::Boottime);
    let mut taken = Vec::new();
    for _ in 0..CONNECTIONS_A_MINUTE {
        taken.push(connected(&place.socket()));
        broker.serve_once(&mut Vec::new(), None).expect("accepted");
    }
    let mut last = connected(&place.socket());
    let mut journal = Vec::new();
    broker.serve_once(&mut journal, None).expect("refused");
    assert_eq!(
        text(&journal),
        format!(
            "<4>atomos-wake: a connection is refused: user {uid} connected more than {CONNECTIONS_A_MINUTE} times in a minute\n"
        )
    );
    assert!(ended(&mut last));
    // The latest connection taken is still the person's.
    let mut held = taken.pop().expect("one taken");
    assert_eq!(
        asked(&mut held, &mut broker, &Request::Nothing.encoded()),
        Some(Answer::Held)
    );
}

#[test]
fn a_record_on_a_connection_replaced_in_the_same_wait_is_never_answered() {
    let place = Place::new();
    let uid = own_uid();
    let mut broker = place.broker(TimerfdClockId::Boottime);
    let mut first = connected(&place.socket());
    broker.serve_once(&mut Vec::new(), None).expect("accepted");
    let at = boot_in(Duration::from_mins(1));
    first.write_all(&Request::Wake(at).encoded()).expect("sent");
    let _second = connected(&place.socket());
    let mut journal = Vec::new();
    broker.serve_once(&mut journal, None).expect("both");
    assert_eq!(
        text(&journal),
        format!("<6>atomos-wake: user {uid}'s alarm service connected\n")
    );
    assert!(ended(&mut first));
    assert_eq!(broker.held(uid), None);
    assert!(!broker.armed(uid));
}

#[test]
fn an_answer_to_a_service_that_left_is_said_and_its_wake_ends_with_it() {
    let place = Place::new();
    let uid = own_uid();
    let mut broker = place.broker(TimerfdClockId::Boottime);
    let mut client = connected(&place.socket());
    broker.serve_once(&mut Vec::new(), None).expect("accepted");
    client
        .write_all(&Request::Wake(boot_in(Duration::from_mins(1))).encoded())
        .expect("sent");
    // A copy of its descriptor lives on, as a child forked meanwhile holds
    // one: the service has left all the same.
    let copy = client.try_clone().expect("a copy");
    left(client);
    let mut journal = Vec::new();
    broker.serve_once(&mut journal, None).expect("the record");
    let said = text(&journal);
    assert!(
        said.ends_with(
            "<4>atomos-wake: an answer could not be sent, and the connection is ended: \
             Broken pipe (os error 32)\n"
        ),
        "{said}"
    );
    assert_eq!(broker.held(uid), None);
    assert!(!broker.armed(uid));
    drop(copy);
}

#[test]
fn a_service_that_never_reads_its_answers_is_ended_and_the_others_are_served() {
    let place = Place::new();
    let uid = own_uid();
    let mut broker = place.broker(TimerfdClockId::Boottime);
    let mut silent = connected(&place.socket());
    broker.serve_once(&mut Vec::new(), None).expect("accepted");
    let at = boot_in(Duration::from_mins(1));
    let mut journal = Vec::new();
    // Within the rate limit, its answers left unread: the broker never
    // waits for room, and ends the connection once none fits.
    let ended_after = (1..REQUESTS_A_MINUTE)
        .find(|_| {
            silent
                .write_all(&Request::Wake(at).encoded())
                .expect("sent");
            broker.serve_once(&mut journal, None).expect("served");
            broker.held(uid).is_none()
        })
        .expect("ended within the rate limit");
    let said = text(&journal);
    assert!(
        said.ends_with(
            "<4>atomos-wake: an answer could not be sent, and the connection is ended: \
             Resource temporarily unavailable (os error 11)\n"
        ),
        "{said}"
    );
    assert!(!broker.armed(uid), "its wake ended with it");
    // What it was sent it can still read, then the end.
    for _ in 1..ended_after {
        assert_eq!(answer(&mut silent), Some(Answer::Held));
    }
    assert!(ended(&mut silent));

    // The control: a service that reads each answer, asking as often and
    // more, is answered every time and keeps its wake.
    let mut reading = connected(&place.socket());
    broker.serve_once(&mut Vec::new(), None).expect("accepted");
    for _ in 0..=ended_after {
        assert_eq!(
            asked(&mut reading, &mut broker, &Request::Wake(at).encoded()),
            Some(Answer::Held)
        );
    }
    assert_eq!(broker.held(uid), Some(at));
}

#[test]
fn a_request_read_as_the_old_wake_expires_is_held_and_its_timer_kept() {
    let place = Place::new();
    let uid = own_uid();
    let mut broker = place.broker(TimerfdClockId::Boottime);
    let mut client = connected(&place.socket());
    broker.serve_once(&mut Vec::new(), None).expect("accepted");
    let due = boot_in(Duration::from_millis(20));
    assert_eq!(
        asked(&mut client, &mut broker, &Request::Wake(due).encoded()),
        Some(Answer::Held)
    );
    // The old timer expires, and the service asks again before the broker
    // waits -- as on a resume, where both come at once.
    passed(due);
    let later = boot_in(Duration::from_mins(1));
    client
        .write_all(&Request::Wake(later).encoded())
        .expect("sent");
    let mut journal = Vec::new();
    broker.serve_once(&mut journal, None).expect("both");
    let said = text(&journal);
    assert!(
        said.starts_with(&format!("<6>atomos-wake: user {uid}'s wake is due\n")),
        "{said}"
    );
    assert!(said.contains("asks to wake the machine"), "{said}");
    assert_eq!(answer(&mut client), Some(Answer::Held));
    assert_eq!(broker.held(uid), Some(later));
    assert!(broker.armed(uid), "the new timer is kept");
}

#[test]
fn a_wake_that_expired_before_its_service_left_is_due_and_nothing_after() {
    let place = Place::new();
    let uid = own_uid();
    let mut broker = place.broker(TimerfdClockId::Boottime);
    let mut client = connected(&place.socket());
    broker.serve_once(&mut Vec::new(), None).expect("accepted");
    let due = boot_in(Duration::from_millis(20));
    assert_eq!(
        asked(&mut client, &mut broker, &Request::Wake(due).encoded()),
        Some(Answer::Held)
    );
    // The timer expires, and then the service leaves, both found in one
    // wait. The wake was due before the service left, and its end then has
    // no wake to take.
    passed(due);
    left(client);
    let mut journal = Vec::new();
    broker.serve_once(&mut journal, None).expect("both");
    assert_eq!(
        text(&journal),
        format!("<6>atomos-wake: user {uid}'s wake is due\n")
    );
    assert_eq!(broker.held(uid), None);
    assert!(!broker.armed(uid));
}

#[test]
fn the_machine_s_broker_takes_a_unix_socket_and_nothing_else() {
    let place = Place::new();
    assert!(Broker::of_the_machine(place.listening()).is_ok());
    let file = OwnedFd::from(std::fs::File::open("/dev/null").expect("a file"));
    let refused = Broker::of_the_machine(file).expect_err("no socket");
    assert_eq!(
        refused.to_string(),
        "Socket operation on non-socket (os error 88)"
    );
    let network = atomos_syscall::net::socket(AddressFamily::INET, SocketType::STREAM, None)
        .expect("a socket");
    let refused = Broker::of_the_machine(network).expect_err("no Unix socket");
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(refused.to_string(), "it is no Unix socket");
}

#[test]
fn a_socket_shut_down_ends_the_broker_s_service() {
    let place = Place::new();
    let uid = own_uid();
    let listener = place.listening();
    let kept = listener
        .try_clone()
        .expect("a descriptor of the test's own");
    let roots = place.roots(uid, std::process::id(), &service_group(uid), Some("active"));
    let mut broker = Broker::new(listener, roots, TimerfdClockId::Boottime);
    UnixStream::from(kept)
        .shutdown(Shutdown::Both)
        .expect("shut down");
    let ended = broker.serve_once(&mut Vec::new(), None).expect_err("ended");
    assert_eq!(ended.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(ended.to_string(), "it was shut down");
}

/// What systemd is told, watching for a sign of life every `watchdog`.
struct Watching {
    watchdog: Option<Duration>,
    told: Vec<String>,
}

impl atomos_journal::notify::Supervisor for Watching {
    fn tell(&mut self, state: &str) {
        self.told.push(state.to_owned());
    }

    fn watchdog(&self) -> Option<Duration> {
        self.watchdog
    }
}

/// Requirement: D-20261224-1434-20 item 1 -- an idle broker tells systemd
/// it is alive every half of its watchdog, from the loop that serves, and
/// its wait ends for nothing else. Technique: a broker with nothing to
/// serve, watched for 40 ms, its rounds counted; the breaker, the same
/// broker unwatched, told nothing -- its wait ended by a connection.
/// Oracle: what the supervisor was told, and how long the rounds took.
#[test]
fn an_idle_broker_tells_systemd_it_is_alive_at_every_beat_and_only_when_watched() {
    let place = Place::new();
    let uid = own_uid();
    let roots = place.roots(uid, std::process::id(), &service_group(uid), Some("active"));
    let mut broker = Broker::new(place.listening(), roots, TimerfdClockId::Boottime);
    let mut watched = Watching {
        watchdog: Some(Duration::from_millis(40)),
        told: Vec::new(),
    };
    let started = std::time::Instant::now();
    broker
        .serve(&mut watched, &mut Vec::new(), Some(3))
        .expect("served");
    assert_eq!(watched.told, ["WATCHDOG=1"; 3]);
    // Three beats of 20 ms, each waited out in full.
    assert!(started.elapsed() >= Duration::from_millis(60));
    // Unwatched: the wait is the socket's alone, and nothing is told.
    let mut unwatched = Watching {
        watchdog: None,
        told: Vec::new(),
    };
    let client = connected(&place.socket());
    broker
        .serve(&mut unwatched, &mut Vec::new(), Some(1))
        .expect("served");
    assert!(unwatched.told.is_empty(), "{:?}", unwatched.told);
    left(client);
}
