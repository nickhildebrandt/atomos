// SPDX-License-Identifier: Apache-2.0
//
// After the tests of calloop 0.14.5 by Elinor Berger and the calloop
// contributors, under the MIT licence (ATTRIBUTION.md): the 25 of its own
// tests that apply to what was adopted, taken with the code (CONTRIBUTING
// §5d rule 47), each saying the upstream file and test it follows.

//! calloop's own tests, held to what atomos adopted: each test's doc says
//! the upstream file and test it follows, and what it tests otherwise where
//! the adopted API differs -- no `disable` and `enable` (a source leaves by
//! its `PostAction` or by `remove`, and a `Generic` pauses itself), a bound
//! on every channel, and no panic where a token runs out. A wait is never
//! taken to be short enough: what is held of a timer is that it never
//! fires before its deadline, and that it fires once it is due.

mod common;

use std::cell::RefCell;
use std::convert::Infallible;
use std::io::{self, Read as _, Write as _};
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_event_loop::{
    Error, EventLoop, EventSource, Generic, PingSource, Poll, PostAction, Readiness, Received,
    Refused, TimeoutAction, Timer, Token, TokenFactory, channel, make_ping,
};
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;

use common::{look, sources};

/// Dispatches until `done` holds of `data`, each dispatch free to wait for
/// what comes; fails once the strictest wait has passed.
fn until<Data>(event_loop: &mut EventLoop<Data>, data: &mut Data, done: impl Fn(&Data) -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    while !done(data) {
        assert!(Instant::now() < deadline, "never came");
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), data)
            .expect("dispatched");
    }
}

/// A loop of one ping source, whose callback sets the data.
fn pinged() -> (
    EventLoop<bool>,
    atomos_event_loop::Ping,
    atomos_event_loop::RegistrationToken,
) {
    let event_loop = EventLoop::<bool>::new().expect("a loop");
    let (ping, source) = make_ping().expect("a ping");
    let token = event_loop
        .handle()
        .insert_source(source, |(), woken: &mut bool| *woken = true)
        .expect("inserted");
    (event_loop, ping, token)
}

/// Upstream: `src/sources/ping.rs`, `ping`.
///
/// Verifies: decision 0149, amendment of 2026-12-21 (a ping's source is
/// called once for every ping between two dispatches). Technique:
/// state-transition. Oracle: specification.
#[test]
fn pings_between_two_dispatches_wake_the_source_once() {
    let (mut event_loop, ping, _) = pinged();
    ping.ping();
    let mut woken = false;
    look(&mut event_loop, &mut woken);
    assert!(woken);
    woken = false;
    look(&mut event_loop, &mut woken);
    assert!(!woken);
    ping.ping();
    ping.ping();
    ping.ping();
    look(&mut event_loop, &mut woken);
    assert!(woken);
}

/// Upstream: `src/sources/ping.rs`, `ping_closed`.
///
/// Verifies: decision 0149, amendment of 2026-12-21 (the source leaves once
/// every ping is dropped). Technique: state-transition. Oracle:
/// specification.
#[test]
fn a_ping_source_whose_pings_are_dropped_unpinged_leaves_without_a_call() {
    let (mut event_loop, ping, token) = pinged();
    drop(ping);
    let mut woken = false;
    look(&mut event_loop, &mut woken);
    assert!(!woken);
    assert!(matches!(
        event_loop.handle().remove(token),
        Err(Error::Stale)
    ));
}

/// Upstream: `src/sources/ping.rs`, `ping_removed` (there through a
/// transient source; here by `remove`).
///
/// Verifies: decision 0149 §4. Technique: state-transition. Oracle:
/// specification.
#[test]
fn a_ping_source_removed_is_told_no_ping_after() {
    let (mut event_loop, ping, token) = pinged();
    event_loop.handle().remove(token).expect("removed");
    ping.ping();
    let mut woken = false;
    look(&mut event_loop, &mut woken);
    assert!(!woken);
    assert_eq!(sources(&event_loop), "LoopHandle { sources: 0, .. }");
}

/// Upstream: `src/sources/ping.rs`, `ping_fired_and_removed`.
///
/// Verifies: decision 0149, amendment of 2026-12-21 (after its callback,
/// where it was pinged first). Technique: state-transition. Oracle:
/// specification.
#[test]
fn a_ping_source_pinged_then_dropped_is_called_then_leaves() {
    let (mut event_loop, ping, token) = pinged();
    ping.ping();
    drop(ping);
    let mut woken = false;
    look(&mut event_loop, &mut woken);
    assert!(woken);
    assert!(matches!(
        event_loop.handle().remove(token),
        Err(Error::Stale)
    ));
}

/// Upstream: `src/sources/ping.rs`, `ping_multiple_senders`.
///
/// Verifies: decision 0149, amendment of 2026-12-21. Technique:
/// state-transition, each clone dropped in turn. Oracle: specification.
#[test]
fn a_ping_source_stays_until_the_last_clone_of_its_ping_is_dropped() {
    let (mut event_loop, first, token) = pinged();
    let second = first.clone();
    let third = second.clone();
    let mut woken = false;
    first.ping();
    drop(first);
    look(&mut event_loop, &mut woken);
    assert!(woken);
    assert_eq!(sources(&event_loop), "LoopHandle { sources: 1, .. }");
    woken = false;
    second.ping();
    look(&mut event_loop, &mut woken);
    assert!(woken);
    drop(second);
    woken = false;
    third.ping();
    drop(third);
    look(&mut event_loop, &mut woken);
    assert!(woken);
    assert!(matches!(
        event_loop.handle().remove(token),
        Err(Error::Stale)
    ));
}

/// A loop whose data counts the firings of its timers and keeps when each
/// fired.
type Fired = Vec<(&'static str, Instant)>;

/// `duration` from now, as a timer called `name` of `event_loop`, which
/// fires once: its deadline, where an `Instant` holds it.
fn timer(event_loop: &EventLoop<Fired>, name: &'static str, duration: Duration) -> Option<Instant> {
    let deadline = Instant::now().checked_add(duration);
    event_loop
        .handle()
        .insert_source(
            Timer::from_duration(duration),
            move |_, fired: &mut Fired| {
                fired.push((name, Instant::now()));
                TimeoutAction::Drop
            },
        )
        .expect("inserted");
    deadline
}

/// Upstream: `src/sources/timer.rs`, `simple_timer`.
///
/// Verifies: decision 0149 §4 (a timer fires at its deadline). Technique:
/// boundary, its deadline. Oracle: specification -- never before it, and
/// once it is due.
#[test]
fn a_timer_fires_once_its_deadline_is_reached_and_not_before() {
    let mut event_loop = EventLoop::<Fired>::new().expect("a loop");
    // Its deadline beyond any delay: a look finds it not yet due.
    timer(&event_loop, "far", Timeout::Answer.duration());
    let near = timer(&event_loop, "near", Duration::from_millis(100)).expect("a deadline");
    let mut fired = Fired::new();
    look(&mut event_loop, &mut fired);
    assert!(fired.iter().all(|&(name, _)| name == "near"), "{fired:?}");
    until(&mut event_loop, &mut fired, |fired| !fired.is_empty());
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].0, "near");
    assert!(fired[0].1 >= near);
}

/// Upstream: `src/sources/timer.rs`, `immediate_timer`.
///
/// Verifies: decision 0149 §4. Technique: boundary, a duration of nought.
/// Oracle: specification.
#[test]
fn a_timer_of_no_duration_fires_at_the_next_dispatch() {
    let mut event_loop = EventLoop::<Fired>::new().expect("a loop");
    timer(&event_loop, "now", Duration::ZERO);
    let mut fired = Fired::new();
    look(&mut event_loop, &mut fired);
    assert_eq!(fired.len(), 1);
}

/// Upstream: `src/sources/timer.rs`, `high_precision_timer`.
///
/// Verifies: decision 0149 §4 (every timed wait ends by a timer
/// descriptor, never early). Technique: boundary, waits far shorter than
/// the timer. Oracle: specification, the deadline a lower bound.
#[test]
fn a_timer_never_fires_before_its_deadline_however_short_the_waits() {
    let mut event_loop = EventLoop::<Fired>::new().expect("a loop");
    let deadline = timer(&event_loop, "timed", Duration::from_millis(100)).expect("a deadline");
    let mut fired = Fired::new();
    let until = Instant::now() + Timeout::Answer.duration();
    while fired.is_empty() {
        assert!(Instant::now() < until, "never fired");
        event_loop
            .dispatch(Some(Duration::from_micros(10_200)), &mut fired)
            .expect("dispatched");
        // Nothing fired while the deadline was ahead.
        assert!(fired.is_empty() || Instant::now() >= deadline);
    }
    assert!(fired[0].1 >= deadline);
}

/// Upstream: `src/sources/timer.rs`, `cancel_timer`.
///
/// Verifies: decision 0149 §4 (a removed source is dropped). Technique:
/// state-transition. Oracle: specification.
#[test]
fn a_timer_removed_before_it_fired_never_fires() {
    let mut event_loop = EventLoop::<Fired>::new().expect("a loop");
    let token = event_loop
        .handle()
        .insert_source(
            Timer::from_duration(Duration::from_millis(100)),
            |_, fired: &mut Fired| {
                fired.push(("removed", Instant::now()));
                TimeoutAction::Drop
            },
        )
        .expect("inserted");
    event_loop.handle().remove(token).expect("removed");
    let mut fired = Fired::new();
    event_loop
        .dispatch(Some(Duration::from_millis(200)), &mut fired)
        .expect("dispatched");
    assert_eq!(fired, []);
}

/// Upstream: `src/sources/timer.rs`, `repeating_timer`.
///
/// Verifies: decision 0149 §4 (a timer fires again as its callback says).
/// Technique: state-transition, three firings. Oracle: specification, each
/// at least its period after the one before.
#[test]
fn a_timer_asked_to_fire_again_fires_once_each_period() {
    let period = Duration::from_millis(100);
    let mut event_loop = EventLoop::<Fired>::new().expect("a loop");
    let started = Instant::now();
    event_loop
        .handle()
        .insert_source(Timer::from_duration(period), move |_, fired: &mut Fired| {
            fired.push(("repeating", Instant::now()));
            TimeoutAction::ToDuration(period)
        })
        .expect("inserted");
    let mut fired = Fired::new();
    until(&mut event_loop, &mut fired, |fired| fired.len() >= 3);
    let mut before = started;
    for &(_, at) in &fired {
        assert!(at >= before + period, "{fired:?}");
        before = at;
    }
}

/// Upstream: `src/sources/timer.rs`, `no_overflow`.
///
/// Verifies: decision 0149 §4. Technique: boundary, a duration past what
/// an `Instant` holds. Oracle: specification, it never fires.
#[test]
fn a_timer_beyond_an_instant_never_fires_beside_one_that_does() {
    let mut event_loop = EventLoop::<Fired>::new().expect("a loop");
    timer(&event_loop, "never", Duration::MAX);
    timer(&event_loop, "soon", Duration::from_millis(50));
    let mut fired = Fired::new();
    until(&mut event_loop, &mut fired, |fired| !fired.is_empty());
    event_loop
        .dispatch(Some(Duration::from_millis(50)), &mut fired)
        .expect("dispatched");
    let names: Vec<_> = fired.iter().map(|&(name, _)| name).collect();
    assert_eq!(names, ["soon"]);
}

/// A Unix socket in a loop, its callback reading what came: the test's end
/// of the pair, and the loop.
fn unix() -> (
    EventLoop<Vec<u8>>,
    UnixStream,
    atomos_event_loop::RegistrationToken,
) {
    let event_loop = EventLoop::<Vec<u8>>::new().expect("a loop");
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let mut reader = theirs.try_clone().expect("a second descriptor");
    let token = event_loop
        .handle()
        .insert_source(
            Generic::<_, io::Error>::new(OwnedFd::from(theirs)),
            move |_, read: &mut Vec<u8>| {
                let mut bytes = [0; 10];
                let count = reader.read(&mut bytes)?;
                read.extend_from_slice(&bytes[..count]);
                Ok(PostAction::Continue)
            },
        )
        .expect("inserted");
    (event_loop, ours, token)
}

/// Upstream: `src/sources/generic.rs`, `dispatch_unix`.
///
/// Verifies: decision 0149 §4 (read interest, level-triggered). Technique:
/// state-transition. Oracle: specification.
#[test]
fn a_unix_socket_s_readiness_is_handed_to_its_callback() {
    let (mut event_loop, mut ours, _) = unix();
    let mut read = Vec::new();
    look(&mut event_loop, &mut read);
    assert_eq!(read, b"");
    ours.write_all(&[1, 2, 3, 4, 5, 6]).expect("written");
    look(&mut event_loop, &mut read);
    assert_eq!(read, [1, 2, 3, 4, 5, 6]);
}

/// Upstream: `src/sources/generic.rs`, `register_deregister_unix` (there
/// disabled and enabled; here removed, which closes the socket).
///
/// Verifies: decision 0149 §4. Technique: state-transition. Oracle:
/// observation, the peer's write refused once the socket is closed.
#[test]
fn a_unix_socket_removed_is_closed_and_told_nothing_more() {
    let (mut event_loop, mut ours, token) = unix();
    let mut read = Vec::new();
    look(&mut event_loop, &mut read);
    event_loop.handle().remove(token).expect("removed");
    assert!(ours.write_all(&[1, 2, 3]).is_err());
    look(&mut event_loop, &mut read);
    assert_eq!(read, b"");
}

/// A descriptor shared by two sources.
#[derive(Debug, Clone)]
struct Shared(Rc<UnixStream>);

impl AsFd for Shared {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// Upstream: `src/sources/generic.rs`, `duplicate_insert`.
///
/// Verifies: decision 0149 §4. Technique: partition, one open descriptor
/// inserted twice. Oracle: specification, `epoll_ctl(2)`'s `EEXIST`, and
/// the first source untouched.
#[test]
fn one_descriptor_inserted_twice_is_refused_and_the_first_stays() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let (mut ours, theirs) = UnixStream::pair().expect("a pair");
    let shared = Shared(Rc::new(theirs));
    event_loop
        .handle()
        .insert_source(
            Generic::<_, Infallible>::new(shared.clone()),
            |_, told: &mut u32| {
                *told += 1;
                Ok(PostAction::Continue)
            },
        )
        .expect("inserted");
    let refused = event_loop.handle().insert_source(
        Generic::<_, Infallible>::new(shared),
        |_, told: &mut u32| {
            *told += 10;
            Ok(PostAction::Continue)
        },
    );
    assert!(matches!(
        refused,
        Err(Error::Kernel {
            call: "epoll_ctl",
            errno: Errno::EXIST
        })
    ));
    ours.write_all(b"x").expect("written");
    let mut told = 0;
    look(&mut event_loop, &mut told);
    assert_eq!(told, 1);
}

/// What a channel's source handed over: how many values, and whether its
/// end.
type Counted = (usize, bool);

/// A loop with a channel of `bound` in it, its callback counting.
fn counting(bound: usize) -> (EventLoop<Counted>, atomos_event_loop::Sender<()>) {
    let event_loop = EventLoop::<Counted>::new().expect("a loop");
    let (sender, source) =
        channel(NonZeroUsize::new(bound).expect("not nought")).expect("a channel");
    event_loop
        .handle()
        .insert_source(source, |received, counted: &mut Counted| match received {
            Received::Value(()) => counted.0 += 1,
            Received::Closed => counted.1 = true,
        })
        .expect("inserted");
    (event_loop, sender)
}

/// Upstream: `src/sources/channel.rs`, `basic_sync_channel`.
///
/// Verifies: decision 0149, amendment of 2026-12-21 (a bounded channel; a
/// send into a full one refused; its end told once everything sent was).
/// Technique: state-transition. Oracle: specification.
#[test]
fn a_bounded_channel_hands_over_its_values_and_then_its_end() {
    let (mut event_loop, sender) = counting(2);
    let mut counted = (0, false);
    look(&mut event_loop, &mut counted);
    assert_eq!(counted, (0, false));
    sender.send(()).expect("sent");
    sender.send(()).expect("sent");
    assert_eq!(sender.send(()), Err(Refused::Full(())));
    look(&mut event_loop, &mut counted);
    assert_eq!(counted, (2, false));
    sender.send(()).expect("sent");
    drop(sender);
    look(&mut event_loop, &mut counted);
    assert_eq!(counted, (3, true));
}

/// Upstream: `src/sources/channel.rs`, `test_more_than_1024` (there an
/// unbounded channel handing over 1,024 at a dispatch; here every channel
/// has a bound, the most it hands over at one).
///
/// Verifies: decision 0149, amendment of 2026-12-21 (at most the bound at
/// one dispatch). Technique: boundary, the bound and one past it. Oracle:
/// specification.
#[test]
fn a_channel_hands_over_at_most_its_bound_at_one_dispatch() {
    let (mut event_loop, sender) = counting(1024);
    for _ in 0..1024 {
        sender.send(()).expect("sent");
    }
    assert_eq!(sender.send(()), Err(Refused::Full(())));
    let mut counted = (0, false);
    look(&mut event_loop, &mut counted);
    assert_eq!(counted, (1024, false));
    sender.send(()).expect("room again");
    look(&mut event_loop, &mut counted);
    assert_eq!(counted, (1025, false));
}

/// Upstream: `src/loop_logic.rs`, `insert_bad_source` (there a number no
/// descriptor has; here `Generic` holds an open descriptor by its type, so
/// the bad source is one epoll cannot watch: a regular file).
///
/// Verifies: decision 0149 §4 (every failure returned). Technique:
/// partition, a descriptor epoll refuses. Oracle: specification,
/// `epoll_ctl(2)`'s `EPERM`.
#[test]
fn a_descriptor_epoll_cannot_watch_is_refused_and_not_inserted() {
    let event_loop = EventLoop::<()>::new().expect("a loop");
    let directory = tempfile::tempdir().expect("a directory");
    let file = std::fs::File::create(directory.path().join("file")).expect("a file");
    let refused = event_loop
        .handle()
        .insert_source(Generic::<_, Infallible>::new(file), |_, ()| {
            Ok(PostAction::Continue)
        });
    assert!(matches!(
        refused,
        Err(Error::Kernel {
            call: "epoll_ctl",
            errno: Errno::PERM
        })
    ));
    assert_eq!(sources(&event_loop), "LoopHandle { sources: 0, .. }");
}

/// Upstream: `src/loop_logic.rs`, `invalid_token`.
///
/// Verifies: decision 0149 §4 (a registration token of no source).
/// Technique: state-transition. Oracle: specification.
#[test]
fn the_token_of_a_source_that_left_is_refused() {
    let (mut event_loop, ping, token) = pinged();
    drop(ping);
    let mut woken = false;
    look(&mut event_loop, &mut woken);
    assert!(matches!(
        event_loop.handle().remove(token),
        Err(Error::Stale)
    ));
}

/// Upstream: `src/loop_logic.rs`, `insert_source_no_interest` (there an
/// empty interest; here a descriptor watched for its hang-up alone).
///
/// Verifies: decision 0149 §4. Technique: partition. Oracle:
/// specification.
#[test]
fn a_descriptor_watched_for_its_hang_up_alone_is_inserted() {
    let event_loop = EventLoop::<()>::new().expect("a loop");
    let (reader, _writer) = io::pipe().expect("a pipe");
    let inserted = event_loop.handle().insert_source(
        Generic::<_, Infallible>::hang_up(OwnedFd::from(reader)),
        |_, ()| Ok(PostAction::Continue),
    );
    assert!(inserted.is_ok());
}

/// A descriptor its source pauses and resumes as the test asks, by a ping
/// of its own that it hears while the descriptor is paused: the pause and
/// resumption a `Generic` has in place of an interest changed.
struct Pausable {
    descriptor: Generic<OwnedFd, io::Error>,
    control: PingSource,
    /// Paused for `true`, resumed for `false`, at the control's next ping.
    asked: Rc<RefCell<Option<bool>>>,
}

impl EventSource for Pausable {
    type Event = ();
    type Ret = io::Result<PostAction>;
    type Error = io::Error;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> io::Result<PostAction>
    where
        F: FnMut(()) -> io::Result<PostAction>,
    {
        let mut controlled = false;
        self.control
            .process_events(readiness, token, |()| controlled = true)?;
        if controlled {
            match self.asked.borrow_mut().take() {
                Some(true) => self.descriptor.pause(),
                Some(false) => self.descriptor.resume(),
                None => return Ok(PostAction::Continue),
            }
            return Ok(PostAction::Reregister);
        }
        self.descriptor
            .process_events(readiness, token, |_| callback(()))
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.control.register(poll, tokens)?;
        self.descriptor.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.control.reregister(poll, tokens)?;
        self.descriptor.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.control.unregister(poll)?;
        self.descriptor.unregister(poll)
    }
}

/// A loop of a [`Pausable`] Unix socket, whose callback counts: the loop,
/// the socket's other end, what asks a pause or a resumption, and the ping
/// that carries the ask.
fn pausable() -> (
    EventLoop<u32>,
    UnixStream,
    Rc<RefCell<Option<bool>>>,
    atomos_event_loop::Ping,
) {
    let event_loop = EventLoop::<u32>::new().expect("a loop");
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let asked = Rc::new(RefCell::new(None));
    let (ping, control) = make_ping().expect("a ping");
    event_loop
        .handle()
        .insert_source(
            Pausable {
                descriptor: Generic::new(OwnedFd::from(ours)),
                control,
                asked: Rc::clone(&asked),
            },
            |(), told: &mut u32| {
                *told += 1;
                Ok(PostAction::Continue)
            },
        )
        .expect("inserted");
    (event_loop, theirs, asked, ping)
}

/// Upstream: `src/loop_logic.rs`, `change_interests` (there the interest
/// changed between reading and writing; here the source paused).
///
/// Verifies: decision 0149 §4 (a paused `Generic` leaves the epoll set).
/// Technique: state-transition. Oracle: specification.
#[test]
fn a_paused_descriptor_is_told_nothing_though_it_has_something_to_read() {
    let (mut event_loop, theirs, asked, ping) = pausable();
    let mut told = 0;
    look(&mut event_loop, &mut told);
    assert_eq!(told, 0);
    (&theirs).write_all(&[1]).expect("written");
    look(&mut event_loop, &mut told);
    assert_eq!(told, 1);
    *asked.borrow_mut() = Some(true);
    ping.ping();
    look(&mut event_loop, &mut told);
    // Paused, though unread.
    let paused = told;
    look(&mut event_loop, &mut told);
    look(&mut event_loop, &mut told);
    assert_eq!(told, paused);
}

/// Upstream: `src/loop_logic.rs`, `disarm_rearm` (there disabled and
/// enabled; here paused and resumed by its source).
///
/// Verifies: decision 0149 §4. Technique: state-transition, the readiness
/// that came while the source was paused. Oracle: specification, level
/// triggering: it is told once the source is watched again.
#[test]
fn a_readiness_that_came_while_a_source_was_paused_is_told_once_it_resumes() {
    let (mut event_loop, theirs, asked, ping) = pausable();
    *asked.borrow_mut() = Some(true);
    ping.ping();
    let mut told = 0;
    look(&mut event_loop, &mut told);
    (&theirs).write_all(&[1]).expect("written");
    look(&mut event_loop, &mut told);
    assert_eq!(told, 0);
    *asked.borrow_mut() = Some(false);
    ping.ping();
    // Resumed in this dispatch, after its wait: told at the next.
    look(&mut event_loop, &mut told);
    assert_eq!(told, 0);
    look(&mut event_loop, &mut told);
    assert_eq!(told, 1);
}

/// Two pings as one source, each telling its own events by its token.
struct Double {
    first: PingSource,
    second: PingSource,
}

impl EventSource for Double {
    type Event = u32;
    type Ret = ();
    type Error = io::Error;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> io::Result<PostAction>
    where
        F: FnMut(u32),
    {
        self.first
            .process_events(readiness, token, |()| callback(1))?;
        self.second
            .process_events(readiness, token, |()| callback(2))?;
        Ok(PostAction::Continue)
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.first.register(poll, tokens)?;
        self.second.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.first.reregister(poll, tokens)?;
        self.second.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.first.unregister(poll)?;
        self.second.unregister(poll)
    }
}

/// Upstream: `src/loop_logic.rs`, `multiple_tokens`.
///
/// Verifies: decision 0149 §2 (composed sources tell their parts apart by
/// tokens). Technique: combinatorial, each part alone and both. Oracle:
/// specification.
#[test]
fn a_source_of_two_parts_tells_each_part_s_events_by_its_token() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let (first, first_source) = make_ping().expect("a ping");
    let (second, second_source) = make_ping().expect("a ping");
    event_loop
        .handle()
        .insert_source(
            Double {
                first: first_source,
                second: second_source,
            },
            |part, sum: &mut u32| *sum += part,
        )
        .expect("inserted");
    let mut sum = 0;
    first.ping();
    look(&mut event_loop, &mut sum);
    assert_eq!(sum, 1);
    sum = 0;
    second.ping();
    look(&mut event_loop, &mut sum);
    assert_eq!(sum, 2);
    sum = 0;
    first.ping();
    second.ping();
    look(&mut event_loop, &mut sum);
    assert_eq!(sum, 3);
}

/// Data that borrows: what the dispatch hands every callback.
struct Borrowing<'a>(&'a std::sync::mpsc::Sender<()>);

/// Upstream: `src/loop_logic.rs`, `non_static_data`.
///
/// Verifies: decision 0149 §4 (sources and callbacks are `'static`; the
/// data is not). Technique: scenario. Oracle: specification.
#[test]
fn a_loop_s_data_may_borrow() {
    let (sender, receiver) = std::sync::mpsc::channel();
    {
        let mut borrowing = Borrowing(&sender);
        let mut event_loop = EventLoop::<Borrowing<'_>>::new().expect("a loop");
        let (ping, source) = make_ping().expect("a ping");
        event_loop
            .handle()
            .insert_source(source, |(), borrowing: &mut Borrowing<'_>| {
                borrowing.0.send(()).expect("sent");
            })
            .expect("inserted");
        ping.ping();
        look(&mut event_loop, &mut borrowing);
    }
    assert_eq!(receiver.try_recv(), Ok(()));
}

/// Upstream: `src/loop_logic.rs`, `reuse` (there the timer removes itself
/// by its token; here by what it returns).
///
/// Verifies: decision 0149 §4 (a source inserted by a callback). Technique:
/// scenario. Oracle: specification.
#[test]
fn a_timer_s_callback_inserts_a_timer_that_fires_in_its_place() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let handle = event_loop.handle();
    event_loop
        .handle()
        .insert_source(
            Timer::from_duration(Duration::from_millis(50)),
            move |_, _: &mut u32| {
                handle
                    .insert_source(Timer::from_duration(Duration::ZERO), |_, last: &mut u32| {
                        *last = 2;
                        TimeoutAction::Drop
                    })
                    .expect("inserted");
                TimeoutAction::Drop
            },
        )
        .expect("inserted");
    let mut last = 1;
    until(&mut event_loop, &mut last, |last| *last == 2);
}

/// A source that asks for one token more than a registration has.
struct Many;

impl EventSource for Many {
    type Event = ();
    type Ret = ();
    type Error = Infallible;

    fn process_events<F>(&mut self, _: Readiness, _: Token, _: F) -> Result<PostAction, Infallible>
    where
        F: FnMut(()),
    {
        Ok(PostAction::Continue)
    }

    fn register(&mut self, _: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        for _ in 0..=u32::from(u16::MAX) + 1 {
            tokens.token()?;
        }
        Ok(())
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.register(poll, tokens)
    }

    fn unregister(&mut self, _: &mut Poll) -> Result<(), Error> {
        Ok(())
    }
}

/// Upstream: `src/token.rs`, `overflow_subid` (there a panic; here an
/// error).
///
/// Verifies: decision 0149 §4 ("tokens never panic"). Technique: boundary,
/// one part past the last. Oracle: specification.
#[test]
fn a_source_that_asks_for_more_parts_than_a_token_numbers_is_refused() {
    let event_loop = EventLoop::<()>::new().expect("a loop");
    let refused = event_loop.handle().insert_source(Many, |(), ()| {});
    assert!(matches!(
        refused,
        Err(Error::Exhausted {
            what: "part of a source"
        })
    ));
    assert_eq!(sources(&event_loop), "LoopHandle { sources: 0, .. }");
}
