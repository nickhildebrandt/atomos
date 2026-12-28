// SPDX-License-Identifier: Apache-2.0

//! Telling systemd how a service is (`sd_notify(3)`, of `sd-daemon(3)`
//! like the priorities): ready once it does what it is for -- the keyring
//! once the vault is open, the ingress program's clients once the table is
//! told -- so that whatever waits for it waits for that; alive, for a
//! service systemd watches (`WATCHDOG=1`); and a status line `systemctl
//! status` shows. [`Systemd`] is systemd as a service's unit names it, the
//! [`Supervisor`] each service tells; [`Told`] is the one a test's service
//! tells, which keeps every state for the test to read. The two are the
//! trait's only implementations.
//!
//! The protocol is one datagram to the socket systemd names in
//! `NOTIFY_SOCKET`, a path or, after an `@`, a name in the abstract
//! namespace: the one thing this crate writes itself ([`notify_with`]),
//! with the descriptors that go beside it where systemd is to keep them
//! across a restart (`FDSTORE=1`). What it kept is handed back at the
//! next start, read by [`inherited`]: the one reader of
//! `sd_listen_fds_with_names(3)`'s variables.

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_syscall::net::SocketAddrUnix;

/// Sends `state` -- lines such as `READY=1` or `STATUS=...` -- to `socket`,
/// the value of `NOTIFY_SOCKET`. Without one, as when the program is not run
/// by systemd, there is nobody to tell and nothing is sent.
///
/// # Errors
///
/// Where the socket is not one, or the datagram was not sent.
pub fn notify(socket: Option<&str>, state: &str) -> Result<(), io::Error> {
    notify_with(socket, state, &[])
}

/// Sends `state` to `socket`, as [`notify`], with `descriptors` beside it
/// -- what systemd is to keep in the unit's store, where `state` says
/// `FDSTORE=1` and the name they are kept under (`FDNAME=`).
///
/// # Errors
///
/// Where the socket is not one, or the datagram was not sent. A datagram
/// sent is not a descriptor kept: systemd lets one go unsaid where the
/// unit keeps none, or no more, or where the sender is not a process the
/// unit lets tell it (`NotifyAccess=`).
pub fn notify_with(
    socket: Option<&str>,
    state: &str,
    descriptors: &[BorrowedFd<'_>],
) -> Result<(), io::Error> {
    let Some(socket) = socket.filter(|socket| !socket.is_empty()) else {
        return Ok(());
    };
    let address = match socket.strip_prefix('@') {
        Some(name) => SocketAddrUnix::new_abstract_name(name.as_bytes())?,
        None => SocketAddrUnix::new(socket)?,
    };
    atomos_syscall::net::sendmsg_to(
        &UnixDatagram::unbound()?,
        state.as_bytes(),
        descriptors,
        &address,
    )?;
    Ok(())
}

/// Why the descriptors systemd handed in could not be taken: the names
/// they were handed under, and what the kernel answered.
#[derive(Debug, thiserror::Error)]
#[error("the descriptors systemd handed in could not be taken")]
pub struct NotTaken {
    /// The names `LISTEN_FDNAMES` gave them, one a descriptor.
    pub names: Vec<String>,
    /// What the kernel answered.
    #[source]
    pub error: io::Error,
}

/// The descriptors systemd handed in at the start, each with its name, as
/// `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` say them
/// (`sd_listen_fds_with_names(3)`): none where they name another process
/// than `ours`, or no count. Taken by `atomos-syscall`'s `take_inherited`,
/// which a program calls once, before it opens any descriptor of its own;
/// a name not given is empty.
///
/// # Errors
///
/// [`NotTaken`], with the names, where they cannot be taken: what systemd
/// holds is then not known, and the caller decides what that means.
pub fn inherited(
    pid: Option<&str>,
    count: Option<&str>,
    names: Option<&str>,
    ours: u32,
) -> Result<Vec<(String, OwnedFd)>, NotTaken> {
    if pid != Some(ours.to_string().as_str()) {
        return Ok(Vec::new());
    }
    let Some(count) = count.and_then(|count| count.parse::<usize>().ok()) else {
        return Ok(Vec::new());
    };
    let names: Vec<String> = names
        .unwrap_or_default()
        .split(':')
        .take(count)
        .map(str::to_owned)
        .collect();
    match atomos_syscall::io::take_inherited(count) {
        Ok(descriptors) => Ok(descriptors
            .into_iter()
            .enumerate()
            .map(|(index, descriptor)| (names.get(index).cloned().unwrap_or_default(), descriptor))
            .collect()),
        Err(errno) => Err(NotTaken {
            names,
            error: io::Error::from(errno),
        }),
    }
}

/// What systemd is told of a service, and how often it is to hear that
/// the service is alive: [`Systemd`] in the service, [`Told`] in a test.
///
/// The trait is sealed (the Rust API guidelines' C-SEALED): those two are
/// its implementations, and no other crate writes a third -- a test's
/// systemd is [`Told`], a service that tells nobody [`Systemd::default`].
/// Outside this crate the compiler refuses one:
///
/// ```compile_fail
/// struct Quiet;
///
/// impl atomos_journal::notify::Supervisor for Quiet {
///     fn tell(&mut self, _state: &str) {}
///
///     fn watchdog(&self) -> Option<std::time::Duration> {
///         None
///     }
/// }
/// ```
///
/// The same text compiles where the seal is in reach -- in this module's
/// tests, which hold the two texts equal -- so the block above fails for
/// the seal and nothing else.
pub trait Supervisor: sealed::Sealed {
    /// `state` told: `READY=1`, `WATCHDOG=1`.
    fn tell(&mut self, state: &str);

    /// How long systemd waits to hear that it is alive, where it watches.
    fn watchdog(&self) -> Option<Duration>;
}

/// systemd, as the service's unit names it: `NOTIFY_SOCKET` and
/// `WATCHDOG_USEC`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Systemd {
    /// The socket it is told on, none where nobody listens.
    pub socket: Option<String>,
    /// How long it waits to hear that the service is alive.
    pub watchdog: Option<Duration>,
}

impl Systemd {
    /// As the environment the process was started in names it.
    #[must_use]
    pub fn of_the_process() -> Self {
        Self::named(
            std::env::var("NOTIFY_SOCKET").ok(),
            std::env::var("WATCHDOG_USEC").ok().as_deref(),
        )
    }

    /// As `socket` and `watchdog`, `NOTIFY_SOCKET`'s and `WATCHDOG_USEC`'s
    /// values, name it: a watchdog of microseconds, none where it is not a
    /// number above nought.
    fn named(socket: Option<String>, watchdog: Option<&str>) -> Self {
        Self {
            socket,
            watchdog: watchdog
                .and_then(|micros| micros.parse().ok())
                .filter(|micros| *micros > 0)
                .map(Duration::from_micros),
        }
    }
}

impl Supervisor for Systemd {
    fn tell(&mut self, state: &str) {
        // A word systemd does not take is the watchdog's to notice.
        let _ = notify(self.socket.as_deref(), state);
    }

    fn watchdog(&self) -> Option<Duration> {
        self.watchdog
    }
}

impl sealed::Sealed for Systemd {}

/// systemd as a test plays it: every state it is told kept, in order, for
/// the test to read while the service runs on another thread and after it
/// ended; and the watchdog it was made with given back. A copy is the same
/// systemd: the service tells one, the test reads another.
///
/// ```
/// use atomos_journal::notify::{Supervisor as _, Told};
/// use atomos_testkit::timeout::Timeout;
///
/// let told = Told::default();
/// let mut service = told.clone();
/// let serving = std::thread::spawn(move || {
///     service.tell("READY=1");
///     service.tell("STOPPING=1");
/// });
/// let ready = told.awaited("READY=1", Timeout::Answer.duration())?;
/// assert_eq!(ready.first().map(String::as_str), Some("READY=1"));
/// serving.join().expect("the service");
/// assert_eq!(told.states(), ["READY=1", "STOPPING=1"]);
/// # Ok::<(), atomos_journal::notify::NotTold>(())
/// ```
#[derive(Debug, Clone, Default)]
pub struct Told {
    /// What it was told, in order, and the waiters woken by each state.
    heard: Arc<(Mutex<Vec<String>>, Condvar)>,
    /// How long it waits to hear that the service is alive, where it
    /// watches.
    watchdog: Option<Duration>,
}

impl Told {
    /// systemd watching with `watchdog`; [`Told::default`] watches not.
    #[must_use]
    pub fn watched(watchdog: Duration) -> Self {
        Self {
            heard: Arc::default(),
            watchdog: Some(watchdog),
        }
    }

    /// Every state told so far, in order.
    #[must_use]
    pub fn states(&self) -> Vec<String> {
        let (states, _) = &*self.heard;
        states
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Waits until `state` was told, within `within` -- a test's timeout
    /// category's duration: every state told by then, in order.
    ///
    /// # Errors
    ///
    /// [`NotTold`], where `state` was not told by then.
    pub fn awaited(&self, state: &str, within: Duration) -> Result<Vec<String>, NotTold> {
        self.awaited_where(state, within, |states| {
            states.iter().any(|told| told == state)
        })
    }

    /// Waits until `done` holds of the states told, looked at now and
    /// again as each state is told, within `within`, one deadline for the
    /// whole wait: every state told by then, in order. `done` looks at a
    /// copy of the states with the lock let go, so that it may read this
    /// systemd itself or tell it through another copy; a state told while
    /// it looks is looked at at once.
    ///
    /// # Errors
    ///
    /// [`NotTold`], saying `what` was waited for, where `done` does not
    /// hold by then.
    pub fn awaited_where(
        &self,
        what: &str,
        within: Duration,
        mut done: impl FnMut(&[String]) -> bool,
    ) -> Result<Vec<String>, NotTold> {
        let started = Instant::now();
        let (states, woken) = &*self.heard;
        loop {
            let seen = states
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            // Decided by `done` alone, looked at after every wake: a wake
            // that is no state told, or one of a poisoned lock, is looked
            // at again.
            if done(&seen) {
                return Ok(seen);
            }
            let left = within.saturating_sub(started.elapsed());
            if left.is_zero() {
                return Err(NotTold {
                    what: what.to_owned(),
                    within,
                    states: seen,
                });
            }
            let held = states.lock().unwrap_or_else(PoisonError::into_inner);
            // States are only ever added: as many as were seen is none told
            // since, and the wait is for the next.
            if held.len() == seen.len() {
                drop(
                    woken
                        .wait_timeout(held, left)
                        .unwrap_or_else(PoisonError::into_inner),
                );
            }
        }
    }
}

impl Supervisor for Told {
    fn tell(&mut self, state: &str) {
        let (states, woken) = &*self.heard;
        states
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(state.to_owned());
        woken.notify_all();
    }

    fn watchdog(&self) -> Option<Duration> {
        self.watchdog
    }
}

impl sealed::Sealed for Told {}

/// A wait of [`Told`]'s that ended at its bound: what it waited for, how
/// long, and every state told by then.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("waited {within:?} in vain for {what}, told {states:?}")]
pub struct NotTold {
    /// What was waited for: a state, or what a condition asked.
    pub what: String,
    /// How long.
    pub within: Duration,
    /// Every state told by then, in order.
    pub states: Vec<String>,
}

/// The seal: a trait no code outside this module can name, so none can
/// implement [`Supervisor`].
mod sealed {
    /// Implemented by [`super::Systemd`] and [`super::Told`], and by
    /// nothing else.
    pub trait Sealed {}
}

/// The shortest beat [`Heartbeat`] keeps, whatever the watchdog: a
/// millisecond, so that a watchdog of a microsecond is no loop that never
/// waits.
pub const SHORTEST_BEAT: Duration = Duration::from_millis(1);

/// A watched service's sign of life, told from the loop that does its work
/// (`WATCHDOG=1`): every half of the time systemd waits for one, as
/// `sd_watchdog_enabled(3)` asks, so that a loop that waits at most until
/// the next beat is due ([`Heartbeat::due_in`]) and tells it once it is
/// ([`Heartbeat::beat`]) is never taken for hung -- and one that hangs,
/// never told again, is. Where nothing watches, nothing is told and no
/// wait is cut short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heartbeat {
    /// Half the watchdog's time, [`SHORTEST_BEAT`] at the least; none where
    /// nothing watches.
    every: Option<Duration>,
    /// When it was last told, or the loop began.
    told: Instant,
}

impl Heartbeat {
    /// The beat of `supervisor`'s watchdog, from `now` on.
    #[must_use]
    pub fn of(supervisor: &dyn Supervisor, now: Instant) -> Self {
        Self {
            every: supervisor
                .watchdog()
                .map(|watchdog| (watchdog / 2).max(SHORTEST_BEAT)),
            told: now,
        }
    }

    /// Every how long it tells, none where nothing watches.
    #[must_use]
    pub fn every(&self) -> Option<Duration> {
        self.every
    }

    /// How long from `now` the loop may wait before the next beat is due:
    /// nothing where one is due, none where nothing watches.
    #[must_use]
    pub fn due_in(&self, now: Instant) -> Option<Duration> {
        self.every
            .map(|every| (self.told + every).saturating_duration_since(now))
    }

    /// `longest`, the loop's own wait, cut to the next beat where one comes
    /// first.
    #[must_use]
    pub fn within(&self, longest: Duration, now: Instant) -> Duration {
        self.due_in(now).map_or(longest, |due| due.min(longest))
    }

    /// `WATCHDOG=1` told `supervisor` where a beat is due at `now`; whether
    /// it was.
    pub fn beat(&mut self, supervisor: &mut dyn Supervisor, now: Instant) -> bool {
        if self.due_in(now).is_some_and(|due| due.is_zero()) {
            supervisor.tell("WATCHDOG=1");
            self.told = now;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use atomos_testkit::timeout::Timeout;

    use super::{
        Heartbeat, NotTold, SHORTEST_BEAT, Supervisor, Systemd, Told, inherited, notify,
        notify_with,
    };

    // twin: begin
    struct Quiet;

    impl super::Supervisor for Quiet {
        fn tell(&mut self, _state: &str) {}

        fn watchdog(&self) -> Option<std::time::Duration> {
            None
        }
    }
    // twin: end

    impl super::sealed::Sealed for Quiet {}

    /// The trait's text of the refused example, and the twin's text, each
    /// line without its indentation, the example's path as the twin names
    /// the trait.
    fn texts() -> (String, String) {
        let source = include_str!("notify.rs");
        let example: Vec<&str> = source
            .lines()
            .skip_while(|line| *line != "/// ```compile_fail")
            .skip(1)
            .take_while(|line| *line != "/// ```")
            .map(|line| line.strip_prefix("///").unwrap_or(line).trim_start())
            .collect();
        let twin: Vec<&str> = source
            .lines()
            .skip_while(|line| line.trim() != "// twin: begin")
            .skip(1)
            .take_while(|line| line.trim() != "// twin: end")
            .map(str::trim_start)
            .collect();
        (
            example
                .join("\n")
                .replace("atomos_journal::notify::Supervisor", "super::Supervisor"),
            twin.join("\n"),
        )
    }

    /// Verifies: M0.271. Technique: syntax. Oracle: specification.
    ///
    /// The refused example against its twin, by the Rust API guidelines'
    /// C-SEALED: the implementation the compiler refuses outside this
    /// crate is the text that compiles inside it, the seal the one
    /// difference -- so it fails for the seal, never for a slip of its own.
    #[test]
    fn the_refused_supervisor_is_the_twin_that_compiles_where_the_seal_is_in_reach() {
        let (example, twin) = texts();
        assert_eq!(example, twin);
        assert_eq!(twin.lines().count(), 9);
        let mut quiet = Quiet;
        quiet.tell("READY=1");
        assert_eq!(quiet.watchdog(), None);
    }

    /// Verifies: M0.271. Technique: state-transition. Oracle: specification.
    ///
    /// A service on another thread tells three states, one at a time as
    /// the test asks; the test waits for each, reads them while it runs and
    /// after it ended, in the order `sd_notify(3)` tells them.
    #[test]
    fn told_keeps_each_state_in_order_across_threads() {
        let told = Told::default();
        let mut service = told.clone();
        let (next, asked) = mpsc::channel::<&'static str>();
        let serving = std::thread::spawn(move || {
            for state in asked {
                service.tell(state);
            }
        });
        assert_eq!(told.states(), Vec::<String>::new());
        next.send("READY=1").expect("the service");
        assert_eq!(
            told.awaited("READY=1", Timeout::Answer.duration()),
            Ok(vec!["READY=1".to_owned()])
        );
        next.send("STATUS=open").expect("the service");
        next.send("WATCHDOG=1").expect("the service");
        let beaten = told
            .awaited_where(
                "two states after READY",
                Timeout::Answer.duration(),
                |states| states.len() == 3,
            )
            .expect("told");
        assert_eq!(beaten, ["READY=1", "STATUS=open", "WATCHDOG=1"]);
        drop(next);
        serving.join().expect("the service");
        // A state told already is no wait: the states as they stand.
        assert_eq!(
            told.awaited("STATUS=open", Duration::ZERO),
            Ok(vec![
                "READY=1".to_owned(),
                "STATUS=open".to_owned(),
                "WATCHDOG=1".to_owned()
            ])
        );
        assert_eq!(told.states(), ["READY=1", "STATUS=open", "WATCHDOG=1"]);
    }

    /// Verifies: M0.271. Technique: boundary. Oracle: specification.
    ///
    /// A wait whose state never comes, with nothing told and with another
    /// state told: it ends at its bound, not before, and says what it
    /// waited for, how long and what was told.
    #[test]
    fn a_wait_ends_at_its_bound_and_says_what_was_told() {
        // The bound under test: the wait ends there, a deadline of the
        // test's own rather than a category's.
        let within = Duration::from_millis(40);
        let told = Told::default();
        let started = Instant::now();
        let refused = told.awaited("READY=1", within).expect_err("never told");
        assert!(started.elapsed() >= within, "{:?}", started.elapsed());
        assert_eq!(
            refused,
            NotTold {
                what: "READY=1".to_owned(),
                within,
                states: Vec::new(),
            }
        );
        let mut service = told.clone();
        service.tell("STATUS=opening");
        let refused = told
            .awaited_where("two states", within, |states| states.len() == 2)
            .expect_err("one told");
        assert_eq!(refused.states, ["STATUS=opening"]);
        assert_eq!(
            refused.to_string(),
            "waited 40ms in vain for two states, told [\"STATUS=opening\"]"
        );
    }

    /// Verifies: M0.271. Technique: state-transition. Oracle: specification.
    ///
    /// A condition that reads the systemd it waits on, and one that tells
    /// it through another copy while it looks: neither waits on itself,
    /// and the state told while it looked is looked at at once.
    #[test]
    fn a_condition_may_read_and_tell_the_systemd_it_waits_on() {
        let told = Told::default();
        let mut telling = told.clone();
        let heard = told
            .awaited_where(
                "a state told while looking",
                Timeout::Answer.duration(),
                |states| {
                    if states.is_empty() {
                        telling.tell("READY=1");
                    }
                    told.states().len() == 1 && states.len() == 1
                },
            )
            .expect("told while it looked");
        assert_eq!(heard, ["READY=1"]);
    }

    /// Verifies: M0.271. Technique: partition. Oracle: specification.
    ///
    /// Unwatched and watched, and a copy: the watchdog it was made with.
    #[test]
    fn told_gives_back_the_watchdog_it_was_made_with() {
        assert_eq!(Told::default().watchdog(), None);
        let watched = Told::watched(Duration::from_millis(40));
        assert_eq!(watched.watchdog(), Some(Duration::from_millis(40)));
        assert_eq!(watched.clone().watchdog(), Some(Duration::from_millis(40)));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M0.271. Technique: property. Oracle: invariant.
        ///
        /// Any sequence of states, told from another thread: each state
        /// read back once, in the order told, by the wait for the whole and
        /// by the reading after the end.
        #[test]
        fn every_sequence_told_is_read_back_whole_and_in_order(
            sequence in proptest::collection::vec("[A-Z]{1,8}=[ -~]{0,12}", 0..16),
        ) {
            let told = Told::default();
            let mut service = told.clone();
            let telling = sequence.clone();
            let serving = std::thread::spawn(move || {
                for state in &telling {
                    service.tell(state);
                }
            });
            let count = sequence.len();
            let heard = told
                .awaited_where("the whole sequence", Timeout::Answer.duration(), |states| {
                    states.len() == count
                })
                .expect("told");
            serving.join().expect("the service");
            proptest::prop_assert_eq!(&heard, &sequence);
            proptest::prop_assert_eq!(told.states(), sequence);
        }
    }

    /// Requirement: D-20261224-1434-20 item 1 -- a watched loop tells
    /// systemd it is alive every half of the watchdog's time
    /// (`sd_watchdog_enabled(3)`), and nothing where nothing watches.
    /// Technique: boundary values around the beat -- just before it, at
    /// it, a watchdog shorter than the shortest beat. Oracle: the beat
    /// computed by hand.
    #[test]
    fn a_beat_is_told_at_half_the_watchdog_and_not_before() {
        let start = Instant::now();
        let mut systemd = Told::watched(Duration::from_secs(10));
        let mut heartbeat = Heartbeat::of(&systemd, start);
        assert_eq!(heartbeat.every(), Some(Duration::from_secs(5)));
        assert_eq!(heartbeat.due_in(start), Some(Duration::from_secs(5)));
        assert_eq!(
            heartbeat.within(Duration::from_mins(1), start),
            Duration::from_secs(5)
        );
        assert_eq!(
            heartbeat.within(Duration::from_secs(2), start),
            Duration::from_secs(2),
            "a wait of the loop's own shorter than the beat is its own"
        );
        let early = start + Duration::from_millis(4_999);
        assert!(!heartbeat.beat(&mut systemd, early));
        assert_eq!(systemd.states(), Vec::<String>::new());
        let due = start + Duration::from_secs(5);
        assert_eq!(heartbeat.due_in(due), Some(Duration::ZERO));
        assert!(heartbeat.beat(&mut systemd, due));
        assert_eq!(systemd.states(), ["WATCHDOG=1"]);
        // The next is due a beat after the last told.
        assert_eq!(heartbeat.due_in(due), Some(Duration::from_secs(5)));
        // Late is told at once, and counted from then.
        let late = due + Duration::from_secs(9);
        assert!(heartbeat.beat(&mut systemd, late));
        assert_eq!(heartbeat.due_in(late), Some(Duration::from_secs(5)));
        // A watchdog of a microsecond beats every millisecond.
        let short = Told::watched(Duration::from_micros(1));
        assert_eq!(Heartbeat::of(&short, start).every(), Some(SHORTEST_BEAT));
    }

    /// Equivalence partition: nothing watches -- no beat, no wait cut, and
    /// nothing told however long the loop runs.
    #[test]
    fn where_nothing_watches_nothing_is_told_and_no_wait_is_cut() {
        let start = Instant::now();
        let mut unwatched = Told::default();
        let mut heartbeat = Heartbeat::of(&unwatched, start);
        assert_eq!(heartbeat.every(), None);
        assert_eq!(heartbeat.due_in(start), None);
        assert_eq!(
            heartbeat.within(Duration::from_hours(1), start),
            Duration::from_hours(1)
        );
        assert!(!heartbeat.beat(&mut unwatched, start + Duration::from_hours(9)));
        assert_eq!(unwatched.states(), Vec::<String>::new());
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Property: a loop that waits at most `within` its own wait and
        /// beats after each wait tells systemd it is alive at least once
        /// every watchdog's time -- the two never further apart than half
        /// the watchdog plus the loop's own work -- whatever its waits.
        #[test]
        fn a_loop_that_waits_within_the_beat_is_never_taken_for_hung(
            watchdog_ms in 2_u64..120_000,
            waits in proptest::collection::vec(0_u64..300_000, 1..64),
            work_ms in 0_u64..1_000,
        ) {
            let watchdog = Duration::from_millis(watchdog_ms);
            let work = Duration::from_millis(work_ms).min(watchdog / 2);
            let mut systemd = Told::watched(watchdog);
            let start = Instant::now();
            let mut heartbeat = Heartbeat::of(&systemd, start);
            let mut now = start;
            let mut last = start;
            for wait in waits {
                now += heartbeat.within(Duration::from_millis(wait), now);
                if heartbeat.beat(&mut systemd, now) {
                    proptest::prop_assert!(now - last <= watchdog / 2 + work);
                    last = now;
                }
                // The loop's own work, between its waits.
                now += work;
            }
            proptest::prop_assert!(now - last <= watchdog);
        }
    }

    #[test]
    fn nobody_to_tell_is_nothing_sent() {
        notify(None, "READY=1").expect("nothing to do");
        notify(Some(""), "READY=1").expect("nothing to do");
    }

    #[test]
    fn the_state_reaches_a_socket_by_its_path() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-journal-notify-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("notify");
        let listening = UnixDatagram::bind(&path).expect("a socket to tell");
        notify(path.to_str(), "READY=1\nSTATUS=open").expect("told");
        let mut said = [0u8; 64];
        let read = listening.recv(&mut said).expect("heard");
        assert_eq!(&said[..read], b"READY=1\nSTATUS=open");
    }

    #[test]
    fn the_state_reaches_a_socket_by_its_abstract_name() {
        use std::os::linux::net::SocketAddrExt as _;
        let name = format!("atomos-journal-notify-{}", std::process::id());
        let listening = UnixDatagram::bind_addr(
            &SocketAddr::from_abstract_name(name.as_bytes()).expect("a name"),
        )
        .expect("a socket to tell");
        notify(Some(&format!("@{name}")), "READY=1").expect("told");
        let mut said = [0u8; 16];
        let read = listening.recv(&mut said).expect("heard");
        assert_eq!(&said[..read], b"READY=1");
    }

    #[test]
    fn systemd_is_told_on_its_socket_and_its_watchdog_read_from_the_environment() {
        let root = tempfile::Builder::new()
            .prefix("atomos-journal-notify-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = root.path().join("notify");
        let listening = UnixDatagram::bind(&path).expect("a socket");
        let mut systemd = Systemd {
            socket: path.to_str().map(str::to_owned),
            watchdog: Some(Duration::from_secs(1)),
        };
        systemd.tell("READY=1");
        let mut heard = [0_u8; 16];
        let length = listening.recv(&mut heard).expect("heard");
        assert_eq!(&heard[..length], b"READY=1");
        assert_eq!(systemd.watchdog(), Some(Duration::from_secs(1)));
        // Nobody to tell: nothing is.
        Systemd::default().tell("READY=1");
        // The test runner is no unit of systemd's: neither is named.
        let process = Systemd::of_the_process();
        assert_eq!(process.watchdog, None);
        // Named as systemd names them: microseconds, and none of nought or
        // of what is no number.
        let named = Systemd::named(Some("/run/notify".to_owned()), Some("60000000"));
        assert_eq!(named.socket.as_deref(), Some("/run/notify"));
        assert_eq!(named.watchdog, Some(Duration::from_mins(1)));
        for unwatched in [Some("0"), Some("soon"), None] {
            assert_eq!(
                Systemd::named(None, unwatched).watchdog,
                None,
                "{unwatched:?}"
            );
        }
    }

    #[test]
    fn descriptors_go_beside_the_state_as_one_datagram() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-journal-notify-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("notify");
        let listening = UnixDatagram::bind(&path).expect("a socket to tell");
        let kept = tempfile::tempfile().expect("a file to keep");
        notify_with(
            path.to_str(),
            "FDSTORE=1\nFDNAME=kept",
            &[std::os::fd::AsFd::as_fd(&kept)],
        )
        .expect("told");
        let mut said = [0u8; 64];
        let received = atomos_syscall::net::recvmsg(
            &listening,
            &mut said,
            atomos_syscall::net::RecvFlags::DONTWAIT,
        )
        .expect("heard");
        assert_eq!(&said[..received.length], b"FDSTORE=1\nFDNAME=kept");
        assert_eq!(received.descriptors.len(), 1);
        // A socket that is no path is said, and nothing sent.
        let long = format!("/{}", "x".repeat(200));
        let refused = notify_with(Some(&long), "FDSTORE=1", &[]).expect_err("no such socket");
        assert_eq!(
            refused.raw_os_error(),
            Some(36),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn descriptors_handed_to_another_process_or_uncounted_are_none() {
        // Partition of what the variables may say before anything is
        // taken: another process's, none, no count, a count that is none.
        let ours = std::process::id();
        let theirs = (ours + 1).to_string();
        let pid = ours.to_string();
        for (listening, count) in [
            (None, Some("1")),
            (Some(theirs.as_str()), Some("1")),
            (Some(pid.as_str()), None),
            (Some(pid.as_str()), Some("one")),
        ] {
            let handed = inherited(listening, count, Some("kept"), ours).expect("none to take");
            assert!(handed.is_empty(), "{listening:?} {count:?}");
        }
    }

    #[test]
    fn descriptors_that_cannot_be_taken_are_said_with_their_names() {
        // This process was handed no thousand descriptors: none is taken,
        // and the names say what systemd held.
        let ours = std::process::id();
        let refused = inherited(Some(&ours.to_string()), Some("1000"), Some("a:b"), ours)
            .expect_err("not taken");
        assert_eq!(refused.names, ["a", "b"]);
        assert_eq!(
            refused.to_string(),
            "the descriptors systemd handed in could not be taken"
        );
        assert!(
            refused.error.raw_os_error().is_some(),
            "{:?}",
            refused.error
        );
    }
}
