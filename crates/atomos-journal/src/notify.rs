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
//! next start: taken by `atomos-syscall`'s `take_inherited`, the one
//! reader of `sd_listen_fds_with_names(3)`'s variables, and handed on by
//! [`inherited`] with the names it was kept under.
//!
//! What a process tells of its life, it tells its own journal as well:
//! once it told `STOPPING=1`, it may end at once, and its entries without
//! fields of their own go by its stream, where journald keeps their unit
//! (decision 0256 §1); before, by journald's native protocol. The journal
//! hears it whether systemd listens or not. A program tells it stops by [`last_words`] alone, which
//! says its last lines after (C-JOURNAL-2).

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_syscall::io::Inheritance;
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
/// `FDSTORE=1` and the name they are kept under (`FDNAME=`). The process's
/// journal hears `state` first, socket or none: `STOPPING=1` is the
/// process's, whoever listens.
///
/// # Errors
///
/// Where the socket is not one, or the datagram was not sent. A datagram
/// sent is not a descriptor kept: systemd lets one go unsaid where the
/// unit keeps none, or no more, or where the sender is not a process the
/// unit lets tell it (`NotifyAccess=`).
#[expect(
    clippy::disallowed_methods,
    reason = "the notify module's own send, a datagram with descriptors to the service manager (ci/owners.tsv)"
)]
pub fn notify_with(
    socket: Option<&str>,
    state: &str,
    descriptors: &[BorrowedFd<'_>],
) -> Result<(), io::Error> {
    crate::life::PROCESS.told(state);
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
/// they were handed under, and why `take_inherited` took nothing.
#[derive(Debug, thiserror::Error)]
#[error("the descriptors systemd handed in could not be taken")]
pub struct NotTaken {
    /// The names `LISTEN_FDNAMES` gave them, one a descriptor.
    pub names: Vec<String>,
    /// Why nothing was taken.
    #[source]
    pub error: Inheritance,
}

/// The descriptors systemd handed in at the start, each with its name, as
/// `atomos-syscall`'s `take_inherited` took them (`taken`: its
/// `listening`), which a program calls once, first, on its one thread;
/// `names` is `LISTEN_FDNAMES` as the environment said it before the
/// take, which removes it whether it takes or refuses.
///
/// # Errors
///
/// [`NotTaken`], with the names, where they could not be taken: what systemd
/// holds is then not known, and the caller decides what that means.
pub fn inherited(
    taken: Result<Vec<(String, OwnedFd)>, Inheritance>,
    names: Option<&str>,
) -> Result<Vec<(String, OwnedFd)>, NotTaken> {
    taken.map_err(|error| NotTaken {
        names: names
            .unwrap_or_default()
            .split(':')
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect(),
        error,
    })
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

impl Told {
    /// How systemd judges the end of `unit`'s main process with `status`,
    /// where that process told this systemd what it holds -- `READY=1` among
    /// it or not ([`Told::ready`]): what `systemctl show -p Result` and
    /// `-p ActiveState` say after it. As systemd 257 judges it, measured
    /// once on a build VM over every case of [`Unit`] and of the three
    /// statuses (2026-12-30, unsealeddegraded,
    /// `unsealeddegraded-probe-notify-{said,unsaid}.log`): a status that is
    /// neither nought nor declared the unit's success fails it, `exit-code`;
    /// a notify unit whose main process ends with one that is, but never
    /// said it was ready, fails `protocol` -- the service "never was and
    /// never will be" running; anything else succeeds, the unit active
    /// after it where it remains after its process, and inactive where it
    /// does not. A notify unit hears its main process whatever its
    /// `NotifyAccess=` says, and a oneshot reads no readiness at all.
    #[must_use]
    pub fn judged(&self, unit: Unit, status: u8) -> Judged {
        let clean = status == 0 || unit.declared == Some(status);
        if !clean {
            return Judged::ExitCode;
        }
        if unit.started == Started::Notify && !self.ready() {
            return Judged::Protocol;
        }
        Judged::Success {
            active: unit.remains,
        }
    }

    /// Whether `READY=1` was told, alone or among the lines of a state.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.states()
            .iter()
            .any(|state| state.lines().any(|line| line == "READY=1"))
    }
}

/// How systemd starts a unit, as far as how it judges its main process's
/// end: its `Type=` (systemd.service(5)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Started {
    /// `Type=notify`: started once the main process says `READY=1`.
    Notify,
    /// `Type=oneshot`: started once the main process ended.
    Oneshot,
}

/// A unit, as far as systemd's judgement of its main process's end goes
/// ([`Told::judged`]). Its `NotifyAccess=` is not among it: `main` and
/// `none` were judged alike in every row the probe measured, a notify unit
/// hearing its main process whatever it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unit {
    /// Its `Type=`.
    pub started: Started,
    /// The status its `SuccessExitStatus=` declares its success beside
    /// nought, if any.
    pub declared: Option<u8>,
    /// Its `RemainAfterExit=`.
    pub remains: bool,
}

/// What systemd says of a unit once its main process ended: its `Result=`,
/// and for a success whether it is active after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    /// `success`: active after it where it remains after its process.
    Success {
        /// Whether its `ActiveState=` is `active` after it.
        active: bool,
    },
    /// `protocol`: a notify unit that ended cleanly but never said it was
    /// ready -- failed.
    Protocol,
    /// `exit-code`: a status neither nought nor declared -- failed.
    ExitCode,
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

/// Tells `supervisor` that the process stops (`STOPPING=1`), then says
/// its last words by `saying`, and hands back what `saying` gave: the one
/// way a program tells it stops (the repository's rule C-JOURNAL-2). Told
/// to [`Systemd`], it is told to the process's journal as well
/// ([`notify_with`]), which says the entries of `saying` without fields of
/// their own, and every one after, by its stream: journald keeps their
/// unit though the process ends right after (decision 0256 §1). A main calls it on the error it
/// ends with, whether it told `READY=1` before or not; a service where it
/// ends, asked to or of itself; a program whose whole work is short and
/// ends right after it -- a timer's oneshot, an instance for one
/// connection -- around that work, told to `Systemd::default()`, which
/// tells the process's journal alone, as no service manager waits for its
/// stop.
pub fn last_words<S: Supervisor + ?Sized, T>(supervisor: &mut S, saying: impl FnOnce() -> T) -> T {
    supervisor.tell("STOPPING=1");
    saying()
}

/// [`last_words`] told to systemd on `socket` as [`notify`] tells it, for a
/// program that says a stop systemd did not hear: `unheard` is handed why,
/// first among its last words, and `saying` says the rest.
pub fn last_words_on<T>(
    socket: Option<&str>,
    unheard: impl FnOnce(&io::Error),
    saying: impl FnOnce() -> T,
) -> T {
    if let Err(error) = notify(socket, "STOPPING=1") {
        unheard(&error);
    }
    saying()
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use atomos_testkit::timeout::Timeout;

    use super::{
        Inheritance, NotTold, OwnedFd, Supervisor, Systemd, Told, inherited, last_words, notify,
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

    /// A program's last words come after it told it stops, and what saying
    /// them gives is handed back. Oracle: the order of the telling and the
    /// saying, `sd_notify(3)`'s `STOPPING=1` (decision 0256 §1).
    #[test]
    fn last_words_are_said_after_the_stop_is_told() {
        let mut told = Told::default();
        let read = told.clone();
        let (status, heard) = last_words(&mut told, || (7, read.states()));
        assert_eq!(status, 7);
        assert_eq!(heard, ["STOPPING=1"], "told before its last words");
        assert_eq!(told.states(), ["STOPPING=1"]);
    }

    /// The probe's rows of [`an_end_is_judged_as_systemd_judges_it`], as it
    /// printed them: type, READY said, status, `RemainAfterExit`,
    /// `NotifyAccess`, `Result`, `ActiveState`.
    const MEASURED: [(&str, bool, u8, &str, &str, &str, &str); 42] = [
        ("notify", true, 0, "yes", "main", "success", "active"),
        ("notify", true, 0, "yes", "none", "success", "active"),
        ("notify", true, 0, "no", "main", "success", "inactive"),
        ("notify", true, 0, "no", "none", "success", "inactive"),
        ("notify", true, 69, "yes", "main", "success", "active"),
        ("notify", true, 69, "yes", "none", "success", "active"),
        ("notify", true, 69, "no", "main", "success", "inactive"),
        ("notify", true, 69, "no", "none", "success", "inactive"),
        ("notify", true, 1, "yes", "main", "exit-code", "failed"),
        ("notify", true, 1, "yes", "none", "exit-code", "failed"),
        ("notify", true, 1, "no", "main", "exit-code", "failed"),
        ("notify", true, 1, "no", "none", "exit-code", "failed"),
        ("oneshot", true, 0, "yes", "main", "success", "active"),
        ("oneshot", true, 0, "no", "main", "success", "inactive"),
        ("oneshot", true, 69, "yes", "main", "success", "active"),
        ("oneshot", true, 69, "no", "main", "success", "inactive"),
        ("oneshot", true, 1, "yes", "main", "exit-code", "failed"),
        ("oneshot", true, 1, "no", "main", "exit-code", "failed"),
        ("notify", false, 0, "yes", "main", "protocol", "failed"),
        ("notify", false, 0, "yes", "none", "protocol", "failed"),
        ("notify", false, 0, "no", "main", "protocol", "failed"),
        ("notify", false, 0, "no", "none", "protocol", "failed"),
        ("notify", false, 69, "yes", "main", "protocol", "failed"),
        ("notify", false, 69, "yes", "none", "protocol", "failed"),
        ("notify", false, 69, "no", "main", "protocol", "failed"),
        ("notify", false, 69, "no", "none", "protocol", "failed"),
        ("notify", false, 1, "yes", "main", "exit-code", "failed"),
        ("notify", false, 1, "yes", "none", "exit-code", "failed"),
        ("notify", false, 1, "no", "main", "exit-code", "failed"),
        ("notify", false, 1, "no", "none", "exit-code", "failed"),
        ("oneshot", false, 0, "yes", "main", "success", "active"),
        ("oneshot", false, 0, "yes", "none", "success", "active"),
        ("oneshot", false, 0, "no", "main", "success", "inactive"),
        ("oneshot", false, 0, "no", "none", "success", "inactive"),
        ("oneshot", false, 69, "yes", "main", "success", "active"),
        ("oneshot", false, 69, "yes", "none", "success", "active"),
        ("oneshot", false, 69, "no", "main", "success", "inactive"),
        ("oneshot", false, 69, "no", "none", "success", "inactive"),
        ("oneshot", false, 1, "yes", "main", "exit-code", "failed"),
        ("oneshot", false, 1, "yes", "none", "exit-code", "failed"),
        ("oneshot", false, 1, "no", "main", "exit-code", "failed"),
        ("oneshot", false, 1, "no", "none", "exit-code", "failed"),
    ];

    /// Verifies: M7.34. Technique: decision table. Oracle: measurement
    /// (systemd 257.13 on a build VM, 2026-12-30, unsealeddegraded's
    /// probe: every row below as `systemctl show` read it).
    ///
    /// Every (type) x (READY said by the main process or not) x (status
    /// nought, declared, or another) x (`RemainAfterExit`) x (`NotifyAccess`)
    /// judged as systemd judged it: a declared status said before READY
    /// fails a notify unit `protocol`, the one row attack-r20-1 found. The
    /// rows are the probe's ([`MEASURED`], kept beside the block's report,
    /// `unsealeddegraded-probe-notify-said.log` and `-unsaid.log`). A oneshot with
    /// `NotifyAccess=none` is handed no socket, so the probe's
    /// `systemd-notify` could say nothing there and failed itself: those
    /// four rows measured the probe, not systemd, and are left out.
    #[test]
    fn an_end_is_judged_as_systemd_judges_it() {
        use super::{Judged, Started, Unit};
        let (said, unsaid) = (Told::default(), Told::default());
        said.clone().tell("READY=1\nSTATUS=probe");
        // `NotifyAccess=` is no part of a unit's judgement: its two values
        // are judged alike, row for row.
        for (started, ready, status, remains, _access, result, active) in MEASURED {
            let unit = Unit {
                started: if started == "notify" {
                    Started::Notify
                } else {
                    Started::Oneshot
                },
                declared: Some(69),
                remains: remains == "yes",
            };
            let told = if ready { &said } else { &unsaid };
            let judged = [
                ("success", "active", Judged::Success { active: true }),
                ("success", "inactive", Judged::Success { active: false }),
                ("protocol", "failed", Judged::Protocol),
                ("exit-code", "failed", Judged::ExitCode),
            ]
            .into_iter()
            .find_map(|(is, was, judged)| (is == result && was == active).then_some(judged))
            .expect("each of the probe's rows is one of the four");
            assert_eq!(
                told.judged(unit, status),
                judged,
                "{unit:?}, ready {ready}, status {status}"
            );
        }
        // Undeclared, 69 is a failure like any other.
        let unit = Unit {
            started: Started::Oneshot,
            declared: None,
            remains: false,
        };
        assert_eq!(said.judged(unit, 69), Judged::ExitCode);
        assert!(said.ready());
        assert!(!unsaid.ready());
        // READY among other lines, or a line that only begins so, as
        // systemd reads its lines.
        let mut among = Told::default();
        among.tell("STATUS=x\nREADY=1");
        let mut unlike = Told::default();
        unlike.tell("READY=10");
        assert!(among.ready());
        assert!(!unlike.ready());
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
    fn descriptors_taken_are_handed_on_by_their_names() {
        // What `take_inherited` took is what systemd handed: handed on
        // whole, each with its name, none taken where none was handed.
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        let handed = inherited(
            Ok(vec![("kept".to_owned(), OwnedFd::from(reader))]),
            Some("kept"),
        )
        .expect("taken");
        assert_eq!(
            handed
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["kept"]
        );
        assert!(inherited(Ok(Vec::new()), None).expect("none").is_empty());
    }

    #[test]
    fn descriptors_that_cannot_be_taken_are_said_with_their_names() {
        // Nothing taken: the names say what systemd held, and the cause is
        // `take_inherited`'s; with no names, none.
        let refused = inherited(Err(Inheritance::Closed { number: 1002 }), Some("a:b"))
            .expect_err("not taken");
        assert_eq!(refused.names, ["a", "b"]);
        assert_eq!(
            atomos_error::said(&refused),
            "the descriptors systemd handed in could not be taken: descriptor 1002 is not open"
        );
        let refused = inherited(Err(Inheritance::Taken), None).expect_err("not taken");
        assert_eq!(refused.names, Vec::<String>::new());
        assert!(matches!(refused.error, Inheritance::Taken));
    }
}
