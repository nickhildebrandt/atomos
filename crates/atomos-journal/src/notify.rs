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
//! across a restart (`FDSTORE=1`). A program whose act ends as it says it
//! is done waits until systemd has read what it said
//! (`sd_notify_barrier(3)`, [`notify_heard`]) before it ends, so that its end
//! never comes before its word. What it kept is handed back at the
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
//!
//! A loop systemd watches keeps its watch by one [`Watch`]: told it is
//! alive while it works, and at rest not woken by the watchdog at all.

use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::io::Inheritance;
use atomos_syscall::net::SocketAddrUnix;
use atomos_syscall::time::Timespec;

/// What asks systemd to say that it read every message before it
/// (`sd_notify_barrier(3)`): a message of its own, alone, with one
/// descriptor beside it -- a pipe's end systemd closes once it read it.
const BARRIER: &str = "BARRIER=1";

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

/// Sends `state` to `socket`, as [`notify`], and returns once systemd has
/// read it, within `within`: `sd_notify_barrier(3)`'s barrier -- `BARRIER=1`,
/// a message of its own, with the writing end of a pipe beside it, which
/// systemd closes as it reads the message, after every message before it;
/// the reading end then hangs up. For a program that says `READY=1` as its
/// act ends and then ends itself (`Kind::Act` of the program manifest,
/// roadmap M24.107): ended before systemd read its word, it would be taken
/// for one that ended without it. Without a socket, as when the program is
/// not run by systemd, there is nobody to tell and nothing to wait for.
///
/// # Errors
///
/// Where the socket is not one, a datagram was not sent, the pipe could
/// not be made or waited on, or systemd had not read it within `within`
/// ([`io::ErrorKind::TimedOut`]).
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
pub fn notify_heard(socket: Option<&str>, state: &str, within: Duration) -> Result<(), io::Error> {
    let Some(socket) = socket.filter(|socket| !socket.is_empty()) else {
        return Ok(());
    };
    notify(Some(socket), state)?;
    let (reading, writing) = io::pipe()?;
    notify_with(Some(socket), BARRIER, &[writing.as_fd()])?;
    // Ours let go, the one in the message is the last writing end: the
    // reading end hangs up once systemd closed it.
    drop(writing);
    // A hang-up is said whatever is asked for (`poll(2)`).
    let mut hung_up = [PollFd::new(&reading, PollFlags::empty())];
    if atomos_syscall::event::poll(&mut hung_up, Some(&Timespec::from(within)))? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("systemd had not read {state:?} within {within:?}"),
        ));
    }
    Ok(())
}

atomos_error::error! {
    /// Why the descriptors systemd handed in could not be taken: the names
    /// they were handed under, and why `take_inherited` took nothing.
    #[error("the descriptors systemd handed in could not be taken")]
    #[derive(Debug)]
    pub struct NotTaken {
        /// The names `LISTEN_FDNAMES` gave them, one a descriptor.
        pub names: Vec<String>,
        /// Why nothing was taken.
        #[source]
        pub error: Inheritance,
    }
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

/// What a service tells systemd while its loop works: that it is alive.
pub const ALIVE: &str = "WATCHDOG=1";

/// What a service tells systemd as its loop rests: a watchdog of no time,
/// which systemd takes for none.
pub const RESTING: &str = "WATCHDOG_USEC=0";

/// systemd's watch of a loop -- its unit's `WatchdogSec=`, which the
/// service hears as `WATCHDOG_USEC` -- as the loop keeps it: watched while
/// it works, and at rest not woken by the watchdog at all.
///
/// **While it works**, systemd hears that it is alive ([`ALIVE`]) at least
/// every half of the unit's time, as `sd_watchdog_enabled(3)` recommends:
/// a wait lasts until then at the latest ([`Watch::until`]), and a loop
/// whose own next wake comes later than that but within a fresh half says
/// so before it waits, rather than be woken for it. A turn that hangs --
/// caught in a lock, a call that never returns, a loop of its own -- falls
/// silent, and systemd ends it in the unit's time.
///
/// **At rest.** A wait that ended with nothing due once a whole half of the
/// unit's time has passed since systemd last heard of the loop begins its
/// rest: as the loop next waits, after what that turn does, systemd is
/// told once that it rests ([`RESTING`]) -- where no work of its own comes
/// within a fresh half --; the loop then waits for its events and its own
/// deadlines alone. The first act after a wait that
/// ended with something due -- before any work -- tells systemd the
/// unit's own time again (`WATCHDOG_USEC=` with the time `WATCHDOG_USEC`
/// named at the start), and the turn is watched from that moment as any
/// other. So a desktop nobody touches, or a service nobody asks, wakes
/// neither itself nor systemd for the watchdog.
///
/// What systemd does with it, read in systemd 257.13's own source,
/// `src/core/service.c`: `WATCHDOG_USEC=` overrides the unit's time and
/// starts it anew from the moment told (`service_notify_message`,
/// `service_override_watchdog_timeout`, `service_reset_watchdog`); a time
/// of nought is none, and the watchdog's timer is taken away
/// (`service_start_watchdog`: `timestamp_is_set`, `service_stop_watchdog`),
/// so that systemd wakes for nothing either. The override is kept across a
/// reload and a re-execution (`watchdog-override-usec` serialized, the
/// timer restored by `service_coldplug` from it) and dropped as a run
/// starts (`service_start`), which begins with the unit's time. Meanwhile
/// `systemctl show` says the time in force: `WatchdogUSec=0` and no
/// `WatchdogTimestamp` while the loop rests, the unit's time while it is
/// watched (`property_get_watchdog_usec`: `service_get_watchdog_usec`).
///
/// **What is not caught:** a process that never wakes from its rest --
/// stopped by a signal (`SIGSTOP`) while it rests, or a wait that does not
/// return though its events came. Nothing then tells systemd anything, and
/// nothing is due from it: the service is found only by what asks it --
/// a peer whose call goes unanswered, its own timeouts; for the compositor
/// the person, whose input moves nothing. A stop within half the unit's
/// time of the loop's last work is still caught, as the loop rests only
/// after that half.
///
/// ```
/// use std::time::{Duration, Instant};
///
/// use atomos_journal::notify::{RESTING, Told, Watch};
///
/// let mut told = Told::watched(Duration::from_secs(10));
/// let started = Instant::now();
/// let mut watch = Watch::of(&told, started);
/// // A wait lasts five seconds at the most, and ends with nothing due.
/// let rested = started + Duration::from_secs(5);
/// assert_eq!(watch.until(&mut told, started, None), Some(rested));
/// watch.woken(&mut told, rested, false);
/// // At rest, the wait lasts as long as the loop's own.
/// assert_eq!(watch.until(&mut told, rested, None), None);
/// // Something due: watched again, before any work.
/// watch.woken(&mut told, rested + Duration::from_secs(3600), true);
/// assert_eq!(told.states(), [RESTING, "WATCHDOG_USEC=10000000"]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watch {
    /// The unit's time, as `WATCHDOG_USEC` named it at the start; none
    /// where systemd watches not.
    time: Option<Duration>,
    /// When systemd last heard that the loop is alive.
    told: Instant,
    /// Whether systemd was told that the loop rests.
    resting: bool,
    /// Whether a wait ended with nothing due a whole half after systemd
    /// last heard of the loop: the rest, told as the loop next waits.
    resting_next: bool,
}

impl Watch {
    /// The watch of a loop `supervisor` watches, begun at `now`: watched,
    /// as systemd watches a run from its start.
    #[must_use]
    pub fn of(supervisor: &(impl Supervisor + ?Sized), now: Instant) -> Self {
        Self {
            time: supervisor.watchdog(),
            told: now,
            resting: false,
            resting_next: false,
        }
    }

    /// Whether systemd was told that the loop rests, and not yet that it
    /// is watched again.
    #[must_use]
    pub const fn resting(&self) -> bool {
        self.resting
    }

    /// Before a wait at `now`: the latest it may end -- half the unit's
    /// time after systemd last heard of the loop --, none where systemd
    /// watches not, the loop rests, or the half lies past what a clock
    /// holds. The rest a wait with nothing due began ([`Watch::woken`]) is
    /// told here, as the loop waits again ([`RESTING`]), so that the turn
    /// after that wake is watched to its end -- unless the loop's `own`
    /// next wake comes within a fresh half: work so soon would end the rest
    /// at once, two words to systemd for none, and the loop says it is
    /// alive instead. Where that half has passed,
    /// or the loop's `own` next wake lies past it but within a fresh half,
    /// systemd is told now that the loop is alive ([`ALIVE`]), so that the
    /// wait need not end for it.
    pub fn until(
        &mut self,
        supervisor: &mut (impl Supervisor + ?Sized),
        now: Instant,
        own: Option<Instant>,
    ) -> Option<Instant> {
        let beat = self.beat()?;
        let fresh = now.checked_add(beat);
        if std::mem::take(&mut self.resting_next) {
            // Work of its own within a fresh half: no rest, which that work
            // would end at once; said alive below, as the half has passed.
            let soon = own.is_some_and(|own| fresh.is_none_or(|fresh| own <= fresh));
            if !soon {
                supervisor.tell(RESTING);
                self.resting = true;
            }
        }
        if self.resting {
            return None;
        }
        self.alive(supervisor, now);
        let ends = self.told.checked_add(beat);
        let own_later = own.is_some_and(|own| {
            ends.is_some_and(|ends| own > ends) && fresh.is_none_or(|fresh| own <= fresh)
        });
        if own_later {
            supervisor.tell(ALIVE);
            self.told = now;
        }
        self.told.checked_add(beat)
    }

    /// The first act after a wait that ended at `now`, before any work:
    /// `due`, whether anything is to be done -- an event, or a deadline of
    /// the loop's own. Resting, something due tells systemd the unit's
    /// time again; watched, once half of it has passed since systemd last
    /// heard of the loop, something due tells it that the loop is alive,
    /// and nothing due begins its rest, told as the loop next waits
    /// ([`Watch::until`]).
    pub fn woken(&mut self, supervisor: &mut (impl Supervisor + ?Sized), now: Instant, due: bool) {
        let (Some(time), Some(beat)) = (self.time, self.beat()) else {
            return;
        };
        if self.resting {
            if due {
                supervisor.tell(&format!("WATCHDOG_USEC={}", time.as_micros()));
                self.told = now;
                self.resting = false;
            }
            return;
        }
        if self.told.checked_add(beat).is_some_and(|ends| now >= ends) {
            if due {
                supervisor.tell(ALIVE);
                self.told = now;
            }
            self.resting_next = !due;
        }
    }

    /// Half the unit's time, as `sd_watchdog_enabled(3)` recommends a
    /// service tell it is alive; none where systemd watches not.
    #[must_use]
    pub fn beat(&self) -> Option<Duration> {
        self.time.map(|time| time / 2)
    }

    /// Within a turn's work at `now`: systemd told that the loop is alive
    /// where half the unit's time has passed since it last heard, so that
    /// work longer than the half -- a long read, a pause the work takes --
    /// is not taken for a hang -- and a wake that began a rest, working
    /// after all, does not rest. Nothing while the loop rests, which it
    /// does not while it works.
    pub fn alive(&mut self, supervisor: &mut (impl Supervisor + ?Sized), now: Instant) {
        if self.resting {
            return;
        }
        if let Some(beat) = self.beat()
            && self.told.checked_add(beat).is_some_and(|ends| now >= ends)
        {
            supervisor.tell(ALIVE);
            self.told = now;
            self.resting_next = false;
        }
    }
}

atomos_error::error! {
    /// A wait of [`Told`]'s that ended at its bound: what it waited for, how
    /// long, and every state told by then.
    #[error("waited {within:?} in vain for {what}, told {states:?}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NotTold {
        /// What was waited for: a state, or what a condition asked.
        pub what: String,
        /// How long.
        pub within: Duration,
        /// Every state told by then, in order.
        pub states: Vec<String>,
    }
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
        ALIVE, Inheritance, NotTold, OwnedFd, RESTING, Supervisor, Systemd, Told, Watch, inherited,
        last_words, notify, notify_heard, notify_with,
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

    /// systemd 257.13's watchdog of one running service, as
    /// `src/core/service.c` keeps it: the unit's time, the time a service
    /// told in its place (`watchdog_override_usec`), and when the timer
    /// fires, where one is armed.
    #[derive(Debug)]
    struct Manager {
        /// `WatchdogSec=`.
        unit: Duration,
        /// `WATCHDOG_USEC=` as told last, where one was.
        overridden: Option<Duration>,
        /// When the watchdog's timer fires: none where it was taken away.
        fires: Option<Instant>,
    }

    impl Manager {
        /// A run started at `at`, watched with `unit`.
        fn started(unit: Duration, at: Instant) -> Self {
            Self {
                unit,
                overridden: None,
                fires: Some(at + unit),
            }
        }

        /// One datagram told at `at`, as `service_notify_message` reads it:
        /// `WATCHDOG=1` first, `WATCHDOG_USEC=` after, whatever their
        /// order in it; each starts the time anew from `at`
        /// (`service_reset_watchdog`), a time of nought taking the timer
        /// away (`service_start_watchdog`: `timestamp_is_set`).
        fn told(&mut self, datagram: &str, at: Instant) {
            if datagram.lines().any(|line| line == ALIVE) {
                self.reset(at);
            }
            if let Some(micros) = datagram
                .lines()
                .find_map(|line| line.strip_prefix("WATCHDOG_USEC="))
            {
                self.overridden = Some(Duration::from_micros(micros.parse().expect("a number")));
                self.reset(at);
            }
        }

        /// The watchdog started anew at `at` with the time in force.
        fn reset(&mut self, at: Instant) {
            let time = self.overridden.unwrap_or(self.unit);
            self.fires = (!time.is_zero()).then(|| at + time);
        }
    }

    /// The moment a nanosecond before `at`.
    fn just_before(at: Instant) -> Instant {
        at.checked_sub(Duration::from_secs(1) / 1_000_000_000)
            .expect("a moment after the clock's start")
    }

    /// What `told` heard since `heard` states, each handed to `manager` at
    /// `at`; how many it heard in all.
    fn heard_by(manager: &mut Manager, told: &Told, heard: usize, at: Instant) -> usize {
        let states = told.states();
        for state in &states[heard..] {
            manager.told(state, at);
        }
        states.len()
    }

    /// The unit's time of the scenarios: a minute, the shipper's and the
    /// ingress writer's.
    const UNIT: Duration = Duration::from_mins(1);

    /// A loop watched with [`UNIT`] from `start` that waits with nothing
    /// due until it rests, rests an hour, and is woken by something due --
    /// the states told withheld from systemd where `heard` says so -- then
    /// hangs in that turn: when systemd ends it, when the wake was, and
    /// every state told.
    fn hang_after_a_rest(heard: impl Fn(&str) -> bool) -> (Option<Instant>, Instant, Vec<String>) {
        let start = Instant::now();
        let mut told = Told::watched(UNIT);
        let mut systemd = Manager::started(UNIT, start);
        let mut watch = Watch::of(&told, start);
        let ends = watch.until(&mut told, start, None).expect("watched");
        watch.woken(&mut told, ends, false);
        assert!(!watch.resting(), "the rest is told as the loop waits again");
        assert_eq!(watch.until(&mut told, ends, None), None);
        assert!(watch.resting());
        let woken = ends + UNIT * 60;
        watch.woken(&mut told, woken, true);
        // At rest, and the turn now hanging: what systemd heard, as each
        // state was told, the rest at its end and the wake at the wake.
        let states = told.states();
        for state in states.iter().filter(|state| heard(state)) {
            systemd.told(state, if state == RESTING { ends } else { woken });
        }
        (systemd.fires, woken, states)
    }

    /// Verifies: REQ-OBSERVE-392. Technique: state-transition. Oracle:
    /// specification, systemd 257.13's `service.c`.
    ///
    /// A loop that rested an hour and hangs in the first turn after its
    /// wake is ended in the unit's time from the wake, as a turn that hangs
    /// while it is watched is. The breaker, the wake's word withheld --
    /// never watched again --: nothing ends it.
    #[test]
    fn a_hang_right_after_a_wake_is_ended_in_the_unit_s_time() {
        let (fires, woken, states) = hang_after_a_rest(|_| true);
        assert_eq!(states, [RESTING, "WATCHDOG_USEC=60000000"]);
        assert_eq!(fires, Some(woken + UNIT));
        let (never, _, _) = hang_after_a_rest(|state| state == RESTING);
        assert_eq!(never, None, "never watched again: nothing ends the hang");
    }

    /// Verifies: REQ-OBSERVE-392. Technique: boundary. Oracle:
    /// specification, systemd 257.13's `service.c`.
    ///
    /// A rest of a thousand times the unit's time ends nothing: systemd
    /// holds no timer for the loop from the rest on, and the loop's waits
    /// are bounded by nothing of the watchdog's; woken, it is watched
    /// again from the wake.
    #[test]
    fn a_rest_longer_than_the_unit_s_time_ends_nothing() {
        let start = Instant::now();
        let mut told = Told::watched(UNIT);
        let mut systemd = Manager::started(UNIT, start);
        let mut watch = Watch::of(&told, start);
        let ends = watch.until(&mut told, start, None).expect("watched");
        assert_eq!(ends, start + UNIT / 2);
        watch.woken(&mut told, ends, false);
        assert_eq!(watch.until(&mut told, ends, None), None);
        let mut heard = heard_by(&mut systemd, &told, 0, ends);
        assert_eq!(systemd.fires, None);
        // Woken again and again with nothing due -- a spurious wake, a
        // deadline the loop has no use for -- it rests on, unsaid.
        let mut now = ends;
        for _ in 0..1000 {
            assert_eq!(watch.until(&mut told, now, None), None);
            now += UNIT;
            watch.woken(&mut told, now, false);
            heard = heard_by(&mut systemd, &told, heard, now);
            assert_eq!(systemd.fires, None);
        }
        assert_eq!(told.states(), [RESTING]);
        watch.woken(&mut told, now, true);
        heard_by(&mut systemd, &told, heard, now);
        assert_eq!(systemd.fires, Some(now + UNIT));
        assert_eq!(watch.until(&mut told, now, None), Some(now + UNIT / 2));
    }

    /// Verifies: REQ-OBSERVE-392. Technique: boundary. Oracle:
    /// specification.
    ///
    /// The switch at its edge. A wait that ends at the half with something
    /// due in the same moment says the loop is alive, not that it rests;
    /// one that ends there with nothing due rests, and an event in that
    /// same moment, seen as the next wait begins, has the loop watched
    /// again first. A moment before the half, nothing is told either way.
    /// A loop whose own work comes within a fresh half -- to its very end
    /// -- does not rest but says it lives; a nanosecond past it, it rests.
    #[test]
    fn the_switch_at_its_edge_is_told_in_order() {
        let start = Instant::now();
        let half = start + UNIT / 2;
        let before = just_before(half);
        let mut told = Told::watched(UNIT);
        let mut watch = Watch::of(&told, start);
        watch.woken(&mut told, before, false);
        watch.woken(&mut told, before, true);
        assert_eq!(told.states(), Vec::<String>::new());
        watch.woken(&mut told, half, true);
        assert_eq!(told.states(), [ALIVE]);
        assert_eq!(watch.until(&mut told, half, None), Some(half + UNIT / 2));
        let mut told = Told::watched(UNIT);
        let mut systemd = Manager::started(UNIT, start);
        let mut watch = Watch::of(&told, start);
        watch.woken(&mut told, half, false);
        assert_eq!(watch.until(&mut told, half, None), None);
        watch.woken(&mut told, half, true);
        heard_by(&mut systemd, &told, 0, half);
        assert_eq!(told.states(), [RESTING, "WATCHDOG_USEC=60000000"]);
        assert_eq!(systemd.fires, Some(half + UNIT));
        assert!(!watch.resting());
        // Its own work due within a fresh half -- at its very end --: no
        // rest, which that work would end at once; it says it lives. A
        // nanosecond later, it rests.
        let fresh = half + UNIT / 2;
        let mut told = Told::watched(UNIT);
        let mut watch = Watch::of(&told, start);
        watch.woken(&mut told, half, false);
        assert_eq!(watch.until(&mut told, half, Some(fresh)), Some(fresh));
        assert_eq!(told.states(), [ALIVE]);
        let mut told = Told::watched(UNIT);
        let mut watch = Watch::of(&told, start);
        watch.woken(&mut told, half, false);
        let later = fresh + Duration::from_secs(1) / 1_000_000_000;
        assert_eq!(watch.until(&mut told, half, Some(later)), None);
        assert_eq!(told.states(), [RESTING]);
    }

    /// Verifies: REQ-OBSERVE-392. Technique: scenario. Oracle:
    /// specification.
    ///
    /// A loop with work of its own each 60 s under a watchdog of three
    /// minutes -- the health watch's on a machine with sensors -- never
    /// rests and is never woken for the watchdog: it says it is alive
    /// before a wait whose end would pass the half, once each round; a
    /// loop whose next work lies past a fresh half waits for the half.
    #[test]
    fn a_loop_with_work_of_its_own_says_it_lives_before_it_waits_for_it() {
        let unit = UNIT * 3;
        let start = Instant::now();
        let mut told = Told::watched(unit);
        let mut watch = Watch::of(&told, start);
        let mut now = start;
        for round in 1..=10_u32 {
            let own = now + Duration::from_mins(1);
            let ends = watch.until(&mut told, now, Some(own)).expect("watched");
            assert!(ends >= own, "round {round}: woken for the watchdog");
            now = own;
            watch.woken(&mut told, now, true);
        }
        assert!(!watch.resting());
        // Told at the second round's wait and each after: the first wait's
        // end lay within the start's half.
        assert_eq!(told.states(), [ALIVE; 9]);
        // Its next work a second past a fresh half: nothing told, and the
        // wait ends at the half since it was last told, a round ago.
        let far = now + unit / 2 + Duration::from_secs(1);
        assert_eq!(
            watch.until(&mut told, now, Some(far)),
            Some(now + (unit / 2).saturating_sub(Duration::from_mins(1)))
        );
        assert_eq!(told.states(), [ALIVE; 9]);
    }

    /// Verifies: REQ-OBSERVE-392. Technique: partition. Oracle:
    /// specification.
    ///
    /// Unwatched, nothing is told and nothing bounds a wait; a watchdog
    /// whose half lies past what the clock holds bounds none either, and
    /// tells nothing, rather than overflow; one of a microsecond waits its
    /// half.
    #[test]
    fn a_watch_of_no_time_or_of_any_time_neither_tells_wrongly_nor_overflows() {
        let start = Instant::now();
        let mut told = Told::default();
        let mut watch = Watch::of(&told, start);
        assert_eq!(watch.until(&mut told, start, None), None);
        watch.woken(&mut told, start + UNIT, false);
        watch.woken(&mut told, start + UNIT, true);
        assert_eq!(told.states(), Vec::<String>::new());
        let mut told = Told::watched(Duration::MAX);
        let mut watch = Watch::of(&told, start);
        assert_eq!(watch.until(&mut told, start, Some(start + UNIT)), None);
        watch.woken(&mut told, start + UNIT, false);
        assert_eq!(told.states(), Vec::<String>::new());
        assert!(!watch.resting());
        let mut told = Told::watched(Duration::from_secs(1) / 1_000_000);
        let mut watch = Watch::of(&told, start);
        assert_eq!(
            watch.until(&mut told, start, None),
            Some(start + Duration::from_secs(1) / 2_000_000)
        );
        assert_eq!(watch.beat(), Some(Duration::from_secs(1) / 2_000_000));
    }

    /// Verifies: REQ-OBSERVE-392. Technique: boundary value. Oracle:
    /// specification.
    ///
    /// Within a turn's work, the loop says it lives once half the unit's
    /// time has passed since systemd last heard of it, never before, and
    /// counts the half anew from there; a wake that began a rest and works
    /// after all says it lives and does not rest; at rest it says nothing,
    /// for it does not work; unwatched, nothing.
    #[test]
    fn work_longer_than_the_half_says_it_lives_at_each_half_and_a_rest_nothing() {
        let start = Instant::now();
        let half = start + UNIT / 2;
        let mut told = Told::watched(UNIT);
        let mut watch = Watch::of(&told, start);
        watch.alive(&mut told, just_before(half));
        assert_eq!(told.states(), Vec::<String>::new());
        watch.alive(&mut told, half);
        assert_eq!(told.states(), [ALIVE]);
        watch.alive(&mut told, just_before(half + UNIT / 2));
        assert_eq!(told.states(), [ALIVE]);
        watch.alive(&mut told, half + UNIT / 2);
        assert_eq!(told.states(), [ALIVE, ALIVE]);
        // A wake with nothing due a half on, which then works after all:
        // it says it lives, and does not rest.
        let worked = half + UNIT;
        watch.woken(&mut told, worked, false);
        watch.alive(&mut told, worked);
        assert_eq!(told.states(), [ALIVE, ALIVE, ALIVE]);
        assert_eq!(
            watch.until(&mut told, worked, None),
            Some(worked + UNIT / 2)
        );
        let rested = worked + UNIT / 2;
        watch.woken(&mut told, rested, false);
        assert_eq!(watch.until(&mut told, rested, None), None);
        assert_eq!(told.states(), [ALIVE, ALIVE, ALIVE, RESTING]);
        watch.alive(&mut told, rested + UNIT);
        assert_eq!(told.states(), [ALIVE, ALIVE, ALIVE, RESTING]);
        let mut told = Told::default();
        let mut watch = Watch::of(&told, start);
        watch.alive(&mut told, start + UNIT);
        assert_eq!(told.states(), Vec::<String>::new());
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-392. Technique: property. Oracle:
        /// invariant, systemd 257.13's `service.c` as [`Manager`] keeps it.
        ///
        /// Any run of turns -- each a wait that ends by an event, by the
        /// loop's own deadline or at the watchdog's bound, and work shorter
        /// than half the unit's time -- is never ended by systemd; a hang
        /// in any turn that had something due would be, in the unit's time
        /// from that turn's start at the latest; and a rest is told only
        /// after a wait that ended with nothing due, a whole half after
        /// systemd last heard of the loop, and no work of its own within a
        /// fresh half.
        #[test]
        fn a_working_loop_is_never_ended_and_a_hang_always_is(
            turns in proptest::collection::vec(
                (0_u64..180_000, proptest::bool::ANY, 0_u64..29_999, proptest::option::of(1_u64..180_000)),
                1..64,
            ),
        ) {
            let start = Instant::now();
            let mut told = Told::watched(UNIT);
            let mut systemd = Manager::started(UNIT, start);
            let mut watch = Watch::of(&told, start);
            let (mut now, mut heard, mut last) = (start, 0, start);
            // The wake before: whether it had something due, when it was,
            // and whether the loop rested before it.
            let mut woke = None;
            for (event, due, work, own) in turns {
                let own = own.map(|own| now + Duration::from_millis(own));
                let bound = watch.until(&mut told, now, own);
                let before = heard;
                heard = heard_by(&mut systemd, &told, heard, now);
                if heard > before {
                    if told.states()[heard - 1] == RESTING {
                        let (had, at, rested): (bool, Instant, bool) =
                            woke.expect("a rest follows a wake");
                        proptest::prop_assert!(!had && at >= last + UNIT / 2 && !rested);
                        proptest::prop_assert!(own.is_none_or(|own| own > now + UNIT / 2));
                    } else {
                        last = now;
                    }
                }
                let event = now + Duration::from_millis(event);
                let ended = [Some(event), own, bound].into_iter().flatten().min().unwrap_or(event);
                let due = (due && ended == event) || own == Some(ended);
                proptest::prop_assert!(systemd.fires.is_none_or(|fires| fires > ended), "ended while it waited");
                let resting = watch.resting();
                watch.woken(&mut told, ended, due);
                let before = heard;
                heard = heard_by(&mut systemd, &told, heard, ended);
                proptest::prop_assert!(told.states().iter().skip(before).all(|state| state != RESTING));
                if heard > before {
                    last = ended;
                }
                woke = Some((due, ended, resting));
                if due {
                    let hang = systemd.fires.expect("a turn with something due is watched");
                    proptest::prop_assert!(hang <= ended + UNIT);
                }
                now = ended + Duration::from_millis(work);
                proptest::prop_assert!(systemd.fires.is_none_or(|fires| fires > now), "ended while it worked");
            }
        }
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
        let temporary = atomos_testkit::shallow::directory("journal-notify")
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
        let root = atomos_testkit::shallow::directory("journal-notify")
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
        let temporary = atomos_testkit::shallow::directory("journal-notify")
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

    /// A socket of the test's own that stands in for systemd's, in a
    /// directory of the test's own: the socket, its path and the
    /// directory, gone with it.
    fn listening() -> (UnixDatagram, String, atomos_testkit::shallow::Directory) {
        // Shallow (§5d rule 31): the socket is bound by its path, which
        // `sockaddr_un` holds to 108 bytes.
        let temporary = atomos_testkit::shallow::directory("notify").expect("a directory");
        let path = temporary.path().join("notify");
        let listening = UnixDatagram::bind(&path).expect("a socket to tell");
        let path = path.to_str().expect("a path of text").to_owned();
        (listening, path, temporary)
    }

    /// What `listening` received next, whole, and every descriptor beside
    /// it: waited for within a test's timeout.
    fn received(listening: &UnixDatagram) -> (Vec<u8>, Vec<OwnedFd>) {
        assert!(
            atomos_testkit::peers::readable(listening, Timeout::Answer),
            "nothing told within the test's bound"
        );
        let mut said = [0u8; 64];
        let received = atomos_syscall::net::recvmsg(
            listening,
            &mut said,
            atomos_syscall::net::RecvFlags::DONTWAIT,
        )
        .expect("heard");
        (said[..received.length].to_vec(), received.descriptors)
    }

    /// Verifies: M24.107. Technique: state-transition. Oracle:
    /// specification (`sd_notify_barrier(3)`: the barrier a message of its
    /// own, `BARRIER=1` with one descriptor, the writing end of a pipe; the
    /// wait over once the manager closed it).
    ///
    /// The state first, then the barrier; while the stand-in for systemd
    /// holds the barrier's end the program waits, and once it let it go
    /// the wait is over, heard.
    #[test]
    fn a_state_said_as_an_act_ends_is_waited_on_until_systemd_closed_its_barrier() {
        let (listening, path, _temporary) = listening();
        let (ended, end) = mpsc::channel();
        let telling = std::thread::spawn(move || {
            let heard = notify_heard(Some(&path), "READY=1", Timeout::Answer.duration());
            ended
                .send(heard.map_err(|refused| refused.kind()))
                .expect("the test hears the end");
        });
        let (state, beside) = received(&listening);
        assert_eq!(state, b"READY=1");
        assert!(beside.is_empty(), "{beside:?}");
        let (barrier, held) = received(&listening);
        assert_eq!(barrier, b"BARRIER=1");
        assert_eq!(held.len(), 1);
        // The pipe's last writing end held here: the program waits on.
        assert_eq!(end.try_recv(), Err(mpsc::TryRecvError::Empty));
        drop(held);
        assert_eq!(end.recv_timeout(Timeout::Answer.duration()), Ok(Ok(())));
        telling.join().expect("the program");
    }

    /// Verifies: M24.107. Technique: boundary. Oracle: specification
    /// (`sd_notify_barrier(3)`, `poll(2)`).
    ///
    /// A systemd that has not read the state by the bound -- nought, the
    /// barrier never read -- is said, both messages sent all the same; with
    /// nobody to tell nothing is waited for; and a socket that is no path
    /// is said, nothing sent.
    #[test]
    fn a_state_unread_by_its_bound_is_said_unheard_and_nobody_to_tell_is_no_wait() {
        let (listening, path, _temporary) = listening();
        let refused =
            notify_heard(Some(&path), "READY=1", Duration::ZERO).expect_err("never read in time");
        assert_eq!(refused.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(
            refused.to_string(),
            "systemd had not read \"READY=1\" within 0ns"
        );
        assert_eq!(received(&listening).0, b"READY=1");
        assert_eq!(received(&listening).0, b"BARRIER=1");
        notify_heard(None, "READY=1", Duration::ZERO).expect("nobody to tell");
        notify_heard(Some(""), "READY=1", Duration::ZERO).expect("nobody to tell");
        let long = format!("/{}", "x".repeat(200));
        let unsent = notify_heard(Some(&long), "READY=1", Duration::ZERO).expect_err("no socket");
        assert_eq!(
            unsent.raw_os_error(),
            Some(36),
            "{}",
            atomos_error::said(&unsent)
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
