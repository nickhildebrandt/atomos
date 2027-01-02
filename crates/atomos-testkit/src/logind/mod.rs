// SPDX-License-Identifier: Apache-2.0

//! logind of a test's own: a [`Service`] on the test's system bus that
//! owns `org.freedesktop.login1` and answers as systemd 257's
//! `systemd-logind` does -- its methods, their checks in its order, its
//! errors' names and words, and the signals it sends of itself -- over a
//! machine the test describes ([`State`]): its sessions, seats and users,
//! the lid and the dock, the inhibitors others hold.
//!
//! **The oracle.** Every member the stand-in answers is in [`INTERFACE`],
//! with its signature; a call of another, or with other arguments, is
//! refused as sd-bus refuses it. The table is held to
//! `org.freedesktop.login1(5)` of the systemd package the images install,
//! pinned with the oracles (decision 0077), by the oracle test
//! `the_stand_in_s_interface_is_systemd_s`. The behaviour, the checks and
//! the error texts are systemd 257.13's `src/login`, as the comments name
//! them; an error systemd says by an errno is said as sd-bus says one
//! (`System.Error.EBUSY`, and the C library's words).
//!
//! **Who asks.** Every connection of a test is the test's own user, never
//! root, and every process is in the first session: logind's owner checks
//! pass but on a session that is another user's ([`Session::foreign`]),
//! and its polkit checks pass but for the actions the state denies
//! ([`State::denied`]). A controller is dropped, and its devices with it,
//! when its connection leaves the bus; an inhibitor let go is announced
//! when its holder closes its descriptor.
//!
//! **What it leaves to the test.** A device it gives is `/dev/null`, under
//! the numbers the seat lists. It suspends no machine: `Suspend` is
//! answered, and the sleep is the test's to play ([`Logind::sleep`]); the
//! other programs' inhibitors are the test's ([`Logind::set_inhibitors`]).
//! `Properties.GetAll` and `Set`, and every member the table does not list,
//! are refused as sd-bus refuses an unknown one: a test that needs one
//! adds it here. A [`Fault`] departs from the answers where a test needs
//! logind to break -- a flood before an answer, an answer of no method's
//! shape.
//!
//! **In logind's order.** logind is one thread: what happens to the
//! machine -- a session switched, a sleep begun, an inhibitor let go -- is
//! changed in what it keeps and said in the same turn of its loop, before
//! it reads the next call. So is every change the stand-in announces
//! ([`Logind::announce`], [`Logind::set_active`], [`Logind::sleep`],
//! [`Logind::set_inhibitors`]): made and said as one step of its thread,
//! once the test's call returns, so that a call made after is answered
//! after the word, of the state it says -- never a state changed at once
//! and said later, with calls answered between. An inhibitor's holder
//! letting go is seen as logind sees it, when the thread comes to it: until
//! then its answers list it.
//!
//! **Where it answers otherwise than logind.** Each of these is a case no
//! test of a caller has needed; one that does makes it logind's here.
//! `Suspend` is answered without looking at inhibitors or a sleep
//! underway. The caller's session by its aliases, `session/self` and
//! `session/auto`, is the first; `self` and `auto` under `seat/` and
//! `user/` are unknown. An idle hint is announced on the session alone,
//! not on its seat, its user and the manager. `GetUser` of the invalid
//! user IDs, `GetSessionByPID` of a process ID past `i32`, and a device
//! name past 255 bytes are answered as any other.

mod interface;

use std::fs::File;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use atomos_dbus::message::{Flags, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{
    ACCESS_DENIED, BUS, BUS_PATH, INVALID_ARGS, NOT_SUPPORTED, PROPERTIES, UNKNOWN_METHOD,
    UNKNOWN_OBJECT, UNKNOWN_PROPERTY,
};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags};
use atomos_syscall_process::replacement;

use crate::bus::{Bus, Call, Outbox, Record, Service, answer, refusal};
use crate::changed::Changed;

pub use interface::{INTERFACE, Member};

/// logind's name on the bus.
pub const NAME: ReverseDomainName = freedesktop("org.freedesktop.login1");

/// `name`, one of freedesktop.org's: logind's name or one of its
/// interfaces.
const fn freedesktop(name: &'static str) -> ReverseDomainName {
    ReverseDomainName::standard(Standard::FreeDesktop, name)
}

/// `name`, an error sd-bus says an errno by, as logind refuses with one.
const fn sd_bus(name: &'static str) -> ReverseDomainName {
    ReverseDomainName::standard(Standard::SdBus, name)
}

/// The manager's object.
pub const PATH: &str = "/org/freedesktop/login1";

/// The manager's interface.
pub const MANAGER: ReverseDomainName = freedesktop("org.freedesktop.login1.Manager");

/// A session's interface.
pub const SESSION: ReverseDomainName = freedesktop("org.freedesktop.login1.Session");

/// A seat's interface.
pub const SEAT: ReverseDomainName = freedesktop("org.freedesktop.login1.Seat");

/// A user's interface.
pub const USER: ReverseDomainName = freedesktop("org.freedesktop.login1.User");

/// The machine logind keeps: what its sessions, seats and users are, and
/// what the manager says. A record: a test writes it whole, and changes it
/// while logind runs ([`Logind::change`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct State {
    /// The sessions, the first the one every process is in.
    pub sessions: Vec<Session>,
    /// The seats.
    pub seats: Vec<Seat>,
    /// The users logged in.
    pub users: Vec<User>,
    /// The manager's `Docked`.
    pub docked: bool,
    /// The manager's `LidClosed`.
    pub lid_closed: bool,
    /// The inhibitors other programs hold, listed with those the stand-in
    /// handed out.
    pub inhibitors: Vec<Inhibitor>,
    /// Whether a sleep runs: an inhibitor of sleep is refused then
    /// (`OperationInProgress`).
    pub sleeping: bool,
    /// The methods whose polkit check denies the caller, by name --
    /// `Inhibit`, `Suspend`, `Lock`, `Unlock`, `SwitchTo`: answered
    /// `AccessDenied` where logind asks polkit, after the method's own
    /// checks of its arguments.
    pub denied: Vec<String>,
    /// Where the kernel lists its devices by class, `/sys/class`'s stand-in:
    /// `SetBrightness` writes `<class>/<subsystem>/<name>/brightness`
    /// there. None: no device of a class is there.
    pub classes: Option<PathBuf>,
}

impl State {
    /// A machine with `session` as its one session, of its user, on
    /// `seat0` with virtual terminals and `/dev/null` as its one device --
    /// the user's display the session.
    #[must_use]
    pub fn of(session: Session) -> Self {
        Self {
            users: vec![User {
                uid: session.uid,
                display: Some(session.id.clone()),
            }],
            seats: vec![Seat::seat0()],
            sessions: vec![session],
            ..Self::default()
        }
    }

    /// The manager's `BlockInhibited`, `BlockWeakInhibited` or
    /// `DelayInhibited`: what the inhibitors of `mode` hold back, in
    /// logind's order.
    fn inhibited(&self, handed: &[Handed], mode: &str) -> String {
        let held: Vec<&str> = self
            .inhibitors
            .iter()
            .chain(
                handed
                    .iter()
                    .filter(|handed| handed.standing())
                    .map(|handed| &handed.inhibitor),
            )
            .filter(|inhibitor| inhibitor.mode == mode)
            .flat_map(|inhibitor| inhibitor.what.split(':'))
            .collect();
        WHAT.iter()
            .filter(|what| held.contains(what))
            .copied()
            .collect::<Vec<_>>()
            .join(":")
    }
}

/// What an inhibitor may hold back, in logind's order
/// (`inhibit_what_to_string`).
const WHAT: [&str; 8] = [
    "shutdown",
    "sleep",
    "idle",
    "handle-power-key",
    "handle-suspend-key",
    "handle-hibernate-key",
    "handle-lid-switch",
    "handle-reboot-key",
];

/// A session logind keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "logind says Active, LockedHint and IdleHint as booleans, and whether the caller \
              owns the session is one"
)]
pub struct Session {
    /// Its ID: `XDG_SESSION_ID`.
    pub id: String,
    /// Its user's ID.
    pub uid: u32,
    /// Its seat's ID, where it has one.
    pub seat: Option<String>,
    /// Its virtual terminal: 0 for none.
    pub terminal: u32,
    /// Its class: `user`, `greeter`, `lock-screen`, ...
    pub class: String,
    /// Its type: `wayland`, `x11`, `tty`, ...
    pub kind: String,
    /// Whether it is another user's than the callers': logind's owner
    /// checks refuse them.
    pub foreign: bool,
    /// Whether it is in front.
    pub active: bool,
    /// Whether its screen is locked, as its lock screen says.
    pub locked_hint: bool,
    /// Whether it is idle, as its compositor says.
    pub idle_hint: bool,
    /// Since when, in microseconds of the wall clock and of the monotonic
    /// one.
    pub idle_since: (u64, u64),
    /// The unique name of the connection in control of it, where one is.
    pub controller: Option<String>,
    /// The devices its controller took, by number.
    pub taken: Vec<(u32, u32)>,
}

impl Session {
    /// A person's graphical session `id` of `uid`, on `seat0`'s second
    /// virtual terminal, in front, neither locked nor idle, no controller.
    #[must_use]
    pub fn graphical(id: &str, uid: u32) -> Self {
        Self {
            id: id.to_owned(),
            uid,
            seat: Some("seat0".to_owned()),
            terminal: 2,
            class: "user".to_owned(),
            kind: "wayland".to_owned(),
            foreign: false,
            active: true,
            locked_hint: false,
            idle_hint: false,
            idle_since: (0, 0),
            controller: None,
            taken: Vec::new(),
        }
    }

    /// Its object, as logind names it: `/org/freedesktop/login1/session/`
    /// and its ID escaped as sd-bus escapes a label.
    #[must_use]
    pub fn path(&self) -> String {
        format!("{PATH}/session/{}", escaped(&self.id))
    }
}

/// A seat logind keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seat {
    /// Its ID.
    pub id: String,
    /// Whether it has virtual terminals, as `seat0` alone has.
    pub terminals: bool,
    /// The devices a session of it may take, by number.
    pub devices: Vec<(u32, u32)>,
}

impl Seat {
    /// `seat0`, with virtual terminals and `/dev/null`'s numbers as its one
    /// device.
    #[must_use]
    pub fn seat0() -> Self {
        Self {
            id: "seat0".to_owned(),
            terminals: true,
            devices: vec![NULL],
        }
    }

    /// Its object, as logind names it.
    #[must_use]
    pub fn path(&self) -> String {
        format!("{PATH}/seat/{}", escaped(&self.id))
    }
}

/// `/dev/null`'s numbers.
pub const NULL: (u32, u32) = (1, 3);

/// A user logind keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// The user's ID.
    pub uid: u32,
    /// The ID of the session that is the user's display, where one is.
    pub display: Option<String>,
}

impl User {
    /// Its object, as logind names it.
    #[must_use]
    pub fn path(&self) -> String {
        format!("{PATH}/user/_{}", self.uid)
    }
}

/// An inhibitor, as `ListInhibitors` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inhibitor {
    /// What it holds back: logind's words -- `shutdown`, `sleep`, `idle`,
    /// `handle-lid-switch`, ... -- joined by `:`.
    pub what: String,
    /// Who holds it.
    pub who: String,
    /// Why.
    pub why: String,
    /// `block`, `block-weak` or `delay`.
    pub mode: String,
    /// The holder's user ID.
    pub uid: u32,
    /// The holder's process ID.
    pub pid: u32,
}

impl Inhibitor {
    /// A block of `what`, held by `uid`'s process 1 for a test.
    #[must_use]
    pub fn block(what: &str, uid: u32) -> Self {
        Self {
            what: what.to_owned(),
            who: "a test".to_owned(),
            why: "held by the test".to_owned(),
            mode: "block".to_owned(),
            uid,
            pid: 1,
        }
    }
}

/// An inhibitor the stand-in handed out, and the far end of its
/// descriptor: held while its holder holds the near end, which it closes
/// to let go -- the far end readable then, at its end of file.
#[derive(Debug)]
struct Handed {
    inhibitor: Inhibitor,
    /// None once the stand-in saw it let go.
    far: Option<Arc<UnixStream>>,
}

impl Handed {
    /// Whether logind counts it still: its thread has not yet seen its
    /// holder let go ([`watch`]) -- what logind's answers and
    /// announcements say, as logind's own list does until its loop reads
    /// the descriptor's hang-up.
    const fn standing(&self) -> bool {
        self.far.is_some()
    }

    /// Whether its holder holds it still: its far end not readable now.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    fn held(&self) -> bool {
        let now = atomos_syscall::time::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        self.far.as_ref().is_some_and(|far| {
            let mut watched = [PollFd::new(&**far, PollFlags::IN)];
            atomos_syscall::event::poll(&mut watched, Some(&now)).expect("looked") == 0
        })
    }
}

/// How a test departs from logind's answer to a call.
#[derive(Debug)]
pub enum Departure {
    /// These messages instead of the answer.
    Instead(Vec<Message>),
    /// These messages first, then the answer -- to the state as the fault
    /// left it.
    Before(Vec<Message>),
}

/// Where a test departs from logind's answers: asked of each call first,
/// with the state to change; `None` leaves the call to logind.
pub type Fault = Box<dyn FnMut(&Message, &mut State) -> Option<Departure> + Send>;

/// What logind keeps while it runs.
#[derive(Debug)]
struct Kept {
    state: State,
    handed: Vec<Handed>,
    /// Where what logind sees happen by itself is said from: an inhibitor
    /// let go.
    outbox: Option<Outbox>,
    /// Rung when logind stops: its watchers end.
    ended: Arc<File>,
    /// A thread for each inhibitor handed out, watching for its holder to
    /// let go.
    watchers: Vec<thread::JoinHandle<()>>,
}

/// The stand-in, serving until it is dropped or stopped.
#[derive(Debug)]
pub struct Logind {
    service: Service,
    kept: Arc<Mutex<Kept>>,
}

impl Logind {
    /// logind on `bus` -- a system bus whose policy grants [`NAME`] to the
    /// test -- keeping `state`: serving once this returns.
    ///
    /// # Panics
    ///
    /// As [`Service::start`].
    #[must_use]
    pub fn start(bus: &Bus, state: State) -> Self {
        Self::faulty(bus, state, |_: &Message, _: &mut State| None)
    }

    /// [`Logind::start`], departing from logind's answers where `fault`
    /// says.
    ///
    /// # Panics
    ///
    /// As [`Service::start`].
    #[must_use]
    pub fn faulty(
        bus: &Bus,
        state: State,
        fault: impl FnMut(&Message, &mut State) -> Option<Departure> + Send + 'static,
    ) -> Self {
        let ended = atomos_syscall::event::eventfd(0, EventfdFlags::empty()).expect("an eventfd");
        let kept = Arc::new(Mutex::new(Kept {
            state,
            handed: Vec::new(),
            outbox: None,
            ended: Arc::new(File::from(ended)),
            watchers: Vec::new(),
        }));
        let mut fault: Fault = Box::new(fault);
        // Held until the outbox is kept: nothing logind's thread does waits
        // for it unset.
        let mut held = kept.lock().unwrap_or_else(PoisonError::into_inner);
        let service = {
            let (answering, hearing) = (Arc::clone(&kept), Arc::clone(&kept));
            Service::hearing(
                bus,
                &[NAME],
                move |call: &Message| {
                    let mut kept = answering.lock().unwrap_or_else(PoisonError::into_inner);
                    match fault(call, &mut kept.state) {
                        Some(Departure::Instead(messages)) => messages,
                        Some(Departure::Before(mut messages)) => {
                            messages.extend(answered(&answering, &mut kept, call));
                            messages
                        }
                        None => answered(&answering, &mut kept, call),
                    }
                },
                move |heard: &Message| {
                    gone(
                        &mut hearing.lock().unwrap_or_else(PoisonError::into_inner),
                        heard,
                    )
                },
            )
        };
        held.outbox = Some(service.outbox());
        drop(held);
        Self { service, kept }
    }

    /// Every call made so far, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<Call> {
        self.service.calls()
    }

    /// The calls it keeps, read where the stand-in itself is not at hand
    /// ([`Service::record`]).
    #[must_use]
    pub fn record(&self) -> Record {
        self.service.record()
    }

    /// The arguments of each call of `member` so far, in order.
    #[must_use]
    pub fn bodies(&self, member: &str) -> Vec<Vec<Value>> {
        self.service.bodies(member)
    }

    /// Who made each call of `member` so far, in order.
    #[must_use]
    pub fn callers(&self, member: &str) -> Vec<String> {
        self.service.callers(member)
    }

    /// Where each thing logind's thread did is told -- a call answered, a
    /// signal heard, an inhibitor let go and announced -- for a test to
    /// wait on ([`Service::changed`]).
    #[must_use]
    pub fn changed(&self) -> &Changed {
        self.service.changed()
    }

    /// The machine as logind keeps it now.
    #[must_use]
    pub fn state(&self) -> State {
        self.kept().state.clone()
    }

    /// The machine changed by `change` at once and unannounced, as a change
    /// logind has not seen yet: one logind announces is made with its word
    /// in one step ([`Logind::announce`]).
    pub fn change<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        change(&mut self.kept().state)
    }

    /// How many inhibitors the stand-in handed out, and how many of them
    /// are held still: their far end reads no end of file.
    #[must_use]
    pub fn inhibitors(&self) -> (usize, usize) {
        let kept = self.kept();
        let held = kept.handed.iter().filter(|handed| handed.held()).count();
        (kept.handed.len(), held)
    }

    /// Sends `message` from logind once this returns, before the answer to
    /// any call made after: a signal that changes nothing the stand-in
    /// keeps (`PauseDevice`, `Lock`), or one logind would not send, where a
    /// test needs it. A word of a change of the machine is
    /// [`Logind::announce`]'s, with the change.
    ///
    /// # Panics
    ///
    /// As [`Service::send`].
    pub fn send(&self, message: Message) {
        self.service.send(message);
    }

    /// The machine changed by `change`, and the messages it makes said, as
    /// one step of logind's thread once this returns: after every call
    /// answered before, before any call made after -- as logind's one
    /// thread changes what it keeps and says so before it reads the next
    /// call.
    ///
    /// # Panics
    ///
    /// Where logind has ended -- where `change` panicked too: logind's
    /// thread ends with it, its words on standard error.
    pub fn announce(&self, change: impl FnOnce(&mut State) -> Vec<Message> + Send + 'static) {
        self.announce_kept(move |kept| change(&mut kept.state));
    }

    /// Session `id` brought to the front or sent behind, and announced as
    /// logind announces it, in one step ([`Logind::announce`]).
    ///
    /// # Panics
    ///
    /// Where logind keeps no session `id`: on the test's thread, before
    /// anything is changed; and as [`Logind::announce`].
    pub fn set_active(&self, id: &str, active: bool) {
        let path = session_mut(&mut self.kept().state, id).path();
        let id = id.to_owned();
        self.announce(move |state| {
            session_mut(state, &id).active = active;
            vec![properties_changed(
                &path,
                SESSION,
                vec![("Active", active.into())],
                &[],
            )]
        });
    }

    /// A sleep begun or ended -- logind's `PrepareForSleep` -- and while it
    /// runs, an inhibitor of sleep refused, in one step
    /// ([`Logind::announce`]).
    ///
    /// # Panics
    ///
    /// As [`Logind::announce`].
    pub fn sleep(&self, sleeping: bool) {
        self.announce(move |state| {
            state.sleeping = sleeping;
            vec![prepare_for_sleep(sleeping)]
        });
    }

    /// The inhibitors other programs hold made `inhibitors`, each one
    /// started or stopped announced as logind announces it: the property of
    /// its mode, once for each mode whose inhibitors changed -- in one step
    /// ([`Logind::announce`]).
    ///
    /// # Panics
    ///
    /// As [`Logind::announce`].
    pub fn set_inhibitors(&self, inhibitors: Vec<Inhibitor>) {
        self.announce_kept(move |kept| {
            let of = |inhibitors: &[Inhibitor], property: &str| -> Vec<Inhibitor> {
                inhibitors
                    .iter()
                    .filter(|inhibitor| announced_as(&inhibitor.mode) == property)
                    .cloned()
                    .collect()
            };
            let before = std::mem::replace(&mut kept.state.inhibitors, inhibitors);
            ["BlockInhibited", "DelayInhibited"]
                .into_iter()
                .filter(|property| of(&before, property) != of(&kept.state.inhibitors, property))
                .map(|property| inhibited_change(kept, property))
                .collect()
        });
    }

    /// logind's name let go: logind left the bus.
    pub fn release(&self) {
        self.service.release(NAME.word());
    }

    /// logind gone from the bus once this returns: its connection closed,
    /// its watchers ended.
    ///
    /// # Panics
    ///
    /// Where a watcher or the service failed: with its words.
    pub fn stop(&mut self) {
        let watchers = {
            let mut kept = self.kept();
            let _ = (&*kept.ended).write(&1_u64.to_ne_bytes());
            std::mem::take(&mut kept.watchers)
        };
        for watcher in watchers {
            watcher.join().expect("a watcher");
        }
        self.service.stop();
    }

    /// What it keeps, locked.
    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// [`Logind::announce`] of what it keeps whole: the inhibitors it
    /// handed out too.
    fn announce_kept(&self, change: impl FnOnce(&mut Kept) -> Vec<Message> + Send + 'static) {
        let kept = Arc::clone(&self.kept);
        assert!(
            self.service.outbox().send_made(move || {
                change(&mut kept.lock().unwrap_or_else(PoisonError::into_inner))
            }),
            "logind has ended"
        );
    }
}

impl Drop for Logind {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A thread watching `far`, of the inhibitor handed out `at`, for its
/// holder to let go -- then the inhibitor let go on logind's thread, its
/// far end closed, and announced as logind announces an inhibitor stopped:
/// the property of its `mode` -- unless logind stops first
/// (`inhibitor_stop`).
///
/// `ended` is logind's doorbell rung as it stops; the caller holds the lock
/// of `whole`, which the thread takes once its holder let go.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
fn watch(
    whole: &Arc<Mutex<Kept>>,
    ended: Arc<File>,
    (far, at): (Arc<UnixStream>, usize),
    mode: String,
) -> thread::JoinHandle<()> {
    let whole = Arc::clone(whole);
    thread::Builder::new()
        .name("atomos-inhibitor".to_owned())
        .spawn(move || {
            let mut watched = [
                PollFd::new(&*far, PollFlags::IN),
                PollFd::new(&*ended, PollFlags::IN),
            ];
            atomos_syscall::event::poll(&mut watched, None).expect("watched");
            if watched[1].revents().is_empty() {
                let outbox = whole
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .outbox
                    .clone()
                    .expect("logind's outbox");
                outbox.send_made(move || {
                    let mut kept = whole.lock().unwrap_or_else(PoisonError::into_inner);
                    kept.handed[at].far = None;
                    vec![inhibited_change(&kept, announced_as(&mode))]
                });
            }
        })
        .expect("a watcher")
}

/// The manager's property logind announces when an inhibitor of `mode`
/// starts or stops: `BlockInhibited` for both kinds of block
/// (`bus_manager_send_inhibited_change`).
fn announced_as(mode: &str) -> &'static str {
    if mode == "delay" {
        "DelayInhibited"
    } else {
        "BlockInhibited"
    }
}

/// The manager's `PropertiesChanged` of `property`, with its value now.
fn inhibited_change(kept: &Kept, property: &str) -> Message {
    let mode = if property == "DelayInhibited" {
        "delay"
    } else {
        "block"
    };
    properties_changed(
        PATH,
        MANAGER,
        vec![(property, kept.state.inhibited(&kept.handed, mode).into())],
        &[],
    )
}

/// A controller whose connection left the bus -- the bus's
/// `NameOwnerChanged` of its unique name, gone -- dropped from its
/// session, with every device it took, and its track's match rule removed
/// from the bus (`session_set_controller`'s bus track,
/// `session_drop_controller`).
fn gone(kept: &mut Kept, heard: &Message) -> Vec<Message> {
    let body = heard.body().map_or_default(<[Value]>::to_vec);
    let left = text(&body, 0);
    let went = heard.member().map(AsRef::as_ref) == Some("NameOwnerChanged")
        && heard.sender().map(AsRef::as_ref) == Some(BUS.word())
        && text(&body, 2).is_empty();
    // Each track ended: its match rule removed from the bus.
    let mut untracked = Vec::new();
    let controlled =
        |session: &&mut Session| went && session.controller.as_deref() == Some(left.as_str());
    for session in kept.state.sessions.iter_mut().filter(controlled) {
        session.controller = None;
        session.taken.clear();
        untracked.push(track("RemoveMatch", &left));
    }
    untracked
}

/// The inhibitors' modes, each with the manager's property that says what
/// they hold back.
const MODES: [(&str, &str); 3] = [
    ("block", "BlockInhibited"),
    ("block-weak", "BlockWeakInhibited"),
    ("delay", "DelayInhibited"),
];

/// Session `id` of `state`.
fn session_mut<'a>(state: &'a mut State, id: &str) -> &'a mut Session {
    state
        .sessions
        .iter_mut()
        .find(|session| session.id == id)
        .unwrap_or_else(|| panic!("logind keeps no session {id}"))
}

/// The object a call is made on.
#[derive(Debug, Clone, Copy)]
enum Object {
    Manager,
    Session(usize),
    Seat(usize),
    User(usize),
}

impl Object {
    /// The object at `path` of `state`, where logind has one.
    fn at(state: &State, path: &str) -> Option<Self> {
        if path == PATH {
            return Some(Self::Manager);
        }
        // The caller's own session by its alias, `self` or `auto`: every
        // process is in the first.
        let alias = path
            .strip_prefix(PATH)
            .and_then(|rest| rest.strip_prefix("/session/"));
        if matches!(alias, Some("self" | "auto")) && !state.sessions.is_empty() {
            return Some(Self::Session(0));
        }
        let found = |paths: Vec<String>| paths.iter().position(|each| each == path);
        found(state.sessions.iter().map(Session::path).collect())
            .map(Self::Session)
            .or_else(|| found(state.seats.iter().map(Seat::path).collect()).map(Self::Seat))
            .or_else(|| found(state.users.iter().map(User::path).collect()).map(Self::User))
    }

    /// Its interface.
    const fn interface(self) -> ReverseDomainName {
        match self {
            Self::Manager => MANAGER,
            Self::Session(_) => SESSION,
            Self::Seat(_) => SEAT,
            Self::User(_) => USER,
        }
    }
}

/// What a method answers: its body, its descriptors, and what logind
/// sends before its answer.
type Answered = Result<Reply, (ReverseDomainName, String)>;

/// An answer's body, its descriptors, and what logind sends before it.
type Reply = (Vec<Value>, Vec<OwnedFd>, Vec<Message>);

/// logind's answer to `call`, and what it sends before: the state changed
/// as logind changes it.
fn answered(whole: &Arc<Mutex<Kept>>, kept: &mut Kept, call: &Message) -> Vec<Message> {
    let path = call.path().map_or_default(ToString::to_string);
    let member = call.member().map_or_default(ToString::to_string);
    let interface = call.interface().map(ToString::to_string);
    let outcome = match Object::at(&kept.state, &path) {
        None => Err((UNKNOWN_OBJECT, format!("Unknown object '{path}'."))),
        Some(object) if interface.as_deref() == Some(PROPERTIES.word()) => {
            property(kept, object, call, &member)
        }
        Some(object) => method(whole, kept, object, call, interface.as_deref(), &member),
    };
    match outcome {
        Ok((body, fds, mut before)) => {
            before.push(answer(call, body).with_fds(fds));
            before
        }
        Err((name, text)) => vec![refusal(call, name, &text)],
    }
}

/// `org.freedesktop.DBus.Properties`' `member` on `object`: `Get` of a
/// property [`INTERFACE`] lists.
fn property(kept: &Kept, object: Object, call: &Message, member: &str) -> Answered {
    // `GetAll` and `Set` are left out: no test has asked them yet.
    if member != "Get" {
        return Err(unknown_method(member, PROPERTIES.word()));
    }
    // sd-bus reads two texts, and lets whatever follows be.
    if !call.signature().to_string().starts_with("ss") {
        return Err((
            INVALID_ARGS,
            "Expected interface and member parameters".to_owned(),
        ));
    }
    let body = call.body().map_or_default(<[Value]>::to_vec);
    let (interface, name) = (text(&body, 0), text(&body, 1));
    let (interface, name) = (interface.as_str(), name.as_str());
    let listed = INTERFACE.iter().any(|listed| {
        matches!(listed, Member::Property { interface: of, name: called, .. }
            if *of == interface && *called == name && interface == object.interface().word())
    });
    let value = listed
        .then(|| value_of(kept, object, name))
        .flatten()
        .ok_or_else(|| {
            (
                UNKNOWN_PROPERTY,
                format!("Unknown interface {interface} or property {name}."),
            )
        })?;
    Ok((
        vec![Value::Variant(Box::new(value))],
        Vec::new(),
        Vec::new(),
    ))
}

/// The value of `object`'s property `name`.
fn value_of(kept: &Kept, object: Object, name: &str) -> Option<Value> {
    let state = &kept.state;
    let value = match object {
        Object::Manager => match name {
            "Docked" => state.docked.into(),
            "LidClosed" => state.lid_closed.into(),
            inhibited => {
                let (mode, _) = MODES.iter().find(|(_, property)| *property == inhibited)?;
                state.inhibited(&kept.handed, mode).into()
            }
        },
        Object::Session(index) => {
            let session = &state.sessions[index];
            match name {
                "Id" => session.id.as_str().into(),
                "Seat" => {
                    let seat = session.seat.as_deref().map_or_else(
                        || (String::new(), "/".to_owned()),
                        |id| (id.to_owned(), format!("{PATH}/seat/{}", escaped(id))),
                    );
                    Value::Struct(vec![seat.0.into(), object_path(&seat.1)])
                }
                "VTNr" => session.terminal.into(),
                "Class" => session.class.as_str().into(),
                "Active" => session.active.into(),
                "IdleHint" => session.idle_hint.into(),
                "IdleSinceHint" => session.idle_since.0.into(),
                "IdleSinceHintMonotonic" => session.idle_since.1.into(),
                _ => session.locked_hint.into(),
            }
        }
        Object::Seat(index) => state.seats[index].id.as_str().into(),
        Object::User(index) => {
            let display = state.users[index].display.as_deref();
            let (id, path) = display
                .and_then(|id| state.sessions.iter().find(|session| session.id == id))
                .map_or_else(
                    || (String::new(), "/".to_owned()),
                    |session| (session.id.clone(), session.path()),
                );
            Value::Struct(vec![id.into(), object_path(&path)])
        }
    };
    Some(value)
}

/// sd-bus's refusal of a method `member` of `interface` nobody serves.
fn unknown_method(member: &str, interface: &str) -> (ReverseDomainName, String) {
    (
        UNKNOWN_METHOD,
        format!("Unknown method {member} or interface {interface}."),
    )
}

/// polkit's check of `member`: a denial as logind says one -- `EACCES` --
/// where the state denies it.
fn polkit(kept: &Kept, member: &str) -> Result<(), (ReverseDomainName, String)> {
    if kept.state.denied.iter().any(|denied| denied == member) {
        Err((ACCESS_DENIED, "Permission denied".to_owned()))
    } else {
        Ok(())
    }
}

/// logind's check that the caller owns `session`, refused with `text`.
fn owner(session: &Session, text: &str) -> Result<(), (ReverseDomainName, String)> {
    if session.foreign {
        Err((ACCESS_DENIED, text.to_owned()))
    } else {
        Ok(())
    }
}

/// logind's check that `session`'s class is one of `classes`, refused
/// with `text` (`SESSION_CLASS_CAN_*`).
fn class(
    session: &Session,
    classes: &[&str],
    text: &str,
) -> Result<(), (ReverseDomainName, String)> {
    if classes.contains(&session.class.as_str()) {
        Ok(())
    } else {
        Err((NOT_SUPPORTED, text.to_owned()))
    }
}

/// The classes whose sessions may take devices.
const CAN_TAKE_DEVICE: [&str; 4] = ["user", "user-early", "greeter", "lock-screen"];
/// The classes whose sessions may say they are idle.
const CAN_IDLE: [&str; 3] = ["user", "user-early", "greeter"];
/// The classes whose sessions may lock.
const CAN_LOCK: [&str; 2] = ["user", "user-early"];
/// The text of a session that may not lock.
const NO_LOCK: &str = "Session does not support lock screen.";

/// `member` of `object`, a method [`INTERFACE`] lists with the arguments
/// it was called with, answered.
fn method(
    whole: &Arc<Mutex<Kept>>,
    kept: &mut Kept,
    object: Object,
    call: &Message,
    interface: Option<&str>,
    member: &str,
) -> Answered {
    let of = object.interface().word();
    // sd-bus finds no method of a call without an interface
    // (`object_find_and_run`), and says so with the C library's word.
    let named = interface.unwrap_or("(null)");
    let Some((input, output)) = INTERFACE.iter().find_map(|listed| match listed {
        Member::Method {
            interface,
            name,
            input,
            output,
        } if *interface == of && *interface == named && *name == member => Some((*input, *output)),
        _ => None,
    }) else {
        return Err(unknown_method(member, named));
    };
    let signature = call.signature().to_string();
    if signature != input {
        return Err((
            INVALID_ARGS,
            format!(
                "Invalid arguments '{signature}' to call {of}.{member}(), expecting '{input}'."
            ),
        ));
    }
    let body = call.body().map_or_default(<[Value]>::to_vec);
    let sender = call.sender().map_or_default(ToString::to_string);
    // A user's methods are none the table lists: the lookup refused them.
    let answered = match object {
        Object::Session(index) => session(kept, index, member, &body, &sender),
        Object::Seat(index) => switched(kept, index, &body),
        Object::Manager | Object::User(_) => manager(whole, kept, member, &body),
    };
    // Every answer of the table's signature, as the table is the manual's:
    // one built otherwise is the stand-in's defect, said where it is made.
    answered.inspect(|(answer, _, _)| {
        assert_eq!(
            signature_of(answer),
            output,
            "the stand-in's answer to {of}.{member} is not of the signature its table lists"
        );
    })
}

/// The signature of a body of `values`.
fn signature_of(values: &[Value]) -> String {
    values
        .iter()
        .map(|value| value.type_of().to_string())
        .collect()
}

/// The text of argument `at`.
fn text(body: &[Value], at: usize) -> String {
    body.get(at)
        .and_then(Value::string)
        .unwrap_or_default()
        .to_owned()
}

/// The number of argument `at`.
fn number(body: &[Value], at: usize) -> u32 {
    body.get(at).and_then(Value::uint32).unwrap_or_default()
}

/// The truth of argument `at`.
fn truth(body: &[Value], at: usize) -> bool {
    body.get(at).and_then(Value::boolean).unwrap_or_default()
}

/// A body of no values, and what logind sends before it.
fn bare(before: Vec<Message>) -> Reply {
    (Vec::new(), Vec::new(), before)
}

/// The manager's `member`, called with `body` (`logind-dbus.c`).
fn manager(whole: &Arc<Mutex<Kept>>, kept: &mut Kept, member: &str, body: &[Value]) -> Answered {
    let state = &kept.state;
    // Every process is in the first session; the user's display is one of
    // the sessions, so where there is none, there is no display either.
    let callers = |text: &str| {
        state.sessions.first().map(Session::path).ok_or((
            freedesktop("org.freedesktop.login1.NoSessionForPID"),
            text.to_owned(),
        ))
    };
    let path = match member {
        "GetSession" => match text(body, 0).as_str() {
            "" | "self" => callers("Caller does not belong to any known session.")?,
            "auto" => callers(
                "Caller does not belong to any known session and doesn't own any suitable session.",
            )?,
            id => state
                .sessions
                .iter()
                .find(|session| session.id == id)
                .map(Session::path)
                .ok_or((
                    freedesktop("org.freedesktop.login1.NoSuchSession"),
                    format!("No session '{id}' known"),
                ))?,
        },
        "GetSessionByPID" => match number(body, 0) {
            0 => callers("Caller does not belong to any known session.")?,
            pid => state.sessions.first().map(Session::path).ok_or((
                freedesktop("org.freedesktop.login1.NoSessionForPID"),
                format!("PID {pid} does not belong to any known session"),
            ))?,
        },
        "GetUser" => {
            let uid = number(body, 0);
            state
                .users
                .iter()
                .find(|user| user.uid == uid)
                .map(User::path)
                .ok_or((
                    freedesktop("org.freedesktop.login1.NoSuchUser"),
                    format!("User ID {uid} is not logged in or lingering"),
                ))?
        }
        "ListInhibitors" => return Ok((vec![listed(kept)], Vec::new(), Vec::new())),
        "Inhibit" => return inhibited(whole, kept, body),
        // "Suspend": asked of polkit; the sleep is the test's to play.
        _ => return polkit(kept, member).map(|()| bare(Vec::new())),
    };
    Ok((vec![object_path(&path)], Vec::new(), Vec::new()))
}

/// `ListInhibitors`' answer: every inhibitor held.
fn listed(kept: &Kept) -> Value {
    let element = Type::Struct(vec![
        Type::String,
        Type::String,
        Type::String,
        Type::String,
        Type::Uint32,
        Type::Uint32,
    ]);
    let held = kept.state.inhibitors.iter().chain(
        kept.handed
            .iter()
            .filter(|handed| handed.standing())
            .map(|handed| &handed.inhibitor),
    );
    let items = held
        .map(|inhibitor| {
            Value::Struct(vec![
                inhibitor.what.as_str().into(),
                inhibitor.who.as_str().into(),
                inhibitor.why.as_str().into(),
                inhibitor.mode.as_str().into(),
                inhibitor.uid.into(),
                inhibitor.pid.into(),
            ])
        })
        .collect();
    Array::new(element, items).expect("the inhibitors").into()
}

/// `Inhibit(what, who, why, mode)`: a descriptor its holder closes to let
/// go, and the manager's property of its mode announced
/// (`method_inhibit`, `inhibitor_start`).
fn inhibited(whole: &Arc<Mutex<Kept>>, kept: &mut Kept, body: &[Value]) -> Answered {
    let (what, who, why, mode) = (text(body, 0), text(body, 1), text(body, 2), text(body, 3));
    let words: Vec<&str> = what.split(':').collect();
    if what.is_empty() || !words.iter().all(|word| WHAT.contains(word)) {
        return Err((INVALID_ARGS, format!("Invalid what specification {what}")));
    }
    if !MODES.iter().any(|(known, _)| *known == mode) {
        return Err((INVALID_ARGS, format!("Invalid mode specification {mode}")));
    }
    if mode == "delay"
        && words
            .iter()
            .any(|word| !matches!(*word, "shutdown" | "sleep"))
    {
        return Err((
            INVALID_ARGS,
            "Delay inhibitors only supported for shutdown and sleep".to_owned(),
        ));
    }
    if kept.state.sleeping && words.contains(&"sleep") {
        return Err((
            freedesktop("org.freedesktop.login1.OperationInProgress"),
            "The operation inhibition has been requested for is already running".to_owned(),
        ));
    }
    polkit(kept, "Inhibit")?;
    let (near, far) = UnixStream::pair().expect("a pair of sockets");
    let far = Arc::new(far);
    let ended = Arc::clone(&kept.ended);
    let watcher = watch(
        whole,
        ended,
        (Arc::clone(&far), kept.handed.len()),
        mode.clone(),
    );
    kept.watchers.push(watcher);
    let property = announced_as(&mode);
    let canonical = WHAT
        .iter()
        .filter(|known| words.contains(known))
        .copied()
        .collect::<Vec<_>>()
        .join(":");
    kept.handed.push(Handed {
        inhibitor: Inhibitor {
            what: canonical,
            who,
            why,
            mode,
            uid: atomos_syscall::process::getuid().as_raw(),
            pid: std::process::id(),
        },
        far: Some(far),
    });
    let announced = inhibited_change(kept, property);
    Ok((vec![Value::UnixFd(0)], vec![near.into()], vec![announced]))
}

/// A session's `member`, called by `sender` with `body`
/// (`logind-session-dbus.c`).
fn session(kept: &mut Kept, index: usize, member: &str, body: &[Value], sender: &str) -> Answered {
    if matches!(
        member,
        "TakeDevice" | "ReleaseDevice" | "PauseDeviceComplete"
    ) {
        return devices(kept, index, member, body, sender);
    }
    // polkit asked of every caller, the session's owner too
    // (`check_polkit_chvt`, whose good user is none), then the session
    // brought to the front of its seat (`session_activate`): it active, the
    // seat's other sessions not, each change said (`seat_set_active`).
    if member == "Activate" {
        polkit(kept, member)?;
        return Ok(bare(activated(&mut kept.state, index)));
    }
    // polkit is asked only of another than the session's owner
    // (`bus_verify_polkit_async_full`'s good user).
    if matches!(member, "Lock" | "Unlock") && kept.state.sessions[index].foreign {
        polkit(kept, member)?;
    }
    let session = &mut kept.state.sessions[index];
    let path = session.path();
    match member {
        "TakeControl" => {
            // Only root may force it, and no caller is root.
            if truth(body, 0) || session.foreign {
                return Err((
                    ACCESS_DENIED,
                    "Only owner of session may take control".to_owned(),
                ));
            }
            let in_control = session.controller.as_deref() == Some(sender);
            if session.controller.is_some() && !in_control {
                // session_set_controller's -EBUSY, as sd-bus says an errno.
                return Err((
                    sd_bus("System.Error.EBUSY"),
                    "Device or resource busy".to_owned(),
                ));
            }
            // A new controller tracked: dropped when its connection leaves
            // the bus ([`gone`]).
            let tracked = (!in_control).then(|| track("AddMatch", sender));
            session.controller = Some(sender.to_owned());
            Ok(bare(tracked.into_iter().collect()))
        }
        // `method_release_control`: the controller alone lets go, its
        // devices with it and its track ended (`session_drop_controller`).
        "ReleaseControl" => {
            if session.controller.as_deref() != Some(sender) {
                return Err((
                    freedesktop("org.freedesktop.login1.NotInControl"),
                    "You are not in control of this session".to_owned(),
                ));
            }
            session.controller = None;
            session.taken.clear();
            Ok(bare(vec![track("RemoveMatch", sender)]))
        }
        "SetLockedHint" => {
            owner(session, "Only owner of session may set locked hint")?;
            class(session, &CAN_LOCK, NO_LOCK)?;
            let locked = truth(body, 0);
            let changed = session.locked_hint != locked;
            session.locked_hint = locked;
            Ok(bare(
                changed
                    .then(|| {
                        properties_changed(&path, SESSION, vec![("LockedHint", locked.into())], &[])
                    })
                    .into_iter()
                    .collect(),
            ))
        }
        "SetIdleHint" => {
            owner(session, "Only owner of session may set idle hint")?;
            let text = "Idle hint control is not supported on non-graphical and non-user sessions.";
            class(session, &CAN_IDLE, text)?;
            if !matches!(session.kind.as_str(), "x11" | "wayland" | "mir") {
                return Err((NOT_SUPPORTED, text.to_owned()));
            }
            let idle = truth(body, 0);
            if session.idle_hint == idle {
                return Ok(bare(Vec::new()));
            }
            session.idle_hint = idle;
            session.idle_since = now();
            Ok(bare(vec![properties_changed(
                &path,
                SESSION,
                vec![
                    ("IdleHint", idle.into()),
                    ("IdleSinceHint", session.idle_since.0.into()),
                    ("IdleSinceHintMonotonic", session.idle_since.1.into()),
                ],
                &[],
            )]))
        }
        // "Lock" and "Unlock", polkit asked above: the signal of that name
        // on the session (session_send_lock).
        "Lock" | "Unlock" => {
            class(session, &CAN_LOCK, NO_LOCK)?;
            Ok(bare(vec![if member == "Lock" {
                lock(&path)
            } else {
                unlock(&path)
            }]))
        }
        _ => brightness(kept, index, body),
    }
}

/// The session at `index` brought to the front of its seat, as logind's
/// `seat_set_active` does: it active, every other session of its seat not,
/// and logind's word of each session whose `Active` changed. A session on
/// no seat, or in front already, changes nothing.
fn activated(state: &mut State, index: usize) -> Vec<Message> {
    let Some(seat) = state.sessions[index].seat.clone() else {
        return Vec::new();
    };
    if state.sessions[index].active {
        return Vec::new();
    }
    state
        .sessions
        .iter_mut()
        .enumerate()
        .filter(|(_, session)| session.seat.as_ref() == Some(&seat))
        .filter_map(|(at, session)| {
            let active = at == index;
            (session.active != active).then(|| {
                session.active = active;
                properties_changed(
                    &session.path(),
                    SESSION,
                    vec![("Active", active.into())],
                    &[],
                )
            })
        })
        .collect()
}

/// A session's `TakeDevice`, `ReleaseDevice` or `PauseDeviceComplete` of
/// the device numbered in `body`, called by `sender`
/// (`method_take_device`, `method_release_device`,
/// `method_pause_device_complete`).
fn devices(kept: &mut Kept, index: usize, member: &str, body: &[Value], sender: &str) -> Answered {
    let device = (number(body, 0), number(body, 1));
    if device.0 >= 1 << 12 || device.1 >= 1 << 20 {
        return Err((INVALID_ARGS, "Device major/minor is not valid.".to_owned()));
    }
    // The seat that lists the device, where one does.
    let of_seat = kept
        .state
        .seats
        .iter()
        .find(|seat| seat.devices.contains(&device))
        .map(|seat| seat.id.clone());
    let session = &mut kept.state.sessions[index];
    if member == "TakeDevice" {
        class(
            session,
            &CAN_TAKE_DEVICE,
            "Session class doesn't support taking device control.",
        )?;
    }
    if session.controller.as_deref() != Some(sender) {
        return Err((
            freedesktop("org.freedesktop.login1.NotInControl"),
            "You are not in control of this session".to_owned(),
        ));
    }
    if member != "TakeDevice" {
        let Some(at) = session.taken.iter().position(|taken| *taken == device) else {
            return Err((
                freedesktop("org.freedesktop.login1.DeviceNotTaken"),
                "Device not taken".to_owned(),
            ));
        };
        if member == "ReleaseDevice" {
            session.taken.remove(at);
        }
        return Ok(bare(Vec::new()));
    }
    if session.taken.contains(&device) {
        return Err((
            freedesktop("org.freedesktop.login1.DeviceIsTaken"),
            "Device already taken".to_owned(),
        ));
    }
    // session_device_new: a session of no seat, or a device of another
    // seat, is -EPERM; a device of none, -ENODEV.
    match (&session.seat, of_seat) {
        (Some(own), Some(of)) if *own == of => {}
        (Some(_), None) => {
            return Err((sd_bus("System.Error.ENODEV"), "No such device".to_owned()));
        }
        _ => return Err((ACCESS_DENIED, "Operation not permitted".to_owned())),
    }
    session.taken.push(device);
    let null = File::open("/dev/null").expect("/dev/null");
    Ok((
        vec![Value::UnixFd(0), (!session.active).into()],
        vec![null.into()],
        Vec::new(),
    ))
}

/// The bus's `method` -- `AddMatch` or `RemoveMatch` -- of
/// `NameOwnerChanged` of `sender`, asked without an answer: logind's track
/// of a controller begun or ended (`sd_bus_track_add_name`).
fn track(method: &str, sender: &str) -> Message {
    let rule = format!(
        "type='signal',sender='{BUS}',path='{BUS_PATH}',interface='{BUS}',\
         member='NameOwnerChanged',arg0='{sender}'"
    );
    Message::method_call(BUS_PATH, method)
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .and_then(|call| call.with_body(vec![rule.into()]))
        .map(|call| call.with_flags(Flags::NO_REPLY_EXPECTED))
        .expect("a call of the bus")
}

/// `SetBrightness(subsystem, name, brightness)` of session `index`: the
/// device's `brightness` written whole at once, as the kernel's attribute
/// is (`method_set_brightness`).
fn brightness(kept: &Kept, index: usize, body: &[Value]) -> Answered {
    let (subsystem, name, level) = (text(body, 0), text(body, 1), number(body, 2));
    let session = &kept.state.sessions[index];
    if !matches!(subsystem.as_str(), "backlight" | "leds") {
        return Err((
            NOT_SUPPORTED,
            format!(
                "Subsystem type {subsystem} not supported, must be one of 'backlight' or 'leds'."
            ),
        ));
    }
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err((
            INVALID_ARGS,
            format!("Not a valid device name {name}, refusing."),
        ));
    }
    if session.seat.is_none() {
        return Err((
            freedesktop("org.freedesktop.login1.NotYourDevice"),
            "Your session has no seat, refusing.".to_owned(),
        ));
    }
    if !session.active {
        return Err((
            freedesktop("org.freedesktop.login1.NotYourDevice"),
            "Session is not in foreground, refusing.".to_owned(),
        ));
    }
    owner(session, "Only owner of session may change brightness.")?;
    let place = kept
        .state
        .classes
        .as_ref()
        .map(|classes| classes.join(&subsystem).join(&name))
        .filter(|place| place.is_dir())
        .ok_or_else(|| {
            (
                sd_bus("System.Error.ENODEV"),
                format!("Failed to open device {subsystem}:{name}: No such device"),
            )
        })?;
    std::fs::write(place.join("brightness.new"), format!("{level}\n")).expect("the level");
    // Over the level said before.
    replacement::moved(
        replacement::Name::path(&place.join("brightness.new")),
        replacement::Name::path(&place.join("brightness")),
        replacement::Existing::Replaced,
    )
    .expect("the level");
    Ok(bare(Vec::new()))
}

/// `SwitchTo(vtnr)` of seat `index` (`method_switch_to`, `seat_switch_to`),
/// asked of polkit: to a terminal of its, where it has them.
fn switched(kept: &Kept, index: usize, body: &[Value]) -> Answered {
    let terminal = number(body, 0);
    if terminal == 0 {
        return Err((INVALID_ARGS, "Invalid virtual terminal".to_owned()));
    }
    polkit(kept, "SwitchTo")?;
    match terminal {
        terminal if kept.state.seats[index].terminals && terminal < 64 => Ok(bare(Vec::new())),
        // -EINVAL, as sd-bus says an errno.
        _ => Err((INVALID_ARGS, "Invalid argument".to_owned())),
    }
}

/// Now, in microseconds of the wall clock and of the monotonic one.
fn now() -> (u64, u64) {
    let microseconds = |time: atomos_syscall::time::Timespec| {
        u64::try_from(time.tv_sec).unwrap_or_default() * 1_000_000
            + u64::try_from(time.tv_nsec).unwrap_or_default() / 1_000
    };
    let clock = |id| atomos_syscall::time::clock_gettime(id).expect("the clock");
    (
        microseconds(clock(atomos_syscall::time::ClockId::Realtime)),
        microseconds(clock(atomos_syscall::time::ClockId::Monotonic)),
    )
}

/// `label` escaped as sd-bus escapes one in a path
/// (`bus_label_escape`): every byte but a letter or a digit -- a digit too
/// where it comes first -- as `_` and its two hexadecimal digits.
#[must_use]
pub fn escaped(label: &str) -> String {
    if label.is_empty() {
        return "_".to_owned();
    }
    label
        .bytes()
        .enumerate()
        .map(|(at, byte)| {
            if byte.is_ascii_alphabetic() || (byte.is_ascii_digit() && at > 0) {
                char::from(byte).to_string()
            } else {
                format!("_{byte:02x}")
            }
        })
        .collect()
}

/// `text` as an object path.
fn object_path(text: &str) -> Value {
    Value::ObjectPath(ObjectPath::read(text).expect("an object path"))
}

/// `PropertiesChanged` of the object at `path`'s `interface`: `changed`
/// with their values, `invalidated` without.
///
/// # Panics
///
/// Where `path` is no object path or `interface` no interface's name.
#[must_use]
pub fn properties_changed(
    path: &str,
    interface: ReverseDomainName,
    changed: Vec<(&str, Value)>,
    invalidated: &[&str],
) -> Message {
    let changed = changed
        .into_iter()
        .map(|(name, value)| (Value::from(name), Value::Variant(Box::new(value))))
        .collect();
    let invalidated = invalidated.iter().map(|name| Value::from(*name)).collect();
    Message::signal(path, PROPERTIES, "PropertiesChanged")
        .and_then(|signal| {
            signal.with_body(vec![
                interface.word().into(),
                Array::dictionary(Type::String, Type::Variant, changed)
                    .expect("a dictionary")
                    .into(),
                Array::new(Type::String, invalidated)
                    .expect("the names")
                    .into(),
            ])
        })
        .expect("a signal")
}

/// The manager's `PrepareForSleep`: a sleep about to begin, or ended.
#[must_use]
pub fn prepare_for_sleep(sleeping: bool) -> Message {
    manager_signal("PrepareForSleep", vec![sleeping.into()])
}

/// The manager's `SessionNew` of session `id` at `path`.
///
/// # Panics
///
/// Where `path` is no object path.
#[must_use]
pub fn session_new(id: &str, path: &str) -> Message {
    manager_signal("SessionNew", vec![id.into(), object_path(path)])
}

/// The manager's signal `member` of `body`.
fn manager_signal(member: &str, body: Vec<Value>) -> Message {
    Message::signal(PATH, MANAGER, member)
        .and_then(|signal| signal.with_body(body))
        .expect("a signal")
}

/// The session at `path`'s `PauseDevice` of `device`, of `kind`: `pause`,
/// `force` or `gone`.
///
/// # Panics
///
/// Where `path` is no object path.
#[must_use]
pub fn pause_device(path: &str, device: (u32, u32), kind: &str) -> Message {
    session_signal(
        path,
        "PauseDevice",
        vec![device.0.into(), device.1.into(), kind.into()],
    )
}

/// The session at `path`'s `ResumeDevice` of `device`, opened again as
/// `descriptor`.
///
/// # Panics
///
/// Where `path` is no object path.
#[must_use]
pub fn resume_device(path: &str, device: (u32, u32), descriptor: OwnedFd) -> Message {
    session_signal(
        path,
        "ResumeDevice",
        vec![device.0.into(), device.1.into(), Value::UnixFd(0)],
    )
    .with_fds(vec![descriptor])
}

/// The session at `path`'s `Lock`.
///
/// # Panics
///
/// Where `path` is no object path.
#[must_use]
pub fn lock(path: &str) -> Message {
    session_signal(path, "Lock", Vec::new())
}

/// The session at `path`'s `Unlock`.
///
/// # Panics
///
/// Where `path` is no object path.
#[must_use]
pub fn unlock(path: &str) -> Message {
    session_signal(path, "Unlock", Vec::new())
}

/// The session at `path`'s signal `member` of `body`.
fn session_signal(path: &str, member: &str, body: Vec<Value>) -> Message {
    Message::signal(path, SESSION, member)
        .and_then(|signal| signal.with_body(body))
        .expect("a signal")
}
