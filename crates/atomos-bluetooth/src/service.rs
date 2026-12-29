// SPDX-License-Identifier: Apache-2.0

//! The interface `de.ts13.atomos.Bluetooth` (its description is
//! `data/de.ts13.atomos.Bluetooth.varlink`): the one [`Bluetooth`] client of
//! the session, and its one pairing agent, served to Settings and the
//! shell's quick settings over Varlink, as the Network Manager serves its
//! model ([decision 0226](../../../docs/decisions/0226-bluetooth-pairs-only-at-the-person-s-word.md)).
//!
//! **Where it lives.** Settings and the shell are GTK programs, which
//! speak D-Bus through GDBus (decision 0150); the client is atomos-dbus's,
//! and so lives in a process that links no GLib: the settings daemon,
//! which owns rfkill already. The daemon binds the socket in the person's
//! runtime directory, hands it here ([`Service::listening`]), and waits in
//! its one `poll(2)` on the client's descriptor, on [`Service::watched`]
//! and until [`Bluetooth::wakes`]; whatever woke it, it calls
//! [`Service::round`], and polls again at once while [`Service::ready`]
//! holds. One agent for the session follows: two programs that each
//! registered one would each be asked about the other's pairing.
//!
//! **Only the person's own processes, and only Settings pairs.** The
//! runtime directory is the person's alone; a connection whose peer the
//! kernel names as another user is ended at once all the same, and so is
//! one past [`CONNECTIONS`]. Each is named once, as it is accepted, by
//! `atomos-peer` (decision 0216): its user, and the unit of the person's
//! service manager its process runs in. What could bond a device --
//! `Pair`, `MakeVisible` and `Answer` -- is Settings' alone ([`SETTINGS`]),
//! in a unit named as the image names Settings' own -- by its name alone
//! today, which a unit file or drop-in the person writes under that name
//! bears too, until block 02-oneinstalled asks the manager whether the
//! image installed it --, told by `atomos_peer::unit`,
//! the one reader of an app's unit, through the one reader of it that
//! grants (`Placement::granted`): another process of the person's, the
//! shell's quick settings and a terminal's shell among them, switches the
//! radio, searches, connects, disconnects, forgets and hides, and is
//! refused the rest (`PermissionDenied`). An app other than Settings, and
//! a unit in the apps' slice that is no app's own -- a scope a process of
//! the person's named after Settings among them, as a name grants nothing
//! --, is not served at all: an app uses Bluetooth only once the person
//! allows it (decision 0274), which no service asks yet. Within one user
//! the unit is a hurdle, not a boundary: a process of the person's may
//! move itself into Settings' group while Settings runs, and then pair --
//! which the person could do in Settings anyway (decision 0216, "What it
//! holds").
//!
//! **Nothing pairs while the session is locked** (Q-594). The daemon says
//! when it is ([`Service::lock`]): the question asked is declined, the
//! invitation ended and the machine hidden, the pairing that runs given
//! up, and until the session is unlocked a call that would bond a device
//! is refused (`Locked`) -- a declined question excepted, which bonds
//! nothing.
//!
//! **Whole states, not changes.** `Watch` answers with what BlueZ holds,
//! the question asked and the digits shown; with `more`, with all of it
//! again whenever any of it changes, and with how a pairing or a
//! connection ended. A machine's Bluetooth is a few adapters and the
//! devices around it, and a watcher that missed a state needs none of
//! those before it: one more than [`BEHIND`] bytes behind is told `Behind`,
//! and its watch ends. A watching connection's further calls are not read:
//! Settings watches on one connection and asks on another.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_dbus::names::ObjectPath;
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::entry::Deferred;
use atomos_journal::message::settingsd::{
    SETTINGSD_BLUETOOTH_CALLER_UNPLACED, SETTINGSD_BLUETOOTH_CONNECTION_ENDED,
    SETTINGSD_BLUETOOTH_CONNECTION_NOT_TAKEN, SETTINGSD_BLUETOOTH_CONNECTION_REFUSED,
    SETTINGSD_BLUETOOTH_PAIRING_ALLOWED, SETTINGSD_BLUETOOTH_PAIRING_WITHHELD,
    SETTINGSD_BLUETOOTH_SEARCH_NOT_CHANGED,
};
use atomos_json::{Map, Value, json};
use atomos_namespace::ReverseDomainName;
use atomos_syscall::event::PollFlags;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Call, Message, Reply};
use atomos_varlink::service::{Failure as Refusal, Info, Interface};

use crate::agent::{self, Answer, Notice, Question};
use crate::client::{self, Bluetooth, Event, Failure, LONGEST_VISIBLE};
use crate::model::{Device, Objects};

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Bluetooth"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("Bluetooth"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its description.
pub const DESCRIPTION: &str = DEFINITION.description();

/// The longest call read, NUL not counted: the longest names an object
/// path BlueZ's, and no call carries more than two parameters.
pub const LONGEST: usize = 4096;

/// The most connections held at once: Settings' two and the shell's, many
/// times over.
pub const CONNECTIONS: usize = 16;

/// How far a watcher may fall behind, in bytes queued, before it is told
/// `Behind`.
pub const BEHIND: usize = 1024 * 1024;

/// The calls of one connection read in one round at most: the others wait
/// for the next, which comes at once.
pub const CALLS: usize = 16;

/// Settings' app ID, the desktop file ID its own unit is named by
/// (decision 0239): the app whose processes may pair in that unit, told by
/// `atomos_peer::unit`, the one reader of an app's unit
/// (`Placement::granted`).
pub const SETTINGS: ReverseDomainName = atomos_namespace::name!("SystemSettings");

/// Who may call, and what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Askers {
    /// The person: the user whose processes alone may connect.
    pub person: u32,
    /// The app whose processes alone may pair, in its own unit:
    /// [`SETTINGS`] on a machine.
    pub pairing: ReverseDomainName,
    /// Where a process's control group is read: `/proc` on a machine.
    pub processes: PathBuf,
}

/// The socket, its connections, and what the person is shown.
#[derive(Debug)]
pub struct Service {
    listener: UnixListener,
    askers: Askers,
    /// Whether the session is locked: nothing pairs.
    locked: bool,
    info: Info,
    callers: BTreeMap<u64, Caller>,
    /// The adapters the service started a search on, while they are on:
    /// one is started again once it is switched on again.
    searched: BTreeSet<ObjectPath>,
    next: u64,
    /// The digits the person is shown to type on a device, until its
    /// pairing ends: the client says them once, as [`Event::Shown`].
    shown: Option<Notice>,
    /// What happened that the journal is to hear: entries of the settings
    /// daemon's messages, which hosts the service.
    notes: Vec<Deferred>,
}

/// One connection.
#[derive(Debug)]
struct Caller {
    connection: Connection,
    /// Whether its last call watches.
    watching: bool,
    /// The adapter its last call searches on, while it is open.
    searching: Option<ObjectPath>,
    /// Whether its process ran in the unit that may pair when it was
    /// accepted.
    pairs: bool,
}

impl Caller {
    /// `reply` queued, the last to its call unless `continues`.
    fn reply(&mut self, mut reply: Reply, continues: bool) {
        reply.continues = continues;
        self.connection.send(&reply.json(), Vec::new());
    }
}

impl Service {
    /// The service on `listener`, which `askers` may call, saying it is
    /// `product` at `version`; the session taken as unlocked until
    /// [`Service::lock`] says otherwise.
    ///
    /// # Errors
    ///
    /// Where the socket cannot be made not to wait.
    pub fn listening(
        listener: UnixListener,
        askers: Askers,
        (product, version): (&str, &str),
    ) -> Result<Self, io::Error> {
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            askers,
            locked: false,
            info: Info {
                vendor: "atomos".to_owned(),
                product: product.to_owned(),
                version: version.to_owned(),
                url: env!("CARGO_PKG_REPOSITORY").to_owned(),
                interfaces: vec![DEFINITION],
            },
            callers: BTreeMap::new(),
            searched: BTreeSet::new(),
            next: 0,
            shown: None,
            notes: Vec::new(),
        })
    }

    /// The descriptors to wait on, and for what: the socket for a
    /// connection, each connection for what it sends, and each with bytes
    /// queued for room to send them.
    #[must_use]
    pub fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        let mut watched = vec![(self.listener.as_fd(), PollFlags::IN)];
        for caller in self.callers.values() {
            let mut events = PollFlags::IN;
            if caller.connection.queued() > 0 {
                events |= PollFlags::OUT;
            }
            watched.push((caller.connection.as_fd(), events));
        }
        watched
    }

    /// How long the wait before the next round may last at most, from
    /// `now`: nothing at all where a round is ready ([`Service::ready`]),
    /// until the client wakes -- an invitation's time up -- where it will,
    /// and no bound where nothing is due.
    #[must_use]
    pub fn longest(&self, bluetooth: &Bluetooth, now: Instant) -> Option<Duration> {
        if self.ready(bluetooth) {
            return Some(Duration::ZERO);
        }
        bluetooth
            .wakes()
            .map(|wakes| wakes.saturating_duration_since(now))
    }

    /// Whether the next round is to come at once, without waiting: the
    /// client holds something already, or a connection a call it may make.
    #[must_use]
    pub fn ready(&self, bluetooth: &Bluetooth) -> bool {
        bluetooth.pending()
            || self
                .callers
                .values()
                .any(|caller| !caller.watching && caller.connection.holds_message())
    }

    /// The session locked, or unlocked. As it is locked, everything that
    /// could bond a device is withdrawn ([`Bluetooth::withdraw`]), and
    /// until it is unlocked a call that would is refused. Each change is
    /// noted for the journal ([`Service::notes`]): the word that the calls
    /// from now on are answered as it says.
    ///
    /// # Errors
    ///
    /// [`client::Error`] where BlueZ refused a withdrawal or did not
    /// answer: the calls are refused all the same.
    pub fn lock(&mut self, locked: bool, bluetooth: &mut Bluetooth) -> Result<(), client::Error> {
        let newly = locked && !self.locked;
        if locked != self.locked {
            self.notes.push(if locked {
                Deferred::new(
                    Priority::Info,
                    &SETTINGSD_BLUETOOTH_PAIRING_WITHHELD,
                    "the session is held as locked: nothing pairs",
                )
            } else {
                Deferred::new(
                    Priority::Info,
                    &SETTINGSD_BLUETOOTH_PAIRING_ALLOWED,
                    "the session is held as unlocked: pairing may be asked again",
                )
            });
        }
        self.locked = locked;
        if newly {
            return bluetooth.withdraw();
        }
        Ok(())
    }

    /// What happened that the journal is to hear, since the last call.
    pub fn notes(&mut self) -> Vec<Deferred> {
        std::mem::take(&mut self.notes)
    }

    /// One round: what the client says told every watcher, new
    /// connections taken, every call that came answered, and what is
    /// queued sent as far as each socket takes it. What changed in the
    /// round is told once, in one state; how a pairing or connection ended
    /// is told as it came, each with the state it left.
    ///
    /// # Errors
    ///
    /// [`client::Error`] where the client failed: the bus did, or what
    /// BlueZ said could not be read. The calls are answered all the same,
    /// and the error said after; the daemon waits a moment before the
    /// next round, since a failure that repeats -- BlueZ's answer that
    /// cannot be read -- would come again at once.
    pub fn round(&mut self, bluetooth: &mut Bluetooth) -> Result<(), client::Error> {
        let mut untold = false;
        let followed = loop {
            match bluetooth.next(Duration::ZERO) {
                Ok(Some(event)) => untold = self.publish(bluetooth, &event),
                Ok(None) => break Ok(()),
                Err(error) => break Err(error),
            }
        };
        self.accept();
        let mut ended = BTreeMap::new();
        let (info, shown, locked) = (&self.info, self.shown.as_ref(), self.locked);
        for (id, caller) in &mut self.callers {
            match read(caller, bluetooth, info, (shown, locked)) {
                Ok((open, answered)) => {
                    // The question is no longer asked.
                    untold |= answered;
                    if !open {
                        ended.insert(*id, None);
                    }
                }
                Err(error) => {
                    ended.insert(*id, Some(said(&error)));
                }
            }
        }
        self.end(&ended);
        self.search(bluetooth);
        if untold {
            self.tell(bluetooth, None);
        }
        let failed = self
            .callers
            .iter_mut()
            .filter_map(|(id, caller)| {
                caller
                    .connection
                    .flush()
                    .err()
                    .map(|error| (*id, Some(said(&error))))
            })
            .collect();
        self.end(&failed);
        followed
    }

    /// `event` taken in: the digits shown kept as it leaves them, and how
    /// something ended told every watcher at once, with the state it
    /// leaves; whether a change is left untold.
    fn publish(&mut self, bluetooth: &Bluetooth, event: &Event) -> bool {
        self.shown = shown_after(self.shown.take(), event);
        match outcome(event) {
            Some(outcome) => {
                self.tell(bluetooth, Some(&outcome));
                false
            }
            None => true,
        }
    }

    /// The state, with `outcome`, sent to every watcher; one too far
    /// behind told so instead.
    fn tell(&mut self, bluetooth: &Bluetooth, outcome: Option<&Value>) {
        let reply = Reply::new(state(bluetooth, self.shown.as_ref(), outcome));
        let length = reply.json().len();
        for caller in self.callers.values_mut().filter(|caller| caller.watching) {
            if caller.connection.queued() + length > BEHIND {
                caller.watching = false;
                caller.reply(failed("Behind", []), false);
                continue;
            }
            caller.reply(reply.clone(), true);
        }
    }

    /// Every connection waiting, taken and its caller named: one of
    /// another user's, or past [`CONNECTIONS`], ended at once.
    fn accept(&mut self) {
        loop {
            let (caller, connection) = match taken(&self.listener) {
                Ok(Some(taken)) => taken,
                Ok(None) => return,
                Err(error) => {
                    self.notes.push(Deferred::new(
                        Priority::Error,
                        &SETTINGSD_BLUETOOTH_CONNECTION_NOT_TAKEN,
                        said(&error),
                    ));
                    return;
                }
            };
            let rejection = match standing(caller, &self.askers) {
                Err(rejection) => rejection,
                Ok(_) if self.callers.len() == CONNECTIONS => Rejection::Full,
                Ok((pairs, unplaced)) => {
                    if let Some(refusal) = unplaced {
                        self.notes.push(Deferred::new(
                            Priority::Notice,
                            &SETTINGSD_BLUETOOTH_CALLER_UNPLACED,
                            format!(
                                "a caller's unit could not be read, and it may not pair: {}",
                                said(&refusal)
                            ),
                        ));
                    }
                    self.next += 1;
                    self.callers.insert(
                        self.next,
                        Caller {
                            connection,
                            watching: false,
                            searching: None,
                            pairs,
                        },
                    );
                    continue;
                }
            };
            self.notes.push(Deferred::new(
                Priority::Warning,
                &SETTINGSD_BLUETOOTH_CONNECTION_REFUSED,
                format!("a connection was ended at once: {}", said(&rejection)),
            ));
        }
    }

    /// Each adapter searched on while a call that asks it to is open and
    /// the adapter is on, and no longer: a search started where one is
    /// asked for and none was, and stopped where none is asked for any
    /// more. A search that could not be started is said, and tried again
    /// once the adapter is switched off and on.
    fn search(&mut self, bluetooth: &mut Bluetooth) {
        let wanted: BTreeSet<ObjectPath> = self
            .callers
            .values()
            .filter_map(|caller| caller.searching.clone())
            .collect();
        let powered: BTreeSet<ObjectPath> = bluetooth
            .objects()
            .adapters
            .values()
            .filter(|adapter| adapter.powered)
            .map(|adapter| adapter.path.clone())
            .collect();
        self.searched.retain(|adapter| powered.contains(adapter));
        for adapter in &powered {
            let (asked, ours) = (wanted.contains(adapter), self.searched.contains(adapter));
            let (outcome, verb) = match (asked, ours) {
                (true, false) => {
                    self.searched.insert(adapter.clone());
                    (bluetooth.discover(adapter), "started")
                }
                (false, true) => {
                    self.searched.remove(adapter);
                    (bluetooth.stop_discovering(adapter), "stopped")
                }
                _ => continue,
            };
            if let Err(error) = outcome {
                self.notes.push(Deferred::new(
                    Priority::Notice,
                    &SETTINGSD_BLUETOOTH_SEARCH_NOT_CHANGED,
                    format!(
                        "the search on {adapter} could not be {verb}: {}",
                        said(&error)
                    ),
                ));
            }
        }
    }

    /// The connections of `ended` ended, each said with why where it has
    /// one -- one whose peer hung up has nothing to say.
    fn end(&mut self, ended: &BTreeMap<u64, Option<String>>) {
        for (id, why) in ended {
            self.callers.remove(id);
            if let Some(why) = why {
                self.notes.push(Deferred::new(
                    Priority::Notice,
                    &SETTINGSD_BLUETOOTH_CONNECTION_ENDED,
                    format!("a connection was ended: {why}"),
                ));
            }
        }
    }
}

/// Why a connection could not be taken, or was ended.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket could not take a connection.
    #[error("a connection could not be taken")]
    Accept(#[source] io::Error),
    /// The connection failed, or its peer sent what it may not.
    #[error(transparent)]
    Connection(#[from] atomos_varlink::connection::Error),
    /// The kernel could not say who connected.
    #[error(transparent)]
    Caller(#[from] atomos_peer::Refusal),
    /// A reply came where calls are answered.
    #[error("a reply came where calls are answered")]
    Reply,
}

/// The next connection waiting on `listener`, and the process the kernel
/// names at its other end (`atomos-peer`, decision 0216); none where none
/// waits.
#[expect(
    clippy::disallowed_methods,
    reason = "a debt of ci/listeners.tsv, bluetoothout's to remove with the crate (decision 0381)"
)]
fn taken(listener: &UnixListener) -> Result<Option<(atomos_peer::Caller, Connection)>, Error> {
    let stream = match listener.accept() {
        Ok((stream, _)) => stream,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
        Err(error) => return Err(Error::Accept(error)),
    };
    let caller = atomos_peer::Caller::of(&stream)?;
    let connection = Connection::new(stream, LONGEST, Descriptors::Refused);
    Ok(Some((caller, connection)))
}

/// Why a connection is ended as soon as it is taken.
#[derive(Debug, thiserror::Error)]
enum Rejection {
    /// Its process is another user's.
    #[error("uid {0} is not the person's: only their own processes may call")]
    Stranger(u32),
    /// Its process is an app's other than Settings: an app uses Bluetooth
    /// only once the person allows it (decision 0274), which no service
    /// asks yet (roadmap M22.174), so none does.
    #[error("{0} is an app, and an app uses Bluetooth only once the person allows it")]
    App(String),
    /// Its process is in the apps' slice, and in no app's own unit there --
    /// one bearing an app's name, Settings' among them, too.
    #[error("its unit is no app's own")]
    NoApp(#[source] atomos_peer::unit::Error),
    /// As many connections as are served are held already.
    #[error("{CONNECTIONS} are held already")]
    Full,
}

/// What `caller` may do: rejected where it is not the person, or where
/// its process is an app's other than Settings, or in the apps' slice and
/// no app's own unit as the image installs it -- a scope bearing Settings'
/// name among them ([`atomos_peer::unit::Placement::granted`], the one
/// reader that grants); else whether it is Settings, which alone may pair,
/// and, where its unit could not be read -- the process ended meanwhile,
/// its group no unit's --, why: such a caller may do all but pair.
fn standing(
    caller: atomos_peer::Caller,
    askers: &Askers,
) -> Result<(bool, Option<atomos_peer::Refusal>), Rejection> {
    let uid = caller.user().uid();
    if uid != askers.person {
        return Err(Rejection::Stranger(uid));
    }
    let judged = match caller.placed(&askers.processes) {
        Ok(judged) => judged,
        Err(refusal) => return Ok((false, Some(refusal))),
    };
    match judged
        .verdict()
        .as_ref()
        .map(atomos_peer::unit::Placement::granted)
    {
        Some(Ok(Some(own))) if own.app().as_str() == askers.pairing.word() => Ok((true, None)),
        Some(Ok(Some(own))) => Err(Rejection::App(own.app().to_string())),
        Some(Err(error)) => Err(Rejection::NoApp(error)),
        Some(Ok(None)) | None => Ok((false, None)),
    }
}

/// What came on `caller`, read, and each call it may make now answered:
/// whether it is still open, and whether one of them answered the
/// question asked.
fn read(
    caller: &mut Caller,
    bluetooth: &mut Bluetooth,
    info: &Info,
    (shown, locked): (Option<&Notice>, bool),
) -> Result<(bool, bool), Error> {
    let (mut calls, mut answered) = (0, false);
    loop {
        if calls == CALLS {
            return Ok((true, answered));
        }
        if !caller.watching
            && caller.searching.is_none()
            && let Some(received) = caller.connection.received()?
        {
            calls += 1;
            let Message::Call(call) = received.message else {
                return Err(Error::Reply);
            };
            let standing = (caller.pairs, locked);
            let reply = info
                .answer(&call)
                .unwrap_or_else(|| answer(&call, bluetooth, shown, standing));
            if call.method == format!("{INTERFACE}.Answer") && reply.error.is_none() {
                answered = true;
            }
            // A watch that wants no reply is none; a search lasts as long
            // as its call.
            let watching = call.method == format!("{INTERFACE}.Watch") && reply.error.is_none();
            if call.more && !call.oneway && watching {
                caller.watching = true;
            }
            if call.method == format!("{INTERFACE}.Discover")
                && reply.error.is_none()
                && !call.oneway
            {
                caller.searching = object(&call, "adapter").ok();
            }
            if !call.oneway {
                let continues = caller.watching || caller.searching.is_some();
                caller.reply(reply, continues);
            }
            continue;
        }
        match caller.connection.fill()? {
            Filled::Read => {}
            Filled::Waiting => return Ok((true, answered)),
            Filled::Ended => return Ok((false, answered)),
        }
    }
}

/// A call of the interface, read: every value checked before anything
/// acts on it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Request {
    /// `Watch`.
    Watch,
    /// `SetPowered`: the adapter, and whether on.
    Powered(ObjectPath, bool),
    /// `MakeVisible`: the adapter, and for how long.
    Visible(ObjectPath, Duration),
    /// `Hide`: the adapter.
    Hide(ObjectPath),
    /// `Discover`: the adapter, searched on for as long as the call is
    /// open.
    Discover(ObjectPath),
    /// `Pair`, `CancelPairing`, `Connect`, `Disconnect` or `Forget`:
    /// which, and the device.
    Device(&'static str, ObjectPath),
    /// `Answer`: the serial of the question answered, and the answer.
    Answer(u64, Answer),
}

/// The digits shown to the person as `event` leaves them: shown until
/// the pairing they are for ends, or the person is asked instead; another
/// device's bond, undone, leaves them.
fn shown_after(shown: Option<Notice>, event: &Event) -> Option<Notice> {
    match event {
        Event::Shown(notice) => Some(notice.clone()),
        Event::Changed | Event::Connected(_) | Event::NotConnected { .. } | Event::Unbidden(_) => {
            shown
        }
        Event::Asked(_)
        | Event::Withdrawn
        | Event::Paired(_)
        | Event::NotPaired { .. }
        | Event::Gone => None,
    }
}

/// The asks of an adapter that take nothing else.
const OF_ADAPTERS: [&str; 2] = ["Hide", "Discover"];

/// The asks of a device.
const OF_DEVICES: [&str; 5] = ["Pair", "CancelPairing", "Connect", "Disconnect", "Forget"];

/// `call`, read; refused where it is not the interface's, or a parameter
/// is not one its method takes as given.
fn request(call: &Call) -> Result<Request, Refusal> {
    let Some(method) = call
        .method
        .strip_prefix(INTERFACE)
        .and_then(|method| method.strip_prefix('.'))
    else {
        let interface = call
            .method
            .rsplit_once('.')
            .map_or(call.method.as_str(), |(interface, _)| interface);
        return Err(Refusal::InterfaceNotFound(interface.to_owned()));
    };
    if OF_ADAPTERS.contains(&method) {
        takes(call, &["adapter"])?;
        let adapter = object(call, "adapter")?;
        return match method {
            "Hide" => Ok(Request::Hide(adapter)),
            // A search lasts as long as its call: one that asks for no
            // more replies would end as it was answered.
            _ if !call.more || call.oneway => Err(Refusal::ExpectedMore),
            _ => Ok(Request::Discover(adapter)),
        };
    }
    if let Some(ask) = OF_DEVICES.into_iter().find(|ask| *ask == method) {
        takes(call, &["device"])?;
        return Ok(Request::Device(ask, object(call, "device")?));
    }
    match method {
        "Watch" => {
            takes(call, &[])?;
            Ok(Request::Watch)
        }
        "SetPowered" => {
            takes(call, &["adapter", "powered"])?;
            Ok(Request::Powered(
                object(call, "adapter")?,
                boolean(call, "powered")?,
            ))
        }
        "MakeVisible" => {
            takes(call, &["adapter", "seconds"])?;
            let seconds = call
                .parameters
                .get("seconds")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid("seconds"))?;
            Ok(Request::Visible(
                object(call, "adapter")?,
                Duration::from_secs(seconds),
            ))
        }
        "Answer" => {
            takes(call, &["question", "accept", "passkey"])?;
            let question = call
                .parameters
                .get("question")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid("question"))?;
            let answer = match (boolean(call, "accept")?, call.parameters.get("passkey")) {
                (false, _) => Answer::No,
                (true, None | Some(Value::Null)) => Answer::Yes,
                (true, Some(passkey)) => passkey
                    .as_u64()
                    .and_then(|passkey| u32::try_from(passkey).ok())
                    .map(Answer::Passkey)
                    .ok_or_else(|| invalid("passkey"))?,
            };
            Ok(Request::Answer(question, answer))
        }
        _ => Err(Refusal::MethodNotFound(call.method.clone())),
    }
}

/// Whether `request` is Settings' alone: it could bond a device, or
/// answers a question about one.
fn pairing(request: &Request) -> bool {
    matches!(
        request,
        Request::Visible(..) | Request::Device("Pair", _) | Request::Answer(..)
    )
}

/// Whether `request` could bond a device: refused while the session is
/// locked.
fn bonds(request: &Request) -> bool {
    pairing(request) && !matches!(request, Request::Answer(_, Answer::No))
}

/// The answer to `call`, which `bluetooth` makes, of a caller that may
/// pair or not, while the session is locked or not.
fn answer(
    call: &Call,
    bluetooth: &mut Bluetooth,
    shown: Option<&Notice>,
    (pairs, locked): (bool, bool),
) -> Reply {
    let request = match request(call) {
        Ok(request) => request,
        Err(refusal) => return refusal.reply(),
    };
    if pairing(&request) && !pairs {
        return Refusal::PermissionDenied.reply();
    }
    if bonds(&request) && locked {
        return failed("Locked", []);
    }
    let (done, about) = match request {
        Request::Watch => return Reply::new(state(bluetooth, shown, None)),
        Request::Powered(adapter, on) => (bluetooth.power(&adapter, on), adapter),
        Request::Visible(adapter, duration) => (bluetooth.visible(&adapter, duration), adapter),
        Request::Hide(adapter) => (bluetooth.hide(&adapter), adapter),
        // Searched on once the round's calls are read (`Service::search`).
        Request::Discover(adapter) => (
            if bluetooth.objects().adapters.contains_key(&adapter) {
                Ok(())
            } else {
                Err(client::Error::Unknown(format!("adapter {adapter}")))
            },
            adapter,
        ),
        Request::Device(ask, device) => (
            match ask {
                "Pair" => bluetooth.pair(&device),
                "CancelPairing" => bluetooth.cancel_pairing(&device),
                "Connect" => bluetooth.connect(&device),
                "Disconnect" => bluetooth.disconnect(&device),
                _ => bluetooth.forget(&device),
            },
            device,
        ),
        Request::Answer(question, answer) => {
            (bluetooth.answer(question, answer), ObjectPath::root())
        }
    };
    match done {
        Ok(()) => Reply::new(Map::new()),
        Err(error) => refusal(&error, &about),
    }
}

/// `call` refused where it carries a parameter not in `names`.
fn takes(call: &Call, names: &[&str]) -> Result<(), Refusal> {
    match call
        .parameters
        .keys()
        .find(|name| !names.contains(&name.as_str()))
    {
        Some(name) => Err(invalid(name)),
        None => Ok(()),
    }
}

/// The object path `call` carries as `name`.
fn object(call: &Call, name: &str) -> Result<ObjectPath, Refusal> {
    call.parameters
        .get(name)
        .and_then(Value::as_str)
        .and_then(|text| ObjectPath::read(text).ok())
        .ok_or_else(|| invalid(name))
}

/// The truth value `call` carries as `name`.
fn boolean(call: &Call, name: &str) -> Result<bool, Refusal> {
    call.parameters
        .get(name)
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid(name))
}

/// The refusal of a parameter, by its name.
fn invalid(name: &str) -> Refusal {
    Refusal::InvalidParameter(name.to_owned())
}

/// The interface's error `name`, with `parameters`.
fn failed<const N: usize>(name: &str, parameters: [(&str, Value); N]) -> Reply {
    Reply::failed(&format!("{INTERFACE}.{name}"), fields(parameters))
}

/// An object of `pairs`.
fn fields<const N: usize>(pairs: [(&str, Value); N]) -> Map<String, Value> {
    pairs
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
}

/// `error` of a call about `object`, as the interface says it.
fn refusal(error: &client::Error, object: &ObjectPath) -> Reply {
    match error {
        client::Error::Unknown(_) => failed("UnknownObject", [("object", json!(object.as_ref()))]),
        client::Error::Pairing => failed("PairingRuns", []),
        client::Error::Visible(_) => failed(
            "OutOfBounds",
            [("longest", json!(LONGEST_VISIBLE.as_secs()))],
        ),
        client::Error::Agent(
            agent::Error::Unasked | agent::Error::Unanswerable | agent::Error::Stale { .. },
        ) => failed("Unanswerable", []),
        _ => failed("Refused", [("said", json!(said(error)))]),
    }
}

/// What `Watch` answers: what BlueZ holds, the question asked, the
/// digits `shown`, and how something ended where `outcome` says it.
fn state(
    bluetooth: &Bluetooth,
    shown: Option<&Notice>,
    outcome: Option<&Value>,
) -> Map<String, Value> {
    let objects = bluetooth.objects();
    let adapters: Vec<Value> = objects
        .adapters
        .values()
        .map(|adapter| {
            json!({
                "object": adapter.path.as_ref(),
                "address": adapter.address,
                "name": adapter.alias,
                "powered": adapter.powered,
                "visible": adapter.discoverable,
                "discovering": adapter.discovering,
            })
        })
        .collect();
    let devices: Vec<Value> = objects
        .devices
        .values()
        .filter(|device| device.presentable())
        .map(device)
        .collect();
    let question = bluetooth.question().map(|(serial, question)| {
        let (device, kind, passkey) = match question {
            Question::Compare { device, passkey } => (device, "compare", Some(*passkey)),
            Question::Enter { device } => (device, "enter", None),
            Question::Allow { device } => (device, "allow", None),
        };
        json!({
            "id": serial,
            "device": device.as_ref(),
            "label": label(objects, device),
            "kind": kind,
            "passkey": passkey,
        })
    });
    let notice = shown.map(|notice| {
        json!({
            "device": notice.device.as_ref(),
            "label": label(objects, &notice.device),
            "passkey": notice.passkey,
            "entered": notice.entered,
        })
    });
    fields([
        ("present", json!(bluetooth.present())),
        ("adapters", json!(adapters)),
        ("devices", json!(devices)),
        ("question", json!(question)),
        ("notice", json!(notice)),
        ("outcome", json!(outcome)),
    ])
}

/// A device as `Watch` says it.
fn device(device: &Device) -> Value {
    json!({
        "object": device.path.as_ref(),
        "adapter": device.adapter.as_ref(),
        "address": device.address,
        "label": device.label(),
        "icon": device.icon,
        "paired": device.paired,
        "trusted": device.trusted,
        "blocked": device.blocked,
        "connected": device.connected,
        "signal": device.rssi,
        "battery": device.battery,
    })
}

/// The label the person is shown of `device`: its address where BlueZ no
/// longer holds it.
fn label(objects: &Objects, device: &ObjectPath) -> String {
    objects
        .devices
        .get(device)
        .map_or_else(|| device.to_string(), Device::label)
}

/// How `event` ended something, as `Watch` says it; none where it ended
/// nothing.
fn outcome(event: &Event) -> Option<Value> {
    let (device, kind, failure) = match event {
        Event::Changed | Event::Asked(_) | Event::Shown(_) | Event::Withdrawn => return None,
        Event::Paired(device) => (Some(device), "paired", None),
        Event::Connected(device) => (Some(device), "connected", None),
        Event::Unbidden(device) => (Some(device), "unbidden", None),
        Event::NotPaired {
            device,
            failure,
            said,
        } => (Some(device), "notPaired", Some((failure, said))),
        Event::NotConnected {
            device,
            failure,
            said,
        } => (Some(device), "notConnected", Some((failure, said))),
        Event::Gone => (None, "gone", None),
    };
    Some(json!({
        "device": device.map(AsRef::<str>::as_ref),
        "kind": kind,
        "failure": failure.map(|(failure, _)| word(*failure)),
        "said": failure.map(|(_, said)| said),
    }))
}

/// `failure` as the interface names it.
const fn word(failure: Failure) -> &'static str {
    match failure {
        Failure::Declined => "declined",
        Failure::Authentication => "authentication",
        Failure::TimedOut => "timedOut",
        Failure::Unreachable => "unreachable",
        Failure::Already => "already",
        Failure::Cancelled => "cancelled",
        Failure::Gone => "gone",
        Failure::Other => "other",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_dbus::names::ObjectPath;
    use atomos_json::{Map, Value, json};
    use atomos_varlink::message::Call;
    use atomos_varlink::service::Failure as Refusal;
    use proptest::prelude::*;

    use super::{DESCRIPTION, INTERFACE, Request, outcome, request, shown_after, word};
    use crate::agent::{Notice, Question};
    use crate::client::{Event, Failure};

    /// The parameters each method takes.
    const TAKES: [(&str, &[&str]); 10] = [
        ("Watch", &[]),
        ("SetPowered", &["adapter", "powered"]),
        ("MakeVisible", &["adapter", "seconds"]),
        ("Hide", &["adapter"]),
        ("Discover", &["adapter"]),
        ("Pair", &["device"]),
        ("CancelPairing", &["device"]),
        ("Connect", &["device"]),
        ("Disconnect", &["device"]),
        ("Answer", &["question", "accept", "passkey"]),
    ];

    /// Any value a parameter may be sent as: of every JSON type, an
    /// object path or not.
    fn any_value() -> impl Strategy<Value = Value> {
        prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            any::<u64>().prop_map(Value::from),
            Just(json!("/org/bluez/hci0")),
            "[ -~]{0,24}".prop_map(Value::from),
            Just(json!([])),
            Just(json!({})),
        ]
    }

    /// Any call: a method of the interface or any name, with any
    /// parameters of any value.
    fn any_call() -> impl Strategy<Value = (String, BTreeMap<String, Value>)> {
        (
            prop_oneof![
                (0..TAKES.len()).prop_map(|index| format!("{INTERFACE}.{}", TAKES[index].0)),
                "[A-Za-z.]{0,30}",
            ],
            proptest::collection::btree_map(
                prop_oneof![
                    Just("adapter".to_owned()),
                    Just("device".to_owned()),
                    Just("powered".to_owned()),
                    Just("seconds".to_owned()),
                    Just("accept".to_owned()),
                    Just("passkey".to_owned()),
                    Just("question".to_owned()),
                    "[a-z]{1,8}",
                ],
                any_value(),
                0..4,
            ),
        )
    }

    /// A call of the interface carrying every parameter its method takes,
    /// each of its kind: the calls that are read, which [`any_call`] makes
    /// only by chance.
    fn well_formed_call() -> impl Strategy<Value = (String, BTreeMap<String, Value>)> {
        (0..TAKES.len(), any::<bool>(), any::<u32>()).prop_map(|(index, flag, number)| {
            let (method, takes) = TAKES[index];
            let parameters = takes
                .iter()
                .map(|name| {
                    let value = match *name {
                        "adapter" | "device" => json!("/org/bluez/hci0"),
                        "powered" | "accept" => json!(flag),
                        _ => json!(number),
                    };
                    ((*name).to_owned(), value)
                })
                .collect();
            (format!("{INTERFACE}.{method}"), parameters)
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever a call carries, it is read or refused, never more:
        /// read only with names its method takes, refused naming a name it
        /// carries or its method takes.
        #[test]
        fn a_call_is_read_only_with_what_its_method_takes(
            (method, parameters) in prop_oneof![any_call(), well_formed_call()],
            more in any::<bool>(),
        ) {
            let call = Call {
                method: method.clone(),
                parameters: parameters.clone().into_iter().collect::<Map<String, Value>>(),
                more,
                ..Call::default()
            };
            let takes = TAKES
                .iter()
                .find(|(name, _)| format!("{INTERFACE}.{name}") == method)
                .map(|(_, takes)| *takes);
            match (request(&call), takes) {
                (Ok(_), Some(takes)) => prop_assert!(
                    parameters.keys().all(|name| takes.contains(&name.as_str()))
                ),
                (Err(Refusal::InvalidParameter(name)), Some(takes)) => prop_assert!(
                    parameters.contains_key(&name) || takes.contains(&name.as_str())
                ),
                (Err(Refusal::InterfaceNotFound(_) | Refusal::MethodNotFound(_)), None) => {}
                // A search asked for without more replies, its parameters
                // read first.
                (Err(Refusal::ExpectedMore), Some(takes)) => {
                    let discover = format!("{INTERFACE}.Discover");
                    prop_assert!(
                        !more
                            && method == discover
                            && parameters.keys().all(|name| takes.contains(&name.as_str()))
                    );
                }
                (read, takes) => prop_assert!(false, "{read:?} of {takes:?}"),
            }
        }
    }

    #[test]
    fn digits_shown_stay_until_their_pairing_ends_whatever_another_device_does() {
        let device = ObjectPath::read("/org/bluez/hci0/dev_00_1A_7D_DA_71_14").expect("a path");
        let other = ObjectPath::read("/org/bluez/hci0/dev_00_1A_7D_DA_71_16").expect("a path");
        let notice = Notice {
            device: device.clone(),
            passkey: 271_828,
            entered: 2,
        };
        let shown = shown_after(None, &Event::Shown(notice.clone()));
        assert_eq!(shown.as_ref(), Some(&notice));
        for kept in [
            Event::Changed,
            Event::Connected(other.clone()),
            Event::Unbidden(other.clone()),
        ] {
            assert_eq!(
                shown_after(shown.clone(), &kept).as_ref(),
                Some(&notice),
                "{kept:?}"
            );
        }
        for ended in [
            Event::Paired(device.clone()),
            Event::NotPaired {
                device,
                failure: Failure::Declined,
                said: String::new(),
            },
            Event::Withdrawn,
            Event::Gone,
            Event::Asked(Question::Allow { device: other }),
        ] {
            assert_eq!(shown_after(shown.clone(), &ended), None, "{ended:?}");
        }
    }

    #[test]
    fn an_answer_reads_as_the_person_gave_it() {
        let answer = |parameters: Value| {
            let Value::Object(parameters) = parameters else {
                panic!("an object")
            };
            request(&Call {
                method: format!("{INTERFACE}.Answer"),
                parameters,
                ..Call::default()
            })
        };
        assert_eq!(
            answer(json!({ "question": 7, "accept": false, "passkey": 1 })),
            Ok(Request::Answer(7, crate::agent::Answer::No))
        );
        assert_eq!(
            answer(json!({ "question": 7, "accept": true, "passkey": 123_456 })),
            Ok(Request::Answer(7, crate::agent::Answer::Passkey(123_456)))
        );
        assert_eq!(
            answer(json!({ "question": 7, "accept": true })),
            Ok(Request::Answer(7, crate::agent::Answer::Yes))
        );
        // An answer names the question it answers.
        for unnamed in [
            json!({ "accept": true, "passkey": 1 }),
            json!({ "question": -1, "accept": true }),
            json!({ "question": "7", "accept": true }),
        ] {
            assert_eq!(
                answer(unnamed),
                Err(Refusal::InvalidParameter("question".to_owned()))
            );
        }
        assert_eq!(
            answer(json!({ "question": 7, "passkey": 1 })),
            Err(Refusal::InvalidParameter("accept".to_owned()))
        );
    }

    #[test]
    fn every_failure_has_the_word_the_description_names_it_by() {
        let named = DESCRIPTION
            .lines()
            .find(|line| line.trim_start().starts_with("failure:"))
            .expect("the outcome's failure");
        for failure in [
            Failure::Declined,
            Failure::Authentication,
            Failure::TimedOut,
            Failure::Unreachable,
            Failure::Already,
            Failure::Cancelled,
            Failure::Gone,
            Failure::Other,
        ] {
            assert!(
                named.contains(&format!("{}, ", word(failure)))
                    || named.contains(&format!("{})", word(failure))),
                "{failure:?} in {named}"
            );
        }
    }

    #[test]
    fn what_ends_nothing_has_no_outcome_and_a_bond_nobody_asked_for_has_one() {
        let phone = ObjectPath::read("/org/bluez/hci0/dev_00_1A_7D_DA_71_16").expect("a path");
        for event in [
            Event::Changed,
            Event::Withdrawn,
            Event::Asked(Question::Allow {
                device: phone.clone(),
            }),
            Event::Shown(Notice {
                device: phone.clone(),
                passkey: 1,
                entered: 0,
            }),
        ] {
            assert_eq!(outcome(&event), None, "{event:?}");
        }
        assert_eq!(
            outcome(&Event::Unbidden(phone)),
            Some(json!({
                "device": "/org/bluez/hci0/dev_00_1A_7D_DA_71_16",
                "kind": "unbidden",
                "failure": null,
                "said": null,
            }))
        );
    }
}
