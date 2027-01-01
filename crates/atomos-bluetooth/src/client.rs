// SPDX-License-Identifier: Apache-2.0

//! The client: one connection to the system bus, BlueZ's objects kept
//! current on it, what a person does with Bluetooth asked of BlueZ, and
//! the pairing agent answered on the same connection.
//!
//! **Synchronous, and never stuck.** Quick asks -- a property set, a
//! device forgotten -- are calls that wait for their answer within
//! [`PATIENCE`]. Pairing and connecting are not quick: BlueZ answers
//! `Pair` only when the person has compared the digits, and asks the
//! agent -- this same connection -- meanwhile. So both are sent and
//! answered later, as [`Event`]s, and the program waits for the next one
//! with [`Bluetooth::next`]; one with a `poll(2)` loop of its own -- the
//! settings daemon's, which serves [`crate::service`] -- waits on the
//! connection's descriptor ([`AsFd`]) until [`Bluetooth::wakes`], and
//! calls `next` with no wait when it is readable. BlueZ answers every call it is sent --
//! its agent's questions and a device's connection time out on its side
//! -- and where BlueZ leaves the bus, what waited fails at once
//! ([`Event::Gone`]).
//!
//! **Only BlueZ is believed.** What changes the model and what the agent
//! answers is what the connection that holds `org.bluez` sends: a signal
//! another program sends this connection by name, or a question it asks
//! the agent, is passed over or refused (`AccessDenied`). Without that, a
//! program of the person's own could show a pairing dialog for a device
//! of its choosing, or a device as paired that is not. While a call waits,
//! what anyone but the bus and BlueZ sends is let go as it comes
//! (`keep_only_from`), so another program's flood cannot crowd BlueZ's
//! answers and questions out of what the connection keeps.
//!
//! **Visible for a while, never for good.** An adapter is made
//! discoverable for at most [`LONGEST_VISIBLE`], and only by
//! [`Bluetooth::visible`]: GNOME's Settings makes the machine
//! discoverable whenever its Bluetooth page is open, which tells every
//! device around the machine's name for as long as somebody leaves the
//! page open. Pairing a headset or a keyboard needs none of it -- the
//! device is the one that is discoverable -- and a phone that pairs
//! with the machine is the one case that does, at the person's word.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{BUS, OBJECT_MANAGER, PROPERTIES};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

use crate::agent::{self, Agent, Answer, Decision, Notice, Question};
use crate::model::{ADAPTER, BLUEZ, DEVICE, Objects};

/// How long a quick ask of BlueZ or of the bus is waited for.
pub const PATIENCE: Duration = Duration::from_secs(25);

/// The longest an adapter is made discoverable for.
pub const LONGEST_VISIBLE: Duration = Duration::from_secs(300);

/// Where BlueZ's agent manager is.
const AGENT_MANAGER_PATH: &str = "/org/bluez";

/// The agent manager's interface.
const AGENT_MANAGER: ReverseDomainName =
    ReverseDomainName::standard(Standard::BlueZ, "org.bluez.AgentManager1");

/// BlueZ's refusal of an agent, or a pairing, it does not hold.
const DOES_NOT_EXIST: ReverseDomainName =
    ReverseDomainName::standard(Standard::BlueZ, "org.bluez.Error.DoesNotExist");

/// What a long ask is said to have failed with where its answer may have
/// been let go.
const LOST: &str = "BlueZ's answer may have been let go while the bus flooded the connection";

atomos_error::error! {
    /// Why an ask failed.
    #[derive(Debug)]
    pub enum Error {
        /// The bus failed, or BlueZ or the bus refused the ask.
        #[error("the system bus failed")]
        Bus(#[from] atomos_dbus::connection::Error),
        /// A message that could not be made or read.
        #[error("a message to or from BlueZ could not be made or read")]
        Message(#[from] atomos_dbus::message::Error),
        /// A name that could not be made.
        #[error("a name on the bus could not be made")]
        Name(#[from] atomos_dbus::names::Error),
        /// A value that could not be made.
        #[error("a value for BlueZ could not be made")]
        Value(#[from] atomos_dbus::value::Error),
        /// A match rule that could not be made.
        #[error("a match rule could not be made")]
        Rule(#[from] atomos_dbus::matching::Error),
        /// What BlueZ said is not of the shape its API gives it.
        #[error("what BlueZ said could not be read")]
        Model(#[from] crate::model::Error),
        /// The agent could not answer.
        #[error("the pairing agent could not answer")]
        Agent(#[from] agent::Error),
        /// A device or adapter BlueZ does not hold.
        #[error("BlueZ holds no {0}")]
        Unknown(String),
        /// A pairing while another runs: one at a time, as a person pairs.
        #[error("a pairing runs already")]
        Pairing,
        /// A time an adapter cannot be discoverable for: none, or longer
        /// than [`LONGEST_VISIBLE`].
        #[error("an adapter is discoverable for a second up to {LONGEST_VISIBLE:?}, not {0:?}")]
        Visible(Duration),
    }
}

/// What BlueZ answered, or why a pairing or connection did not happen,
/// in words a person is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The person, or the device's, declined.
    Declined,
    /// The digits did not match, or the keys were refused.
    Authentication,
    /// Nobody answered in time.
    TimedOut,
    /// The device could not be reached.
    Unreachable,
    /// It is paired, or connected, already.
    Already,
    /// Cancelled before it ended.
    Cancelled,
    /// BlueZ left the bus.
    Gone,
    /// Another failure, which the journal says in full.
    Other,
}

impl Failure {
    /// The failure an error of BlueZ's, `name`, is.
    #[must_use]
    pub fn of(name: &str) -> Self {
        match name.strip_prefix("org.bluez.Error.").unwrap_or(name) {
            "AuthenticationRejected" | "Rejected" => Self::Declined,
            "AuthenticationFailed" => Self::Authentication,
            "AuthenticationTimeout" => Self::TimedOut,
            "ConnectionAttemptFailed" | "NotReady" => Self::Unreachable,
            "AlreadyExists" | "AlreadyConnected" | "InProgress" => Self::Already,
            "AuthenticationCanceled" | "Canceled" => Self::Cancelled,
            _ => Self::Other,
        }
    }
}

/// What happened, as [`Bluetooth::next`] says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// What BlueZ holds changed: [`Bluetooth::objects`] says how.
    Changed,
    /// The person is asked; [`Bluetooth::answer`] answers.
    Asked(Question),
    /// The person is shown digits to type on the device.
    Shown(Notice),
    /// BlueZ withdrew the question asked.
    Withdrawn,
    /// The device paired, and is trusted.
    Paired(ObjectPath),
    /// A device bonded that the person did not pair, and was forgotten
    /// at once: while the machine is bondable -- while the person pairs
    /// -- the kernel takes a bond in which neither side asks for
    /// protection from a man in the middle without asking anybody.
    Unbidden(ObjectPath),
    /// The device did not pair.
    NotPaired {
        /// The device.
        device: ObjectPath,
        /// Why.
        failure: Failure,
        /// BlueZ's words, for the journal.
        said: String,
    },
    /// The device connected.
    Connected(ObjectPath),
    /// The device did not connect.
    NotConnected {
        /// The device.
        device: ObjectPath,
        /// Why.
        failure: Failure,
        /// BlueZ's words, for the journal.
        said: String,
    },
    /// BlueZ left the bus: nothing is held, and what waited failed.
    Gone,
}

/// The agent's standing with BlueZ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Registration {
    /// Not registered: its release went through, or it never was.
    Released,
    /// Perhaps registered -- and the machine bondable: a registration or
    /// a release was asked, and did not go through.
    Doubtful,
    /// Registered, and BlueZ's default.
    Registered,
}

/// A long ask sent, waiting for BlueZ's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Waiting {
    /// `Pair` of the device.
    Pair(ObjectPath),
    /// `Connect` of the device.
    Connect(ObjectPath),
}

/// The client: the connection, what BlueZ holds, and the agent.
#[derive(Debug)]
pub struct Bluetooth {
    connection: Connection,
    /// The connection that holds `org.bluez`, while one does.
    bluez: Option<String>,
    objects: Objects,
    agent: Agent,
    /// The long asks sent, by their serials.
    waiting: BTreeMap<NonZeroU32, Waiting>,
    /// What happened and is not said yet: an event is kept before what
    /// follows from it is asked of BlueZ, so that a failed ask loses none.
    ready: VecDeque<Event>,
    /// The agent's standing with BlueZ.
    registration: Registration,
    /// The adapter the person made visible, and when its time is up:
    /// while it lasts, the agent invites one device to pair.
    window: Option<(ObjectPath, Instant)>,
    /// Whether what BlueZ holds is to be read again: a message about it
    /// was let go, or its last reading failed.
    stale: bool,
    /// The long asks that waited while messages were let go: BlueZ's
    /// answer may have been among them.
    doubtful: BTreeSet<NonZeroU32>,
    /// Whether a bond the person did not ask for may come: from the
    /// agent's registration until what BlueZ holds is read after its
    /// release.
    watching: bool,
    /// The devices paired that are the person's while [`Self::watching`]:
    /// those paired before the agent registered, and the one they paired --
    /// each only while it stays paired. A device is known by its path,
    /// which its address names: one forgotten in the window, whose
    /// address another may take, is a bond like any other when it bonds
    /// again.
    watched: BTreeSet<ObjectPath>,
    /// The bonds the person did not ask for whose removal BlueZ answered,
    /// until BlueZ says they are gone: BlueZ may say a device changed --
    /// disconnected first -- before it says it removed it.
    forgotten: BTreeSet<ObjectPath>,
}

impl Bluetooth {
    /// A client on the bus at `address` -- the system bus's is
    /// [`atomos_dbus::address::SYSTEM_BUS`] -- following BlueZ's objects:
    /// none, while BlueZ is not on the bus.
    ///
    /// # Errors
    ///
    /// [`Error`] where the bus cannot be reached, or what BlueZ holds
    /// cannot be read.
    pub fn open(address: &str) -> Result<Self, Error> {
        let mut connection = Connection::open(address, PATIENCE)?;
        for rule in [
            MatchRule::new()
                .kind(Kind::Signal)
                .sender(BLUEZ)?
                .interface(OBJECT_MANAGER.word())?,
            MatchRule::new()
                .kind(Kind::Signal)
                .sender(BLUEZ)?
                .interface(PROPERTIES.word())?
                .path_namespace(AGENT_MANAGER_PATH)?,
            MatchRule::new()
                .kind(Kind::Signal)
                .sender(BUS.word())?
                .member("NameOwnerChanged")?
                .argument(0, BLUEZ)?,
        ] {
            connection.add_match(&rule, PATIENCE)?;
        }
        // Only the bus and BlueZ are heeded: while a call waits, what
        // anyone else sends is let go as it comes, so that a stranger's
        // flood cannot crowd out BlueZ's answers and questions.
        connection.keep_only_from(vec![BUS.word().to_owned()]);
        let bluez = connection
            .name_owner(BLUEZ, PATIENCE)?
            .map(|owner| owner.to_string());
        let mut bluetooth = Self {
            connection,
            bluez: None,
            objects: Objects::default(),
            agent: Agent::default(),
            waiting: BTreeMap::new(),
            ready: VecDeque::new(),
            registration: Registration::Released,
            window: None,
            stale: false,
            doubtful: BTreeSet::new(),
            watching: false,
            watched: BTreeSet::new(),
            forgotten: BTreeSet::new(),
        };
        if let Some(bluez) = bluez {
            bluetooth.arrived(&bluez)?;
        }
        Ok(bluetooth)
    }

    /// What BlueZ holds now.
    #[must_use]
    pub const fn objects(&self) -> &Objects {
        &self.objects
    }

    /// Whether BlueZ is on the bus.
    #[must_use]
    pub const fn present(&self) -> bool {
        self.bluez.is_some()
    }

    /// The question the person is asked, until they answer it or BlueZ
    /// withdraws it, and its serial, which their answer names
    /// ([`Bluetooth::answer`]).
    #[must_use]
    pub fn question(&self) -> Option<(u64, &Question)> {
        self.agent.asked()
    }

    /// When [`Bluetooth::next`] is to be called though nothing came: the
    /// end of the person's invitation, which closes it. A program waiting
    /// on the descriptor waits no longer than this.
    #[must_use]
    pub fn wakes(&self) -> Option<Instant> {
        self.window.as_ref().map(|(_, until)| *until)
    }

    /// Whether something came already, read while an ask waited, or is
    /// left to do: a program waiting on the descriptor calls
    /// [`Bluetooth::next`] with no wait while this holds, since the socket
    /// has nothing more to say of it.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.stale || !self.ready.is_empty() || self.unneeded() || self.connection.pending()
    }

    /// The adapter's radio switched on or off.
    ///
    /// # Errors
    ///
    /// [`Error`] where BlueZ refused it or did not answer.
    pub fn power(&mut self, adapter: &ObjectPath, on: bool) -> Result<(), Error> {
        self.known_adapter(adapter)?;
        self.set(adapter, ADAPTER, "Powered", Value::from(on))
    }

    /// The adapter made discoverable for `duration`, a second up to
    /// [`LONGEST_VISIBLE`]: BlueZ ends it by itself when the time is up.
    ///
    /// # Errors
    ///
    /// [`Error::Visible`] for a time outside those bounds, and [`Error`]
    /// where BlueZ refused it or did not answer.
    pub fn visible(&mut self, adapter: &ObjectPath, duration: Duration) -> Result<(), Error> {
        if duration < Duration::from_secs(1) || duration > LONGEST_VISIBLE {
            return Err(Error::Visible(duration));
        }
        self.known_adapter(adapter)?;
        let seconds = u32::try_from(duration.as_secs()).unwrap_or(u32::MAX);
        self.set(
            adapter,
            ADAPTER,
            "DiscoverableTimeout",
            Value::from(seconds),
        )?;
        // The agent first: a device that finds the machine asks it.
        let shown = self.register().and_then(|()| {
            self.agent.invite();
            self.window = Some((adapter.clone(), Instant::now() + duration));
            self.set(adapter, ADAPTER, "Discoverable", Value::from(true))
        });
        if shown.is_err() {
            self.close();
            // Said as it failed: a release that fails too is made again
            // at the next turn, the agent in doubt until then.
            self.settle().ok();
        }
        shown
    }

    /// The adapter no longer discoverable, and the invitation of its time
    /// ended: a device that asked in it and has not paired is let go. The
    /// adapter is hidden whether or not the agent could be released, and
    /// the release tried whether or not it could be hidden.
    ///
    /// # Errors
    ///
    /// [`Error`] where BlueZ refused either or did not answer: the
    /// release's first.
    pub fn hide(&mut self, adapter: &ObjectPath) -> Result<(), Error> {
        self.known_adapter(adapter)?;
        self.close();
        let released = self.settle();
        let hidden = self.set(adapter, ADAPTER, "Discoverable", Value::from(false));
        released.and(hidden)
    }

    /// The invitation ended, its time up or the machine hidden: the agent
    /// takes no device that asks itself any more, and one that asked in
    /// it and has not paired did not -- its answer may never come, as
    /// BlueZ withdraws nothing once the person answered.
    fn close(&mut self) {
        self.window = None;
        if let Some(device) = self.agent.incoming().cloned() {
            self.ready.push_back(Event::NotPaired {
                device,
                failure: Failure::Cancelled,
                said: "the invitation ended before the device paired".to_owned(),
            });
        }
        self.agent.uninvite();
    }

    /// The adapter searching for devices, for this connection: BlueZ
    /// stops it when the connection ends. Each device is reported once
    /// rather than at every advertisement it sends (`DuplicateData`
    /// false), which keeps a crowded room's signals from waking the
    /// program many times a second.
    ///
    /// # Errors
    ///
    /// [`Error`] where BlueZ refused it or did not answer.
    pub fn discover(&mut self, adapter: &ObjectPath) -> Result<(), Error> {
        self.known_adapter(adapter)?;
        let once = vec![(
            Value::from("DuplicateData"),
            Value::Variant(Box::new(Value::from(false))),
        )];
        let filter = Array::dictionary(Type::String, Type::Variant, once)?;
        self.call(adapter, ADAPTER, "SetDiscoveryFilter", vec![filter.into()])?;
        self.call(adapter, ADAPTER, "StartDiscovery", Vec::new())
    }

    /// The adapter's search, for this connection, stopped.
    ///
    /// # Errors
    ///
    /// [`Error`] where BlueZ refused it or did not answer.
    pub fn stop_discovering(&mut self, adapter: &ObjectPath) -> Result<(), Error> {
        self.known_adapter(adapter)?;
        self.call(adapter, ADAPTER, "StopDiscovery", Vec::new())
    }

    /// The device paired, at the person's word: the agent takes
    /// questions about this device alone until BlueZ answers, which
    /// [`Bluetooth::next`] says ([`Event::Paired`], [`Event::NotPaired`]).
    /// A device paired is trusted, so that it connects again by itself.
    ///
    /// The agent is registered for as long as the pairing runs, and for no
    /// longer: BlueZ makes an adapter bondable -- able to keep a new
    /// device's keys -- only while an agent is registered (`AlwaysPairable`
    /// false, as atomos configures it; measurement 0161), so the machine
    /// takes a new bond only while the person pairs. It is BlueZ's default
    /// meanwhile, so that a question BlueZ asks about a device nearby
    /// comes to it, and is refused, rather than to another program's
    /// agent.
    ///
    /// # Errors
    ///
    /// [`Error::Pairing`] while another pairing runs, and [`Error`] where
    /// the agent could not be registered or the ask not sent.
    pub fn pair(&mut self, device: &ObjectPath) -> Result<(), Error> {
        self.known_device(device)?;
        if self.agent.expected().is_some() {
            return Err(Error::Pairing);
        }
        // Expected once sent: BlueZ asks the agent only after it has the
        // call, which this thread reads after this returns.
        let started = self
            .register()
            .and_then(|()| self.send(device, DEVICE, "Pair"));
        let serial = match started {
            Ok(serial) => serial,
            Err(error) => {
                // Said as it failed: a release that fails too is made
                // again at the next turn, the agent in doubt until then.
                self.settle().ok();
                return Err(error);
            }
        };
        self.agent.pairing(device);
        self.wait(serial, Waiting::Pair(device.clone()));
        Ok(())
    }

    /// The agent registered, and BlueZ's default -- the adapters bondable
    /// from here on -- where it is not already; one whose release failed
    /// released first. Where this fails, the agent is in doubt, and the
    /// caller settles it.
    fn register(&mut self) -> Result<(), Error> {
        if self.registration == Registration::Registered {
            return Ok(());
        }
        if self.registration == Registration::Doubtful {
            self.release()?;
        }
        if !self.watching {
            self.watching = true;
            self.watched = self.paired();
        }
        let at = Value::ObjectPath(ObjectPath::read(agent::PATH)?);
        let body = vec![at.clone(), Value::from(agent::CAPABILITY)];
        // Lingering from the ask on: one that timed out may have
        // registered the agent all the same.
        self.registration = Registration::Doubtful;
        self.call(AGENT_MANAGER_PATH, AGENT_MANAGER, "RegisterAgent", body)?;
        self.call(
            AGENT_MANAGER_PATH,
            AGENT_MANAGER,
            "RequestDefaultAgent",
            vec![at],
        )?;
        self.registration = Registration::Registered;
        Ok(())
    }

    /// The long ask of `serial` waited for: what was let go before it was
    /// sent concerns the asks that waited then, not this one.
    fn wait(&mut self, serial: NonZeroU32, waiting: Waiting) {
        self.noticed();
        self.waiting.insert(serial, waiting);
    }

    /// Messages let go since last looked at: what BlueZ holds is read
    /// again, and the asks that wait meanwhile are in doubt.
    fn noticed(&mut self) {
        if self.connection.let_go() > 0 {
            self.stale = true;
            self.doubtful.extend(self.waiting.keys().copied());
        }
    }

    /// The agent unregistered: no longer BlueZ's default, and the adapters
    /// no longer bondable. An agent BlueZ no longer holds -- it let it go
    /// itself -- is unregistered. Where the release fails, the agent
    /// lingers, and [`Bluetooth::next`] releases it again.
    fn release(&mut self) -> Result<(), Error> {
        self.registration = Registration::Doubtful;
        let at = Value::ObjectPath(ObjectPath::read(agent::PATH)?);
        match self.call(
            AGENT_MANAGER_PATH,
            AGENT_MANAGER,
            "UnregisterAgent",
            vec![at],
        ) {
            Err(Error::Bus(atomos_dbus::connection::Error::Refused { name, .. }))
                if name == DOES_NOT_EXIST.word() => {}
            outcome => outcome?,
        }
        self.registration = Registration::Released;
        // Read once more, now that BlueZ takes no bond: a device that
        // bonded before -- its signal still on its way -- is found there.
        self.stale |= self.watching;
        Ok(())
    }

    /// The pairing of the device given up.
    ///
    /// # Errors
    ///
    /// [`Error`] where BlueZ refused it or did not answer.
    pub fn cancel_pairing(&mut self, device: &ObjectPath) -> Result<(), Error> {
        self.known_device(device)?;
        self.call(device, DEVICE, "CancelPairing", Vec::new())
    }

    /// Everything that could bond a device withdrawn, as the session is
    /// locked (decision 0226): the question asked declined, the
    /// invitation ended and the machine hidden, and the pairing that runs
    /// given up. Each is asked whatever the one before came to.
    ///
    /// # Errors
    ///
    /// The first [`Error`] of the three asks, where BlueZ refused one or
    /// did not answer.
    pub fn withdraw(&mut self) -> Result<(), Error> {
        let declined = match self.agent.asked().map(|(serial, _)| serial) {
            Some(serial) => self.answer(serial, Answer::No),
            None => Ok(()),
        };
        let hidden = match self.window.clone() {
            Some((adapter, _)) => self.hide(&adapter),
            None => Ok(()),
        };
        let cancelled = match self.agent.expected().cloned() {
            Some(device) => self.cancel_pairing(&device),
            None => Ok(()),
        };
        declined.and(hidden).and(cancelled)
    }

    /// The person's answer to question `serial`, the one they saw
    /// ([`Bluetooth::question`]): a comparison confirmed by the digits it
    /// shows ([`Answer::Passkey`]).
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] where nothing is asked, another question is, or
    /// the answer does not answer it, and [`Error`] where the reply could
    /// not be sent.
    pub fn answer(&mut self, serial: u64, answer: Answer) -> Result<(), Error> {
        let reply = self.agent.answer(serial, answer)?;
        self.connection.send(&reply, PATIENCE)?;
        Ok(())
    }

    /// The device connected: every profile it and the machine share.
    /// [`Bluetooth::next`] says how it went ([`Event::Connected`],
    /// [`Event::NotConnected`]).
    ///
    /// # Errors
    ///
    /// [`Error`] where the ask could not be sent.
    pub fn connect(&mut self, device: &ObjectPath) -> Result<(), Error> {
        self.known_device(device)?;
        let serial = self.send(device, DEVICE, "Connect")?;
        self.wait(serial, Waiting::Connect(device.clone()));
        Ok(())
    }

    /// The device disconnected.
    ///
    /// # Errors
    ///
    /// [`Error`] where BlueZ refused it or did not answer.
    pub fn disconnect(&mut self, device: &ObjectPath) -> Result<(), Error> {
        self.known_device(device)?;
        self.call(device, DEVICE, "Disconnect", Vec::new())
    }

    /// The device forgotten: its pairing and its keys removed, and the
    /// device with them, until it is found again.
    ///
    /// # Errors
    ///
    /// [`Error`] where BlueZ refused it or did not answer.
    pub fn forget(&mut self, device: &ObjectPath) -> Result<(), Error> {
        let adapter = self.known_device(device)?;
        // No longer the person's, even where its removal goes unheard.
        self.watched.remove(device);
        self.call(
            &adapter,
            ADAPTER,
            "RemoveDevice",
            vec![Value::ObjectPath(device.clone())],
        )
    }

    /// The next thing that happened, within `within`: `None` where
    /// nothing did. Messages that change nothing -- a signal of another
    /// program, BlueZ's answer to nothing waited for -- are passed over
    /// within the same wait.
    ///
    /// What an earlier call left undone is done first: an agent whose
    /// release failed released, and what BlueZ holds read again where a
    /// reading failed or messages were let go.
    ///
    /// # Errors
    ///
    /// [`Error`] where the bus failed, or what BlueZ said could not be
    /// read.
    pub fn next(&mut self, within: Duration) -> Result<Option<Event>, Error> {
        let deadline = Instant::now().checked_add(within);
        loop {
            // The agent released first: the machine bondable no longer
            // than it must be, whatever fails after.
            self.noticed();
            if self
                .window
                .as_ref()
                .is_some_and(|(_, until)| Instant::now() >= *until)
            {
                self.close();
            }
            self.settle()?;
            if self.stale {
                self.reread()?;
            }
            if !self.doubtful.is_empty() {
                self.resolve()?;
            }
            self.settle()?;
            if let Some(event) = self.ready.pop_front() {
                return Ok(Some(event));
            }
            // Woken when the invitation's time is up, too.
            let ends = [deadline, self.window.as_ref().map(|(_, until)| *until)];
            let left = ends
                .into_iter()
                .flatten()
                .min()
                .map_or(within, |end| end.saturating_duration_since(Instant::now()));
            let Some(message) = self.connection.receive(left)? else {
                return Ok(None);
            };
            if let Some(event) = self.happened(message)? {
                self.ready.push_back(event);
            }
            // Within the time asked for, however much keeps coming:
            // [`Bluetooth::pending`] says the rest.
            if self.ready.is_empty() && deadline.is_some_and(|deadline| Instant::now() >= deadline)
            {
                return Ok(None);
            }
        }
    }

    /// The agent released where no pairing runs any more.
    fn settle(&mut self) -> Result<(), Error> {
        if self.unneeded() {
            self.release()?;
        }
        Ok(())
    }

    /// Whether the agent may be registered with nothing to do: no pairing
    /// runs, and the person invites none.
    fn unneeded(&self) -> bool {
        self.registration != Registration::Released
            && self.agent.expected().is_none()
            && !self.agent.inviting()
    }

    /// What waited while messages were let go -- past what a connection
    /// keeps while an ask waits: BlueZ's answer may have been among them,
    /// and is never to come. What BlueZ holds, read again, says how each
    /// ended instead: a device paired is paired, and trusted, a device
    /// connected connected, and every other a failure -- a pairing that
    /// may still run cancelled.
    fn resolve(&mut self) -> Result<(), Error> {
        let (mut trusted, mut cancelled) = (None, None);
        let doubtful: Vec<Waiting> = std::mem::take(&mut self.doubtful)
            .into_iter()
            .filter_map(|serial| self.waiting.remove(&serial))
            .collect();
        for waiting in doubtful {
            let held = |device: &ObjectPath| self.objects.devices.get(device);
            let event = match waiting {
                Waiting::Pair(device) if held(&device).is_some_and(|held| held.paired) => {
                    trusted = Some(device.clone());
                    Event::Paired(device)
                }
                Waiting::Pair(device) => {
                    cancelled = Some(device.clone());
                    Event::NotPaired {
                        device,
                        failure: Failure::Other,
                        said: LOST.to_owned(),
                    }
                }
                Waiting::Connect(device) if held(&device).is_some_and(|held| held.connected) => {
                    Event::Connected(device)
                }
                Waiting::Connect(device) => Event::NotConnected {
                    device,
                    failure: Failure::Other,
                    said: LOST.to_owned(),
                },
            };
            self.ready.push_back(event);
        }
        if trusted.is_some() || cancelled.is_some() {
            self.agent.settled();
        }
        if let Some(device) = trusted {
            self.accepted(&device);
            self.set(&device, DEVICE, "Trusted", Value::from(true))?;
        }
        if let Some(device) = cancelled {
            self.send(&device, DEVICE, "CancelPairing")?;
        }
        Ok(())
    }

    /// What BlueZ holds read again whole, from the connection that holds
    /// `org.bluez` now: where that changed unseen, BlueZ left first.
    fn reread(&mut self) -> Result<(), Error> {
        let owner = self
            .connection
            .name_owner(BLUEZ, PATIENCE)?
            .map(|owner| owner.to_string());
        if owner != self.bluez {
            self.left();
        }
        match owner {
            Some(owner) => {
                self.arrived(&owner)?;
                self.ready.push_back(Event::Changed);
                self.invited_paired()?;
                self.unbidden()?;
                if self.registration == Registration::Released {
                    self.watching = false;
                }
            }
            None => self.stale = false,
        }
        Ok(())
    }

    /// What `message` comes to.
    fn happened(&mut self, message: Message) -> Result<Option<Event>, Error> {
        match message.kind() {
            Kind::MethodCall => self.asked(message),
            Kind::MethodReturn | Kind::Error => self.answered(&message),
            Kind::Signal => self.signalled(&message),
        }
    }

    /// A call to the connection: the agent's to answer.
    fn asked(&mut self, call: Message) -> Result<Option<Event>, Error> {
        if self.agent.inviting() {
            self.agent.paired(self.paired());
        }
        let (reply, event) = match self.agent.decide(call)? {
            Decision::Answered(reply) => (Some(reply), None),
            Decision::Shown(reply, notice) => (Some(reply), Some(Event::Shown(notice))),
            Decision::Asked(question) => (None, Some(Event::Asked(question))),
            Decision::Withdrawn(reply) => (Some(reply), Some(Event::Withdrawn)),
        };
        if let Some(reply) = reply {
            self.connection.send(&reply, PATIENCE)?;
        }
        Ok(event)
    }

    /// BlueZ's answer to a long ask.
    fn answered(&mut self, answer: &Message) -> Result<Option<Event>, Error> {
        // BlueZ's answer alone: one from another connection is passed
        // over, wherever the bus lets it through.
        let from_bluez = answer.sender().map(ToString::to_string) == self.bluez;
        let Some(waiting) = answer
            .reply_serial()
            .filter(|_| from_bluez)
            .and_then(|serial| self.waiting.remove(&serial))
        else {
            return Ok(None);
        };
        let refusal = (answer.kind() == Kind::Error).then(|| {
            let name = answer
                .error_name()
                .map_or_else(String::new, ToString::to_string);
            let said = format!("{name}: {}", answer.error_text().unwrap_or_default());
            (Failure::of(&name), said)
        });
        // The event is kept first: where trusting the device or
        // releasing the agent fails, the error is said, and the event
        // after it.
        match (waiting, refusal) {
            (Waiting::Pair(device), None) => {
                self.agent.settled();
                self.accepted(&device);
                self.ready.push_back(Event::Paired(device.clone()));
                self.set(&device, DEVICE, "Trusted", Value::from(true))?;
                // Kept where the person invites a device meanwhile.
                self.settle()?;
            }
            (Waiting::Pair(device), Some((failure, said))) => {
                self.agent.settled();
                self.ready.push_back(Event::NotPaired {
                    device,
                    failure,
                    said,
                });
                self.settle()?;
            }
            (Waiting::Connect(device), None) => self.ready.push_back(Event::Connected(device)),
            (Waiting::Connect(device), Some((failure, said))) => {
                self.ready.push_back(Event::NotConnected {
                    device,
                    failure,
                    said,
                });
            }
        }
        Ok(None)
    }

    /// A signal: BlueZ's of a change, or the bus's of BlueZ coming or
    /// going; anybody else's passed over.
    fn signalled(&mut self, signal: &Message) -> Result<Option<Event>, Error> {
        let sender = signal.sender().map(ToString::to_string);
        if sender.as_deref() == Some(BUS.word())
            && signal
                .member()
                .is_some_and(|member| *member == "NameOwnerChanged")
        {
            return self.owner_changed(signal);
        }
        if sender.is_none() || sender != self.bluez {
            return Ok(None);
        }
        let visible = self.visible_now();
        // A change refused part-way leaves the model half changed: it is
        // read again whole.
        let changed = self
            .objects
            .changed(signal)
            .inspect_err(|_| self.stale = true)?;
        if !changed {
            return Ok(None);
        }
        self.ready.push_back(Event::Changed);
        // BlueZ ended the machine's visibility -- its time up: the
        // invitation ends with it.
        if visible && !self.visible_now() {
            self.close();
        }
        self.invited_paired()?;
        self.unbidden()?;
        Ok(None)
    }

    /// Whether the adapter the person made visible is, as BlueZ says.
    fn visible_now(&self) -> bool {
        self.window.as_ref().is_some_and(|(adapter, _)| {
            self.objects
                .adapters
                .get(adapter)
                .is_some_and(|held| held.discoverable)
        })
    }

    /// The device that asked in the person's invitation, paired: said,
    /// the person's, trusted, and the machine hidden again -- one device
    /// per invitation.
    fn invited_paired(&mut self) -> Result<(), Error> {
        // A device asks in an invitation only while its window is open:
        // the window closed lets the device go.
        let (Some(device), Some((adapter, _))) =
            (self.agent.incoming().cloned(), self.window.clone())
        else {
            return Ok(());
        };
        // Paired once the person answered: a device paired before -- a
        // phone that forgot the machine and pairs again -- is paired all
        // along, and is not taken while its question is open.
        if self.agent.asked().is_some()
            || !self
                .objects
                .devices
                .get(&device)
                .is_some_and(|held| held.paired)
        {
            return Ok(());
        }
        self.agent.settled();
        self.accepted(&device);
        self.ready.push_back(Event::Paired(device.clone()));
        self.close();
        self.set(&device, DEVICE, "Trusted", Value::from(true))?;
        self.set(&adapter, ADAPTER, "Discoverable", Value::from(false))
    }

    /// The devices paired now.
    fn paired(&self) -> BTreeSet<ObjectPath> {
        self.objects
            .devices
            .values()
            .filter(|device| device.paired)
            .map(|device| device.path.clone())
            .collect()
    }

    /// Every device paired that is not the person's, while watching,
    /// forgotten: the machine is bondable while the person pairs, and
    /// the kernel takes a bond without a man-in-the-middle protection --
    /// both sides able to show and type nothing -- without asking BlueZ's
    /// agent.
    fn unbidden(&mut self) -> Result<(), Error> {
        if !self.watching {
            return Ok(());
        }
        let paired = self.paired();
        // A device of the person's that is paired no longer -- forgotten,
        // or removed -- is theirs no longer: paired again, it is a bond.
        self.watched.retain(|device| paired.contains(device));
        let devices = &self.objects.devices;
        self.forgotten.retain(|device| devices.contains_key(device));
        let expected = self.agent.expected();
        let unbidden: Vec<ObjectPath> = paired
            .into_iter()
            .filter(|device| {
                !self.watched.contains(device)
                    && !self.forgotten.contains(device)
                    && Some(device) != expected
            })
            .collect();
        for device in unbidden {
            self.ready.push_back(Event::Unbidden(device.clone()));
            self.forget(&device)?;
            self.forgotten.insert(device);
        }
        Ok(())
    }

    /// The device the person paired, theirs: no longer a bond to forget.
    fn accepted(&mut self, device: &ObjectPath) {
        self.watched.insert(device.clone());
    }

    /// The bus's word that `org.bluez` changed hands: the match rule
    /// names no other name, and the bus alone sends it.
    fn owner_changed(&mut self, signal: &Message) -> Result<Option<Event>, Error> {
        let owner = signal
            .body()?
            .get(2)
            .and_then(Value::string)
            .unwrap_or_default()
            .to_owned();
        self.left();
        if owner.is_empty() {
            return Ok(None);
        }
        self.arrived(&owner)?;
        Ok(Some(Event::Changed))
    }

    /// BlueZ, on the bus as `bluez`: believed, and what it holds read
    /// whole -- where that fails, read again by [`Bluetooth::next`].
    fn arrived(&mut self, bluez: &str) -> Result<(), Error> {
        if self.bluez.as_deref() != Some(bluez) {
            self.bluez = Some(bluez.to_owned());
            self.agent.answering(bluez);
            self.connection
                .keep_only_from(vec![BUS.word().to_owned(), bluez.to_owned()]);
        }
        self.stale = true;
        let get = Message::method_call("/", "GetManagedObjects")?
            .with_interface(OBJECT_MANAGER)?
            .with_destination(bluez)?;
        let answer = self.connection.call(&get, PATIENCE)?;
        self.objects = Objects::of(&answer)?;
        self.stale = false;
        Ok(())
    }

    /// BlueZ gone: nothing it held is believed, nothing waits on it, and
    /// no agent is registered with it. Where a BlueZ was believed -- one
    /// that hands its name to another as well -- that is said
    /// ([`Event::Gone`]), and then each pairing and connection that waited
    /// on it, as failed ([`Failure::Gone`]), so that what showed it has an
    /// end to show.
    fn left(&mut self) {
        if self.bluez.is_some() {
            self.ready.push_back(Event::Gone);
        }
        for waiting in std::mem::take(&mut self.waiting).into_values() {
            let said = "BlueZ left the bus".to_owned();
            self.ready.push_back(match waiting {
                Waiting::Pair(device) => Event::NotPaired {
                    device,
                    failure: Failure::Gone,
                    said,
                },
                Waiting::Connect(device) => Event::NotConnected {
                    device,
                    failure: Failure::Gone,
                    said,
                },
            });
        }
        self.bluez = None;
        self.connection.keep_only_from(vec![BUS.word().to_owned()]);
        self.objects = Objects::default();
        self.agent.gone();
        self.registration = Registration::Released;
        self.window = None;
        self.stale = false;
        self.doubtful.clear();
        self.watching = false;
    }

    /// `adapter`, where BlueZ holds it.
    fn known_adapter(&self, adapter: &ObjectPath) -> Result<(), Error> {
        if self.objects.adapters.contains_key(adapter) {
            return Ok(());
        }
        Err(Error::Unknown(format!("adapter {adapter}")))
    }

    /// The adapter of `device`, where BlueZ holds it.
    fn known_device(&self, device: &ObjectPath) -> Result<ObjectPath, Error> {
        self.objects
            .devices
            .get(device)
            .map(|known| known.adapter.clone())
            .ok_or_else(|| Error::Unknown(format!("device {device}")))
    }

    /// `property` of `interface` on `path` set to `value`.
    fn set(
        &mut self,
        path: &str,
        interface: ReverseDomainName,
        property: &str,
        value: Value,
    ) -> Result<(), Error> {
        self.call(
            path,
            PROPERTIES,
            "Set",
            vec![
                Value::from(interface.word()),
                Value::from(property),
                Value::Variant(Box::new(value)),
            ],
        )
    }

    /// `member` of `interface` on `path` called with `body`, and its
    /// answer waited for.
    fn call(
        &mut self,
        path: &str,
        interface: ReverseDomainName,
        member: &str,
        body: Vec<Value>,
    ) -> Result<(), Error> {
        let call = Message::method_call(path, member)?
            .with_interface(interface)?
            .with_destination(self.destination())?
            .with_body(body)?;
        self.connection.call(&call, PATIENCE)?;
        Ok(())
    }

    /// `member` of `interface` on `path` sent, its answer left to
    /// [`Bluetooth::next`]: its serial.
    fn send(
        &mut self,
        path: &str,
        interface: ReverseDomainName,
        member: &str,
    ) -> Result<NonZeroU32, Error> {
        let call = Message::method_call(path, member)?
            .with_interface(interface)?
            .with_destination(self.destination())?;
        Ok(self.connection.send(&call, PATIENCE)?)
    }

    /// Where an ask goes: the connection believed to be BlueZ -- which
    /// every ask has, since each is of an object BlueZ holds, and nothing
    /// is held while BlueZ is away.
    fn destination(&self) -> &str {
        self.bluez.as_deref().unwrap_or(BLUEZ)
    }
}

impl AsFd for Bluetooth {
    /// The connection's socket: readable when something happened.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.connection.as_fd()
    }
}
