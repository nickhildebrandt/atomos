// SPDX-License-Identifier: Apache-2.0

//! logind on the system bus, as the relay reads it ([`crate::relay`]): the
//! seat's active session and its facts and whether the machine is going to
//! sleep, asked afresh at every wake ([`Logind::state`]; the study's B5.3),
//! and the signals the latch hears -- `Lock` of any session, each session's
//! `LockedHint` as it changes, and `PrepareForSleep` -- with the seats'
//! properties as they change, which tell the latch nothing but wake the
//! relay: a session logind starts as the seat's active one is told of there
//! alone, its `ActiveSession` (systemd's `session_start`), and a person who
//! logged in would otherwise count as present only at the next wake
//! something else made (the QEMU world's finding, 2026-12-24). Only logind
//! is believed: a signal counts where the unique name that holds
//! `org.freedesktop.login1` broadcast it, and while nobody holds it the
//! seat has no session. A signal lost to a full connection is told as a
//! loss ([`Heard::Lost`]).
//!
//! The end of a session's `opening` is told by no signal on the bus --
//! logind's `State` changes unannounced (systemd 257.13 and 263 call
//! `session_send_changed` with `State` nowhere) -- and is heard where
//! logind writes it, its sessions' directory (the relay's watch of it).

use std::num::NonZeroU64;
use std::os::fd::{AsFd, BorrowedFd};
use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::matching::{self, MatchRule};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{BUS, PROPERTIES};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};

use super::{Heard, Session};

/// logind's name on the system bus.
pub const LOGIND: &str = "org.freedesktop.login1";

/// logind's manager.
pub const MANAGER_PATH: &str = "/org/freedesktop/login1";

/// The manager's interface.
const MANAGER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Manager");

/// A session's interface.
const SESSION: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Session");

/// A seat's interface.
const SEAT: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Seat");

/// Where logind keeps its sessions' objects.
const SESSIONS: &str = "/org/freedesktop/login1/session";

/// Where logind keeps its seats' objects.
const SEATS: &str = "/org/freedesktop/login1/seat";

/// How long logind is waited on for one answer: it answers from memory.
const PATIENCE: Duration = Duration::from_secs(2);

/// Why logind could not be heard.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The system bus refused or failed.
    #[error("the system bus failed")]
    Bus(#[from] connection::Error),
    /// A rule the relay asks the bus for broke its grammar.
    #[error("a match rule broke its grammar")]
    Rule(#[from] matching::Error),
    /// logind answered in a shape systemd's does not have.
    #[error("logind's {what} is not what systemd's logind answers")]
    Unexpected {
        /// What was asked.
        what: &'static str,
    },
}

/// logind, heard on one connection.
#[derive(Debug)]
pub struct Logind {
    connection: Connection,
    seat: String,
    owner: Option<String>,
}

impl Logind {
    /// logind on the bus at `address`, for the seat named `seat`: its
    /// signals asked for, its owner pinned -- none, where nobody holds its
    /// name yet, until the bus says somebody does.
    ///
    /// # Errors
    ///
    /// Where the bus cannot be reached.
    pub fn connect(address: &str, seat: &str) -> Result<Self, Error> {
        let mut connection = Connection::open(address, PATIENCE)?;
        for rule in rules()? {
            connection.add_match(&rule, PATIENCE)?;
        }
        let owner = connection
            .name_owner(LOGIND, PATIENCE)?
            .map(|owner| owner.to_string());
        let mut senders = vec![BUS.word().to_owned()];
        senders.extend(owner.clone());
        connection.keep_only_from(senders);
        Ok(Self {
            connection,
            seat: seat.to_owned(),
            owner,
        })
    }

    /// Everything the bus brought, without waiting, told to `heard` in the
    /// order logind said it, a loss last; whether anything came, or was
    /// lost -- what may change the state.
    ///
    /// # Errors
    ///
    /// Where the connection failed.
    pub fn hear(&mut self, heard: &mut Vec<Heard>) -> Result<bool, Error> {
        let mut came = false;
        while let Some(message) = self.connection.receive(Duration::ZERO)? {
            self.heard(&message, heard);
            came = true;
        }
        let lost = NonZeroU64::new(self.connection.let_go());
        heard.extend(lost.map(Heard::Lost));
        Ok(came || lost.is_some())
    }

    /// The seat's state now: its active session -- none where it has none,
    /// or nobody holds logind's name -- and whether the machine is going to
    /// sleep, each asked afresh; what came while they were asked told to
    /// `heard` after what waited.
    ///
    /// # Errors
    ///
    /// Where the connection failed or logind answered in another shape.
    pub fn state(&mut self, heard: &mut Vec<Heard>) -> Result<(Option<Session>, bool), Error> {
        self.hear(heard)?;
        // Asked again for as long as something came while it was asked: a
        // hint shown after it was read would be told beside a state that
        // does not show it yet.
        loop {
            if self.owner.is_none() {
                return Ok((None, false));
            }
            let sleeping = self
                .connection
                .property(LOGIND, MANAGER_PATH, MANAGER, "PreparingForSleep", PATIENCE)?
                .boolean()
                .ok_or(Error::Unexpected {
                    what: "PreparingForSleep",
                })?;
            let session = self.session()?;
            if !self.hear(heard)? {
                return Ok((session, sleeping));
            }
        }
    }

    /// The seat's active session and its facts; none where it has none.
    fn session(&mut self) -> Result<Option<Session>, Error> {
        let seat = format!("{MANAGER_PATH}/seat/{}", self.seat);
        let active = self
            .connection
            .property(LOGIND, &seat, SEAT, "ActiveSession", PATIENCE)?;
        let path = active
            .fields()
            .and_then(|fields| fields.get(1))
            .and_then(Value::object_path)
            .map(ToString::to_string)
            .ok_or(Error::Unexpected {
                what: "seat's ActiveSession",
            })?;
        if path == "/" {
            return Ok(None);
        }
        let mut text = |name: &'static str| -> Result<String, Error> {
            self.connection
                .property(LOGIND, &path, SESSION, name, PATIENCE)?
                .string()
                .map(str::to_owned)
                .ok_or(Error::Unexpected { what: name })
        };
        let (class, kind, state) = (text("Class")?, text("Type")?, text("State")?);
        let mut truth = |name: &'static str| -> Result<bool, Error> {
            self.connection
                .property(LOGIND, &path, SESSION, name, PATIENCE)?
                .boolean()
                .ok_or(Error::Unexpected { what: name })
        };
        let (remote, locked) = (truth("Remote")?, truth("LockedHint")?);
        Ok(Some(Session {
            path,
            class,
            kind,
            remote,
            state,
            locked,
        }))
    }

    /// What one message tells `heard`, where logind sent it.
    fn heard(&mut self, message: &Message, heard: &mut Vec<Heard>) {
        if message.kind() != Kind::Signal || message.destination().is_some() {
            return;
        }
        let sender = message.sender().map(ToString::to_string);
        let member = message.member().map(ToString::to_string);
        let path = message.path().map(ToString::to_string);
        let body = message.body().unwrap_or_default();
        if sender.as_deref() == Some(BUS.word()) && member.as_deref() == Some("NameOwnerChanged") {
            if body.first().and_then(Value::string) == Some(LOGIND) {
                self.owner = body
                    .get(2)
                    .and_then(Value::string)
                    .filter(|owner| !owner.is_empty())
                    .map(str::to_owned);
                let mut senders = vec![BUS.word().to_owned()];
                senders.extend(self.owner.clone());
                self.connection.keep_only_from(senders);
            }
            return;
        }
        if sender.is_none() || sender != self.owner {
            return;
        }
        heard.extend(told(member.as_deref(), path.as_deref(), body));
    }
}

impl AsFd for Logind {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.connection.as_fd()
    }
}

/// What a signal of logind's, `member` at `path` with `body`, tells the
/// latch.
#[must_use]
pub fn told(member: Option<&str>, path: Option<&str>, body: &[Value]) -> Vec<Heard> {
    match (member, path) {
        (Some("Lock"), Some(path)) if path.starts_with(SESSIONS) => {
            vec![Heard::Lock(path.to_owned())]
        }
        (Some("PrepareForSleep"), Some(MANAGER_PATH)) => body
            .first()
            .and_then(Value::boolean)
            .map(Heard::Sleep)
            .into_iter()
            .collect(),
        (Some("PropertiesChanged"), Some(path)) if path.starts_with(SESSIONS) => body
            .get(1)
            .and_then(Value::array)
            .map_or_default(|changed| {
                changed
                    .entries()
                    .filter(|(name, _)| name.string() == Some("LockedHint"))
                    .filter_map(|(_, value)| value.variant().and_then(Value::boolean))
                    .map(|locked| Heard::LockedHint(path.to_owned(), locked))
                    .collect()
            }),
        _ => Vec::new(),
    }
}

/// The rules the service asks the bus for: logind's `Lock` and its
/// sessions' and seats' properties as they change, the manager's
/// `PrepareForSleep`, and who holds logind's name.
///
/// # Errors
///
/// None in practice: every name in them is fixed.
pub fn rules() -> Result<Vec<MatchRule>, matching::Error> {
    let signal = || MatchRule::new().kind(Kind::Signal);
    Ok(vec![
        signal()
            .sender(LOGIND)?
            .interface(SESSION.word())?
            .member("Lock")?
            .path_namespace(SESSIONS)?,
        signal()
            .sender(LOGIND)?
            .interface(PROPERTIES.word())?
            .member("PropertiesChanged")?
            .path_namespace(SESSIONS)?,
        signal()
            .sender(LOGIND)?
            .interface(PROPERTIES.word())?
            .member("PropertiesChanged")?
            .path_namespace(SEATS)?,
        signal()
            .sender(LOGIND)?
            .interface(MANAGER.word())?
            .member("PrepareForSleep")?
            .path(MANAGER_PATH)?,
        signal()
            .sender(BUS.word())?
            .interface(BUS.word())?
            .member("NameOwnerChanged")?
            .path(atomos_dbus::specified::BUS_PATH)?
            .argument(0, LOGIND)?,
    ])
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::Message;
    use atomos_dbus::specified::BUS;
    use atomos_namespace::{ReverseDomainName, Standard};
    use atomos_testkit::bus::{Bus, Configuration};
    use atomos_testkit::timeout::Timeout;

    use super::{LOGIND, Logind, MANAGER, MANAGER_PATH, SEATS, SESSION, SESSIONS};
    use crate::presence::Heard;

    /// A connection of the test's holding logind's name on `bus`, and its
    /// unique name.
    fn owning(bus: &Bus) -> (atomos_dbus::connection::Connection, String) {
        let mut owner = bus.connect();
        assert_eq!(
            owner
                .request_name(
                    const { ReverseDomainName::standard(Standard::FreeDesktop, LOGIND) },
                    4,
                    Timeout::Answer.duration()
                )
                .expect("its name"),
            1
        );
        let name = owner.unique_name().to_string();
        (owner, name)
    }

    /// Verifies: REQ-PERIPHERAL-5. Technique: partition. Oracle: specification.
    /// Messages that reach the connection past the bus's own filter: a
    /// stranger's `Lock`, the bus telling of another name's owner, and a
    /// `PrepareForSleep` sent to the relay alone -- none is believed; only
    /// logind's owner's `Lock` is heard.
    #[test]
    fn only_logind_s_owner_is_believed_whatever_reaches_the_connection() {
        let bus = Bus::configured("hotplug-heard", Configuration::system().owning(LOGIND));
        let (_owner, name) = owning(&bus);
        let mut logind = Logind::connect(bus.address(), "seat0").expect("connected");
        let mut heard = Vec::new();
        let session = format!("{SESSIONS}/c1");
        let lock = |sender: &str| {
            Message::signal(&session, SESSION, "Lock")
                .and_then(|lock| lock.with_sender(sender))
                .expect("a signal")
        };
        logind.heard(&lock(":1.999"), &mut heard);
        let other_owner =
            Message::signal(atomos_dbus::specified::BUS_PATH, BUS, "NameOwnerChanged")
                .and_then(|signal| {
                    signal.with_body(vec!["org.example.Other".into(), "".into(), ":1.999".into()])
                })
                .and_then(|signal| signal.with_sender("org.freedesktop.DBus"))
                .expect("a signal");
        logind.heard(&other_owner, &mut heard);
        logind.heard(&lock(":1.999"), &mut heard);
        let to_us = Message::signal(MANAGER_PATH, MANAGER, "PrepareForSleep")
            .and_then(|signal| signal.with_body(vec![true.into()]))
            .and_then(|signal| signal.with_destination(":1.5"))
            .and_then(|signal| signal.with_sender(&name))
            .expect("a signal");
        logind.heard(&to_us, &mut heard);
        assert_eq!(heard, Vec::new(), "nothing believed");
        logind.heard(&lock(&name), &mut heard);
        assert_eq!(
            heard,
            vec![Heard::Lock(session.clone())],
            "logind's own Lock"
        );
    }

    /// Verifies: REQ-PERIPHERAL-16. Technique: state transition -- logind's
    /// name let go and taken again. Oracle: the D-Bus Specification's
    /// `NameOwnerChanged`: while nobody holds logind's name, the seat has
    /// no session, and the next owner alone is believed.
    #[test]
    fn while_nobody_holds_logind_s_name_the_seat_has_no_session() {
        let bus = Bus::configured("hotplug-owner", Configuration::system().owning(LOGIND));
        let mut logind = Logind::connect(bus.address(), "seat0").expect("connected");
        let mut heard = Vec::new();
        assert_eq!(logind.state(&mut heard).expect("asked"), (None, false));
        let (_owner, name) = owning(&bus);
        let deadline = std::time::Instant::now() + Timeout::Answer.duration();
        while logind.owner.is_none() && std::time::Instant::now() < deadline {
            logind.hear(&mut heard).expect("heard");
        }
        assert_eq!(logind.owner.as_deref(), Some(name.as_str()));
        assert_eq!(heard, Vec::new());
    }

    /// Verifies: REQ-PERIPHERAL-17, REQ-PERIPHERAL-5. Technique: partition. Oracle: specification.
    /// What is heard says whether anything came: logind's `PrepareForSleep`
    /// read, then nothing -- a signal read after a wait woke for something
    /// else wakes the relay all the same.
    #[test]
    fn hearing_says_whether_anything_came() {
        let bus = Bus::configured("hotplug-came", Configuration::system().owning(LOGIND));
        let (mut owner, _) = owning(&bus);
        let mut logind = Logind::connect(bus.address(), "seat0").expect("connected");
        let mut heard = Vec::new();
        // What the bus said as the connection was made, read.
        logind.hear(&mut heard).expect("heard");
        assert!(!logind.hear(&mut heard).expect("heard"), "nothing yet");
        let sleep = Message::signal(MANAGER_PATH, MANAGER, "PrepareForSleep")
            .and_then(|signal| signal.with_body(vec![true.into()]))
            .expect("a signal");
        owner
            .send(&sleep, Timeout::Answer.duration())
            .expect("sent");
        let deadline = std::time::Instant::now() + Timeout::Answer.duration();
        let mut came = false;
        while !came && std::time::Instant::now() < deadline {
            came = logind.hear(&mut heard).expect("heard");
        }
        assert!(came, "the sleep came");
        assert_eq!(heard, vec![Heard::Sleep(true)]);
        assert!(!logind.hear(&mut heard).expect("heard"), "nothing more");
    }

    /// Verifies: REQ-PERIPHERAL-16. Technique: state transition -- a session
    /// logind starts as the seat's active one. Oracle: systemd's
    /// `session_start`, which tells of it by the seat's `ActiveSession`
    /// alone, read through the bus's own routing by the relay's rules.
    /// The seat's properties changed wake the relay, and tell the latch
    /// nothing.
    #[test]
    fn a_session_started_as_the_seat_s_active_one_wakes_the_relay() {
        use atomos_dbus::signature::Type;
        use atomos_dbus::value::Array;
        let bus = Bus::configured("hotplug-seat", Configuration::system().owning(LOGIND));
        let (mut owner, _) = owning(&bus);
        let mut logind = Logind::connect(bus.address(), "seat0").expect("connected");
        let mut heard = Vec::new();
        logind.hear(&mut heard).expect("heard");
        assert!(!logind.hear(&mut heard).expect("heard"), "nothing yet");
        let active = Message::signal(
            &format!("{SEATS}/seat0"),
            atomos_dbus::specified::PROPERTIES,
            "PropertiesChanged",
        )
        .and_then(|signal| {
            signal.with_body(vec![
                "org.freedesktop.login1.Seat".into(),
                Array::variant_dictionary(Vec::<(String, atomos_dbus::value::Value)>::new()).into(),
                Array::new(Type::String, vec!["ActiveSession".into()])
                    .expect("an array")
                    .into(),
            ])
        })
        .expect("a signal");
        owner
            .send(&active, Timeout::Answer.duration())
            .expect("sent");
        let deadline = std::time::Instant::now() + Timeout::Answer.duration();
        let mut came = false;
        while !came && std::time::Instant::now() < deadline {
            came = logind.hear(&mut heard).expect("heard");
        }
        assert!(came, "the seat's active session came");
        assert_eq!(heard, Vec::new(), "the latch told nothing");
    }
}
