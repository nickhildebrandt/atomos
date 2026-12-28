// SPDX-License-Identifier: Apache-2.0

//! logind on the system bus, as the service reads it: the seat's active
//! session and its facts, asked afresh before every decision that admits
//! something (the study's B5.3), and the signals the latch hears --
//! `Lock` of any session, each session's `LockedHint` as it changes, and
//! `PrepareForSleep` -- with the seats' properties as they change, which
//! the latch takes nothing from but which make a round due: a session
//! logind starts as the seat's active one is told of there alone, its
//! `ActiveSession` (systemd's `session_start`), and a person who logged in
//! would otherwise count as present only at the next round something else
//! made due (the QEMU world's finding, 2026-12-24). Only logind is believed: a signal counts where the
//! unique name that holds `org.freedesktop.login1` broadcast it. The latch
//! is the caller's, kept across connections and restarts ([`Latch::keep`]):
//! a connection made again asks logind whether the machine is going to
//! sleep rather than wait for it, and only a signal lost to a full
//! connection is told as a loss ([`Heard::Lost`]).
//!
//! **Where the bus cannot be reached, nobody is present.** The service
//! keeps deciding as a locked machine decides and tries the bus again
//! ([`Logind::present`]); it never stops for it, as a stopped service would
//! in the end open every gate (decision 0310, "the service dies").

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::matching::{self, MatchRule};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{BUS, PROPERTIES};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};

use super::{Heard, Latch, Session};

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
    /// A rule the service asks the bus for broke its grammar.
    #[error("a match rule broke its grammar")]
    Rule(#[from] matching::Error),
    /// Nobody holds logind's name.
    #[error("nobody holds {LOGIND} on the system bus")]
    NoLogind,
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
    /// Whether logind is to be asked whether the machine goes to sleep: on
    /// a new connection, and after a signal was lost.
    ask_sleep: bool,
    /// How many of logind's signals were lost since last asked.
    lost: u64,
    /// Whether the seat's active session was still opening when last
    /// asked ([`Logind::opening`]).
    opening: bool,
}

impl Logind {
    /// logind on the bus at `address`, for the seat named `seat`: its
    /// signals asked for, its owner pinned.
    ///
    /// # Errors
    ///
    /// Where the bus or logind cannot be reached.
    pub fn connect(address: &str, seat: &str) -> Result<Self, Error> {
        let mut connection = Connection::open(address, PATIENCE)?;
        for rule in rules()? {
            connection.add_match(&rule, PATIENCE)?;
        }
        let owner = connection
            .name_owner(LOGIND, PATIENCE)?
            .map(|owner| owner.to_string())
            .ok_or(Error::NoLogind)?;
        connection.keep_only_from(vec![owner.clone(), BUS.word().to_owned()]);
        Ok(Self {
            connection,
            seat: seat.to_owned(),
            owner: Some(owner),
            ask_sleep: true,
            lost: 0,
            opening: false,
        })
    }

    /// Everything the bus brought, told to `latch` without waiting; whether
    /// anything came, or was lost -- what may change the state.
    ///
    /// # Errors
    ///
    /// Where the connection failed.
    pub fn hear(&mut self, latch: &mut Latch) -> Result<bool, Error> {
        let mut came = false;
        while let Some(message) = self.connection.receive(Duration::ZERO)? {
            self.heard(&message, latch);
            came = true;
        }
        let lost = self.connection.let_go();
        self.ask_sleep |= lost > 0;
        self.lost += lost;
        latch.lost(lost);
        Ok(came || lost > 0)
    }

    /// Whether a message came while a call waited, read already: the
    /// connection's descriptor says nothing of it.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.connection.pending()
    }

    /// How many of logind's signals were lost to a full connection since
    /// this was last asked.
    pub fn take_lost(&mut self) -> u64 {
        std::mem::take(&mut self.lost)
    }

    /// A `delay` inhibitor of sleep, held as long as the descriptor is open
    /// (logind's `Inhibit`): logind waits for it, at most its
    /// `InhibitDelayMaxSec`, before the machine sleeps, so that what is
    /// admitted when the machine goes to sleep is remembered first.
    ///
    /// # Errors
    ///
    /// Where logind refuses it -- as it does while the machine goes to sleep
    /// already -- or answers without a descriptor.
    pub fn inhibit_sleep(&mut self) -> Result<OwnedFd, Error> {
        let call = Message::method_call(MANAGER_PATH, "Inhibit")
            .and_then(|call| call.with_interface(MANAGER))
            .and_then(|call| call.with_destination(LOGIND))
            .and_then(|call| {
                call.with_body(vec![
                    "sleep".into(),
                    "atomos-hotplug".into(),
                    "What is admitted when the machine sleeps is remembered first".into(),
                    "delay".into(),
                ])
            })
            .map_err(connection::Error::from)?;
        let mut answer = self.connection.call(&call, PATIENCE)?;
        let index = answer.body().ok().and_then(|body| match body {
            [fd] => fd.unix_fd(),
            _ => None,
        });
        index
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| answer.take_fds().into_iter().nth(index))
            .ok_or(Error::Unexpected { what: "Inhibit" })
    }

    /// Whether a person is present now, by `latch`: what waits heard
    /// first, the seat's session asked afresh, and what came while it was
    /// asked heard after.
    ///
    /// # Errors
    ///
    /// Where the connection failed or logind answered in another shape.
    pub fn present(&mut self, latch: &mut Latch) -> Result<bool, Error> {
        self.hear(latch)?;
        if self.ask_sleep {
            let sleeping = self
                .connection
                .property(LOGIND, MANAGER_PATH, MANAGER, "PreparingForSleep", PATIENCE)?
                .boolean()
                .ok_or(Error::Unexpected {
                    what: "PreparingForSleep",
                })?;
            latch.hear(&Heard::Sleep(sleeping));
            self.ask_sleep = false;
        }
        let session = self.session()?;
        self.opening = session
            .as_ref()
            .is_some_and(|session| session.state == "opening");
        // A lock that came while the session was asked counts before the
        // answer does.
        self.hear(latch)?;
        Ok(latch.present(session.as_ref()))
    }

    /// Whether the seat's active session was still opening when last
    /// asked: logind tells of a session it starts by the seat's
    /// `ActiveSession` while the session's scope is still being started,
    /// and of the end of that by no signal at all -- a session's `State`
    /// changes unannounced (systemd's `session_get_state`; the QEMU world,
    /// 2026-12-24) -- so the caller asks again ([`crate::program::AGAIN`]).
    #[must_use]
    pub fn opening(&self) -> bool {
        self.opening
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

    /// What one message tells `latch`, where logind sent it.
    fn heard(&mut self, message: &Message, latch: &mut Latch) {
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
        for each in told(member.as_deref(), path.as_deref(), body) {
            latch.hear(&each);
        }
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
    use crate::presence::{Latch, Session};

    /// The person's session, active and unlocked.
    fn unlocked() -> Session {
        Session {
            path: format!("{SESSIONS}/c1"),
            class: "user".to_owned(),
            kind: "wayland".to_owned(),
            remote: false,
            state: "active".to_owned(),
            locked: false,
        }
    }

    /// Verifies: REQ-PERIPHERAL-5. Technique: partition. Oracle: specification.
    /// Messages that reach the connection past the bus's own filter: a
    /// stranger's `Lock`, the bus telling of another name's owner, and a
    /// `PrepareForSleep` sent to the service alone -- none is believed; only
    /// logind's owner's `Lock` latches.
    #[test]
    fn only_logind_s_owner_is_believed_whatever_reaches_the_connection() {
        let bus = Bus::configured("hotplug-heard", Configuration::system().owning(LOGIND));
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
        let mut logind = Logind::connect(bus.address(), "seat0").expect("connected");
        let mut latch = Latch::default();
        let session = unlocked();
        let lock = |sender: &str| {
            Message::signal(&session.path, SESSION, "Lock")
                .and_then(|lock| lock.with_sender(sender))
                .expect("a signal")
        };
        logind.heard(&lock(":1.999"), &mut latch);
        let other_owner =
            Message::signal(atomos_dbus::specified::BUS_PATH, BUS, "NameOwnerChanged")
                .and_then(|signal| {
                    signal.with_body(vec!["org.example.Other".into(), "".into(), ":1.999".into()])
                })
                .and_then(|signal| signal.with_sender("org.freedesktop.DBus"))
                .expect("a signal");
        logind.heard(&other_owner, &mut latch);
        logind.heard(&lock(":1.999"), &mut latch);
        let to_us = Message::signal(MANAGER_PATH, MANAGER, "PrepareForSleep")
            .and_then(|signal| signal.with_body(vec![true.into()]))
            .and_then(|signal| signal.with_destination(":1.5"))
            .and_then(|signal| signal.with_sender(&name))
            .expect("a signal");
        logind.heard(&to_us, &mut latch);
        assert!(latch.present(Some(&session)), "nothing believed");
        logind.heard(&lock(&name), &mut latch);
        assert!(!latch.present(Some(&session)), "logind's own Lock");
    }

    /// Verifies: REQ-PERIPHERAL-17, REQ-PERIPHERAL-5. Technique: partition. Oracle: specification.
    /// What is heard says whether anything came: logind's `PrepareForSleep`
    /// read, then nothing -- a signal read after a wait woke for something
    /// else makes a round due all the same.
    #[test]
    fn hearing_says_whether_anything_came() {
        let bus = Bus::configured("hotplug-came", Configuration::system().owning(LOGIND));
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
        let mut logind = Logind::connect(bus.address(), "seat0").expect("connected");
        let mut latch = Latch::default();
        // What the bus said as the connection was made, read.
        logind.hear(&mut latch).expect("heard");
        assert!(!logind.hear(&mut latch).expect("heard"), "nothing yet");
        let sleep = Message::signal(MANAGER_PATH, MANAGER, "PrepareForSleep")
            .and_then(|signal| signal.with_body(vec![true.into()]))
            .expect("a signal");
        owner
            .send(&sleep, Timeout::Answer.duration())
            .expect("sent");
        let deadline = std::time::Instant::now() + Timeout::Answer.duration();
        let mut came = false;
        while !came && std::time::Instant::now() < deadline {
            came = logind.hear(&mut latch).expect("heard");
        }
        assert!(came, "the sleep came");
        assert!(latch.sleeping());
        assert!(!logind.hear(&mut latch).expect("heard"), "nothing more");
    }

    /// Verifies: REQ-PERIPHERAL-16. Technique: state transition -- a session
    /// logind starts as the seat's active one. Oracle: systemd's
    /// `session_start`, which tells of it by the seat's `ActiveSession`
    /// alone, read through the bus's own routing by the service's rules.
    /// The seat's properties changed make a round due, and tell the latch
    /// nothing.
    #[test]
    fn a_session_started_as_the_seat_s_active_one_makes_a_round_due() {
        use atomos_dbus::signature::Type;
        use atomos_dbus::value::Array;
        let bus = Bus::configured("hotplug-seat", Configuration::system().owning(LOGIND));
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
        let mut logind = Logind::connect(bus.address(), "seat0").expect("connected");
        let mut latch = Latch::default();
        logind.hear(&mut latch).expect("heard");
        assert!(!logind.hear(&mut latch).expect("heard"), "nothing yet");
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
            came = logind.hear(&mut latch).expect("heard");
        }
        assert!(came, "the seat's active session came");
        assert_eq!(latch, Latch::default(), "the latch told nothing");
    }

    /// Verifies: REQ-PERIPHERAL-5, REQ-PERIPHERAL-17. Technique: boundary. Oracle: specification.
    /// Signals lost to a full connection: none lost changes nothing, one or
    /// more is a loss of what logind said.
    #[test]
    fn a_signal_lost_latches_and_none_lost_does_not() {
        let session = unlocked();
        let mut latch = Latch::default();
        assert!(latch.present(Some(&session)));
        latch.lost(0);
        assert!(latch.present(Some(&session)), "none lost");
        latch.lost(1);
        assert!(!latch.present(Some(&session)), "one lost");
    }
}
