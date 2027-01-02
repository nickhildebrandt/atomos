// SPDX-License-Identifier: Apache-2.0

//! A person's session started, from the login screen to the person's
//! session in front, in decision 0269's order (point 5) -- one function,
//! [`Systemd::start`]:
//!
//! 1. systemd is asked over the system bus to start the session unit's
//!    instance for the account (`StartUnit`, mode `replace`), and its job is
//!    awaited: the unit is up once its compositor serves (`Type=notify`),
//!    which it does away from the front, on a console of its own, while the
//!    login screen still holds the screen.
//! 2. logind is asked to bring the person's session to the front -- the
//!    session the unit's main process leads (`GetSessionByPID`, then the
//!    session's `Activate`) --, and its coming to the front (`Active`) is
//!    awaited.
//!
//! Only then is the greeter answered, which ends at the answer, and its
//! compositor with it: the login screen's unit ends after the person's
//! session is in front, never before -- no `Conflicts=` between the two,
//! which would end the login screen first and close the screen's device
//! before the next holder opened it. The handover frame, the baton and the
//! cross-fade between the two are the greeter's hand-over's (decision
//! 0294).
//!
//! The unit is a system unit with `User=` and `PAMName=` (desktop-quality
//! DQ-3), which opens the session in logind -- the class, the seat and
//! the devices the compositor takes -- and runs the person's compositor
//! under the unit baseline. The daemon starts nothing itself: no process
//! of its own runs as the person.
//!
//! The daemon is not root: systemd lets it start the session unit's
//! instances alone, and logind lets it bring a session to the front, as
//! the authority answers for its account
//! (`atomos_authority_model::rights::DECIDED`).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection, REPLY_TIMEOUT};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::PROPERTIES;
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_systemd_client::manager::{self, Instance, Mode};
use atomos_systemd_client::service::MAIN_PID;
use atomos_systemd_client::unit::UnitPath;

use crate::caller::session_unit;

/// How long the bus is waited on to be reached: every D-Bus library's
/// patience by default, [`REPLY_TIMEOUT`].
const PATIENCE: Duration = REPLY_TIMEOUT;

/// How long the whole of a session's start is waited for, from the bus
/// reached to logind's word that the session is in front -- every call
/// and wait of it bounded by what is left: its compositor's start, from
/// its process to its socket served, under a loaded machine's software
/// rasteriser (the drawing unit's own bound, 30 s, which its start waits
/// for), and the switch of the consoles, which logind does at once. Shorter
/// than the greeter waits for the daemon's reply
/// (`atomos_login_client::connection::REPLY_WITHIN`, 60 s), so that the
/// greeter hears the daemon's answer, whatever it is, and never gives up
/// first.
pub const SESSION_WITHIN: Duration = Duration::from_secs(45);

/// What is left until `until`: nothing once it passed.
fn left(until: Instant) -> Duration {
    until.saturating_duration_since(Instant::now())
}

/// logind's name on the bus.
const LOGIND: &str = "org.freedesktop.login1";

/// logind's manager's object.
const LOGIND_MANAGER: &str = "/org/freedesktop/login1";

/// logind's manager's interface.
const LOGIND_MANAGER_INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Manager");

/// A logind session's interface.
const LOGIND_SESSION_INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Session");

/// Why a person's session did not come to the front.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// systemd, or the bus to it, refused or failed.
    #[error(transparent)]
    Systemd(#[from] atomos_systemd_client::Error),
    /// The bus to logind failed, or logind refused.
    #[error("logind could not be asked to {asked}")]
    Logind {
        /// What it was asked.
        asked: &'static str,
        /// Why not.
        #[source]
        source: connection::Error,
    },
    /// logind answered in no shape its interface has.
    #[error("logind answered {asked} in no shape of its interface's")]
    Unanswered {
        /// What it was asked.
        asked: &'static str,
    },
    /// The session unit's start did not run to its end.
    #[error("the start of {unit} ended {result}")]
    NotStarted {
        /// The unit.
        unit: String,
        /// How its job ended, as systemd says it, or that it did not end
        /// in time.
        result: String,
    },
    /// The session unit runs no process that leads a session.
    #[error("{unit} runs no process")]
    NoProcess {
        /// The unit.
        unit: String,
    },
    /// The person's session did not come to the front in time.
    #[error("the session of {unit} did not come to the front within {within:?}")]
    NotInFront {
        /// The unit.
        unit: String,
        /// How long it was waited for.
        within: Duration,
    },
}

impl Error {
    /// What logind, asked to `asked`, failed with: the one way every call
    /// to logind, and every message and rule made for one, says its
    /// failure.
    fn logind<E: Into<connection::Error>>(asked: &'static str) -> impl FnOnce(E) -> Self {
        move |source| Self::Logind {
            asked,
            source: source.into(),
        }
    }
}

/// What starts a person's session.
pub trait Sessions {
    /// Starts the session of `account`, and returns once it is in front.
    ///
    /// # Errors
    ///
    /// What the bus, systemd or logind said, or what did not come in time.
    fn start(&self, account: &str) -> Result<(), Error>;
}

/// systemd and logind, on the bus at an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Systemd {
    /// The bus's address: the system bus's, or a test's.
    pub address: String,
    /// How long the whole of a start is waited for: [`SESSION_WITHIN`] on
    /// a machine.
    pub within: Duration,
}

impl Sessions for Systemd {
    fn start(&self, account: &str) -> Result<(), Error> {
        let unit = session_unit(account);
        let until = Instant::now() + self.within;
        let mut connection = Connection::open(&self.address, PATIENCE.min(left(until)))
            .map_err(atomos_systemd_client::Error::from)?;
        started(&mut connection, &unit, (until, self.within))?;
        let pid = MAIN_PID
            .of(Instance::System, &UnitPath::of(&unit))?
            .on(&mut connection, left(until))?;
        if pid == 0 {
            return Err(Error::NoProcess { unit });
        }
        brought_to_the_front(&mut connection, &unit, pid, (until, self.within))
    }
}

/// `unit` started on `connection` and its job awaited to its end, by
/// `until`, `within` after the start began: told of the manager's jobs before the start is asked, so that
/// its end cannot pass unseen.
fn started(
    connection: &mut Connection,
    unit: &str,
    (until, within): (Instant, Duration),
) -> Result<(), Error> {
    let manager = manager::owner()?.on(connection, left(until))?;
    manager::subscribe(Instance::System)?.on(connection, left(until))?;
    connection
        .add_match(&manager::jobs_removed(Instance::System)?, left(until))
        .map_err(atomos_systemd_client::Error::from)?;
    let job =
        manager::start_unit(Instance::System, unit, Mode::Replace)?.on(connection, left(until))?;
    let mut passed = VecDeque::new();
    match manager::ended(connection, &job, &manager, left(until), &mut passed)? {
        Some(removed) if removed.done() => Ok(()),
        Some(removed) => Err(Error::NotStarted {
            unit: unit.to_owned(),
            result: removed.result,
        }),
        None => Err(Error::NotStarted {
            unit: unit.to_owned(),
            result: format!("not within {within:?}"),
        }),
    }
}

/// logind's session that `pid`, `unit`'s main process, leads brought to
/// the front, and awaited there by `until`, `within` after the start
/// began: told of the session's changes
/// before it is asked, so that its coming to the front cannot pass unseen.
fn brought_to_the_front(
    connection: &mut Connection,
    unit: &str,
    pid: u32,
    (until, within): (Instant, Duration),
) -> Result<(), Error> {
    let by_pid = logind_call(
        LOGIND_MANAGER,
        LOGIND_MANAGER_INTERFACE,
        "GetSessionByPID",
        vec![pid.into()],
    )?;
    let asked = "name the person's session";
    let answer = connection
        .call(&by_pid, left(until))
        .map_err(Error::logind(asked))?;
    let session = answer
        .body()
        .ok()
        .and_then(|body| body.first())
        .and_then(Value::object_path)
        .map(ToString::to_string)
        .ok_or(Error::Unanswered { asked })?;
    let asked = "tell the person's session's changes";
    let changed = MatchRule::new()
        .kind(Kind::Signal)
        .sender(LOGIND)
        .and_then(|rule| rule.path(&session))
        .and_then(|rule| rule.interface(PROPERTIES.word()))
        .and_then(|rule| rule.member("PropertiesChanged"))
        .map_err(Error::logind(asked))?;
    connection
        .add_match(&changed, left(until))
        .map_err(Error::logind(asked))?;
    let asked = "bring the person's session to the front";
    let activate = logind_call(&session, LOGIND_SESSION_INTERFACE, "Activate", Vec::new())?;
    connection
        .call(&activate, left(until))
        .map_err(Error::logind(asked))?;
    let asked = "say whether the person's session is in front";
    let active = connection
        .property(
            LOGIND,
            &session,
            LOGIND_SESSION_INTERFACE,
            "Active",
            left(until),
        )
        .map_err(Error::logind(asked))?;
    if active.boolean() == Some(true) {
        return Ok(());
    }
    loop {
        let Some(message) = connection
            .receive(left(until))
            .map_err(Error::logind(asked))?
        else {
            return Err(Error::NotInFront {
                unit: unit.to_owned(),
                within,
            });
        };
        if in_front(&message, &session) {
            return Ok(());
        }
    }
}

/// A call of logind's `member` on `path`'s `interface` with `body`.
fn logind_call(
    path: &str,
    interface: ReverseDomainName,
    member: &'static str,
    body: Vec<Value>,
) -> Result<Message, Error> {
    Message::method_call(path, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(LOGIND))
        .and_then(|call| call.with_body(body))
        .map_err(Error::logind(member))
}

/// Whether `message` is logind's word that `session` came to the front:
/// its `PropertiesChanged` of the session's interface, `Active` true among
/// what changed.
fn in_front(message: &Message, session: &str) -> bool {
    let of_the_session = message.kind() == Kind::Signal
        && message.path().is_some_and(|path| *path == *session)
        && message
            .member()
            .is_some_and(|member| *member == "PropertiesChanged");
    let Some(body) = message.body().ok().filter(|_| of_the_session) else {
        return false;
    };
    let [Value::String(interface), changed, ..] = body else {
        return false;
    };
    *interface == LOGIND_SESSION_INTERFACE.word()
        && changed.array().is_some_and(|changed| {
            changed.entries().any(|(name, value)| {
                name.string() == Some("Active")
                    && value.variant().and_then(Value::boolean) == Some(true)
            })
        })
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::Message;
    use atomos_dbus::specified::PROPERTIES;
    use atomos_namespace::{ReverseDomainName, Standard};

    use super::{LOGIND_SESSION_INTERFACE, in_front};

    /// logind's `PropertiesChanged` of `path`'s `interface`, `Active` set to
    /// `active`.
    fn changed(path: &str, interface: ReverseDomainName, active: bool) -> Message {
        atomos_testkit::logind::properties_changed(
            path,
            interface,
            vec![("Active", active.into())],
            &[],
        )
    }

    /// Verifies: REQ-LOGIN-69. Technique: equivalence partitioning over the
    /// signal's session, interface and value. Oracle:
    /// org.freedesktop.login1(5), the session's `Active` property. The
    /// person's session is in front once logind says its `Active` became
    /// true, and at no other word, nor at a word in no shape of logind's.
    #[test]
    fn the_session_is_in_front_at_logind_s_word_of_its_active_alone() {
        let path = "/org/freedesktop/login1/session/_32";
        let session = LOGIND_SESSION_INTERFACE;
        let seat =
            ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Seat");
        assert!(in_front(&changed(path, session, true), path));
        assert!(!in_front(&changed(path, session, false), path));
        assert!(!in_front(
            &changed("/org/freedesktop/login1/session/c1", session, true),
            path
        ));
        assert!(!in_front(&changed(path, seat, true), path));
        // A `PropertiesChanged` of the session in no shape its interface
        // has: no interface's name, nothing that changed.
        let shapeless = Message::signal(path, PROPERTIES, "PropertiesChanged")
            .and_then(|signal| signal.with_body(vec![1_u32.into()]))
            .expect("a signal");
        assert!(!in_front(&shapeless, path));
    }
}
