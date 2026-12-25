// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's service manager -- systemd's user instance, on the session
//! bus -- as the service asks it: the unit a process runs in, by a
//! descriptor of the process; a unit's object, properties and description;
//! a transient unit started and its start job waited for; and the end of a
//! unit's main process, which it announces.
//!
//! Every call is bounded ([`PATIENCE`]). While the service waits for a
//! start job, what else arrives -- another caller's call -- is kept in
//! order and answered after ([`start`]'s `deferred`).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use atomos_console_model::unit::Unit;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::PROPERTIES;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

/// systemd's name on the bus.
pub const SYSTEMD: &str = "org.freedesktop.systemd1";

/// Its manager's object.
pub const MANAGER_PATH: &str = "/org/freedesktop/systemd1";

/// Its manager's interface.
pub const MANAGER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Manager");

/// The interface of every unit's object.
pub const UNIT: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Unit");

/// The interface of a service's object.
pub const SERVICE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Service");

/// The object path every unit's object is under.
pub const UNITS_PATH: &str = "/org/freedesktop/systemd1/unit";

/// systemd's error for a unit it does not have loaded.
pub const NO_SUCH_UNIT: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.NoSuchUnit");

/// How long a call to the manager, and a shell's start, may take: a start
/// job ends once the shell is executed (`Type=exec`), which takes
/// milliseconds; ten seconds hold a machine under load.
pub const PATIENCE: Duration = Duration::from_secs(10);

/// What the manager did not do.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A call failed, or was refused.
    #[error("the service manager could not be asked")]
    Call(#[from] connection::Error),
    /// A message could not be made.
    #[error("a message to the service manager could not be made")]
    Message(#[from] atomos_dbus::message::Error),
    /// A value of a message could not be made.
    #[error("a value of a message to the service manager could not be made")]
    Value(#[from] atomos_dbus::value::Error),
    /// An answer of another shape than its method's.
    #[error("the service manager's answer to {0} is not of its method's shape")]
    Unexpected(&'static str),
    /// An answer that names no sender, which a bus names on every message
    /// it routes.
    #[error("the service manager's answer to {0} names no sender")]
    Unsent(&'static str),
    /// The start job ended otherwise than `done`.
    #[error("the shell's unit did not start: its job ended as {0}")]
    Job(String),
    /// The start job's end did not come in time.
    #[error("the shell's unit did not start within {PATIENCE:?}")]
    TimedOut,
}

/// A call to the manager's `member` with `body`.
///
/// # Errors
///
/// What making the message failed with.
pub fn call(member: &str, body: Vec<Value>) -> Result<Message, Error> {
    Ok(Message::method_call(MANAGER_PATH, member)?
        .with_interface(MANAGER)?
        .with_destination(SYSTEMD)?
        .with_body(body)?)
}

/// The object of the unit `name`, as systemd names it whether it is loaded
/// or not (`unit_dbus_path`): every byte but an ASCII letter, and a digit
/// after the first, written `_` and two hexadecimal digits.
#[must_use]
pub fn object_of(name: &str) -> String {
    let mut path = format!("{UNITS_PATH}/");
    for (index, byte) in name.bytes().enumerate() {
        if byte.is_ascii_alphabetic() || (index > 0 && byte.is_ascii_digit()) {
            path.push(char::from(byte));
        } else {
            path.push('_');
            path.push_str(&hex::encode([byte]));
        }
    }
    path
}

/// The unit at `path` as the manager describes it: its name, whether it is
/// transient, its file and its drop-ins, in one call.
///
/// # Errors
///
/// [`Error`] where the manager could not be asked, or answered in another
/// shape.
pub fn described(connection: &mut Connection, path: &str) -> Result<Unit, Error> {
    let ask = Message::method_call(path, "GetAll")?
        .with_interface(PROPERTIES)?
        .with_destination(SYSTEMD)?
        .with_body(vec![UNIT.word().into()])?;
    let answer = connection.call(&ask, PATIENCE)?;
    let body = answer.body()?;
    let unexpected = || Error::Unexpected("GetAll");
    let properties = body.first().and_then(Value::array).ok_or_else(unexpected)?;
    let value = |name: &str| properties.entry(name).and_then(Value::variant);
    let text = |name: &str| value(name).and_then(Value::string).map(str::to_owned);
    Ok(Unit {
        id: text("Id").ok_or_else(unexpected)?,
        transient: value("Transient")
            .and_then(Value::boolean)
            .ok_or_else(unexpected)?,
        fragment: text("FragmentPath").ok_or_else(unexpected)?,
        drop_ins: value("DropInPaths")
            .and_then(Value::array)
            .and_then(|paths| {
                paths
                    .items()
                    .iter()
                    .map(|path| path.string().map(str::to_owned))
                    .collect()
            })
            .ok_or_else(unexpected)?,
    })
}

/// The object of the unit `name`, where the manager has it loaded.
///
/// # Errors
///
/// [`Error`] where the manager could not be asked.
pub fn unit(connection: &mut Connection, name: &str) -> Result<Option<String>, Error> {
    match connection.call(&call("GetUnit", vec![name.into()])?, PATIENCE) {
        Ok(answer) => answer
            .body()?
            .first()
            .and_then(Value::string_or_path)
            .map(|path| Some(path.to_owned()))
            .ok_or(Error::Unexpected("GetUnit")),
        Err(connection::Error::Refused { name, .. }) if name == NO_SUCH_UNIT.word() => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// The property `property` of `interface` of the unit at `path`.
///
/// # Errors
///
/// [`Error`] where the manager could not be asked.
pub fn property(
    connection: &mut Connection,
    path: &str,
    interface: ReverseDomainName,
    property: &str,
) -> Result<Value, Error> {
    Ok(connection.property(SYSTEMD, path, interface, property, PATIENCE)?)
}

/// Asks the manager for the end of every job (`JobRemoved`), and to send
/// the changes of units' properties (`PropertiesChanged`, among them the
/// end of a service's main process), which it sends only while a client
/// is subscribed -- a shell's are listened for by [`watch`]; and answers
/// the manager's unique name, by which its signals are told.
///
/// The name is the sender of the answer to `Subscribe`, which the bus
/// writes into every message it routes (the D-Bus specification,
/// "Message Bus Specification"): the connection that holds the
/// subscription, named in the same message that grants it. A second
/// question -- `GetNameOwner` -- would ask after a manager that may have
/// left the bus since, and name another, or nobody.
///
/// # Errors
///
/// [`Error`] where the manager could not be asked.
pub fn subscribe(connection: &mut Connection) -> Result<String, Error> {
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .sender(SYSTEMD)
        .and_then(|rule| rule.interface(MANAGER.word()))
        .and_then(|rule| rule.member("JobRemoved"))
        .map_err(connection::Error::Rule)?;
    connection.add_match(&rule, PATIENCE)?;
    let answer = connection.call(&call("Subscribe", Vec::new())?, PATIENCE)?;
    // A match rule filters what is broadcast; a signal sent to this
    // connection by name reaches it whatever the rules say, so the
    // manager's own unique name is what its signals are told by.
    let manager = answer.sender().ok_or(Error::Unsent("Subscribe"))?;
    Ok(manager.to_string())
}

/// The rule of the changes to the `Service` interface of the unit at
/// `object`, sent by the manager.
fn changes(object: &str) -> Result<MatchRule, Error> {
    Ok(MatchRule::new()
        .kind(Kind::Signal)
        .sender(SYSTEMD)
        .and_then(|rule| rule.interface(PROPERTIES.word()))
        .and_then(|rule| rule.member("PropertiesChanged"))
        .and_then(|rule| rule.path(object))
        .and_then(|rule| rule.argument(0, SERVICE.word()))
        .map_err(connection::Error::Rule)?)
}

/// Has the bus send `connection` the changes to the unit at `object`'s
/// service: a shell's alone, so that no other unit's wakes the service.
///
/// # Errors
///
/// [`Error`] where the bus could not be asked.
pub fn watch(connection: &mut Connection, object: &str) -> Result<(), Error> {
    Ok(connection.add_match(&changes(object)?, PATIENCE)?)
}

/// Has the bus send `connection` no more changes to the unit at `object`.
///
/// # Errors
///
/// [`Error`] where the bus could not be asked.
pub fn unwatch(connection: &mut Connection, object: &str) -> Result<(), Error> {
    Ok(connection.remove_match(&changes(object)?, PATIENCE)?)
}

/// The shells' units the manager has loaded, by their name: those a
/// service before this one started, which run on after it.
///
/// # Errors
///
/// [`Error`] where the manager could not be asked, or answered in another
/// shape.
pub fn shells(connection: &mut Connection) -> Result<Vec<String>, Error> {
    let states = Array::new(Type::String, Vec::new())?;
    let patterns = Array::new(
        Type::String,
        vec![format!("{}*", atomos_peer::unit::TERMINAL_PREFIX).into()],
    )?;
    let answer = connection.call(
        &call(
            "ListUnitsByPatterns",
            vec![Value::Array(states), Value::Array(patterns)],
        )?,
        PATIENCE,
    )?;
    let body = answer.body()?;
    let units = body
        .first()
        .and_then(Value::array)
        .ok_or(Error::Unexpected("ListUnitsByPatterns"))?;
    Ok(units
        .items()
        .iter()
        .filter_map(|unit| unit.fields()?.first()?.string())
        .filter(|name| atomos_peer::unit::is_terminal(name))
        .map(str::to_owned)
        .collect())
}

/// How a service's main process ended, where `message` says it did: the
/// unit's object, and `waitid(2)`'s code and status. systemd says it in a
/// `PropertiesChanged` of the unit's `Service` interface the moment the
/// process ends -- `MainPID` 0, `ExecMainCode` not -- while other
/// processes may keep the unit running.
#[must_use]
pub fn main_ended(message: &Message, manager: &str) -> Option<(String, i32, i32)> {
    let changed = message.kind() == Kind::Signal
        && message.sender().is_some_and(|sender| *sender == manager)
        && message
            .interface()
            .is_some_and(|interface| *interface == PROPERTIES)
        && message
            .member()
            .is_some_and(|member| *member == "PropertiesChanged");
    let path = message.path().filter(|_| changed)?.to_string();
    let body = message.body().ok()?;
    let [interface, properties, ..] = body else {
        return None;
    };
    let properties = properties
        .array()
        .filter(|_| interface.string() == Some(SERVICE.word()))?;
    let value = |name: &str| properties.entry(name).and_then(Value::variant);
    let main = value("MainPID").and_then(Value::uint32)?;
    let code = value("ExecMainCode").and_then(Value::int32)?;
    let status = value("ExecMainStatus").and_then(Value::int32)?;
    (main == 0 && code != 0).then_some((path, code, status))
}

/// Sends `start`, a `StartTransientUnit` call, and waits until its job
/// ended `done`; what else arrives meanwhile is put on `deferred`, in
/// order.
///
/// # Errors
///
/// [`Error::Job`] where the job ended otherwise, [`Error::TimedOut`] where
/// it did not end in time, and [`Error`] where the manager could not be
/// asked.
pub fn start(
    connection: &mut Connection,
    start: &Message,
    deferred: &mut VecDeque<Message>,
    manager: &str,
) -> Result<(), Error> {
    let deadline = Instant::now() + PATIENCE;
    let answer = connection.call(start, PATIENCE)?;
    let job = answer
        .body()?
        .first()
        .and_then(Value::string_or_path)
        .ok_or(Error::Unexpected(crate::shell::START))?
        .to_owned();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let Some(message) = connection.receive(left)? else {
            return Err(Error::TimedOut);
        };
        match job_result(&message, &job, manager) {
            Some("done") => return Ok(()),
            Some(result) => return Err(Error::Job(result.to_owned())),
            None => deferred.push_back(message),
        }
    }
}

/// The result `message` gives the job `job`, where it is that job's
/// `JobRemoved(u id, o job, s unit, s result)`, from the manager.
fn job_result<'a>(message: &'a Message, job: &str, manager: &str) -> Option<&'a str> {
    let removed = message.kind() == Kind::Signal
        && message.sender().is_some_and(|sender| *sender == manager)
        && message
            .interface()
            .is_some_and(|interface| *interface == MANAGER)
        && message
            .member()
            .is_some_and(|member| *member == "JobRemoved");
    let body = message.body().ok().filter(|_| removed)?;
    match body {
        [_, path, _, result] if path.string_or_path() == Some(job) => result.string(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::object_of;

    #[test]
    fn a_unit_s_object_is_named_as_systemd_names_it() {
        // As systemd 257 answered GetUnit for this unit.
        assert_eq!(
            object_of("atomos-lane-bluetooth1.service"),
            "/org/freedesktop/systemd1/unit/atomos_2dlane_2dbluetooth1_2eservice"
        );
        // A digit first, and an underscore, are escaped too.
        assert_eq!(
            object_of("1a_b.service"),
            "/org/freedesktop/systemd1/unit/_31a_5fb_2eservice"
        );
    }
}
