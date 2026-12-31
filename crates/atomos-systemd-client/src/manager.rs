// SPDX-License-Identifier: Apache-2.0

//! The manager's methods atomos calls, each a [`Call`] whose answer is
//! read typed; its signal of a job's end; and its own properties.
//!
//! A unit is named by its name, as the manager's methods take it, and a
//! job a method queued is answered as its object ([`Job`]): the manager
//! answers once the job is queued, not once it has run, and says its end
//! in `JobRemoved` to whoever subscribed ([`subscribe`], [`JobRemoved`]).

use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::{BusName, ObjectPath};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_dbus::value::{Array, Value};

use crate::anchor::UserInstance;
use crate::call::{self, Call, Error};
use crate::interface::{MANAGER, NAME, PATH};
use crate::unit::{self, ActiveState, Listed, UnitPath};

/// The manager's private socket, as a D-Bus address: the one root speaks
/// to it on without a bus between, there with the system bus not started
/// -- emergency and rescue mode start none. Who may reach it, and why:
/// decision 0327's table.
pub const PRIVATE_SOCKET: &str = "unix:path=/run/systemd/private";

/// The service manager a call is addressed to: the bus a call goes on
/// does not say whose manager holds systemd's name there, so every call
/// names it.
#[derive(Debug, Clone, Copy)]
pub enum Instance<'a> {
    /// The system's manager, PID 1, by systemd's well-known name: on the
    /// system bus, whose policy lets root alone hold it, or on its private
    /// socket ([`PRIVATE_SOCKET`]), where no name is read.
    System,
    /// A person's user instance on her session bus, by the unique name its
    /// anchoring proved ([`crate::anchor`]) -- never by the well-known
    /// name, which any program of hers may take there.
    User(&'a UserInstance),
}

impl<'a> Instance<'a> {
    /// The name a call to it is addressed to, and a match rule of its
    /// signals names: systemd's well-known name for the system's manager,
    /// the anchored unique name for a person's.
    #[must_use]
    pub fn name(self) -> &'a str {
        match self {
            Self::System => NAME,
            Self::User(manager) => manager.name(),
        }
    }
}

/// How a job is queued beside those already queued (`systemctl
/// --job-mode=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Refused where it conflicts with a job queued.
    Fail,
    /// Replaces a job it conflicts with.
    Replace,
    /// As [`Mode::Replace`], and no later job replaces it.
    ReplaceIrreversibly,
    /// Every unit the started one does not need stopped: the machine
    /// brought into the state of a target as at its start (`systemctl
    /// isolate`), as systemd's emergency and rescue mode start the default
    /// target again.
    Isolate,
}

impl Mode {
    /// The mode as the manager spells it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Fail => "fail",
            Self::Replace => "replace",
            Self::ReplaceIrreversibly => "replace-irreversibly",
            Self::Isolate => "isolate",
        }
    }
}

/// A job the manager queued: its object.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Job(ObjectPath);

impl Job {
    /// Its object.
    #[must_use]
    pub const fn path(&self) -> &ObjectPath {
        &self.0
    }

    /// The job `body` answers, `(o)`.
    fn read(body: &[Value]) -> Option<Self> {
        match body {
            [Value::ObjectPath(job)] => Some(Self(job.clone())),
            _ => None,
        }
    }
}

/// The unit a process runs in, as `GetUnitByPIDFD` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// The unit's object.
    pub path: UnitPath,
    /// The unit's name.
    pub id: String,
    /// The unit's invocation, sixteen bytes; empty where it has none.
    pub invocation: Vec<u8>,
}

/// A call of the manager `to`'s method `member` with `body`, its answer
/// read by `read`.
fn manager_call<A>(
    to: Instance<'_>,
    member: &'static str,
    body: Vec<Value>,
    read: fn(&[Value]) -> Option<A>,
) -> Result<Call<A>, Error> {
    let message = Message::method_call(PATH, member)?
        .with_interface(MANAGER)?
        .with_destination(to.name())?
        .with_body(body)?;
    Ok(Call::new(message, member, read))
}

/// The answer of a method that answers nothing.
const fn nothing(body: &[Value]) -> Option<()> {
    match body {
        [] => Some(()),
        _ => None,
    }
}

/// `GetUnit`: the object of the unit `name`, where the manager `to` has
/// it loaded.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made; the call's answer
/// is [`Error::NoSuchUnit`] where the unit is not loaded.
pub fn unit(to: Instance<'_>, name: &str) -> Result<Call<UnitPath>, Error> {
    manager_call(to, "GetUnit", vec![name.into()], |body| match body {
        [Value::ObjectPath(path)] => UnitPath::read(path),
        _ => None,
    })
}

/// `LoadUnit`: the object of the unit `name`, loaded first where the
/// manager `to` does not have it loaded -- a unit nothing has asked for
/// yet, whose state is then `inactive`.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn load_unit(to: Instance<'_>, name: &str) -> Result<Call<UnitPath>, Error> {
    manager_call(to, "LoadUnit", vec![name.into()], |body| match body {
        [Value::ObjectPath(path)] => UnitPath::read(path),
        _ => None,
    })
}

/// `GetUnitByPIDFD`: the unit of the manager `to` the process of `pidfd`
/// runs in. The descriptor goes with the call; whoever must keep it passes
/// a copy.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn unit_of_process(to: Instance<'_>, pidfd: OwnedFd) -> Result<Call<Placed>, Error> {
    let call = manager_call(to, "GetUnitByPIDFD", vec![Value::UnixFd(0)], |body| {
        let [Value::ObjectPath(path), Value::String(id), invocation] = body else {
            return None;
        };
        let invocation = unit::invocation_of(invocation)?;
        Some(Placed {
            path: UnitPath::read(path)?,
            id: id.clone(),
            invocation,
        })
    })?;
    Ok(call.carrying(vec![pidfd]))
}

/// A method of the manager `to` that queues a job for the unit `name` in
/// `mode`.
fn queued(
    to: Instance<'_>,
    member: &'static str,
    name: &str,
    mode: Mode,
) -> Result<Call<Job>, Error> {
    manager_call(to, member, vec![name.into(), mode.word().into()], Job::read)
}

/// `StartUnit`: the unit `name` started.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn start_unit(to: Instance<'_>, name: &str, mode: Mode) -> Result<Call<Job>, Error> {
    queued(to, "StartUnit", name, mode)
}

/// `StopUnit`: the unit `name` stopped.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn stop_unit(to: Instance<'_>, name: &str, mode: Mode) -> Result<Call<Job>, Error> {
    queued(to, "StopUnit", name, mode)
}

/// `TryRestartUnit`: the unit `name` restarted where it runs, and left as
/// it is where it does not.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn try_restart_unit(to: Instance<'_>, name: &str, mode: Mode) -> Result<Call<Job>, Error> {
    queued(to, "TryRestartUnit", name, mode)
}

/// `FreezeUnit`: every process of the unit `name` frozen by its control
/// group's freezer; answered once they are.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn freeze_unit(to: Instance<'_>, name: &str) -> Result<Call<()>, Error> {
    manager_call(to, "FreezeUnit", vec![name.into()], nothing)
}

/// `ThawUnit`: the processes of the unit `name` thawed.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn thaw_unit(to: Instance<'_>, name: &str) -> Result<Call<()>, Error> {
    manager_call(to, "ThawUnit", vec![name.into()], nothing)
}

/// `ListUnitsByPatterns`: the units loaded whose state of activation is
/// one of `states` -- any, where none is given -- and whose name matches
/// one of the glob `patterns` -- any, where none is given.
///
/// # Errors
///
/// [`Error::Value`] or [`Error::Message`] where the message cannot be
/// made.
pub fn units_by_patterns(
    to: Instance<'_>,
    states: &[ActiveState],
    patterns: &[&str],
) -> Result<Call<Vec<Listed>>, Error> {
    let words = states.iter().map(|state| state.word().into()).collect();
    let states = Array::new(Type::String, words)?;
    let globs = patterns.iter().map(|&pattern| pattern.into()).collect();
    let patterns = Array::new(Type::String, globs)?;
    manager_call(
        to,
        "ListUnitsByPatterns",
        vec![Value::Array(states), Value::Array(patterns)],
        |body| match body {
            [units] => units.array()?.items().iter().map(Listed::read).collect(),
            _ => None,
        },
    )
}

/// `Subscribe`: the manager asked to send its signals -- `JobRemoved`,
/// and the changes of its units' properties -- which it sends only while
/// a client is subscribed, until the caller's connection ends.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn subscribe(to: Instance<'_>) -> Result<Call<()>, Error> {
    manager_call(to, "Subscribe", Vec::new(), nothing)
}

/// `Reload`: the manager's units read again, `systemctl daemon-reload` --
/// their files and drop-ins, and what its generators lay, each generator
/// run again into its directories emptied first (systemd.generator(7)).
/// The manager answers once the reload is done, not as it begins, so that
/// what its caller asks after the answer is what the reload loaded.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn reload(to: Instance<'_>) -> Result<Call<()>, Error> {
    manager_call(to, "Reload", Vec::new(), nothing)
}

/// `StartTransientUnit`: the unit `name` made of `properties` -- each a
/// property's name and its value, as `systemd.resource-control(5)` and
/// its pages name them -- with no auxiliary unit, and started in `mode`.
/// The unit's program is its caller's to name, so CONTRIBUTING §3 grants
/// this call one caller, the Console's host service, which a rule of
/// `atomos-conformance` holds.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn start_transient_unit(
    to: Instance<'_>,
    name: &str,
    mode: Mode,
    properties: Vec<(&str, Value)>,
) -> Result<Call<Job>, Error> {
    let property = Type::Struct(vec![Type::String, Type::Variant]);
    let auxiliary = Type::Struct(vec![Type::String, Type::Array(Box::new(property.clone()))]);
    let properties = properties
        .into_iter()
        .map(|(name, value)| Value::Struct(vec![name.into(), Value::Variant(Box::new(value))]))
        .collect();
    let body = vec![
        name.into(),
        mode.word().into(),
        Value::Array(Array::new(property, properties)?),
        Value::Array(Array::new(auxiliary, Vec::new())?),
    ];
    manager_call(to, "StartTransientUnit", body, Job::read)
}

/// The question to the bus of who holds the manager's name now
/// (`org.freedesktop.DBus.GetNameOwner`), answered by its unique name: the
/// name of the one connection a caller that must not believe a well-known
/// name sends to, and hears the manager's signals from.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made; the call's answer
/// is [`Error::Refused`] as `org.freedesktop.DBus.Error.NameHasNoOwner`
/// where nobody holds it.
pub fn owner() -> Result<Call<BusName>, Error> {
    let message = Message::method_call(BUS_PATH, "GetNameOwner")?
        .with_interface(BUS)?
        .with_destination(BUS.word())?
        .with_body(vec![NAME.into()])?;
    Ok(Call::new(message, "GetNameOwner", |body| match body {
        [Value::String(owner)] => BusName::read(owner).ok().filter(BusName::is_unique),
        _ => None,
    }))
}

/// The rule of the bus's word that the manager's name changed owner
/// (`NameOwnerChanged` of systemd's name): for a caller that waits for
/// the manager to come onto a bus ([`came`]).
///
/// # Errors
///
/// [`Error::Rule`]: never, for its fixed names.
pub fn owner_changed() -> Result<MatchRule, Error> {
    Ok(MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS.word())
        .and_then(|rule| rule.interface(BUS.word()))
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.path(BUS_PATH))
        .and_then(|rule| rule.argument(0, NAME))?)
}

/// Whether `message` is the bus's word that somebody holds the manager's
/// name now: [`owner_changed`]'s signal, a new owner in it.
#[must_use]
pub fn came(message: &Message) -> bool {
    owner_now(message).is_some_and(|owner| !owner.is_empty())
}

/// Who holds the manager's name now, where `message` is the bus's word
/// that it changed owner ([`owner_changed`]'s signal): the new owner's
/// unique name -- the manager executed anew, which keeps its jobs and its
/// subscribers --, or `""` where nobody holds it, the manager gone.
#[must_use]
pub fn owner_now(message: &Message) -> Option<String> {
    let changed = message.kind() == Kind::Signal
        && message.sender().is_some_and(|sender| *sender == BUS.word())
        && message
            .member()
            .is_some_and(|member| *member == "NameOwnerChanged");
    match message.body().ok().filter(|_| changed)? {
        [name, _, owner] if name.string() == Some(NAME) => owner.string().map(str::to_owned),
        _ => None,
    }
}

/// The manager's `Virtualization`: the hypervisor or container it runs in,
/// as `systemd-detect-virt` names it; empty on bare hardware.
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn virtualisation(to: Instance<'_>) -> Result<Call<String>, Error> {
    call::get(to, PATH, MANAGER.word(), "Virtualization", unit::text)
}

/// The rule of every `JobRemoved` the manager `from` broadcasts.
///
/// # Errors
///
/// [`Error::Rule`]: never, for the names an [`Instance`] has.
pub fn jobs_removed(from: Instance<'_>) -> Result<MatchRule, Error> {
    Ok(MatchRule::new()
        .kind(Kind::Signal)
        .sender(from.name())
        .and_then(|rule| rule.interface(MANAGER.word()))
        .and_then(|rule| rule.member("JobRemoved"))?)
}

/// A job's end, as the manager says it (`JobRemoved(u id, o job, s unit, s
/// result)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRemoved {
    /// The job's number.
    pub id: u32,
    /// Its object.
    pub job: Job,
    /// The unit it was queued for.
    pub unit: String,
    /// How it ended: `done`, `canceled`, `timeout`, `failed`,
    /// `dependency`, `skipped`, ... (`org.freedesktop.systemd1(5)`).
    pub result: String,
}

impl JobRemoved {
    /// The job's end `message` says, where it is the manager's
    /// `JobRemoved` sent by `manager`, its unique name.
    #[must_use]
    pub fn read(message: &Message, manager: &str) -> Option<Self> {
        let removed = message.kind() == Kind::Signal
            && message.sender().is_some_and(|sender| *sender == manager)
            && message.path().is_some_and(|path| *path == PATH)
            && message
                .interface()
                .is_some_and(|interface| *interface == MANAGER)
            && message
                .member()
                .is_some_and(|member| *member == "JobRemoved");
        let body = message.body().ok().filter(|_| removed)?;
        let [
            Value::Uint32(id),
            Value::ObjectPath(job),
            Value::String(unit),
            Value::String(result),
        ] = body
        else {
            return None;
        };
        Some(Self {
            id: *id,
            job: Job(job.clone()),
            unit: unit.clone(),
            result: result.clone(),
        })
    }

    /// Whether the job ran to its end (`done`).
    #[must_use]
    pub fn done(&self) -> bool {
        self.result == "done"
    }
}

/// Waits on `connection` -- subscribed ([`subscribe`]), with
/// [`jobs_removed`]'s rule added -- for the end of `job`, as `manager`, the
/// manager's unique name, says it, within `within`: `None` where it did not
/// come in time. Whatever else arrives meanwhile is put on `deferred`, in
/// order, for the caller to handle after.
///
/// # Errors
///
/// [`Error::Bus`] where the connection failed.
pub fn ended(
    connection: &mut Connection,
    job: &Job,
    manager: &str,
    within: Duration,
    deferred: &mut VecDeque<Message>,
) -> Result<Option<JobRemoved>, Error> {
    let deadline = Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let Some(message) = connection.receive(left)? else {
            return Ok(None);
        };
        match JobRemoved::read(&message, manager).filter(|removed| removed.job == *job) {
            Some(removed) => return Ok(Some(removed)),
            None => deferred.push_back(message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Instance, reload};

    /// Technique: example. Oracle: specification,
    /// `org.freedesktop.systemd1(5)` -- `Reload()` is a method of the
    /// manager's object and interface that takes nothing and answers
    /// nothing.
    #[test]
    fn a_reload_is_the_manager_s_method_of_no_arguments() {
        let call = reload(Instance::System).expect("a call");
        let message = call.message();
        assert_eq!(
            message.path().map(ToString::to_string).as_deref(),
            Some("/org/freedesktop/systemd1")
        );
        assert_eq!(
            message.interface().map(ToString::to_string).as_deref(),
            Some("org.freedesktop.systemd1.Manager")
        );
        assert_eq!(
            message.member().map(ToString::to_string).as_deref(),
            Some("Reload")
        );
        assert_eq!(
            message.destination().map(ToString::to_string).as_deref(),
            Some("org.freedesktop.systemd1")
        );
        assert!(message.body().expect("its body").is_empty());
    }
}
