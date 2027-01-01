// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's service manager -- systemd's user instance, on the session
//! bus -- as the service asks it, through the one client of systemd's
//! manager (`atomos-systemd-client`): the unit loaded of a name, the
//! shells a service before this one started, a transient unit started and
//! its start job waited for, and the end of a unit's main process, which
//! it announces once the service subscribed.
//!
//! Every call is bounded ([`PATIENCE`]). While the service waits for a
//! start job, what else arrives -- another caller's call -- is kept in
//! order and answered after ([`start`]'s `deferred`).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::Message;
use atomos_systemd_client::manager::{self, Job};
use atomos_systemd_client::unit::UnitPath;
use atomos_systemd_client::{Call, Property, service};

/// How long a call to the manager, and a shell's start, may take: a start
/// job ends once the shell is executed (`Type=exec`), which takes
/// milliseconds; ten seconds hold a machine under load.
pub const PATIENCE: Duration = Duration::from_secs(10);

atomos_error::error! {
    /// What the manager did not do.
    #[derive(Debug)]
    pub enum Error {
        /// The manager refused a call, or could not be asked.
        #[error("the service manager could not be asked")]
        Manager(#[from] atomos_systemd_client::Error),
        /// The bus refused a match rule, or failed.
        #[error("the session bus failed")]
        Bus(#[from] connection::Error),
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
}

impl Error {
    /// Whether the bus closed the connection, as it does when the session
    /// ends, at whichever step the service was.
    #[must_use]
    pub const fn closed(&self) -> bool {
        matches!(
            self,
            Self::Bus(connection::Error::Closed)
                | Self::Manager(atomos_systemd_client::Error::Bus(connection::Error::Closed))
        )
    }
}

/// The object of the unit `name`, where the manager has it loaded.
///
/// # Errors
///
/// [`Error`] where the manager could not be asked.
pub fn unit(connection: &mut Connection, name: &str) -> Result<Option<UnitPath>, Error> {
    match manager::unit(name).and_then(|call| call.on(connection, PATIENCE)) {
        Ok(path) => Ok(Some(path)),
        Err(atomos_systemd_client::Error::NoSuchUnit { .. }) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// The property `property` of the unit at `path`.
///
/// # Errors
///
/// [`Error`] where the manager could not be asked, or answered with a value
/// of another type.
pub fn property<T>(
    connection: &mut Connection,
    path: &UnitPath,
    property: &Property<T>,
) -> Result<T, Error> {
    Ok(property.of(path)?.on(connection, PATIENCE)?)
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
    connection.add_match(&manager::jobs_removed()?, PATIENCE)?;
    let (message, answer) = manager::subscribe()?.into_parts();
    let reply = connection
        .call(&message, PATIENCE)
        .map_err(atomos_systemd_client::Error::from)?;
    answer.read(&reply)?;
    // A match rule filters what is broadcast; a signal sent to this
    // connection by name reaches it whatever the rules say, so the
    // manager's own unique name is what its signals are told by.
    let manager = reply.sender().ok_or(Error::Unsent("Subscribe"))?;
    Ok(manager.to_string())
}

/// Has the bus send `connection` the changes to the unit at `object`'s
/// service: a shell's alone, so that no other unit's wakes the service.
///
/// # Errors
///
/// [`Error`] where the bus could not be asked.
pub fn watch(connection: &mut Connection, object: &UnitPath) -> Result<(), Error> {
    Ok(connection.add_match(&service::changes(object)?, PATIENCE)?)
}

/// Has the bus send `connection` no more changes to the unit at `object`.
///
/// # Errors
///
/// [`Error`] where the bus could not be asked.
pub fn unwatch(connection: &mut Connection, object: &UnitPath) -> Result<(), Error> {
    Ok(connection.remove_match(&service::changes(object)?, PATIENCE)?)
}

/// The shells' units the manager has loaded, by their name: those a
/// service before this one started, which run on after it.
///
/// # Errors
///
/// [`Error`] where the manager could not be asked, or answered in another
/// shape.
pub fn shells(connection: &mut Connection) -> Result<Vec<String>, Error> {
    let pattern = format!("{}*", atomos_peer::unit::TERMINAL_PREFIX);
    Ok(manager::units_by_patterns(&[], &[&pattern])?
        .on(connection, PATIENCE)?
        .into_iter()
        .map(|unit| unit.name)
        .filter(|name| atomos_peer::unit::is_terminal(name))
        .collect())
}

/// Makes `start`, a call that queues a start job, and waits until its job
/// ended `done`, told by `manager`, the manager's unique name; what else
/// arrives meanwhile is put on `deferred`, in order.
///
/// # Errors
///
/// [`Error::Job`] where the job ended otherwise, [`Error::TimedOut`] where
/// it did not end in time, and [`Error`] where the manager could not be
/// asked.
pub fn start(
    connection: &mut Connection,
    start: Call<Job>,
    deferred: &mut VecDeque<Message>,
    manager: &str,
) -> Result<(), Error> {
    let deadline = Instant::now() + PATIENCE;
    let job = start.on(connection, PATIENCE)?;
    let left = deadline.saturating_duration_since(Instant::now());
    match manager::ended(connection, &job, manager, left, deferred)? {
        Some(removed) if removed.done() => Ok(()),
        Some(removed) => Err(Error::Job(removed.result)),
        None => Err(Error::TimedOut),
    }
}
