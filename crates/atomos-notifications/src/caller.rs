// SPDX-License-Identifier: GPL-3.0-or-later

//! Who sends a notification: the app the sender's process runs as, told by
//! the bus and the kernel, never by the sender's word (rulebook R22.35,
//! decisions 0216 and 0227).
//!
//! The bus says who sent a call by its unique name, and asked
//! ([`Connection::credentials`]) hands over the user the sender's process
//! runs as and a pidfd of that process, which names it whatever since took
//! its number. `atomos-peer` admits the sender first -- any process of the
//! person the daemon serves, by the user the bus names
//! ([`atomos_peer::PersonService`], the person's-user bound) -- then reads
//! the unit the process runs in of the person's own service manager, and
//! that the process is still there once read; the unit names the app by
//! systemd's convention
//! ([`atomos_peer::unit::app_of`], the one judgement of the app a process
//! runs as, by the one reader of an app's name the permission model tells
//! an app by too, decision 0274).
//!
//! - A process of an app's own unit is [`Caller::App`]: what it notifies
//!   is that app's, whatever app it names ([`crate::service`] refuses a
//!   notification that names another).
//! - Any other process of the person's -- a unit of the session's, a
//!   program started from a terminal -- is [`Caller::Host`]: unconfined,
//!   it may do all the person may, and may run itself as any app anyway
//!   (decision 0227: "every other process of the person is the host", and
//!   within one user the group is a hurdle, not a boundary); the app it
//!   names is taken.
//! - A process where apps run that is no app's, an app's unit anywhere
//!   else, another user's process, a sender gone and a bus that hands no
//!   pidfd tell nobody ([`Error`]): its notification is refused, never
//!   taken as the host's.

use std::path::Path;
use std::time::Duration;

use atomos_app_id::AppId;
use atomos_dbus::connection::{self, Connection, Credentials};
use atomos_journal::Priority;
use atomos_journal::message::notifications::NOTIFICATION_REFUSED;
use atomos_peer::unit;
use atomos_peer::{PersonService, Refusal, Roots, Rule};

/// Who may send a notification, of the person the daemon serves: any
/// process of theirs, told then as an app or the host.
pub const CALLERS: [Rule<'static>; 1] = [Rule::AnyUser];

/// Who a sender is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// A process of the app's own unit.
    App(AppId),
    /// A process of the person's outside every app's unit.
    Host,
}

atomos_error::error! {
    /// Why a sender could not be told.
    #[derive(Debug)]
    pub enum Error {
        /// The bus did not say who the sender is: gone, or a bus that hands no
        /// pidfd.
        #[error("the bus did not say who {sender} is")]
        Untold {
            /// The sender's unique name.
            sender: String,
            /// Why.
            #[source]
            source: connection::Error,
        },
        /// The sender is not admitted: of another user than the daemon's
        /// person ([`CALLERS`]).
        #[error("{sender} may not notify")]
        Unadmitted {
            /// The sender's unique name.
            sender: String,
            /// Why.
            #[source]
            source: Refusal,
        },
        /// Where the sender's process runs could not be read, or it ended
        /// while it was read.
        #[error("where {sender} runs could not be read")]
        Unplaced {
            /// The sender's unique name.
            sender: String,
            /// Why.
            #[source]
            source: atomos_peer::Refusal,
        },
        /// The sender runs where apps run, and as no app.
        #[error("{sender} runs as no app where apps run")]
        Unrecognised {
            /// The sender's unique name.
            sender: String,
            /// Where.
            #[source]
            source: unit::Error,
        },
    }
}

/// Who `sender` is, as the bus `bus` says within `within`: a process of
/// user `uid`'s, its files under `processes` (`/proc` on a machine).
///
/// # Errors
///
/// [`Error`] where the bus does not say, or the sender is told as nobody
/// ([`identified`]).
pub fn of(
    bus: &mut Connection,
    sender: &str,
    uid: u32,
    processes: &Path,
    within: Duration,
) -> Result<Caller, Error> {
    let told = bus
        .credentials(sender, within)
        .map_err(|source| Error::Untold {
            sender: sender.to_owned(),
            source,
        })?;
    identified(&told, sender, uid, processes)
}

/// Who `sender` is ([`of`]), or why nobody -- said to the journal, at
/// [`Priority::Notice`], and returned for the sender's refusal to name --
/// where it could not be told: what a notification's call is answered by.
///
/// # Errors
///
/// As [`of`]'s.
pub fn told(
    bus: &mut Connection,
    sender: &str,
    uid: u32,
    processes: &Path,
    within: Duration,
) -> Result<Caller, Error> {
    of(bus, sender, uid, processes, within).inspect_err(|error| {
        atomos_journal::say(
            Priority::Notice,
            &NOTIFICATION_REFUSED,
            format_args!("a notification was refused: {}", atomos_error::said(error)),
        );
    })
}

/// Who `sender` is, as the bus `told` it: a process admitted as the person
/// `uid`'s ([`CALLERS`]), its files under `processes`, placed by its pidfd
/// and still there once read.
///
/// # Errors
///
/// [`Error::Unadmitted`] for another user's process, [`Error::Unplaced`]
/// where its unit cannot be read or it ended, [`Error::Unrecognised`]
/// where it runs as no app where apps run.
pub fn identified(
    told: &Credentials,
    sender: &str,
    uid: u32,
    processes: &Path,
) -> Result<Caller, Error> {
    // A rule of the user alone reads no file: the machine's places are
    // never opened.
    PersonService::new(uid, &CALLERS)
        .admitted_pidfd(&told.process, told.uid, &Roots::machine())
        .map_err(|source| Error::Unadmitted {
            sender: sender.to_owned(),
            source,
        })?;
    match unit::app_of(&told.process, uid, processes) {
        Ok(app) => Ok(app.map_or(Caller::Host, Caller::App)),
        Err(Refusal::NoApp(source)) => Err(Error::Unrecognised {
            sender: sender.to_owned(),
            source,
        }),
        Err(source) => Err(Error::Unplaced {
            sender: sender.to_owned(),
            source,
        }),
    }
}
