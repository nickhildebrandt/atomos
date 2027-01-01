// SPDX-License-Identifier: Apache-2.0

//! `atomos-authority`: atomos's own polkit (decision 0297 point 4),
//! started by the system bus through systemd for its name's first call,
//! and serving until the bus ends. Its one word is the path of the
//! image's table, which its unit names
//! ([`atomos_authority_model::table::LAID`]), read by its tree
//! ([`atomos_authority::command_line`]); the table it reads at its start:
//! no check is answered from anything else. It connects to the system
//! bus, or to the one `DBUS_SYSTEM_BUS_ADDRESS` names, as every D-Bus
//! client does, read by the one reader of the bus's address
//! (`atomos_dbus::address::of_the_process`), which refuses a value that is
//! no text; its unit names none.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_authority::command_line::{COMMAND_LINE, table};
use atomos_authority::resolve::Machine;
use atomos_authority::service::{self, Bounds, Settings};
use atomos_authority_model::temporary::Temporary;
use atomos_dbus::address::{Bus, Unnamed};
use atomos_dbus::connection::Connection;
use atomos_journal::message::authority::{AUTHORITY_BUS_ENDED, AUTHORITY_NOT_SERVING};
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_journal::{Priority, Process};
use atomos_user_database::Database;
use atomos_user_database::accounts::Accounts;

/// How long a call of the service's own to the bus is waited for.
const PATIENCE: Duration = Duration::from_secs(25);

/// Why the authority did not serve.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// No table was named, which the tree's reading never gives.
    #[error("the program names no table")]
    Unnamed,
    /// The table could not be read.
    #[error("the authority's table {0} could not be read")]
    Unread(String, #[source] std::io::Error),
    /// The table does not read.
    #[error("the authority's table {0} does not read")]
    Table(String, #[source] Box<atomos_authority_model::table::Error>),
    /// The system bus's address, as the process's environment names it,
    /// does not read: no address is guessed in its place.
    #[error("the system bus's address could not be read")]
    Address(#[source] Unnamed),
    /// The service ended.
    #[error(transparent)]
    Served(Box<service::Error>),
}

/// The seconds since the epoch, as the interface says a temporary
/// authorisation's times; a clock before the epoch is its start.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// What the authority serves by, read from the image: the table at
/// `path`.
fn settings(path: Option<&Path>) -> Result<Settings, Error> {
    let path = path.ok_or(Error::Unnamed)?;
    let named = || path.display().to_string();
    let table = std::fs::read(path).map_err(|why| Error::Unread(named(), why))?;
    let table = atomos_authority_model::table::read(&table)
        .map_err(|why| Error::Table(named(), Box::new(why)))?;
    Ok(Settings {
        table,
        accounts: accounts(&Database::machine()),
        machine: Machine::own(),
        patience: PATIENCE,
        bounds: Bounds::SERVICE,
        clock: now,
    })
}

/// The machine's accounts, as systemd's user database lists them at the
/// start (decision 0317): a record it refuses is left out and said. Where
/// the database does not answer, none, and that is said: the accounts only
/// name a subject's user in a check's record, which then says `-`, and no
/// check waits on them or is refused for them.
fn accounts(database: &Database) -> Accounts {
    match database.users() {
        Ok(listing) => {
            if let Some(left_out) = listing.left_out() {
                atomos_journal::say(
                    Priority::Warning,
                    atomos_journal::message::user_records_refused(),
                    left_out,
                );
            }
            Accounts::of(&listing.users)
        }
        Err(silent) => {
            atomos_journal::say(
                Priority::Warning,
                atomos_journal::message::user_database_not_answering(),
                atomos_error::said(&silent),
            );
            Accounts::default()
        }
    }
}

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_output::invoked(&COMMAND_LINE, &identity) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    let journal = &mut Process;
    let served = settings(table(&invocation).as_deref()).and_then(|settings| {
        let address = atomos_dbus::address::of_the_process(Bus::System).map_err(Error::Address)?;
        Connection::open(&address, PATIENCE)
            .map_err(service::Error::from)
            .and_then(|mut connection| {
                service::serve(
                    &mut connection,
                    &settings,
                    &mut Temporary::default(),
                    journal,
                    || Systemd::of_the_process().tell("READY=1"),
                )
            })
            .map_err(|why| Error::Served(Box::new(why)))
    });
    match served {
        Ok(()) => {
            atomos_journal::say(
                Priority::Info,
                &AUTHORITY_BUS_ENDED,
                format_args!("the system bus ended"),
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &AUTHORITY_NOT_SERVING,
                format_args!("{}", atomos_error::said(&error)),
            );
            ExitCode::FAILURE
        }
    }
}
