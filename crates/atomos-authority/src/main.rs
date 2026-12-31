// SPDX-License-Identifier: Apache-2.0

//! `atomos-authority`: atomos's own polkit (decision 0297 point 4),
//! started by the system bus through systemd for its name's first call,
//! and serving until the bus ends. Its one word is the path of the
//! image's table, which its unit names
//! ([`atomos_authority_model::table::LAID`]), read by its tree
//! ([`atomos_authority::command_line`]); the table it reads at its start:
//! no check is answered from anything else. It connects to the system
//! bus, or to the one `DBUS_SYSTEM_BUS_ADDRESS` names, as every D-Bus
//! client does; its unit names none.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_authority::command_line::{COMMAND_LINE, table};
use atomos_authority::resolve::Machine;
use atomos_authority::service::{self, Bounds, Settings};
use atomos_authority_model::temporary::Temporary;
use atomos_dbus::address::SYSTEM_BUS;
use atomos_dbus::connection::Connection;
use atomos_journal::message::authority::{AUTHORITY_BUS_ENDED, AUTHORITY_NOT_SERVING};
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_journal::{Priority, Process};
use atomos_peer::accounts::{Accounts, PASSWD};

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
    /// The machine's accounts could not be read.
    #[error("the machine's accounts {PASSWD} could not be read")]
    Accounts(#[source] std::io::Error),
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
    let accounts = std::fs::read_to_string(PASSWD).map_err(Error::Accounts)?;
    Ok(Settings {
        table,
        accounts: Accounts::read(&accounts),
        machine: Machine::own(),
        patience: PATIENCE,
        bounds: Bounds::SERVICE,
        clock: now,
    })
}

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_output::invoked(&COMMAND_LINE, &identity) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    let journal = &mut Process;
    let address =
        std::env::var("DBUS_SYSTEM_BUS_ADDRESS").unwrap_or_else(|_| SYSTEM_BUS.to_owned());
    let served = settings(table(&invocation).as_deref()).and_then(|settings| {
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
