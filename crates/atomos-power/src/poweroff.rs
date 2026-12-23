// SPDX-License-Identifier: Apache-2.0

//! The machine powered off (roadmap M22.73): systemd's manager asked, on
//! its private socket, to start `poweroff.target` with the job mode
//! `replace-irreversibly` -- the call logind itself makes once its checks
//! are passed (`execute_shutdown_or_sleep` in systemd 257's
//! `logind-dbus.c`), and the one `systemctl poweroff` makes where logind
//! cannot be asked. The shutdown is systemd's ordinary one: every unit
//! stopped in its order, the file systems unmounted, then the power.
//!
//! **Not logind's `PowerOff`.** In systemd 257 a block inhibitor of
//! `shutdown` refuses it, to root too and with `SD_LOGIND_SKIP_INHIBITORS`,
//! unless polkit allows its caller to pass over it
//! (`verify_shutdown_creds`), and no atomos image runs polkit. The
//! rulebook has a critical battery power the machine off through a held
//! block inhibitor (R21.4): the battery ends every program anyway, and an
//! orderly end is the better one. Delay inhibitors are not waited for
//! either; no atomos program holds one of `shutdown`.
//!
//! **The private socket, not the system bus.** systemd's manager listens
//! on it for root alone (`/run/systemd/private`, the socket `systemctl`
//! speaks to as root), with no broker between: the machine is powered off
//! with the system bus stopped or hung too. The service runs as root,
//! without a capability, which is all the manager asks of a caller there
//! and of one of `StartUnit` (`bus_verify_manage_units_async`: the caller's
//! user is the manager's own).

use std::time::{Duration, Instant};

use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_systemd_client::manager::{self, Mode};

/// systemd's manager's private socket, as a D-Bus address.
pub const MANAGER: &str = manager::PRIVATE_SOCKET;

/// The target started.
pub const TARGET: &str = "poweroff.target";

/// Its job's mode: no later job replaces it.
pub const MODE: Mode = Mode::ReplaceIrreversibly;

/// How long the manager is given to answer, its connection made and its
/// call answered together: the D-Bus reference implementation's default
/// for a call.
pub const ANSWER: Duration = Duration::from_secs(25);

/// Why the machine could not be powered off.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The manager could not be reached.
    #[error("systemd's manager could not be reached at {address}")]
    Unreached {
        /// Where it was looked for.
        address: String,
        /// What failed.
        #[source]
        source: atomos_dbus::connection::Error,
    },
    /// It did not start the target.
    #[error("systemd's manager did not start {TARGET}")]
    Refused(#[source] atomos_systemd_client::Error),
    /// It answered with something other than a job.
    #[error("systemd's manager answered the start of {TARGET} with no job")]
    NoJob,
}

/// The machine powered off through the manager at `address`, reached and
/// answered `within`, one wait for both: the job it started, by its
/// object's path.
///
/// # Errors
///
/// [`Error`], naming what failed.
pub fn power_off(address: &str, within: Duration) -> Result<String, Error> {
    // A wait too long for the clock is no deadline: the call waits it
    // whole, as the connection does.
    let deadline = Instant::now().checked_add(within);
    let mut connection =
        PeerConnection::open(address, within).map_err(|source| Error::Unreached {
            address: address.to_owned(),
            source,
        })?;
    let left = deadline.map_or(within, |deadline| {
        deadline.saturating_duration_since(Instant::now())
    });
    match manager::start_unit(TARGET, MODE).and_then(|call| call.on(&mut connection, left)) {
        Ok(job) => Ok(job.path().to_string()),
        Err(atomos_systemd_client::Error::Unexpected { .. }) => Err(Error::NoJob),
        Err(error) => Err(Error::Refused(error)),
    }
}
