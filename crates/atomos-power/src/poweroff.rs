// SPDX-License-Identifier: Apache-2.0

//! The machine powered off (roadmap M22.73): systemd's manager asked, over
//! the system bus, to start `poweroff.target` with the job mode
//! `replace-irreversibly` -- the call logind itself makes once its checks
//! are passed (`execute_shutdown_or_sleep` in systemd 257's
//! `logind-dbus.c`). The shutdown is systemd's ordinary one: every unit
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
//! **The system bus, not the manager's private socket** (decision 0327):
//! the service sees a `/run` of its own, in which the private socket is
//! not -- a process of root's that reaches it is an administrator outside
//! every confinement -- and the bus's directory is, its unit saying why
//! (`X-AtomosManagerByBus=`). The manager answers `StartUnit` on the bus
//! for a caller whose user is its own at once, without asking polkit
//! (`bus_verify_manage_units_async`, `sd_bus_query_sender_privilege`); the
//! service runs as root, without a capability.
//!
//! **Its cost: no orderly power-off while the bus hangs.** A broker that
//! does not answer -- hung, or stopped with its socket's queue unserved --
//! holds the call, where the private socket needed no broker. So the call
//! has a bound of its own, [`ANSWER`], far past the moment the manager
//! answers `StartUnit` (as it queues the job, not once it has run); a bus
//! silent that long is [`Error::Unanswered`], which the program says at
//! once, at the journal's highest priority, and asks again after its pause
//! for as long as the battery reads empty -- never given up after one try.
//! Each try is a connection of its own, and the manager merges a power-off
//! asked twice into the job it has. Should the bus never answer again, the
//! battery ends the machine as a power cut does: the pool stays whole --
//! ZFS writes each transaction group whole or not at all -- and what was
//! not yet written is lost, unsaved work with it.

use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection};
use atomos_systemd_client::manager::{self, Instance, Mode};

/// The system bus, on which systemd's manager is asked, as a D-Bus
/// address.
pub const MANAGER: &str = atomos_dbus::address::SYSTEM_BUS;

/// The target started.
pub const TARGET: &str = "poweroff.target";

/// Its job's mode: no later job replaces it.
pub const MODE: Mode = Mode::ReplaceIrreversibly;

/// How long the bus and the manager are given to answer, the connection
/// made and the call answered together: the power-off's own bound, not the
/// D-Bus reference implementation's 25 s for any call. The broker greets a
/// connection and the manager answers `StartUnit` within milliseconds, as
/// it queues the job; an empty battery leaves minutes, and the call is
/// made again after its pause whatever came of it, so a bus that has not
/// answered by then is said at once rather than after the most of what is
/// left.
pub const ANSWER: Duration = Duration::from_secs(5);

atomos_error::error! {
    /// Why the machine could not be powered off.
    #[derive(Debug)]
    pub enum Error {
        /// The bus could not be reached: no socket there, or a connection
        /// refused or ended before its greeting.
        #[error("systemd's manager could not be reached at {address}")]
        Unreached {
            /// Where it was looked for.
            address: String,
            /// What failed.
            #[source]
            source: connection::Error,
        },
        /// The bus, or the manager on it, did not answer within the call's
        /// bound: the bus hangs, and no orderly power-off comes while it does.
        #[error(
            "systemd's manager did not answer on the bus at {address} within {} s",
            within.as_secs_f64()
        )]
        Unanswered {
            /// Where it was asked.
            address: String,
            /// The bound, of the connection and the call together.
            within: Duration,
            /// What was left of it for the part that went unanswered: the
            /// connection's greeting, or the call.
            left: Duration,
        },
        /// It did not start the target.
        #[error("systemd's manager did not start {TARGET}")]
        Refused(#[source] atomos_systemd_client::Error),
        /// It answered with something other than a job.
        #[error("systemd's manager answered the start of {TARGET} with no job")]
        NoJob,
    }
}

/// The machine powered off through the manager on the bus at `address`,
/// reached and answered `within`, one wait for both: the job it started,
/// by its object's path.
///
/// # Errors
///
/// [`Error`], naming what failed: [`Error::Unanswered`] where the bus or
/// the manager was silent for the whole of `within`.
pub fn power_off(address: &str, within: Duration) -> Result<String, Error> {
    // A wait too long for the clock is no deadline: the call waits it
    // whole, as the connection does.
    let deadline = Instant::now().checked_add(within);
    let unanswered = |left| Error::Unanswered {
        address: address.to_owned(),
        within,
        left,
    };
    let mut connection = Connection::open(address, within).map_err(|source| match source {
        connection::Error::TimedOut(left) => unanswered(left),
        source => Error::Unreached {
            address: address.to_owned(),
            source,
        },
    })?;
    let left = deadline.map_or(within, |deadline| {
        deadline.saturating_duration_since(Instant::now())
    });
    match manager::start_unit(Instance::System, TARGET, MODE)
        .and_then(|call| call.on(&mut connection, left))
    {
        Ok(job) => Ok(job.path().to_string()),
        Err(atomos_systemd_client::Error::Bus(connection::Error::TimedOut(left))) => {
            Err(unanswered(left))
        }
        Err(atomos_systemd_client::Error::Unexpected { .. }) => Err(Error::NoJob),
        Err(error) => Err(Error::Refused(error)),
    }
}
