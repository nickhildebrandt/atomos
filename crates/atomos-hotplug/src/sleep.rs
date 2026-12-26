// SPDX-License-Identifier: Apache-2.0

//! The sleep's unit (roadmap M4.176; decision 0310, "Sleep waits"; the
//! coordinator's ruling of 2026-12-26 on the review's finding 1):
//! `atomos-hotplug sleep`, which systemd runs before `sleep.target` in the
//! relay's account
//! ([`atomos_hardware_admission_interface::relay::ACCOUNT`]), asks the USB
//! admission service on its socket for the round of the sleep -- every session
//! latched, every device decided by it -- and ends once answered. The
//! machine sleeps only after that round, so a device plugged into the
//! sleeping machine meets a lock as it wakes, whatever the service hears
//! first then. It needs neither root nor polkit: systemd orders it before
//! the sleep, as logind's `delay` inhibitor would, which logind grants a
//! process that is not root through polkit alone (decision 0209).
//!
//! Within [`BOUND`] it ends all the same, and says so: the service never
//! keeps the machine from sleeping.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_hardware_admission_interface::relay::SOCKET;
use atomos_journal::Priority;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::Message;

use crate::presence::interface::{self, LONGEST};
use crate::say;

/// How long the sleep waits for the service's round at most: as long as
/// logind lets an inhibitor delay a sleep by default
/// (`InhibitDelayMaxSec=5`, logind.conf(5)). A round decides in
/// milliseconds; a service that takes longer is stuck, and the machine
/// sleeps without it.
pub const BOUND: Duration = Duration::from_secs(5);

/// Why the service was not asked, or gave no answer.
#[derive(Debug, thiserror::Error)]
enum Unasked {
    /// Its socket could not be connected to.
    #[error("its socket cannot be reached")]
    Unreached(#[source] std::io::Error),
    /// The connection failed.
    #[error("its connection failed")]
    Failed(#[source] atomos_varlink::connection::Error),
    /// The wait failed.
    #[error("the wait for its answer failed")]
    Unwaited(#[source] Errno),
    /// It refused the call, by the error named.
    #[error("it refused the call: {0}")]
    Refused(String),
    /// It ended the connection without an answer.
    #[error("it ended the connection without an answer")]
    Ended,
    /// No answer came within the bound.
    #[error("it answered nothing within {0:?}")]
    Unanswered(Duration),
}

/// `atomos-hotplug sleep` on the machine whose root is `root`: the service
/// at its socket asked for the round of the sleep within [`BOUND`]. Its
/// exit status: 0 where the service answered, 1 where it could not be
/// asked or did not answer, said.
pub fn started(root: &Path, journal: &mut dyn Write) -> u8 {
    asked(&root.join("run").join(SOCKET), BOUND, journal)
}

/// The service at `socket` asked for the round of the sleep, waiting
/// `bound` at most; the exit status, as [`started`]'s.
pub fn asked(socket: &Path, bound: Duration, journal: &mut dyn Write) -> u8 {
    match ask(socket, bound) {
        Ok(()) => {
            say(
                journal,
                Priority::Info,
                "the USB admission service decided every device for the sleep",
            );
            0
        }
        Err(why) => {
            say(
                journal,
                Priority::Warning,
                format_args!(
                    "the machine sleeps without the USB admission service's round, so a device \
                     plugged in while it sleeps may be decided by what was said before: {}",
                    said(&why)
                ),
            );
            1
        }
    }
}

/// The call made and its answer read, within `bound`.
fn ask(socket: &Path, bound: Duration) -> Result<(), Unasked> {
    let deadline = Instant::now() + bound;
    let stream = UnixStream::connect(socket).map_err(Unasked::Unreached)?;
    let mut connection = Connection::new(stream, LONGEST, Descriptors::Refused);
    connection.send(&interface::sleep().json(), Vec::new());
    loop {
        connection.flush().map_err(Unasked::Failed)?;
        // Nothing within what is left -- none at the bound -- is no answer.
        let left = deadline.saturating_duration_since(Instant::now());
        let flags = if connection.queued() > 0 {
            PollFlags::IN | PollFlags::OUT
        } else {
            PollFlags::IN
        };
        let mut waited = [PollFd::new(&connection, flags)];
        let ready = atomos_syscall::io::retry_on_intr(|| {
            atomos_syscall::event::poll(&mut waited, Some(&Timespec::from(left)))
        })
        .map_err(Unasked::Unwaited)?;
        if ready == 0 {
            return Err(Unasked::Unanswered(bound));
        }
        let ended = connection.fill().map_err(Unasked::Failed)? == Filled::Ended;
        if let Some(received) = connection.received().map_err(Unasked::Failed)? {
            return match received.message {
                Message::Reply(reply) => reply
                    .error
                    .map_or(Ok(()), |error| Err(Unasked::Refused(error))),
                Message::Call(_) => Err(Unasked::Failed(
                    atomos_varlink::connection::Error::Unexpected("call"),
                )),
            };
        }
        if ended {
            return Err(Unasked::Ended);
        }
    }
}
