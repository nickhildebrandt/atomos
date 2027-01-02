// SPDX-License-Identifier: Apache-2.0

//! The engine's confinement: the layers of decision 0139 every program of
//! atomos's that reads untrusted input lays on itself -- its limits, no new
//! privileges, a Landlock domain with no path and a seccomp allow-list --,
//! by `atomos-confinement`, the one mechanism, laid before the first frame
//! is read (roadmap M21.6's form, which a link's engine of the Network
//! Manager follows too).
//!
//! **Passive by construction.** A packet socket sends by whichever card the
//! address of `sendto(2)` or `sendmsg(2)` names, and `bind(2)` moves it to
//! another, neither needing a capability once the socket is made. The
//! engine's list therefore holds no `socket`, `bind`, `connect`, `sendto`,
//! `sendmmsg`, `setsockopt` or `ioctl` at all; `sendmsg` is allowed on its
//! connection alone and `write` on its journal and its standard error
//! alone, so that the capture sockets are only read from and the engine
//! puts no frame on any wire. Its journal is a datagram socket connected
//! to journald before the engine runs ([`super::slot::JOURNAL`]): a write
//! there is one entry of journald's native protocol, its fields kept --
//! the sender a finding names --, where the standard error, journald's
//! stream, keeps a line's text and priority alone and is left for what
//! the journal cannot say and for a panic.
//! The descriptors' numbers are fixed before the engine confines itself
//! ([`super::slot`]), and no call can copy one to another number (no `dup`,
//! `fcntl` only to ask a descriptor's flags).
//!
//! The list is `data/capture-system-calls`, compiled in: each call with its
//! reason.

use atomos_confinement::layers::Limits;
use atomos_confinement::system_calls::{AllowList, Condition, Restricted, Restriction};
use atomos_syscall::seccomp::{Argument, SystemCall};

use super::reader::{FRAME_ROOM, FRAMES_A_CALL};
use super::slot::{CONNECTION, JOURNAL, MOST_DESCRIPTORS, STREAM};

/// The engine's list of system calls, compiled in.
pub const SYSTEM_CALLS: &str = include_str!("../../data/capture-system-calls");

/// The engine's limits for a memory bound of `memory` bytes -- what its
/// flow table and defragmenter may hold ([`crate::engine::Limits::within`])
/// -- : its address space that bound, the reader's room
/// ([`super::reader::FRAMES_A_CALL`] frames of
/// [`super::reader::FRAME_ROOM`]), the program's own mappings and a margin
/// of 64 MiB above it; files grown to the most the kernel reads
/// as a bound, 2^63 - 1 bytes; the standard
/// streams, the connection and its slots; and a backstop of processor
/// time no traffic reaches in a year.
///
/// The one file the engine can write is its standard error where that is
/// a file -- a test's, or a person's who started it by hand -- as it opens
/// none: Landlock grants it no path and its filter no `open`. A bound of
/// nought there ends it with `SIGXFSZ` at the first line it says
/// confined, without a word (a gate's run, 2026-12-28); the lines it says
/// while it runs are the ones that say why it stops.
#[must_use]
pub const fn limits(memory: u64) -> Limits {
    Limits {
        address_space: memory
            .saturating_add((FRAMES_A_CALL * FRAME_ROOM) as u64)
            .saturating_add(64 << 20),
        file_size: i64::MAX.cast_unsigned(),
        descriptors: MOST_DESCRIPTORS,
        processor_seconds: 366 * 24 * 60 * 60,
    }
}

atomos_error::error! {
    /// Why the engine's list could not be made.
    #[derive(Debug)]
    pub enum Error {
        /// The list did not read.
        #[error("the engine's list of system calls does not read")]
        List(#[source] atomos_confinement::system_calls::Error),
        /// A call it restricts is not one Linux 6.12 knows.
        #[error("the engine's list restricts a call Linux 6.12 does not know")]
        Unknown(#[source] atomos_syscall::seccomp::Unknown),
        /// Its restrictions were refused.
        #[error("the engine's restrictions were refused")]
        Restricted(#[source] Restricted),
    }
}

/// A descriptor's number, or a command's -- each a constant of nought or
/// above --, as a filter reads the argument.
fn descriptor(number: i32) -> u64 {
    u64::from(number.unsigned_abs())
}

/// The calls the engine makes restricted by their arguments: `sendmsg` on
/// its connection alone, `write` on its journal and its standard error
/// alone, and `fcntl` only to ask a descriptor's flags.
///
/// # Errors
///
/// [`Error::Unknown`], which the tests rule out.
pub fn restrictions() -> Result<Vec<Restriction>, Error> {
    let on = |name: &str, argument: Argument, values: &[u64]| -> Result<Restriction, Error> {
        Ok(Restriction {
            call: name.parse::<SystemCall>().map_err(Error::Unknown)?,
            conditions: vec![Condition {
                argument,
                values: values.iter().copied().collect(),
            }],
        })
    };
    Ok(vec![
        on("sendmsg", Argument::First, &[descriptor(CONNECTION)])?,
        on(
            "write",
            Argument::First,
            &[descriptor(STREAM), descriptor(JOURNAL)],
        )?,
        on(
            "fcntl",
            Argument::Second,
            &[descriptor(atomos_syscall::io::F_GETFD)],
        )?,
    ])
}

/// The engine's list, [`SYSTEM_CALLS`] read and [`restrictions`] laid on it.
///
/// # Errors
///
/// [`Error`]; the tests read the list, so that none that fails ships.
pub fn allow_list() -> Result<AllowList, Error> {
    AllowList::read(SYSTEM_CALLS)
        .map_err(Error::List)?
        .restricted(restrictions()?)
        .map_err(Error::Restricted)
}

#[cfg(test)]
mod tests {
    use super::{CONNECTION, allow_list, descriptor, limits, restrictions};

    /// Verifies: REQ-IDS-18, REQ-IDS-42. Technique: scenario. Oracle:
    /// specification.
    #[test]
    fn the_list_reads_and_restricts_sending_to_the_connection_and_writing_to_the_journal() {
        assert!(allow_list().is_ok());
        let restricted = restrictions().expect("restrictions");
        assert_eq!(restricted.len(), 3);
        assert_eq!(
            restricted[0].conditions[0].values,
            [descriptor(CONNECTION)].into()
        );
        assert_eq!(
            restricted[1].conditions[0].values,
            [descriptor(super::STREAM), descriptor(super::JOURNAL)].into()
        );
    }

    /// Verifies: REQ-IDS-18. Technique: boundary. Oracle: specification.
    #[test]
    fn the_address_space_is_the_memory_bound_the_reader_s_room_and_a_margin() {
        // Sixty-four frames of 65,601 bytes.
        let room = 64 * 65_601;
        assert_eq!(limits(0).address_space, room + (64 << 20));
        assert_eq!(limits(1 << 30).address_space, (1 << 30) + room + (64 << 20));
        assert_eq!(limits(u64::MAX).address_space, u64::MAX);
        assert_eq!(limits(0).file_size, i64::MAX.cast_unsigned());
    }
}
