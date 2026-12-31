// SPDX-License-Identifier: Apache-2.0

//! The engine's descriptors, each at a number fixed before it reads a
//! frame: the connection where systemd hands it, its standard error, each
//! network's capture socket at its slot, and its journal at its own.
//!
//! The engine's seccomp filter knows a descriptor by its number alone --
//! a filter reads a call's arguments, never what a descriptor is --, so a
//! number must mean one thing for the engine's whole life: the reconciler
//! hands the sockets beside its one call, and the engine places the
//! socket of the call's `n`th network at [`FIRST`]` + n` ([`place`])
//! before it confines itself, as it places its journal, a datagram socket
//! connected to journald, at [`JOURNAL`] ([`place_journal`]) before it
//! reads the call. From then on no call can copy a descriptor to another
//! number.

use std::os::fd::OwnedFd;

use atomos_syscall_process::Errno;

use super::interface::MOST_NETWORKS;

/// The connection the reconciler opened, at the first number systemd
/// hands a service (`SD_LISTEN_FDS_START`).
pub const CONNECTION: i32 = 3;

/// The standard error, which systemd connects to journald's stream: what
/// keeps a line's text and priority alone, and where a panic is said.
pub const STREAM: i32 = 2;

/// The first slot's number: above every descriptor the engine has before
/// it places its own -- the standard streams and the connection, a dozen
/// more the process may hold beside them, and the copies the kernel made
/// of the handed descriptors at the lowest free numbers, one for each of
/// at most [`MOST_NETWORKS`] networks.
pub const FIRST: i32 = 80;

/// The engine's journal: a datagram socket connected to journald before
/// the engine runs -- its unit's `OpenFile=` connects one --, placed past
/// the last network's slot, where no copy the kernel makes reaches, and
/// written by `write(2)` alone (`atomos_journal::System::on`), so that a
/// finding keeps the fields that name its sender.
pub const JOURNAL: i32 = 144;

/// The descriptors the engine may hold: every slot, the journal's, and the
/// numbers below them.
pub const MOST_DESCRIPTORS: u64 = 145;

// Every slot above the connection, the stream, a dozen more and the copies
// of every network's socket; the journal past the last slot.
const _: () = assert!(FIRST > CONNECTION && FIRST > STREAM);
const _: () = assert!(MOST_NETWORKS <= 64 && FIRST >= 16 + 64);
const _: () = assert!(JOURNAL == FIRST + 64 && MOST_DESCRIPTORS == 145);

/// The number of the slot of the call's `index`th network.
///
/// # Errors
///
/// [`Errno::BADF`] for an index of no slot: [`MOST_NETWORKS`] or more.
pub fn number(index: usize) -> Result<i32, Errno> {
    if index >= MOST_NETWORKS {
        return Err(Errno::BADF);
    }
    i32::try_from(index)
        .map(|index| FIRST + index)
        .map_err(|_| Errno::BADF)
}

/// `handed` placed at the slot of the call's `index`th network, and the
/// copy the kernel made when it handed it over closed.
///
/// # Errors
///
/// [`Errno::BADF`] for an index of no slot; what
/// `atomos_syscall::io::dup_at_slot` answered: [`Errno::BUSY`] where the
/// slot is open already.
pub fn place(handed: OwnedFd, index: usize) -> Result<OwnedFd, Errno> {
    placed_at(handed, number(index)?)
}

/// `handed`, the journal's socket, placed at [`JOURNAL`], and the copy it
/// was handed as closed.
///
/// # Errors
///
/// What `atomos_syscall::io::dup_at_slot` answered: [`Errno::BUSY`] where
/// the slot is open already.
pub fn place_journal(handed: OwnedFd) -> Result<OwnedFd, Errno> {
    placed_at(handed, JOURNAL)
}

/// `handed` placed at `slot`, its copy closed.
fn placed_at(handed: OwnedFd, slot: i32) -> Result<OwnedFd, Errno> {
    let placed = atomos_syscall::io::dup_at_slot(&handed, slot);
    drop(handed);
    placed
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd as _, OwnedFd};
    use std::os::unix::net::UnixDatagram;

    use super::{FIRST, JOURNAL, MOST_DESCRIPTORS, MOST_NETWORKS, number, place_journal};

    /// Verifies: REQ-IDS-18, REQ-IDS-42. Technique: boundary. Oracle:
    /// specification.
    /// Each network's slot, and the journal's past the last of them, all
    /// below the engine's bound of descriptors.
    #[test]
    fn each_network_has_its_slot_and_every_slot_is_below_the_limit() {
        assert_eq!(number(0), Ok(FIRST));
        let last = number(MOST_NETWORKS - 1).expect("the last slot");
        assert_eq!(JOURNAL, last + 1);
        assert_eq!(u64::try_from(JOURNAL + 1), Ok(MOST_DESCRIPTORS));
        assert_eq!(
            number(MOST_NETWORKS),
            Err(atomos_syscall_process::Errno::BADF)
        );
    }

    /// Verifies: REQ-IDS-42. Technique: state-transition. Oracle:
    /// specification.
    /// The journal's socket is placed at its slot once, the copy it was
    /// handed as closed; a second, the slot taken, is refused.
    #[test]
    fn the_journal_is_placed_at_its_slot_once() {
        let (journal, _journald) = UnixDatagram::pair().expect("a pair");
        let placed = place_journal(OwnedFd::from(journal)).expect("placed");
        assert_eq!(placed.as_raw_fd(), JOURNAL);
        let (second, _) = UnixDatagram::pair().expect("a pair");
        assert_eq!(
            place_journal(OwnedFd::from(second)).map(drop),
            Err(atomos_syscall_process::Errno::BUSY)
        );
    }
}
