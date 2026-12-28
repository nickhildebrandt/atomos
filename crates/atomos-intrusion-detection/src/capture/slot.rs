// SPDX-License-Identifier: Apache-2.0

//! The engine's descriptors, each at a number fixed before it reads a
//! frame: the connection where systemd hands it, the journal, and each
//! network's capture socket at its slot.
//!
//! The engine's seccomp filter knows a descriptor by its number alone --
//! a filter reads a call's arguments, never what a descriptor is --, so a
//! number must mean one thing for the engine's whole life: the reconciler
//! hands the sockets beside its one call, and the engine places the
//! socket of the call's `n`th network at [`FIRST`]` + n` ([`place`])
//! before it confines itself. From then on no call can copy a descriptor
//! to another number.

use std::os::fd::OwnedFd;

use atomos_syscall_process::Errno;

use super::interface::MOST_NETWORKS;

/// The connection the reconciler opened, at the first number systemd
/// hands a service (`SD_LISTEN_FDS_START`).
pub const CONNECTION: i32 = 3;

/// The standard error, which systemd connects to the journal.
pub const JOURNAL: i32 = 2;

/// The first slot's number: above every descriptor the engine has before
/// it places its own -- the standard streams and the connection, a dozen
/// more the process may hold beside them, and the copies the kernel made
/// of the handed descriptors at the lowest free numbers, one for each of
/// at most [`MOST_NETWORKS`] networks.
pub const FIRST: i32 = 80;

/// The descriptors the engine may hold: every slot, and the numbers below
/// them -- [`FIRST`] and [`MOST_NETWORKS`].
pub const MOST_DESCRIPTORS: u64 = 144;

// Every slot above the connection, the journal, a dozen more and the
// copies of every network's socket.
const _: () = assert!(FIRST > CONNECTION && FIRST > JOURNAL);
const _: () = assert!(MOST_NETWORKS <= 64 && FIRST >= 16 + 64);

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
    let placed = atomos_syscall::io::dup_at_slot(&handed, number(index)?);
    drop(handed);
    placed
}

#[cfg(test)]
mod tests {
    use super::{FIRST, MOST_DESCRIPTORS, MOST_NETWORKS, number};

    /// Verifies: REQ-IDS-18. Technique: boundary. Oracle: specification.
    #[test]
    fn each_network_has_its_slot_and_every_slot_is_below_the_limit() {
        assert_eq!(number(0), Ok(FIRST));
        let last = number(MOST_NETWORKS - 1).expect("the last slot");
        assert_eq!(u64::try_from(last + 1), Ok(MOST_DESCRIPTORS));
        assert_eq!(
            number(MOST_NETWORKS),
            Err(atomos_syscall_process::Errno::BADF)
        );
    }
}
