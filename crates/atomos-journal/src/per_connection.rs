// SPDX-License-Identifier: Apache-2.0

//! How an instance a socket started for one connection (`Accept=yes`)
//! ends: what it exits with, and at which priority its last line is said.
//!
//! systemd counts an instance that exits with anything but success as a
//! failed unit, and a failed unit is a boot not complete:
//! `systemd-boot-check-no-failures` fails, `boot-complete.target` with it,
//! and a version on trial falls back. Anybody who may connect to a socket
//! may send it anything, so an instance that failed for what its peer
//! asked or sent -- a call refused, a method not known, a message that is
//! none, a peer gone or silent -- would let any person make the machine's
//! update fall back. So what a peer caused ends the instance with success,
//! said at [`Priority::Debug`] with its reason, beside the answer it got:
//! the peer's doing, not the machine's state, which nobody who keeps the
//! machine has to act on (decision 0369). Whether the line reaches the
//! journal is its unit's choice, not this one's: the exchange rates' unit
//! keeps every line below `Notice` out (`LogLevelMax=notice`), and with it
//! the instance's name, which holds the peer's process and user; the other
//! units of a connection keep it, and whether they should is not decided
//! yet (roadmap M22.627). Only a fault of the instance's own -- its connection not taken,
//! a table it could not read, a step the kernel refused it -- ends it with
//! [`FAILED`], said at [`Priority::Error`]. Whose a fault is, its error's
//! type says ([`atomos_error::Sided`]); no unit lists an exit status as a
//! success (`SuccessExitStatus=`) and no check makes an exception.
//!
//! The decision is here, where every program an instance runs can reach
//! it, as `atomos_serving::accepting`'s is for a loop that accepts;
//! the saying is the program's own, through its one `say` (§5d rule 27).

use atomos_error::{Side, Sided};

use crate::Priority;

/// What an instance ends with after a fault of its own.
pub const FAILED: u8 = 1;

/// How an instance whose connection ended in `error` ends: the priority
/// its line says the error at, and its exit status -- success where the
/// fault was its peer's, [`FAILED`] where it was its own.
#[must_use]
pub fn ended(error: &dyn Sided) -> (Priority, u8) {
    match error.side() {
        Side::Peer => (Priority::Debug, 0),
        Side::Own => (Priority::Error, FAILED),
    }
}

#[cfg(test)]
mod tests {
    use atomos_error::{Side, Sided};

    use super::{FAILED, ended};
    use crate::Priority;

    atomos_error::error! {
        /// An error of a test's own, its side as it is made.
        #[derive(Debug)]
        struct Ended(Side);
    }

    impl std::fmt::Display for Ended {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("the connection ended")
        }
    }

    impl Sided for Ended {
        fn side(&self) -> Side {
            self.0
        }
    }

    #[test]
    fn what_a_peer_caused_ends_the_instance_with_success_said_at_debug() {
        assert_eq!(ended(&Ended(Side::Peer)), (Priority::Debug, 0));
        assert_eq!(Ended(Side::Peer).to_string(), "the connection ended");
    }

    #[test]
    fn a_fault_of_the_instance_s_own_fails_it_said_as_an_error() {
        assert_eq!(ended(&Ended(Side::Own)), (Priority::Error, 1));
        assert_eq!(FAILED, 1);
    }
}
