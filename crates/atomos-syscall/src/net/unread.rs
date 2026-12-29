// SPDX-License-Identifier: Apache-2.0

//! What a connected socket sent that its peer did not read yet
//! (`SIOCOUTQ`), and the descriptors a program passed over one connection
//! that may still be in flight there.
//!
//! **Why a program that passes descriptors keeps this.** The kernel counts
//! every descriptor in flight over Unix sockets -- sent, not yet received
//! -- against the user of the process that sent it, and refuses a sender
//! of that user past its own soft limit of open files (`ETOOMANYREFS`,
//! unix(7); measurement 0497). A peer that never reads leaves what a
//! program passed it on the program's own count: a broker that passes
//! descriptors from one client to another -- the bus, the compositor --
//! could so be made to carry a client's hoard, until the count is full and
//! every program of the same user is refused. [`Unread`] bounds what one
//! connection holds so: a message carrying descriptors is passed only
//! while at most [`UNREAD_DESCRIPTORS`] would stay unread with it; else it
//! waits, in the program's own queue, until the peer has read.
//!
//! **What the kernel tells.** `SIOCOUTQ` answers, of a Unix socket, the
//! memory its unread messages take, the kernel's bookkeeping in -- no
//! count of bytes or of descriptors. It is no figure to reckon with, save
//! where it is nothing: then the peer read everything the socket ever sent,
//! and every descriptor passed with it left flight as it was read.
//! [`Unread`] therefore counts the descriptors passed since the queue was
//! last seen empty, and lets them go all at once when it is.

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use super::MAX_DESCRIPTORS;
use crate::raw;

/// The most descriptors one connection may hold that were passed it and
/// may still be unread: one message's most ([`MAX_DESCRIPTORS`]), so that
/// any message the kernel takes passes once the peer read what came
/// before it, and no more than one message's worth stays unread.
pub const UNREAD_DESCRIPTORS: usize = MAX_DESCRIPTORS;

/// The most descriptors a program that passes them between others -- a
/// broker: the bus, the compositor -- may leave unread over all its
/// connections together: some 64 connections' worth at
/// [`UNREAD_DESCRIPTORS`] each, which no desktop's use comes near. Two
/// brokers' with an app's most stay below the soft limit of open files of
/// the person's session programs, so that the count they share never
/// refuses them (rulebook R22.64; `atomos_modules`' `SESSION_FILES`
/// asserts it).
pub const IN_FLIGHT_BOUND: usize = 16_384;

/// `SIOCOUTQ`'s number, which a list of system calls holds `ioctl` to
/// where a program asks nothing else of it (`linux/sockios.h`, as
/// `TIOCOUTQ`).
pub const SIOCOUTQ: u64 = libc::TIOCOUTQ;

/// `ioctl(SIOCOUTQ)`: what `socket` sent that its peer did not read yet;
/// of a Unix socket, the memory its unread messages take, nothing where the
/// peer read all.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] or [`Errno::INVAL`] of a
/// file no socket, or of a listening one.
pub fn unread(socket: impl AsFd) -> Result<u32, Errno> {
    raw::fs::ioctl_int(socket.as_fd(), raw::fs::IntRequest::Unread)
}

/// The descriptors passed over one connection since its queue was last
/// seen empty: those that may still be in flight there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Unread {
    descriptors: usize,
}

/// What [`Unread::admits`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Passage {
    /// Whether the descriptors asked of it may be passed now.
    pub now: bool,
    /// How many passed before were found read, and let go.
    pub read: usize,
}

impl Unread {
    /// None passed.
    #[must_use]
    pub const fn new() -> Self {
        Self { descriptors: 0 }
    }

    /// The descriptors passed that may still be unread.
    #[must_use]
    pub const fn descriptors(self) -> usize {
        self.descriptors
    }

    /// Whether `more` descriptors may be passed over `socket` now: where
    /// more than [`UNREAD_DESCRIPTORS`] would be unread with them, the
    /// socket is asked whether its peer read everything -- then those
    /// passed before are let go, and said in [`Passage::read`].
    ///
    /// # Errors
    ///
    /// Where `socket` could not be asked ([`unread`]): no answer, which a
    /// connected socket does not fail.
    pub fn admits(&mut self, socket: impl AsFd, more: usize) -> Result<Passage, Errno> {
        let read = if self.within(more) {
            0
        } else {
            self.read(socket)?
        };
        Ok(Passage {
            now: self.within(more),
            read,
        })
    }

    /// The descriptors passed before found read where `socket`'s peer read
    /// everything, and let go: how many.
    ///
    /// # Errors
    ///
    /// As [`Unread::admits`].
    pub fn read(&mut self, socket: impl AsFd) -> Result<usize, Errno> {
        if self.descriptors == 0 || unread(socket)? > 0 {
            return Ok(0);
        }
        Ok(std::mem::take(&mut self.descriptors))
    }

    /// `count` descriptors passed.
    pub const fn passed(&mut self, count: usize) {
        self.descriptors = self.descriptors.saturating_add(count);
    }

    /// Whether `more` passed now leave at most [`UNREAD_DESCRIPTORS`]
    /// unread, by the count alone: for a program that writes what it passes
    /// later than it decides -- through a buffer of its own -- and asks
    /// whether its peer read ([`Unread::read`]) only once that buffer is
    /// written.
    #[must_use]
    pub const fn within(self, more: usize) -> bool {
        self.descriptors.saturating_add(more) <= UNREAD_DESCRIPTORS
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;

    use atomos_syscall_process::Errno;
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::super::{SendFlags, sendmsg};
    use super::{Passage, UNREAD_DESCRIPTORS, Unread, unread};

    /// Verifies: R22.64, REQ-BUS-154. Technique: scenario. Oracle:
    /// unix(7), `SIOCOUTQ`: nothing once the peer read all.
    ///
    /// A pair: nothing sent, bytes sent and unread, then read.
    #[test]
    fn a_socket_tells_whether_its_peer_read_everything_it_sent() {
        let (mut writer, mut reader) = UnixStream::pair().expect("a pair");
        assert_eq!(unread(&writer), Ok(0));
        writer.write_all(b"unread").expect("written");
        assert!(unread(&writer).expect("answered") > 0);
        let mut bytes = [0; 6];
        reader.read_exact(&mut bytes).expect("read");
        assert_eq!(unread(&writer), Ok(0));
    }

    /// Verifies: R22.64, REQ-BUS-154. Technique: scenario, boundary.
    /// Oracle: unix(7), `SIOCOUTQ`, `SCM_RIGHTS`.
    ///
    /// A message of the most descriptors passed and unread: no other is
    /// admitted, not even of one, until the peer read it; then the next
    /// passes, and the first are let go.
    #[test]
    fn descriptors_wait_while_a_message_s_worth_is_unread_and_pass_once_read() {
        let (writer, mut reader) = UnixStream::pair().expect("a pair");
        let null = std::fs::File::open("/dev/null").expect("opened");
        let full = vec![null.as_fd(); UNREAD_DESCRIPTORS];
        let mut unread = Unread::default();
        let first = unread.admits(&writer, UNREAD_DESCRIPTORS).expect("asked");
        assert_eq!(first, Passage { now: true, read: 0 });
        sendmsg(&writer, b"m", &full, SendFlags::DONTWAIT).expect("sent");
        unread.passed(UNREAD_DESCRIPTORS);
        assert_eq!(unread.descriptors(), UNREAD_DESCRIPTORS);
        let held = unread.admits(&writer, 1).expect("asked");
        assert_eq!(
            held,
            Passage {
                now: false,
                read: 0
            }
        );
        let mut byte = [0; 1];
        reader.read_exact(&mut byte).expect("read");
        let passed = unread.admits(&writer, 1).expect("asked");
        assert_eq!(
            passed,
            Passage {
                now: true,
                read: UNREAD_DESCRIPTORS
            }
        );
        assert_eq!(unread.descriptors(), 0);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R22.64. Technique: property. Oracle: the bound
        /// itself.
        ///
        /// Within the bound the socket is never asked -- a file that
        /// cannot answer, `/dev/null`, admits all the same -- and past it,
        /// with the peer's reading unseen, nothing is admitted.
        #[test]
        fn within_the_bound_the_socket_is_not_asked(passed in 0..=UNREAD_DESCRIPTORS, more in 0..=UNREAD_DESCRIPTORS) {
            let unanswering = std::fs::File::open("/dev/null").expect("opened");
            let mut unread = Unread::default();
            unread.passed(passed);
            let asked = unread.admits(&unanswering, more);
            if passed + more <= UNREAD_DESCRIPTORS {
                prop_assert_eq!(asked, Ok(Passage { now: true, read: 0 }));
            } else {
                prop_assert_eq!(asked, Err(Errno::NOTTY));
            }
        }
    }
}
