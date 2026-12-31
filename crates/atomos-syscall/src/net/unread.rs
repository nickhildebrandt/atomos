// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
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
//! descriptors from one client to another -- the compositor; the bus, once
//! its one wait tells a connection's reading (roadmap M22.108) -- could so
//! be made to carry a client's hoard, until the count is full and every
//! program of the same user is refused. [`Unread`] bounds what one
//! connection holds so: a message carrying descriptors is passed only
//! while at most [`UNREAD_DESCRIPTORS`] would stay unread with it; else it
//! waits, in the program's own queue, until the peer has read. The
//! compositor keeps it today; the bus takes it with M22.108.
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

/// The most descriptors one connection may hold that were passed it and
/// may still be unread: one message's most ([`MAX_DESCRIPTORS`]), so that
/// any message the kernel takes passes once the peer read what came
/// before it, and no more than one message's worth stays unread.
pub const UNREAD_DESCRIPTORS: usize = MAX_DESCRIPTORS;

/// The most descriptors a program that passes them between others -- a
/// broker -- may leave unread over all its connections together: some 64
/// connections' worth at [`UNREAD_DESCRIPTORS`] each, which no desktop's
/// use comes near. The compositor holds it today; the bus is to hold it
/// with its one wait on the event loop (roadmap M22.108), and until then
/// holds nothing. Two brokers' with an app's most stay below the soft limit
/// of open files of the person's session programs, so that the count they
/// share never refuses them once both hold it (rulebook R22.64;
/// `atomos_modules`' `SESSION_FILES` asserts it).
pub const IN_FLIGHT_BOUND: usize = 16_384;

/// `ioctl(SIOCOUTQ)`: what `socket` sent that its peer did not read yet;
/// of a Unix socket, the memory its unread messages take, nothing where the
/// peer read all.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] or [`Errno::INVAL`] of a
/// file no socket, or of a listening one. The one `SIOCOUTQ` is
/// [`crate::net::ioctl_siocoutq`]'s.
pub fn unread(socket: impl AsFd) -> Result<u32, Errno> {
    crate::net::ioctl_siocoutq(socket)
}

/// The descriptors passed over one connection since its queue was last
/// seen empty: those that may still be in flight there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Unread {
    descriptors: usize,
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

    /// The descriptors passed before found read where `socket`'s peer read
    /// everything, and let go: how many. The socket is asked only where
    /// descriptors were passed.
    ///
    /// # Errors
    ///
    /// Where `socket` could not be asked ([`unread`]): no answer, which a
    /// connected socket does not fail.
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
    use super::{UNREAD_DESCRIPTORS, Unread, unread};

    /// Verifies: R22.64. Technique: scenario. Oracle: unix(7),
    /// `SIOCOUTQ`: nothing once the peer read all.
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

    /// Verifies: R22.64. Technique: scenario, boundary. Oracle: unix(7),
    /// `SIOCOUTQ`, `SCM_RIGHTS`.
    ///
    /// A message of the most descriptors passed and unread: no other is
    /// within the bound, not even of one, and none is found read, until the
    /// peer read it; then all are let go, and the next is within it.
    #[test]
    fn descriptors_wait_while_a_message_s_worth_is_unread_and_pass_once_read() {
        let (writer, mut reader) = UnixStream::pair().expect("a pair");
        let null = std::fs::File::open("/dev/null").expect("opened");
        let full = vec![null.as_fd(); UNREAD_DESCRIPTORS];
        let mut unread = Unread::default();
        assert!(unread.within(UNREAD_DESCRIPTORS));
        sendmsg(&writer, b"m", &full, SendFlags::DONTWAIT).expect("sent");
        unread.passed(UNREAD_DESCRIPTORS);
        assert_eq!(unread.descriptors(), UNREAD_DESCRIPTORS);
        assert!(!unread.within(1));
        assert_eq!(unread.read(&writer), Ok(0), "nothing read yet");
        assert_eq!(unread.descriptors(), UNREAD_DESCRIPTORS);
        let mut byte = [0; 1];
        reader.read_exact(&mut byte).expect("read");
        assert_eq!(unread.read(&writer), Ok(UNREAD_DESCRIPTORS));
        assert_eq!(unread.descriptors(), 0);
        assert!(unread.within(UNREAD_DESCRIPTORS));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R22.64. Technique: property. Oracle: the bound
        /// itself.
        ///
        /// The bound is judged by the count alone: `more` is within it
        /// exactly where it and those passed make at most a message's
        /// worth. And the socket is asked only where something was passed:
        /// a file that cannot answer, `/dev/null`, finds nothing read then,
        /// and is refused otherwise.
        #[test]
        fn the_bound_is_judged_by_the_count_and_the_socket_asked_only_for_what_was_passed(
            passed in 0..=UNREAD_DESCRIPTORS,
            more in 0..=UNREAD_DESCRIPTORS,
        ) {
            let unanswering = std::fs::File::open("/dev/null").expect("opened");
            let mut unread = Unread::new();
            unread.passed(passed);
            prop_assert_eq!(unread.within(more), passed + more <= UNREAD_DESCRIPTORS);
            let asked = unread.read(&unanswering);
            if passed == 0 {
                prop_assert_eq!(asked, Ok(0));
            } else {
                prop_assert_eq!(asked, Err(Errno::NOTTY));
            }
            prop_assert_eq!(unread.descriptors(), passed);
        }
    }
}
