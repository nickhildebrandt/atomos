// SPDX-License-Identifier: Apache-2.0

//! The kernel's announcements of its devices, on a netlink socket of
//! `NETLINK_KOBJECT_UEVENT` in the kernel's own group, which only the
//! kernel sends to: each says only that a round is due ([`crate::service`]
//! looks at the bus itself), and an announcement lost to a full socket
//! (`ENOBUFS`) is one more reason for one.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_syscall::net::netlink::{self, SocketAddrNetlink};
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall_process::Errno;

/// The kernel's group of announcements; the second is udev's.
const KERNEL_GROUP: u32 = 1;

/// The longest announcement read whole: the kernel's own bound
/// (`UEVENT_BUFFER_SIZE`, 2048) with room to spare.
const ANNOUNCEMENT: usize = 8192;

atomos_error::error! {
    /// Why the announcements cannot be heard.
    #[derive(Debug)]
    pub enum Error {
        /// The kernel refused the socket.
        #[error("the kernel's announcements of its devices cannot be listened to")]
        Listen(#[source] Errno),
        /// The socket failed while it was read.
        #[error("the kernel's announcements of its devices could not be read")]
        Read(#[source] Errno),
    }
}

/// The socket the kernel announces its devices on.
#[derive(Debug)]
pub struct Kernel {
    socket: OwnedFd,
}

impl Kernel {
    /// Listening to the kernel's announcements.
    ///
    /// # Errors
    ///
    /// [`Error::Listen`], where the kernel refuses.
    pub fn open() -> Result<Self, Error> {
        let socket =
            netlink::socket(netlink::KOBJECT_UEVENT, Waiting::Returns).map_err(Error::Listen)?;
        atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, KERNEL_GROUP))
            .map_err(Error::Listen)?;
        Ok(Self { socket })
    }

    /// Every announcement waiting read and passed over: whether one was of
    /// a USB or Thunderbolt device, or one was lost.
    ///
    /// # Errors
    ///
    /// [`Error::Read`], where the socket failed.
    pub fn drained(&self) -> Result<bool, Error> {
        drain(|buffer| {
            atomos_syscall::net::recv(&self.socket, buffer, RecvFlags::DONTWAIT)
                .map(|(came, _)| came)
        })
    }
}

/// Every announcement `read` gives, read until none waits: whether one of
/// them makes a round due.
///
/// # Errors
///
/// [`Error::Read`] where a read failed.
fn drain(mut read: impl FnMut(&mut [u8]) -> Result<usize, Errno>) -> Result<bool, Error> {
    let mut buffer = [0_u8; ANNOUNCEMENT];
    let mut due = false;
    loop {
        let received = read(&mut buffer);
        match heard(received.map(|came| &buffer[..came.min(ANNOUNCEMENT)]))? {
            Some(announced) => due |= announced,
            None => return Ok(due),
        }
    }
}

/// What one read of the announcements, `received`, says: whether it makes a
/// round due, or that none waits any more.
///
/// # Errors
///
/// [`Error::Read`] where the socket failed.
fn heard(received: Result<&[u8], Errno>) -> Result<Option<bool>, Error> {
    match received {
        Ok(announcement) => Ok(Some(of_the_bus(announcement))),
        // Some lost to a burst that ran the socket's buffer over: one of them
        // may have been a USB device's.
        Err(Errno::NOBUFS) => Ok(Some(true)),
        Err(Errno::AGAIN) => Ok(None),
        Err(error) => Err(Error::Read(error)),
    }
}

impl AsFd for Kernel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

/// Whether an announcement -- `ACTION@DEVPATH`, then its `KEY=value`
/// fields, each ended by a NUL -- is of a USB or Thunderbolt device's.
#[must_use]
pub fn of_the_bus(announcement: &[u8]) -> bool {
    announcement
        .split(|byte| *byte == 0)
        .any(|field| field == b"SUBSYSTEM=usb" || field == b"SUBSYSTEM=thunderbolt")
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{Kernel, drain, heard, of_the_bus};

    /// Verifies: REQ-PERIPHERAL-1. Technique: partition. Oracle: specification.
    /// Equivalence partitioning of announcements by their subsystem; the kernel's form,
    /// `lib/kobject_uevent.c`.
    #[test]
    fn only_a_usb_or_thunderbolt_announcement_makes_a_round_due() {
        let usb = b"add@/devices/pci0000:00/0000:00:14.0/usb1/1-2\0ACTION=add\0DEVPATH=/devices/pci0000:00/0000:00:14.0/usb1/1-2\0SUBSYSTEM=usb\0DEVTYPE=usb_device\0SEQNUM=4211\0";
        let thunderbolt = b"add@/devices/domain0/0-0/0-1\0ACTION=add\0SUBSYSTEM=thunderbolt\0";
        let supply = b"change@/devices/LNXSYSTM:00/BAT0\0ACTION=change\0SUBSYSTEM=power_supply\0";
        let lying = b"add@/x\0ACTION=add\0SUBSYSTEM=usbmisc\0NAME=SUBSYSTEM=usb";
        assert!(of_the_bus(usb));
        assert!(of_the_bus(thunderbolt));
        assert!(!of_the_bus(supply));
        assert!(!of_the_bus(lying));
        assert!(!of_the_bus(b""));
    }

    /// Verifies: REQ-PERIPHERAL-1. Technique: partition. Oracle: specification.
    /// Equivalence partitioning of what a read of the socket gives; netlink(7) and recv(2): an
    /// announcement, a buffer run over (`ENOBUFS`), nothing waiting (`EAGAIN`), a failure.
    #[test]
    fn each_read_of_the_socket_says_whether_a_round_is_due() {
        let usb = b"add@/x\0SUBSYSTEM=usb\0";
        assert_eq!(heard(Ok(usb)).ok(), Some(Some(true)));
        assert_eq!(
            heard(Ok(b"add@/x\0SUBSYSTEM=net\0")).ok(),
            Some(Some(false))
        );
        assert_eq!(heard(Err(Errno::NOBUFS)).ok(), Some(Some(true)));
        assert_eq!(heard(Err(Errno::AGAIN)).ok(), Some(None));
        let failed = heard(Err(Errno::BADF)).expect_err("a failure");
        assert_eq!(
            failed.to_string(),
            "the kernel's announcements of its devices could not be read"
        );
    }

    /// Verifies: REQ-PERIPHERAL-1. Technique: partition. Oracle: observation.
    /// The socket opened as the service opens it; netlink(7): the kernel's group of
    /// `NETLINK_KOBJECT_UEVENT` is joined without privilege, and a socket drains without waiting.
    #[test]
    fn the_kernel_s_announcements_are_listened_to_and_drained_without_waiting() {
        use crate::program::Announcements;
        let kernel = Kernel::open().expect("listening");
        assert!(kernel.drained().is_ok());
        assert!(Announcements::drained(&kernel).is_ok());
        let mut watched = [atomos_syscall::event::PollFd::new(
            &kernel,
            atomos_syscall::event::PollFlags::IN,
        )];
        let none = atomos_syscall::time::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert!(atomos_syscall::event::poll(&mut watched, Some(&none)).is_ok());
    }

    /// Verifies: REQ-PERIPHERAL-1. Technique: state-transition. Oracle: specification.
    /// Reads in turn until none waits: a round is due where any announcement
    /// read was the bus's, and a failure ends the draining.
    #[test]
    fn draining_reads_until_none_waits_and_says_whether_any_was_the_bus_s() {
        let script = |reads: Vec<Result<&'static [u8], Errno>>| {
            let mut reads = reads.into_iter();
            move |buffer: &mut [u8]| match reads.next().unwrap_or(Err(Errno::AGAIN)) {
                Ok(bytes) => {
                    buffer[..bytes.len()].copy_from_slice(bytes);
                    Ok(bytes.len())
                }
                Err(errno) => Err(errno),
            }
        };
        let usb: &[u8] = b"add@/x\0SUBSYSTEM=usb\0";
        let net: &[u8] = b"add@/x\0SUBSYSTEM=net\0";
        assert!(drain(script(vec![Ok(net), Ok(usb), Ok(net)])).expect("drained"));
        assert!(!drain(script(vec![Ok(net), Ok(net)])).expect("drained"));
        assert!(!drain(script(Vec::new())).expect("drained"));
        assert!(drain(script(vec![Ok(net), Err(Errno::BADF)])).is_err());
    }
}
