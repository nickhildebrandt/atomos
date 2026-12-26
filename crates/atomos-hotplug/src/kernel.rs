// SPDX-License-Identifier: Apache-2.0

//! The kernel's announcements of its devices, heard through atomos's one
//! reader of them ([`atomos_syscall::net::netlink::uevent`]) in the
//! kernel's own group, which only the kernel sends to: each says only that
//! a round is due ([`crate::service`] looks at the bus itself), and an
//! announcement lost to a full socket (`ENOBUFS`) or not of the kernel's
//! form is one more reason for one.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_syscall::net::Waiting;
use atomos_syscall::net::netlink::uevent::{self, Announcement, Heard};
use atomos_syscall_process::Errno;

/// Why the announcements cannot be heard.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel refused the socket.
    #[error("the kernel's announcements of its devices cannot be listened to")]
    Listen(#[source] Errno),
    /// The socket failed while it was read.
    #[error("the kernel's announcements of its devices could not be read")]
    Read(#[source] Errno),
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
        let socket = uevent::listen(Waiting::Returns).map_err(Error::Listen)?;
        Ok(Self { socket })
    }

    /// Every announcement waiting read and passed over: whether one was of
    /// a USB or Thunderbolt device, or one was lost or not the kernel's.
    ///
    /// # Errors
    ///
    /// [`Error::Read`], where the socket failed.
    pub fn drained(&self) -> Result<bool, Error> {
        let mut buffer = [0_u8; uevent::LONGEST];
        drain(|| uevent::receive(&self.socket, &mut buffer).map(|heard| heard.as_ref().map(due)))
    }
}

/// Every read `next` gives -- whether it makes a round due, or `None` where
/// none waits -- taken until none waits: whether any of them made one due.
///
/// # Errors
///
/// [`Error::Read`] where a read failed.
fn drain(mut next: impl FnMut() -> Result<Option<bool>, Errno>) -> Result<bool, Error> {
    let mut due = false;
    while let Some(announced) = next().map_err(Error::Read)? {
        due |= announced;
    }
    Ok(due)
}

/// Whether what one read of the socket `heard` makes a round due: an
/// announcement of the bus's; announcements lost to a burst that ran the
/// socket's buffer over, or a datagram not of the kernel's form, since
/// either may have been a USB device's. Not a stream's end, which is no
/// device's.
fn due(heard: &Heard<'_>) -> bool {
    match heard {
        Heard::Announced(announcement) => of_the_bus(announcement),
        Heard::Refused(_) | Heard::Lost => true,
        Heard::Ended => false,
    }
}

impl AsFd for Kernel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

/// Whether `announcement` is of a USB or Thunderbolt device's, by the
/// subsystem the kernel names.
#[must_use]
pub fn of_the_bus(announcement: &Announcement<'_>) -> bool {
    matches!(announcement.subsystem(), b"usb" | b"thunderbolt")
}

#[cfg(test)]
mod tests {
    use atomos_syscall::net::netlink::uevent::{Announcement, Heard};
    use atomos_syscall_process::Errno;

    use super::{Kernel, drain, due, of_the_bus};

    /// An announcement as `lib/kobject_uevent.c` writes one: the header,
    /// then the fields it always writes around `between`.
    fn announced(action: &str, devpath: &str, subsystem: &str, between: &str) -> Vec<u8> {
        format!(
            "{action}@{devpath}\0ACTION={action}\0DEVPATH={devpath}\0SUBSYSTEM={subsystem}\0\
             {between}SEQNUM=4211\0"
        )
        .into_bytes()
    }

    /// Verifies: REQ-PERIPHERAL-1. Technique: partition. Oracle: specification.
    /// Equivalence partitioning of announcements by their subsystem; the kernel's form,
    /// `lib/kobject_uevent.c`: a field's value that names another subsystem is no subsystem.
    #[test]
    fn only_a_usb_or_thunderbolt_announcement_makes_a_round_due() {
        let read = |bytes: &[u8]| of_the_bus(&Announcement::read(bytes).expect("the kernel's"));
        let usb = announced(
            "add",
            "/devices/pci0000:00/0000:00:14.0/usb1/1-2",
            "usb",
            "DEVTYPE=usb_device\0",
        );
        assert!(read(&usb));
        assert!(read(&announced(
            "add",
            "/devices/domain0/0-0/0-1",
            "thunderbolt",
            ""
        )));
        assert!(!read(&announced(
            "change",
            "/devices/LNXSYSTM:00/BAT0",
            "power_supply",
            ""
        )));
        assert!(!read(&announced(
            "add",
            "/devices/x",
            "usbmisc",
            "NAME=SUBSYSTEM=usb\0"
        )));
    }

    /// What a read of `bytes` hears: an announcement, or a datagram refused.
    fn heard(bytes: &[u8]) -> Heard<'_> {
        Announcement::read(bytes).map_or_else(Heard::Refused, Heard::Announced)
    }

    /// Verifies: REQ-PERIPHERAL-1. Technique: partition. Oracle: specification.
    /// Equivalence partitioning of what a read of the socket hears
    /// (`uevent::Heard`): the bus's announcement, another's, a datagram not of the kernel's
    /// form, announcements lost (`ENOBUFS`), a stream's end.
    #[test]
    fn each_read_of_the_socket_says_whether_a_round_is_due() {
        let usb = announced("add", "/devices/x/usb1/1-2", "usb", "");
        let net = announced("add", "/devices/virtual/net/lo", "net", "");
        assert!(due(&heard(&usb)));
        assert!(!due(&heard(&net)));
        let refused = heard(b"libudev\0SUBSYSTEM=net\0");
        assert!(matches!(refused, Heard::Refused(_)), "{refused:?}");
        assert!(due(&refused));
        assert!(due(&Heard::Lost));
        assert!(!due(&Heard::Ended));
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
    /// Reads in turn until none waits: a round is due where any read made one due, and a
    /// failure ends the draining, said as a failed read.
    #[test]
    fn draining_reads_until_none_waits_and_says_whether_any_made_a_round_due() {
        let script = |reads: Vec<Result<bool, Errno>>| {
            let mut reads = reads.into_iter();
            move || reads.next().transpose()
        };
        assert!(drain(script(vec![Ok(false), Ok(true), Ok(false)])).expect("drained"));
        assert!(!drain(script(vec![Ok(false), Ok(false)])).expect("drained"));
        assert!(!drain(script(Vec::new())).expect("drained"));
        let failed = drain(script(vec![Ok(false), Err(Errno::BADF)])).expect_err("a failure");
        assert_eq!(
            failed.to_string(),
            "the kernel's announcements of its devices could not be read"
        );
    }
}
