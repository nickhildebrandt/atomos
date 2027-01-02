// SPDX-License-Identifier: Apache-2.0

//! The kernel's announcements of its devices, heard by atomos-syscall's one
//! listener of them (`atomos_syscall::net::netlink::uevent`) in the kernel's
//! own group, taking only what the kernel sent: one of [`BUS`] says only that
//! a round is due ([`crate::service`] looks at the bus itself), and an
//! announcement lost to a full socket (`ENOBUFS`), or one that could not be
//! read, is one more reason for one. The kernel keeps on the service's
//! socket only what [`BUS`] matches.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_syscall::net::Waiting;
use atomos_syscall::net::netlink::uevent::{self, Matcher, Unheard};
use atomos_syscall_process::Errno;

/// The announcements that make a round due: of a USB or a Thunderbolt
/// device.
pub const BUS: Matcher<'static> = Matcher::Subsystem(&[b"usb", b"thunderbolt"]);

/// Why the announcements cannot be heard.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel refused the socket.
    #[error("the kernel's announcements of its devices cannot be listened to")]
    Listen(#[source] Errno),
    /// The socket failed while it was read.
    #[error("the kernel's announcements of its devices could not be read")]
    Read(#[source] Errno),
    /// The socket ended, which a netlink socket never does.
    #[error("the kernel's announcements of its devices ended")]
    Ended,
}

/// The socket the kernel announces its devices on.
#[derive(Debug)]
pub struct Kernel {
    socket: OwnedFd,
    receive: uevent::Receive,
}

impl Kernel {
    /// Listening to the kernel's announcements of what [`BUS`] matches.
    ///
    /// # Errors
    ///
    /// [`Error::Listen`], where the kernel refuses.
    pub fn open() -> Result<Self, Error> {
        let socket = uevent::listen(Waiting::Returns, &BUS).map_err(Error::Listen)?;
        Ok(Self::over(socket, uevent::received))
    }

    /// Announcements that come on `socket`, which does not wait, each read
    /// by `receive`: the kernel's socket by `uevent::received`, a test's
    /// play of the kernel's datagrams by its own.
    #[must_use]
    pub const fn over(socket: OwnedFd, receive: uevent::Receive) -> Self {
        Self { socket, receive }
    }

    /// Every announcement waiting read and passed over: whether one was of
    /// a USB or Thunderbolt device, or one was lost.
    ///
    /// # Errors
    ///
    /// [`Error::Read`], where the socket failed, and [`Error::Ended`],
    /// where it ended.
    pub fn drained(&self) -> Result<bool, Error> {
        let mut buffer = [0_u8; uevent::LONGEST];
        let [due] =
            uevent::drain(self.receive, &self.socket, &mut buffer, [&BUS]).map_err(|unheard| {
                match unheard {
                    Unheard::Ended => Error::Ended,
                    Unheard::Failed(errno) => Error::Read(errno),
                }
            })?;
        Ok(due)
    }
}

impl AsFd for Kernel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixDatagram, UnixStream};

    use atomos_syscall::net::netlink::uevent::{self, Announcement};
    use atomos_testkit::uevent::{announcement, played};

    use super::{BUS, Error, Kernel};

    /// Verifies: REQ-PERIPHERAL-1. Technique: decision-table. Oracle: specification.
    /// Announcements by their subsystem; the kernel's form,
    /// `lib/kobject_uevent.c`: a USB or a Thunderbolt device's make a round
    /// due, and no other -- a supply's, nor a subsystem that only begins
    /// like USB's, nor a field whose value says `SUBSYSTEM=usb`.
    #[test]
    fn only_a_usb_or_thunderbolt_announcement_makes_a_round_due() {
        let usb = announcement(
            "add",
            "/devices/pci0000:00/0000:00:14.0/usb1/1-2",
            "usb",
            &["DEVTYPE=usb_device"],
        );
        let thunderbolt = announcement("add", "/devices/domain0/0-0/0-1", "thunderbolt", &[]);
        let supply = announcement("change", "/devices/LNXSYSTM:00/BAT0", "power_supply", &[]);
        let lying = announcement("add", "/x", "usbmisc", &["NAME=SUBSYSTEM=usb"]);
        for (said, due) in [
            (usb, true),
            (thunderbolt, true),
            (supply, false),
            (lying, false),
        ] {
            let read = Announcement::read(&said).expect("the kernel's form");
            assert_eq!(BUS.matches(&read), due, "{read:?}");
        }
    }

    /// A kernel whose announcements come from the test: the other end of a
    /// datagram socket pair, which does not wait.
    fn told() -> (Kernel, UnixDatagram) {
        let (ours, theirs) = UnixDatagram::pair().expect("a pair");
        ours.set_nonblocking(true).expect("not waiting");
        (Kernel::over(OwnedFd::from(ours), played), theirs)
    }

    /// Verifies: REQ-PERIPHERAL-1. Technique: state-transition. Oracle: specification.
    /// Reads in turn until none waits: a round is due where any
    /// announcement read was the bus's, or one was lost or could not be
    /// read; an ended socket, and one that is none, are said.
    #[test]
    fn draining_reads_until_none_waits_and_says_whether_any_was_the_bus_s() {
        let (kernel, theirs) = told();
        let usb = announcement("add", "/devices/usb1/1-2", "usb", &[]);
        let net = announcement("add", "/devices/virtual/net/lo", "net", &[]);
        for said in [&net, &usb, &net] {
            theirs.send(said).expect("sent");
        }
        assert!(kernel.drained().expect("drained"));
        theirs.send(&net).expect("sent");
        theirs.send(&net).expect("sent");
        assert!(!kernel.drained().expect("drained"));
        assert!(!kernel.drained().expect("drained"));
        // Longer than any announcement: lost, and one of the bus's, maybe.
        theirs.send(&vec![b'x'; uevent::LONGEST + 1]).expect("sent");
        assert!(kernel.drained().expect("drained"));
        let (written, read) = UnixStream::pair().expect("a pair");
        written.shutdown(std::net::Shutdown::Write).expect("shut");
        let ended = Kernel::over(OwnedFd::from(read), played).drained();
        assert!(matches!(ended, Err(Error::Ended)), "{ended:?}");
        let (pipe, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"x").expect("written");
        let failed = Kernel::over(OwnedFd::from(pipe), played)
            .drained()
            .expect_err("no socket");
        assert_eq!(
            failed.to_string(),
            "the kernel's announcements of its devices could not be read"
        );
        assert_eq!(
            Error::Ended.to_string(),
            "the kernel's announcements of its devices ended"
        );
    }

    /// Verifies: REQ-PERIPHERAL-1. Technique: partition. Oracle: observation.
    /// The socket opened as the service opens it; netlink(7): the kernel's group of
    /// `NETLINK_KOBJECT_UEVENT` is joined without privilege, its filter
    /// taken, and a socket drains without waiting.
    #[test]
    fn the_kernel_s_announcements_are_listened_to_and_drained_without_waiting() {
        use crate::program::Announcements;
        let kernel = Kernel::open().expect("listening");
        assert!(kernel.drained().is_ok());
        assert!(Announcements::drained(&kernel).is_ok());
        // A descriptor a look can be asked of: the kit's look fails the test
        // where poll(2) refuses it; whether an announcement came meanwhile is
        // the kernel's.
        let _announced = atomos_testkit::peers::readable_now(&kernel);
    }
}
