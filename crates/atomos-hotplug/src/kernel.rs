// SPDX-License-Identifier: Apache-2.0

//! The announcements of the machine's devices, on a netlink socket of
//! `NETLINK_KOBJECT_UEVENT`: in the kernel's own group, which only the
//! kernel sends to, heard by atomos-syscall's one listener of it
//! (`atomos_syscall::net::netlink::uevent`), for the USB service
//! ([`Kernel::open`]); in udev's, read by atomos-syscall's one reader of it
//! (`atomos_syscall::net::netlink::udev`), for the media service
//! ([`Kernel::udev`]), whose announcement of a block device comes once
//! udev's rules ran and its database holds what they found -- the file
//! system's type among it, which the kernel's own announcement cannot say
//! yet. One of [`BUS`], or of udev's of [`BLOCK`], says only that a round
//! is due ([`crate::service`] looks at the bus itself, [`crate::media`] at
//! the block devices), and an announcement lost to a full socket
//! (`ENOBUFS`), or one that could not be read, is one more reason for one.
//! The kernel keeps on each socket only what its matcher, or udev's filter,
//! matches.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_syscall::net::Waiting;
use atomos_syscall::net::netlink::udev;
use atomos_syscall::net::netlink::uevent::{self, Matcher, Unheard};
use atomos_syscall_process::Errno;

/// The announcements that make a round due: of a USB or a Thunderbolt
/// device.
pub const BUS: Matcher<'static> = Matcher::Subsystem(&[b"usb", b"thunderbolt"]);

/// The subsystem of the block devices the media service hears of.
const BLOCK_DEVICES: &str = "block";

/// The announcements of udev's that make a media round due: of a block
/// device, once udev's rules ran on it.
pub const BLOCK: Matcher<'static> = Matcher::Subsystem(&[BLOCK_DEVICES.as_bytes()]);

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
    /// Whether it is udev's, of block devices.
    udev: bool,
}

impl Kernel {
    /// Listening to the kernel's announcements of what [`BUS`] matches.
    ///
    /// # Errors
    ///
    /// [`Error::Listen`], where the kernel refuses.
    pub fn open() -> Result<Self, Error> {
        let socket = uevent::listen(Waiting::Returns, &BUS).map_err(Error::Listen)?;
        Ok(Self::over(socket))
    }

    /// Listening to udev's announcements of block devices, which the
    /// kernel keeps to them by udev's own filter.
    ///
    /// # Errors
    ///
    /// [`Error::Listen`], where the kernel refuses.
    pub fn udev() -> Result<Self, Error> {
        let socket = udev::open(BLOCK_DEVICES).map_err(Error::Listen)?;
        Ok(Self::over_udev(socket))
    }

    /// The kernel's announcements that come on `socket`, which does not
    /// wait.
    #[must_use]
    pub const fn over(socket: OwnedFd) -> Self {
        Self {
            socket,
            udev: false,
        }
    }

    /// udev's announcements that come on `socket`, which does not wait.
    #[must_use]
    pub const fn over_udev(socket: OwnedFd) -> Self {
        Self { socket, udev: true }
    }

    /// Every announcement waiting read and passed over: whether one was of
    /// a device a round looks at -- a USB or Thunderbolt device, or, of
    /// udev's, a block device udev itself announced --, or one was lost or
    /// could not be read.
    ///
    /// # Errors
    ///
    /// [`Error::Read`], where the socket failed, and [`Error::Ended`],
    /// where it ended.
    pub fn drained(&self) -> Result<bool, Error> {
        let mut buffer = [0_u8; uevent::LONGEST];
        let drained = if self.udev {
            udev::drain(&self.socket, [&BLOCK])
        } else {
            uevent::drain(&self.socket, &mut buffer, [&BUS])
        };
        let [due] = drained.map_err(|unheard| match unheard {
            Unheard::Ended => Error::Ended,
            Unheard::Failed(errno) => Error::Read(errno),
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

    use atomos_syscall::net::netlink::udev::{self, Event};
    use atomos_syscall::net::netlink::uevent::{self, Announcement};
    use atomos_testkit::uevent::announcement;

    use super::{BLOCK, BLOCK_DEVICES, BUS, Error, Kernel};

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
        (Kernel::over(OwnedFd::from(ours)), theirs)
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
        let ended = Kernel::over(OwnedFd::from(read)).drained();
        assert!(matches!(ended, Err(Error::Ended)), "{ended:?}");
        let (pipe, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"x").expect("written");
        let failed = Kernel::over(OwnedFd::from(pipe))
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
        let udev = Kernel::udev().expect("listening to udev");
        assert!(udev.drained().is_ok());
        // A descriptor a look can be asked of: the kit's look fails the test
        // where poll(2) refuses it; whether an announcement came meanwhile is
        // the kernel's.
        let _announced = atomos_testkit::peers::readable_now(&kernel);
    }

    /// udev's event of a device of `subsystem` added.
    fn event(subsystem: &str) -> Vec<u8> {
        let field = format!("SUBSYSTEM={subsystem}");
        atomos_testkit::udev::event(
            subsystem,
            &[
                b"ACTION=add",
                b"DEVPATH=/devices/x/block/sdb/sdb1",
                field.as_bytes(),
                b"SEQNUM=7",
            ],
        )
    }

    /// Verifies: REQ-PERIPHERAL-127. Technique: partition. Oracle:
    /// specification (atomos-syscall's `udev`, libudev's
    /// `udev_monitor_receive_device`).
    /// udev's events of a block device make a media round due, and no
    /// other's -- held by the `block` matcher itself; on udev's socket,
    /// restricted by udev's filter, another user's event is passed over,
    /// which is all the drain shows where the test's account is not root.
    #[test]
    fn udev_s_events_of_a_block_device_make_a_media_round_due_and_no_other_s() {
        let block = event("block");
        assert!(BLOCK.matches(&Event::read(&block).expect("udev's form")));
        assert!(!BLOCK.matches(&Event::read(&event("usb")).expect("udev's form")));
        let (ours, theirs) = UnixDatagram::pair().expect("a pair");
        ours.set_nonblocking(true).expect("not waiting");
        udev::restrict(&ours, BLOCK_DEVICES).expect("udev's filter");
        let media = Kernel::over_udev(OwnedFd::from(ours));
        theirs.send(&block).expect("sent");
        // Sent by root, the event is udev's and heard; sent by any other
        // user, it is passed over.
        let uid = atomos_syscall::process::getuid().as_raw();
        assert_eq!(media.drained().expect("drained"), uid == 0);
        assert!(!media.drained().expect("drained"), "none waits");
    }
}
