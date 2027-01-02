// SPDX-License-Identifier: Apache-2.0

//! The kernel's announcements of its devices as a test sends them: the
//! datagram the kernel sends on its own group of `NETLINK_KOBJECT_UEVENT`
//! (`lib/kobject_uevent.c`), for the one listener and reader of them,
//! `atomos_syscall::net::netlink::uevent`, and its callers -- PID 1's wait
//! for its disk, the power and hotplug services, the health watch -- to be
//! handed; and read off a socket pair as from the kernel's netlink port
//! nought ([`played`]), as the reader takes only the kernel's.

use std::os::fd::BorrowedFd;

use atomos_syscall::net::{AddressFamily, Came, RecvFlags, SocketAddrAny};
use atomos_syscall_process::Errno;

/// The announcement the kernel sends of `action` on the device at `devpath`
/// of `subsystem`, with `between` -- each `KEY=VALUE` -- among its fields:
/// the header, `ACTION@DEVPATH`, then `ACTION`, `DEVPATH` and `SUBSYSTEM`,
/// `between`, and `SEQNUM`, 2817, in the kernel's order, each ended by a
/// NUL.
#[must_use]
pub fn announcement(action: &str, devpath: &str, subsystem: &str, between: &[&str]) -> Vec<u8> {
    let mut message =
        format!("{action}@{devpath}\0ACTION={action}\0DEVPATH={devpath}\0SUBSYSTEM={subsystem}\0");
    for field in between {
        message.push_str(field);
        message.push('\0');
    }
    message.push_str("SEQNUM=2817\0");
    message.into_bytes()
}

/// The next datagram a test plays on `socket` as the kernel's
/// announcement, put in `buffer` without waiting, and the kernel's netlink
/// port nought as its sender, which no socket pair says: a
/// `uevent::Receive` for a test's play, where the kernel's socket is read
/// by `uevent::received` -- whose reader refuses a datagram of any sender
/// but that port (`uevent::Refusal::Unsent`).
///
/// # Errors
///
/// What the kernel answered: `EAGAIN` where none waits, `ENOTSOCK` for no
/// socket.
pub fn played(
    socket: BorrowedFd<'_>,
    buffer: &mut [u8],
) -> Result<(Came, Option<SocketAddrAny>), Errno> {
    let came = atomos_syscall::net::recv(socket, buffer, RecvFlags::DONTWAIT)?;
    let kernel = [
        &AddressFamily::NETLINK.raw().to_ne_bytes()[..],
        &[0; 2],
        &0_u32.to_ne_bytes(),
        // The kernel's group, 1, its announcements' own.
        &1_u32.to_ne_bytes(),
    ]
    .concat();
    Ok((came, SocketAddrAny::read(&kernel).ok()))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::net::{UnixDatagram, UnixStream};

    use atomos_syscall::net::netlink::uevent::{self, Announcement, Heard, Refusal};
    use atomos_syscall_process::Errno;

    use super::{announcement, played};

    /// What a walk of the queue on `socket`, each datagram read by
    /// `receive`, handed, as it is.
    fn queued(receive: uevent::Receive, socket: &OwnedFd) -> (Vec<String>, Result<(), Errno>) {
        let mut buffer = vec![0_u8; uevent::LONGEST];
        let mut said = Vec::new();
        let read = uevent::for_each_queued(receive, socket, &mut buffer, |heard| {
            said.push(format!("{heard:?}"));
        });
        (said, read)
    }

    /// Technique: partition (an announcement, libudev's form, nothing, a
    /// stream's end, no socket). Oracle: specification -- what the
    /// kernel's socket would have heard of the same bytes from its port
    /// nought, where the same datagram read as the kernel's socket reads it
    /// is refused for its sender.
    #[test]
    fn a_played_datagram_is_heard_as_the_kernel_s() {
        let (sent, heard) = UnixDatagram::pair().expect("a pair");
        heard.set_nonblocking(true).expect("not waiting");
        let heard = OwnedFd::from(heard);
        assert_eq!(queued(played, &heard), (vec![], Ok(())));
        let disk = announcement("add", "/devices/virtual/block/loop9", "block", &[]);
        let read = Announcement::read(&disk).expect("an announcement");
        sent.send(&disk).expect("sent");
        sent.send(b"libudev\0").expect("sent");
        assert_eq!(
            queued(played, &heard),
            (
                vec![
                    format!("{:?}", Heard::Announced(read)),
                    format!("{:?}", Heard::Refused(Refusal::Header)),
                ],
                Ok(())
            )
        );
        sent.send(&disk).expect("sent");
        assert_eq!(
            queued(uevent::received, &heard),
            (
                vec![format!("{:?}", Heard::Refused(Refusal::Unsent))],
                Ok(())
            )
        );
        let (written, read) = UnixStream::pair().expect("a pair");
        written.shutdown(std::net::Shutdown::Write).expect("shut");
        assert_eq!(
            queued(played, &OwnedFd::from(read)),
            (vec![format!("{:?}", Heard::Ended)], Ok(()))
        );
        let (pipe, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"x").expect("written");
        let mut buffer = [0_u8; 8];
        assert_eq!(
            played(pipe.as_fd(), &mut buffer).map(|(came, _)| came.length),
            Err(Errno::NOTSOCK)
        );
    }

    #[test]
    fn an_announcement_is_its_header_then_its_fields_in_the_kernel_s_order() {
        assert_eq!(
            announcement(
                "add",
                "/devices/virtual/block/vdb",
                "block",
                &["DEVTYPE=disk"]
            ),
            b"add@/devices/virtual/block/vdb\0ACTION=add\0DEVPATH=/devices/virtual/block/vdb\0\
              SUBSYSTEM=block\0DEVTYPE=disk\0SEQNUM=2817\0"
        );
    }
}
