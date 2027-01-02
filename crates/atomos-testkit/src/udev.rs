// SPDX-License-Identifier: Apache-2.0

//! udev's events as a test sends them: the message udev sends on its group
//! of `NETLINK_KOBJECT_UEVENT` once it has handled a device, for the reader
//! of them, `atomos_syscall::net::netlink::udev`, and its callers -- the
//! compositor's hot plug, the Network Manager's cards -- to be handed. And
//! the kernel's own announcements on its group as a test plays them on a
//! socket pair ([`played`]), for the callers of their reader,
//! `atomos_syscall::net::netlink::uevent` -- PID 1's wait for its disk, the
//! power service.

use std::os::fd::BorrowedFd;

use atomos_syscall::net::netlink::udev::subsystem_hash;
use atomos_syscall::net::netlink::uevent::{self, Heard};
use atomos_syscall::net::{AddressFamily, RecvFlags, SocketAddrAny};
use atomos_syscall_process::Errno;

/// The message udev sends of a device of `subsystem` with `fields`, each
/// `KEY=VALUE`, ended here by a NUL: libudev's header -- its name and a
/// NUL, the magic `0xfeedcafe` in network order, then its own size, where
/// the fields begin and how many bytes they take, in the machine's order,
/// the subsystem's hash in network order, and the device type's hash and
/// the tags' filter, nought -- then the fields.
///
/// # Panics
///
/// Where the fields take more bytes than a 32-bit word counts.
#[must_use]
pub fn event(subsystem: &str, fields: &[&[u8]]) -> Vec<u8> {
    const HEADER: usize = 40;
    let mut text = Vec::new();
    for field in fields {
        text.extend(*field);
        text.push(0);
    }
    let word = |value: usize| {
        u32::try_from(value)
            .expect("a message of udev's size")
            .to_ne_bytes()
    };
    let mut message = b"libudev\0".to_vec();
    message.extend(0xfeed_cafe_u32.to_be_bytes());
    message.extend(word(HEADER));
    message.extend(word(HEADER));
    message.extend(word(text.len()));
    message.extend(subsystem_hash(subsystem).to_be_bytes());
    message.extend([0; 12]);
    message.extend(text);
    message
}

/// The next datagram a test plays on `socket` as the kernel's
/// announcement, read into `buffer` without waiting: heard as
/// `uevent::receive` hears the kernel's socket, but as from the kernel's
/// netlink port nought, which no socket pair says -- `receive` refuses a
/// datagram of any sender but that port (`uevent::Refusal::Unsent`). A
/// stream's end is the play's end (`Heard::Ended`); nothing where none
/// waits. Called by PID 1's tests and the power service's.
///
/// # Errors
///
/// What the kernel answered, but `EAGAIN`, which is nothing: `ENOTSOCK`
/// for no socket.
pub fn played<'a>(
    socket: BorrowedFd<'_>,
    buffer: &'a mut [u8],
) -> Result<Option<Heard<'a>>, Errno> {
    let kernel = [
        &AddressFamily::NETLINK.raw().to_ne_bytes()[..],
        &[0; 2],
        &0_u32.to_ne_bytes(),
        // The kernel's group, 1, its announcements' own.
        &1_u32.to_ne_bytes(),
    ]
    .concat();
    let kernel = SocketAddrAny::read(&kernel).ok();
    match atomos_syscall::net::recv(socket, &mut *buffer, RecvFlags::DONTWAIT) {
        Ok(came) => Ok(Some(uevent::heard(came, kernel, buffer))),
        Err(Errno::AGAIN) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;
    use std::os::unix::net::{UnixDatagram, UnixStream};

    use atomos_syscall::net::netlink::uevent::{self, Announcement, Heard, Refusal};
    use atomos_syscall_process::Errno;

    use super::{event, played};

    /// Technique: partition (an announcement, libudev's form, nothing, a
    /// stream's end, no socket). Oracle: specification -- what the
    /// kernel's socket would have heard of the same bytes from its port
    /// nought, where the same datagram read as the kernel's socket reads it
    /// is refused for its sender.
    #[test]
    fn a_played_datagram_is_heard_as_the_kernel_s() {
        let (sent, heard) = UnixDatagram::pair().expect("a pair");
        heard.set_nonblocking(true).expect("not waiting");
        let mut buffer = vec![0_u8; uevent::LONGEST];
        assert_eq!(played(heard.as_fd(), &mut buffer), Ok(None));
        let disk = b"add@/devices/virtual/block/loop9\0ACTION=add\0\
            DEVPATH=/devices/virtual/block/loop9\0SUBSYSTEM=block\0SEQNUM=7\0";
        sent.send(disk).expect("sent");
        assert_eq!(
            played(heard.as_fd(), &mut buffer),
            Ok(Some(Heard::Announced(
                Announcement::read(disk).expect("an announcement")
            )))
        );
        sent.send(disk).expect("sent");
        assert_eq!(
            uevent::receive(heard.as_fd(), &mut buffer),
            Ok(Some(Heard::Refused(Refusal::Unsent)))
        );
        sent.send(b"libudev\0").expect("sent");
        assert_eq!(
            played(heard.as_fd(), &mut buffer),
            Ok(Some(Heard::Refused(Refusal::Header)))
        );
        let (written, read) = UnixStream::pair().expect("a pair");
        written.shutdown(std::net::Shutdown::Write).expect("shut");
        assert_eq!(played(read.as_fd(), &mut buffer), Ok(Some(Heard::Ended)));
        let (pipe, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"x").expect("written");
        assert_eq!(played(pipe.as_fd(), &mut buffer), Err(Errno::NOTSOCK));
    }

    #[test]
    fn an_event_is_libudev_s_header_then_its_fields() {
        let message = event("drm", &[b"ACTION=change", b"SEQNUM=1"]);
        let mut expected = b"libudev\0\xfe\xed\xca\xfe".to_vec();
        for word in [40_u32, 40, 23] {
            expected.extend(word.to_ne_bytes());
        }
        // libudev's own hash of "drm", read back from the filter it
        // attaches.
        expected.extend(0x1666_4179_u32.to_be_bytes());
        expected.extend([0; 12]);
        expected.extend(b"ACTION=change\0SEQNUM=1\0");
        assert_eq!(message, expected);
    }
}
