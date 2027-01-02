// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The kernel's announcements of its devices, as its own group of
//! `NETLINK_KOBJECT_UEVENT` carries them: the one reader of them in atomos.
//!
//! Each datagram is one announcement, as `lib/kobject_uevent.c` writes it:
//! a header, `ACTION@DEVPATH`, then the announcement's fields, each a
//! `KEY=VALUE` string; every one of them ended by a NUL. The fields always
//! begin with `ACTION`, `DEVPATH` and `SUBSYSTEM`, the header's action and
//! path again, and end with `SEQNUM`, the kernel's count of the
//! announcements it made; between them, what the device's subsystem adds
//! -- `DEVTYPE`, `DEVNAME`, `MODALIAS` and the like. The action is one of
//! the eight `kobject_actions[]` names. [`Announcement::read`] reads one
//! and refuses bytes the kernel never sends; a value is bytes, as a
//! device's name may be any but a NUL and a slash.
//!
//! The kernel's group is the first, which any process may join (the
//! protocol's `NL_CFG_F_NONROOT_RECV`). A process holding `CAP_NET_ADMIN`
//! over the socket's network namespace may send to it too -- in a network
//! namespace of a user namespace a user made, that user. So an
//! announcement is taken as the kernel's only where the kernel sent it,
//! from netlink's port nought; one a process sent, from its own port, is
//! refused ([`Refusal::Sender`]), and so is one that says no netlink
//! sender at all ([`Refusal::Unsent`]). udev's group, the second, carries
//! libudev's own form, which this does not read.

use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{KOBJECT_UEVENT, SocketAddrNetlink};
use crate::net::{Came, RecvFlags, SocketAddrAny, Waiting};

/// The kernel's multicast group of `NETLINK_KOBJECT_UEVENT`: its own
/// announcements, which a process without privilege may hear.
pub(crate) const KERNEL_GROUP: u32 = 1;

/// The longest announcement read whole: the kernel's fields fill at most
/// its `UEVENT_BUFFER_SIZE`, 2048 bytes, and the header repeats the action
/// and the device's path before them.
pub const LONGEST: usize = 8192;

/// What a device's announcement says happened to it: the kernel's
/// `kobject_action`, by the name `kobject_actions[]` gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// `add`: the device is there.
    Add,
    /// `remove`: it is gone.
    Remove,
    /// `change`: something of it changed -- a disk's medium, a
    /// partition table read again, a battery's charge.
    Change,
    /// `move`: it was renamed or moved under another parent.
    Move,
    /// `online`: a processor or memory block was brought online.
    Online,
    /// `offline`: one was taken offline.
    Offline,
    /// `bind`: a driver took the device.
    Bind,
    /// `unbind`: its driver let it go.
    Unbind,
}

impl Action {
    /// Every action the kernel announces, in `kobject_actions[]`'s order.
    pub(crate) const ALL: [Self; 8] = [
        Self::Add,
        Self::Remove,
        Self::Change,
        Self::Move,
        Self::Online,
        Self::Offline,
        Self::Bind,
        Self::Unbind,
    ];

    /// The word the kernel writes for it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::Change => "change",
            Self::Move => "move",
            Self::Online => "online",
            Self::Offline => "offline",
            Self::Bind => "bind",
            Self::Unbind => "unbind",
        }
    }

    /// The action the kernel names `name`, where it names one.
    fn named(name: &[u8]) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|action| action.word().as_bytes() == name)
    }
}

/// Why bytes are no announcement of the kernel's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Refusal {
    /// The last byte is no NUL: cut off, or not the kernel's.
    #[error("an announcement does not end with a NUL")]
    Unterminated,
    /// The header is not `ACTION@DEVPATH`, an action of the kernel's and
    /// an absolute path: libudev's form among others.
    #[error("an announcement's header is not an action of the kernel's, `@` and a device's path")]
    Header,
    /// A field is not `KEY=VALUE`, its key not empty.
    #[error("field {index} of an announcement is not KEY=VALUE")]
    Field {
        /// Its place among the fields, from nought.
        index: usize,
    },
    /// A field every announcement carries is missing.
    #[error("an announcement carries no {key} field")]
    Missing {
        /// The field's key.
        key: &'static str,
    },
    /// `ACTION` or `DEVPATH` says another than the header.
    #[error("an announcement's {key} field is not its header's")]
    Disagreeing {
        /// The field's key.
        key: &'static str,
    },
    /// `SEQNUM` is no decimal number of 64 bits.
    #[error("an announcement's SEQNUM is no number")]
    Sequence,
    /// A process sent it, not the kernel: its netlink port is not nought.
    #[error("a datagram on the kernel's group came from netlink port {port}, not from the kernel")]
    Sender {
        /// The sender's port.
        port: u32,
    },
    /// It says no netlink sender, so no sender the kernel is known to be:
    /// read from a socket of another family, or with no sender said.
    #[error("a datagram said no netlink sender, so not the kernel")]
    Unsent,
}

/// One announcement of the kernel's, read: its action, the device's path
/// under `/sys`, and every field in the order the kernel wrote them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement<'a> {
    action: Action,
    devpath: &'a [u8],
    subsystem: &'a [u8],
    sequence: u64,
    fields: Vec<(&'a [u8], &'a [u8])>,
}

impl<'a> Announcement<'a> {
    /// The announcement `message` is, as the kernel writes one.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] that says what the kernel never sends: no NUL at the
    /// end, a header that is no action and path, a field that is no
    /// `KEY=VALUE`, an `ACTION`, `DEVPATH`, `SUBSYSTEM` or `SEQNUM` missing,
    /// the first two other than the header's, the last no number.
    pub fn read(message: &'a [u8]) -> Result<Self, Refusal> {
        let Some((&0, ended)) = message.split_last() else {
            return Err(Refusal::Unterminated);
        };
        let mut strings = ended.split(|byte| *byte == 0);
        let header = strings.next().unwrap_or_default();
        let (action, devpath) = parted(header, b'@')
            .and_then(|(action, devpath)| Some((Action::named(action)?, devpath)))
            .filter(|(_, devpath)| devpath.starts_with(b"/"))
            .ok_or(Refusal::Header)?;
        let fields = strings
            .enumerate()
            .map(|(index, field)| {
                parted(field, b'=')
                    .filter(|(key, _)| !key.is_empty())
                    .ok_or(Refusal::Field { index })
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        let field = |key: &'static str| {
            fields
                .iter()
                .find(|(name, _)| *name == key.as_bytes())
                .map(|(_, value)| *value)
                .ok_or(Refusal::Missing { key })
        };
        if field("ACTION")? != action.word().as_bytes() {
            return Err(Refusal::Disagreeing { key: "ACTION" });
        }
        if field("DEVPATH")? != devpath {
            return Err(Refusal::Disagreeing { key: "DEVPATH" });
        }
        let subsystem = field("SUBSYSTEM")?;
        let sequence = field("SEQNUM")?;
        let sequence = std::str::from_utf8(sequence)
            .ok()
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|digits| digits.parse().ok())
            .ok_or(Refusal::Sequence)?;
        Ok(Self {
            action,
            devpath,
            subsystem,
            sequence,
            fields,
        })
    }

    /// What happened to the device.
    #[must_use]
    pub const fn action(&self) -> Action {
        self.action
    }

    /// The device's path under `/sys`, from its slash. Called outside
    /// this crate by the fuzz target `read_kernel_uevent`, which holds it
    /// to the bytes it was read from.
    #[must_use]
    pub const fn devpath(&self) -> &'a [u8] {
        self.devpath
    }

    /// The subsystem the device belongs to: `block`, `usb`, `power_supply`.
    #[must_use]
    pub const fn subsystem(&self) -> &'a [u8] {
        self.subsystem
    }

    /// The kernel's count of the announcements it made, this one's. Called
    /// outside this crate by the fuzz target `read_kernel_uevent`, which
    /// holds it to the `SEQNUM` field.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The value of the first field named `key`, where one is.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&'a [u8]> {
        self.fields
            .iter()
            .find(|(name, _)| *name == key.as_bytes())
            .map(|(_, value)| *value)
    }

    /// Every field, `ACTION`, `DEVPATH`, `SUBSYSTEM` and `SEQNUM` among
    /// them, as key and value in the order the kernel wrote them. Called
    /// outside this crate by the fuzz target `read_kernel_uevent`, which
    /// writes the announcement again from them.
    #[must_use]
    pub fn fields(&self) -> &[(&'a [u8], &'a [u8])] {
        &self.fields
    }
}

/// `bytes` parted at their first `separator`: what comes before it and
/// what after, the separator in neither; none where it is not there.
fn parted(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let mut parts = bytes.splitn(2, |&byte| byte == separator);
    Some((parts.next()?, parts.next()?))
}

/// What one read of a socket of announcements gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard<'a> {
    /// An announcement, read.
    Announced(Announcement<'a>),
    /// A datagram that is no announcement of the kernel's, and why.
    Refused(Refusal),
    /// Announcements were lost: the socket's buffer ran over (`ENOBUFS`)
    /// in a burst, or one was longer than the buffer held. What they said
    /// is to be read where it is kept, in sysfs.
    Lost,
    /// Nothing was read from the kernel's port: the end of a test's play
    /// of the kernel's datagrams on a stream ([`heard`] handed the
    /// kernel's sender and no bytes). A netlink socket never ends, and the
    /// kernel sends no empty datagram.
    Ended,
}

/// A socket in the kernel's group of `NETLINK_KOBJECT_UEVENT`, which
/// hears every announcement the kernel makes from now on; its calls wait
/// as `waiting` says.
///
/// # Errors
///
/// What the kernel answered: `EPROTONOSUPPORT` for one without netlink.
pub fn listen(waiting: Waiting) -> Result<OwnedFd, Errno> {
    let socket = super::socket(KOBJECT_UEVENT, waiting)?;
    crate::net::bind(&socket, &SocketAddrNetlink::new(0, KERNEL_GROUP))?;
    Ok(socket)
}

/// The next datagram waiting on `socket`, read into `buffer` without
/// waiting: what it was ([`heard`]), or nothing where none waits.
///
/// # Errors
///
/// What the kernel answered, but `EAGAIN`, which is nothing, and
/// `ENOBUFS`, which is [`Heard::Lost`]: `ENOTSOCK` for no socket.
pub fn receive(socket: impl AsFd, buffer: &mut [u8]) -> Result<Option<Heard<'_>>, Errno> {
    let received = crate::net::recvfrom(socket, &mut *buffer, RecvFlags::DONTWAIT);
    sorted(received, buffer)
}

/// What a receive that answered `received`, its bytes put in `buffer`,
/// heard: `ENOBUFS` a loss, `EAGAIN` nothing, any other answer the
/// kernel's error.
fn sorted(
    received: Result<(Came, Option<SocketAddrAny>), Errno>,
    buffer: &[u8],
) -> Result<Option<Heard<'_>>, Errno> {
    match received {
        Ok((came, sender)) => Ok(Some(heard(came, sender, buffer))),
        Err(Errno::NOBUFS) => Ok(Some(Heard::Lost)),
        Err(Errno::AGAIN) => Ok(None),
        Err(error) => Err(error),
    }
}

/// What one receive heard, `came` of it put in `buffer` from `sender`: a
/// datagram from any sender but the kernel's netlink port nought refused
/// first, whatever it holds -- a process's port ([`Refusal::Sender`]), or
/// no netlink sender at all, as a socket of another family says or a
/// receive that said none ([`Refusal::Unsent`]); then one the buffer cut,
/// lost; an empty one, an end; any other, the announcement it is or its
/// refusal. Called by [`receive`] and, outside this crate, by the fuzz
/// target `read_kernel_uevent`, which feeds it any sender and bytes, and by
/// PID 1's tests, which play the kernel's datagrams on a socket pair.
#[must_use]
pub fn heard(came: Came, sender: Option<SocketAddrAny>, buffer: &[u8]) -> Heard<'_> {
    let port = sender
        .and_then(|sender| SocketAddrNetlink::try_from(sender).ok())
        .map(|sender| sender.port());
    match port {
        Some(0) => {}
        Some(port) => return Heard::Refused(Refusal::Sender { port }),
        None => return Heard::Refused(Refusal::Unsent),
    }
    if came.data_cut {
        return Heard::Lost;
    }
    match buffer.get(..came.length) {
        None | Some([]) => Heard::Ended,
        Some(message) => Announcement::read(message).map_or_else(Heard::Refused, Heard::Announced),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixDatagram, UnixStream};

    use atomos_syscall_process::Errno;
    use proptest::prelude::{any, prop, prop_assert, prop_assert_eq, proptest};

    use super::{Action, Announcement, Heard, KERNEL_GROUP, LONGEST, Refusal};
    use crate::net::{AddressFamily, Came, SocketAddrAny, Waiting};

    /// An announcement as the kernel writes one: the header, then the
    /// fields it always writes around `between`, each ended by a NUL.
    fn announced(action: &str, devpath: &str, subsystem: &str, between: &[&str]) -> Vec<u8> {
        let mut message = format!(
            "{action}@{devpath}\0ACTION={action}\0DEVPATH={devpath}\0SUBSYSTEM={subsystem}\0"
        );
        for field in between {
            message.push_str(field);
            message.push('\0');
        }
        message.push_str("SEQNUM=2817\0");
        message.into_bytes()
    }

    #[test]
    fn a_disk_s_announcement_reads_as_the_kernel_wrote_it() {
        // As `udevadm monitor --kernel --property` shows a virtio disk
        // hot-added to a guest of Debian's 6.12.
        let message = announced(
            "add",
            "/devices/pci0000:00/0000:00:03.0/virtio1/block/vdb",
            "block",
            &[
                "MAJOR=254",
                "MINOR=16",
                "DEVNAME=vdb",
                "DEVTYPE=disk",
                "DISKSEQ=9",
            ],
        );
        let read = Announcement::read(&message).expect("an announcement");
        assert_eq!(read.action(), Action::Add);
        assert_eq!(
            read.devpath(),
            b"/devices/pci0000:00/0000:00:03.0/virtio1/block/vdb"
        );
        assert_eq!(read.subsystem(), b"block");
        assert_eq!(read.sequence(), 2817);
        assert_eq!(read.field("DEVNAME"), Some(&b"vdb"[..]));
        assert_eq!(read.field("MODALIAS"), None);
        assert_eq!(read.fields().len(), 9);
        assert_eq!(read.fields()[0], (&b"ACTION"[..], &b"add"[..]));
        assert_eq!(read.fields()[8], (&b"SEQNUM"[..], &b"2817"[..]));
    }

    #[test]
    fn every_action_the_kernel_names_is_read_and_no_other() {
        for action in Action::ALL {
            let message = announced(action.word(), "/devices/virtual/net/lo", "net", &[]);
            assert_eq!(
                Announcement::read(&message).map(|read| read.action()),
                Ok(action)
            );
        }
        let message = announced("added", "/devices/virtual/net/lo", "net", &[]);
        assert_eq!(Announcement::read(&message), Err(Refusal::Header));
    }

    #[test]
    fn what_the_kernel_never_sends_is_refused_with_why() {
        let whole = announced("change", "/devices/LNXSYSTM:00/AC", "power_supply", &[]);
        // Cut anywhere before its last NUL: refused, and never read as
        // less than it said.
        for end in 0..whole.len() {
            assert!(Announcement::read(&whole[..end]).is_err(), "cut at {end}");
        }
        assert_eq!(
            Announcement::read(&whole[..whole.len() - 1]),
            Err(Refusal::Unterminated)
        );
        assert_eq!(Announcement::read(b""), Err(Refusal::Unterminated));
        // libudev's form, on udev's group: a header of no action.
        assert_eq!(
            Announcement::read(b"libudev\0\xfe\xed\xca\xfe\0"),
            Err(Refusal::Header)
        );
        assert_eq!(
            Announcement::read(b"add@devices/x\0"),
            Err(Refusal::Header),
            "a relative path"
        );
        assert_eq!(Announcement::read(b"add\0"), Err(Refusal::Header));
        let field = |fields: &str| {
            let mut message = b"add@/devices/x\0".to_vec();
            message.extend(fields.as_bytes());
            Announcement::read(&message).map(|read| read.sequence())
        };
        assert_eq!(
            field("ACTION=add\0DEVPATH=/devices/x\0NOVALUE\0"),
            Err(Refusal::Field { index: 2 })
        );
        assert_eq!(
            field("ACTION=add\0=value\0"),
            Err(Refusal::Field { index: 1 })
        );
        assert_eq!(
            field("ACTION=add\0\0"),
            Err(Refusal::Field { index: 1 }),
            "an empty field"
        );
        assert_eq!(
            field("DEVPATH=/devices/x\0SUBSYSTEM=s\0SEQNUM=1\0"),
            Err(Refusal::Missing { key: "ACTION" })
        );
        assert_eq!(
            field("ACTION=remove\0DEVPATH=/devices/x\0SUBSYSTEM=s\0SEQNUM=1\0"),
            Err(Refusal::Disagreeing { key: "ACTION" })
        );
        assert_eq!(
            field("ACTION=add\0SUBSYSTEM=s\0SEQNUM=1\0"),
            Err(Refusal::Missing { key: "DEVPATH" })
        );
        assert_eq!(
            field("ACTION=add\0DEVPATH=/devices/y\0SUBSYSTEM=s\0SEQNUM=1\0"),
            Err(Refusal::Disagreeing { key: "DEVPATH" })
        );
        assert_eq!(
            field("ACTION=add\0DEVPATH=/devices/x\0SEQNUM=1\0"),
            Err(Refusal::Missing { key: "SUBSYSTEM" })
        );
        assert_eq!(
            field("ACTION=add\0DEVPATH=/devices/x\0SUBSYSTEM=s\0"),
            Err(Refusal::Missing { key: "SEQNUM" })
        );
        for sequence in ["", "-1", "+1", "1a", "18446744073709551616"] {
            assert_eq!(
                field(&format!(
                    "ACTION=add\0DEVPATH=/devices/x\0SUBSYSTEM=s\0SEQNUM={sequence}\0"
                )),
                Err(Refusal::Sequence),
                "{sequence:?}"
            );
        }
        assert_eq!(
            field("ACTION=add\0DEVPATH=/devices/x\0SUBSYSTEM=s\0SEQNUM=18446744073709551615\0"),
            Ok(u64::MAX)
        );
    }

    #[test]
    fn a_value_is_the_kernel_s_bytes_and_the_first_of_a_key_is_asked_for() {
        // An interface renamed to bytes that are no UTF-8, `=` in a value,
        // and a key the kernel wrote twice.
        let message = b"move@/devices/virtual/net/n\xff\xfe\0ACTION=move\0\
            DEVPATH=/devices/virtual/net/n\xff\xfe\0SUBSYSTEM=net\0INTERFACE=a=b\0\
            DEVPATH_OLD=/devices/virtual/net/lo\0INTERFACE=c\0SEQNUM=4\0";
        let read = Announcement::read(message).expect("an announcement");
        assert_eq!(read.action(), Action::Move);
        assert_eq!(read.devpath(), b"/devices/virtual/net/n\xff\xfe");
        assert_eq!(read.field("INTERFACE"), Some(&b"a=b"[..]));
        assert_eq!(
            read.field("DEVPATH_OLD"),
            Some(&b"/devices/virtual/net/lo"[..])
        );
        assert_eq!(read.sequence(), 4);
    }

    /// Technique: partition (a datagram, one cut, a stream's end, nothing,
    /// no socket). Oracle: specification -- unix(7): a Unix socket says no
    /// netlink sender, so whatever comes on one is no announcement of the
    /// kernel's, even the kernel's own bytes; and recv(2)'s answers.
    #[test]
    fn a_read_of_another_family_s_socket_is_refused_whatever_it_holds() {
        let (sent, heard) = UnixDatagram::pair().expect("a pair");
        heard.set_nonblocking(true).expect("not waiting");
        let heard = OwnedFd::from(heard);
        let mut buffer = vec![0_u8; LONGEST];
        assert_eq!(super::receive(&heard, &mut buffer), Ok(None));
        let disk = announced("add", "/devices/virtual/block/loop9", "block", &[]);
        sent.send(&disk).expect("sent");
        sent.send(&vec![b'a'; LONGEST + 1]).expect("sent");
        for _ in 0..2 {
            assert_eq!(
                super::receive(&heard, &mut buffer),
                Ok(Some(Heard::Refused(Refusal::Unsent)))
            );
        }
        assert_eq!(super::receive(&heard, &mut buffer), Ok(None));
        // A stream's end: the socket shut for writing, which a copy of its
        // descriptor in a child another test spawns meanwhile does not keep
        // open, as it would a close.
        let (written, read) = UnixStream::pair().expect("a pair");
        written.shutdown(Shutdown::Write).expect("shut");
        assert_eq!(
            super::receive(&read, &mut buffer),
            Ok(Some(Heard::Refused(Refusal::Unsent)))
        );
        // What is no socket is said by the kernel's answer.
        let (pipe, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"x").expect("written");
        assert_eq!(super::receive(&pipe, &mut buffer), Err(Errno::NOTSOCK));
    }

    #[test]
    fn a_burst_the_socket_s_buffer_ran_over_by_is_lost_and_said_so() {
        // `ENOBUFS`, as the kernel answers once announcements were dropped
        // for want of room -- a burst no unprivileged test can make.
        assert_eq!(
            super::sorted(Err(Errno::NOBUFS), &[]),
            Ok(Some(Heard::Lost))
        );
        assert_eq!(super::sorted(Err(Errno::AGAIN), &[]), Ok(None));
        assert_eq!(super::sorted(Err(Errno::BADF), &[]), Err(Errno::BADF));
        assert_eq!(
            super::sorted(Ok((came(0, false), Some(sender(0)))), &[]),
            Ok(Some(Heard::Ended))
        );
        assert_eq!(
            super::sorted(Ok((came(4, true), Some(sender(0)))), b"add@"),
            Ok(Some(Heard::Lost))
        );
    }

    /// What a receive said: `length` bytes put, and whether the buffer cut
    /// the datagram.
    fn came(length: usize, data_cut: bool) -> Came {
        Came {
            length,
            full_length: length,
            data_cut,
        }
    }

    /// The netlink address of `port`, as the kernel writes a sender's.
    fn sender(port: u32) -> SocketAddrAny {
        let bytes = [
            &AddressFamily::NETLINK.raw().to_ne_bytes()[..],
            &[0; 2],
            &port.to_ne_bytes(),
            &KERNEL_GROUP.to_ne_bytes(),
        ]
        .concat();
        SocketAddrAny::read(&bytes).expect("an address")
    }

    /// Technique: partition (the kernel's port, a process's port, a sender
    /// of another family, none said; an announcement, an empty datagram, a
    /// cut one, libudev's form). Oracle: specification -- netlink(7): the
    /// kernel's messages carry the port nought, and a process's its own --
    /// as systemd's sd-device passes over a multicast message on the
    /// kernel's group from a port other than nought: a process's datagram
    /// is refused whatever it holds, and so is one that says no netlink
    /// sender, which no reader can tell the kernel's (archreview-r113
    /// r113-b: the kernel's announcements only); the kernel's read by its
    /// bytes.
    ///
    /// Verifies: REQ-SYSCALL-93
    #[test]
    fn a_datagram_a_process_sent_is_refused_and_the_kernel_s_read() {
        let disk = announced("add", "/devices/virtual/block/loop9", "block", &[]);
        let read = Announcement::read(&disk).expect("read");
        let whole = came(disk.len(), false);
        assert_eq!(
            super::heard(whole, Some(sender(0)), &disk),
            Heard::Announced(read)
        );
        assert_eq!(
            super::heard(whole, Some(sender(4242)), &disk),
            Heard::Refused(Refusal::Sender { port: 4242 })
        );
        assert_eq!(
            super::heard(came(0, false), Some(sender(1)), &[]),
            Heard::Refused(Refusal::Sender { port: 1 })
        );
        assert_eq!(
            super::heard(came(4, true), Some(sender(7)), b"add@"),
            Heard::Refused(Refusal::Sender { port: 7 })
        );
        assert_eq!(
            super::heard(came(0, false), Some(sender(0)), &[]),
            Heard::Ended
        );
        assert_eq!(
            super::heard(came(4, true), Some(sender(0)), b"add@"),
            Heard::Lost
        );
        assert_eq!(
            super::heard(came(8, false), Some(sender(0)), b"libudev\0"),
            Heard::Refused(Refusal::Header)
        );
        // No netlink sender -- a Unix socket's, or none said: the kernel's
        // very bytes are refused, as a forged announcement would be.
        let unix = SocketAddrAny::read(&AddressFamily::UNIX.raw().to_ne_bytes()).expect("a family");
        for unsent in [Some(unix), None] {
            assert_eq!(
                super::heard(whole, unsent, &disk),
                Heard::Refused(Refusal::Unsent)
            );
            assert_eq!(
                super::heard(came(0, false), unsent, &[]),
                Heard::Refused(Refusal::Unsent)
            );
        }
    }

    #[test]
    fn the_kernel_s_group_is_joined_without_privilege() {
        let socket = super::listen(Waiting::Returns).expect("a socket in the kernel's group");
        let mut buffer = vec![0_u8; LONGEST];
        // Nothing waits, or an announcement this machine just made, read.
        let heard = super::receive(&socket, &mut buffer);
        assert!(
            matches!(heard, Ok(None | Some(Heard::Announced(_) | Heard::Lost))),
            "{heard:?}"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_announcement_the_kernel_could_write_reads_back_its_fields(
            action in 0..Action::ALL.len(),
            devpath in prop::collection::vec(1_u8.., 0..64),
            subsystem in prop::collection::vec(1_u8.., 0..16),
            between in prop::collection::vec(
                ("[A-Z_][A-Z0-9_]{0,15}", prop::collection::vec(1_u8.., 0..32)),
                0..8,
            ),
            sequence in any::<u64>(),
        ) {
            let action = Action::ALL[action];
            let mut devpath_bytes = b"/".to_vec();
            devpath_bytes.extend(&devpath);
            let mut message = action.word().as_bytes().to_vec();
            message.push(b'@');
            message.extend(&devpath_bytes);
            message.push(0);
            let mut written: Vec<(Vec<u8>, Vec<u8>)> = vec![
                (b"ACTION".to_vec(), action.word().as_bytes().to_vec()),
                (b"DEVPATH".to_vec(), devpath_bytes.clone()),
                (b"SUBSYSTEM".to_vec(), subsystem.clone()),
            ];
            written.extend(
                between
                    .iter()
                    .map(|(key, value)| (key.as_bytes().to_vec(), value.clone())),
            );
            written.push((b"SEQNUM".to_vec(), sequence.to_string().into_bytes()));
            for (key, value) in &written {
                message.extend(key);
                message.push(b'=');
                message.extend(value);
                message.push(0);
            }
            // The first of a key counts: the kernel's own four come first,
            // but a SEQNUM of the test's before the kernel's is the one read.
            let first = |key: &[u8]| {
                written.iter().find(|(name, _)| name == key).map(|(_, value)| value.clone())
            };
            let numbered = first(b"SEQNUM").is_some_and(|value| {
                std::str::from_utf8(&value).is_ok_and(|digits| {
                    digits.bytes().all(|byte| byte.is_ascii_digit())
                        && digits.parse::<u64>().is_ok()
                })
            });
            let read = match Announcement::read(&message) {
                Ok(read) => read,
                Err(refusal) => {
                    prop_assert!(!numbered, "{refusal:?}");
                    prop_assert_eq!(refusal, Refusal::Sequence);
                    return Ok(());
                }
            };
            prop_assert!(numbered);
            prop_assert_eq!(read.action(), action);
            prop_assert_eq!(read.devpath(), &devpath_bytes[..]);
            prop_assert_eq!(read.subsystem(), &subsystem[..]);
            prop_assert_eq!(read.fields().len(), written.len());
            for ((key, value), (read_key, read_value)) in written.iter().zip(read.fields()) {
                prop_assert_eq!(&key[..], *read_key);
                prop_assert_eq!(&value[..], *read_value);
            }
            for (key, _) in &written {
                let key = std::str::from_utf8(key).expect("ASCII keys");
                prop_assert_eq!(read.field(key).map(<[u8]>::to_vec), first(key.as_bytes()));
            }
        }

        #[test]
        fn any_bytes_are_read_or_refused_and_a_read_one_is_whole(
            bytes in prop::collection::vec(any::<u8>(), 0..512),
        ) {
            if let Ok(read) = Announcement::read(&bytes) {
                prop_assert_eq!(bytes.last(), Some(&0));
                prop_assert_eq!(read.field("ACTION"), Some(read.action().word().as_bytes()));
                prop_assert_eq!(read.field("DEVPATH"), Some(read.devpath()));
                prop_assert_eq!(read.field("SUBSYSTEM"), Some(read.subsystem()));
                for (key, value) in read.fields() {
                    prop_assert!(!key.is_empty() && !key.contains(&b'=') && !key.contains(&0));
                    prop_assert!(!value.contains(&0));
                }
            }
        }
    }
}
