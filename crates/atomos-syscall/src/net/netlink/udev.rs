// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! udev's announcements of the devices it has handled, as its group of
//! `NETLINK_KOBJECT_UEVENT` carries them: the one reader of them in atomos.
//!
//! udev sends each event it has handled -- a card named, a disk's links
//! made, a DRM connector's hot plug -- to the protocol's second multicast
//! group (`MONITOR_GROUP_UDEV`), in the form of libudev's monitor
//! (`sd-device-monitor`): a header of 40 bytes, then the event's fields.
//! The header is the name `libudev` and a NUL, the magic `0xfeedcafe` in
//! network order, then the header's own size, where the fields begin and
//! how many bytes they take, each a 32-bit word in the machine's order,
//! and the hashes of the device's subsystem and type ([`subsystem_hash`])
//! and a filter of its tags, in network order. The fields are `KEY=VALUE`
//! strings, each ended by a NUL, among them always `ACTION`, `DEVPATH`,
//! `SUBSYSTEM` and `SEQNUM`, the kernel's count of its announcements.
//! [`Event::read`] reads one and refuses at least what libudev refuses
//! (its `device_new_from_nulstr`, `device_verify` and the device path's
//! leading slash), and besides what udev never sends: a header whose sizes
//! do not fit, a key given twice, a count that is not plain digits. A
//! value is bytes, as a device's name may be any but a NUL and a slash, and
//! kept whole: libudev cuts one at a newline, which only the kernel's own
//! form has.
//!
//! A socket that listens ([`open`]) is given what libudev gives one
//! (`udev_monitor_filter_update`): a classic BPF program the kernel runs
//! on each message before it is queued, which keeps only a message of
//! libudev's magic whose subsystem hash is the one asked for, so that
//! another subsystem's events -- a battery's charge, every USB device --
//! never wake the listener. Only a sender holding `CAP_NET_ADMIN` over the
//! socket's network namespace may send to the group, and of those, root's
//! message alone is taken, by the credentials the kernel adds to it, as
//! libudev takes it. What an event says is a hint and no more: its
//! listener reads what it is about again from the kernel.
//!
//! Its listeners are the compositor (a monitor's hot plug), the Network
//! Manager (a card come, renamed or gone) and the scan service (a device on
//! USB). Every message queued is read by the walk the kernel's group's
//! reader has too (`uevent`'s): [`for_each_queued`] hands over each --
//! an event, one refused, one lost, another user's, or the socket's end
//! ([`Heard::Ended`]) -- and [`drain`] says for each of its caller's
//! matchers ([`Matcher`]) whether an event it matches came; one lost or
//! refused, which may have been any, counts for each.

use std::collections::BTreeSet;
use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::uevent::{self, Action, Described, Group, Judged, Matcher, Unheard};
use super::{KOBJECT_UEVENT, SocketAddrNetlink};
use crate::malformed::field;
use crate::net::filter::{self as socket_filter, Filter, Instruction, Size};
use crate::net::sockopt;
use crate::net::{RecvFlags, Waiting};

/// udev's multicast group of `NETLINK_KOBJECT_UEVENT`, the second
/// (`MONITOR_GROUP_UDEV`). Called outside this crate by
/// atomos-network-manager's test `kernel`.
pub const UDEV_GROUP: u32 = 2;

/// The longest event read whole: libudev's own receive buffer.
pub(crate) const LONGEST: usize = 8192;

/// The first bytes of libudev's message: its name and a NUL.
const PREFIX: &[u8; 8] = b"libudev\0";

/// libudev's magic (`UDEV_MONITOR_MAGIC`), in network order in the
/// message.
const MAGIC: u32 = 0xfeed_cafe;

/// The bytes of libudev's header (`monitor_netlink_header`): eight of the
/// prefix, then eight 32-bit words.
const HEADER: usize = 40;

/// Where in the header the magic is.
const MAGIC_AT: u16 = 8;

/// Where in the header its size is.
const SIZE_AT: usize = 12;

/// Where in the header the fields' place is.
const FIELDS_AT: usize = 16;

/// Where in the header the fields' length is.
const LENGTH_AT: usize = 20;

/// Where in the header the subsystem's hash is.
const SUBSYSTEM_AT: u16 = 24;

/// Why bytes are no event of udev's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, thiserror::Error)]
pub enum Refusal {
    /// It does not start with `libudev` and a NUL: the kernel's own form,
    /// or none.
    #[error("an event does not start with libudev's name")]
    Prefix,
    /// Its magic is not libudev's.
    #[error("an event of libudev's name carries another magic")]
    Magic,
    /// Its header says a size of its own, or a place and a length of the
    /// fields, that is not the message it heads.
    #[error("an event's header does not fit its message")]
    Header,
    /// The last of its fields is not ended by a NUL.
    #[error("an event's fields do not end with a NUL")]
    Unterminated,
    /// A field is not `KEY=VALUE`, its key not empty.
    #[error("field {index} of an event is not KEY=VALUE")]
    Field {
        /// Its place among the fields, from nought.
        index: usize,
    },
    /// A field's key was given by an earlier field.
    #[error("field {index} of an event gives a key again")]
    Repeated {
        /// Its place among the fields, from nought.
        index: usize,
    },
    /// A field every event carries is missing.
    #[error("an event carries no {key} field")]
    Missing {
        /// The field's key.
        key: &'static str,
    },
    /// `ACTION` names no action of the kernel's.
    #[error("an event's ACTION is none of the kernel's")]
    Action,
    /// `DEVPATH` does not begin with a slash.
    #[error("an event's DEVPATH is no path from the root of /sys")]
    Devpath,
    /// `SEQNUM` is no decimal number of 64 bits above nought.
    #[error("an event's SEQNUM is no number above nought")]
    Sequence,
}

/// One event of udev's, read: the hash of its subsystem the header
/// carries, its action, the device's path under `/sys`, its subsystem, the
/// kernel's count, and every field in udev's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event<'a> {
    subsystem_hash: u32,
    action: Action,
    devpath: &'a [u8],
    subsystem: &'a [u8],
    sequence: u64,
    fields: Vec<(&'a [u8], &'a [u8])>,
}

impl<'a> Event<'a> {
    /// The event `message` is, as one datagram of udev's group brings it.
    /// Called outside this crate by atomos-compositor's unit tests of
    /// `kms::udev`, atomos-network-manager's test `program` and the fuzz
    /// target `read_udev_event`.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] that says what udev never sends: no libudev prefix or
    /// magic; a header whose size is short of its own, or whose fields lie
    /// in it or are not the rest of the message; fields not ended by a NUL;
    /// a field that is no `KEY=VALUE`, or gives a key again; an `ACTION`,
    /// `DEVPATH`, `SUBSYSTEM` or `SEQNUM` missing, the action none of the
    /// kernel's, the path not from `/sys`'s root, the count no number above
    /// nought.
    pub fn read(message: &'a [u8]) -> Result<Self, Refusal> {
        let header: &[u8; HEADER] = message.first_chunk().ok_or(Refusal::Prefix)?;
        if !header.starts_with(PREFIX) {
            return Err(Refusal::Prefix);
        }
        if u32::from_be_bytes(field::<{ MAGIC_AT as usize }, 4, HEADER>(header)) != MAGIC {
            return Err(Refusal::Magic);
        }
        let subsystem_hash =
            u32::from_be_bytes(field::<{ SUBSYSTEM_AT as usize }, 4, HEADER>(header));
        // The sender's own sizes, in its order: the machine's.
        let size = |word: [u8; 4]| usize::try_from(u32::from_ne_bytes(word)).unwrap_or(usize::MAX);
        let (header_size, offset, length) = (
            size(field::<SIZE_AT, 4, HEADER>(header)),
            size(field::<FIELDS_AT, 4, HEADER>(header)),
            size(field::<LENGTH_AT, 4, HEADER>(header)),
        );
        let fields = (header_size >= HEADER && offset >= header_size)
            .then(|| message.get(offset..))
            .flatten()
            .filter(|fields| fields.len() == length)
            .ok_or(Refusal::Header)?;
        let Some((&0, ended)) = fields.split_last() else {
            return Err(Refusal::Unterminated);
        };
        let fields = ended
            .split(|byte| *byte == 0)
            .enumerate()
            .map(|(index, written)| {
                // The key before the first equals sign, the value all after it.
                let mut halves = written.splitn(2, |byte| *byte == b'=');
                halves
                    .next()
                    .filter(|key| !key.is_empty())
                    .zip(halves.next())
                    .ok_or(Refusal::Field { index })
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        let mut keys = BTreeSet::new();
        if let Some(index) = fields.iter().position(|(key, _)| !keys.insert(*key)) {
            return Err(Refusal::Repeated { index });
        }
        let field = |key: &'static str| {
            fields
                .iter()
                .find(|(name, _)| *name == key.as_bytes())
                .map(|(_, value)| *value)
                .ok_or(Refusal::Missing { key })
        };
        let action = Action::named(field("ACTION")?).ok_or(Refusal::Action)?;
        let devpath = Some(field("DEVPATH")?)
            .filter(|path| path.starts_with(b"/"))
            .ok_or(Refusal::Devpath)?;
        let subsystem = field("SUBSYSTEM")?;
        let sequence = std::str::from_utf8(field("SEQNUM")?)
            .ok()
            .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|digits| digits.parse::<u64>().ok())
            .filter(|sequence| *sequence > 0)
            .ok_or(Refusal::Sequence)?;
        Ok(Self {
            subsystem_hash,
            action,
            devpath,
            subsystem,
            sequence,
            fields,
        })
    }

    /// The hash of the device's subsystem the header carries, as
    /// [`subsystem_hash`] makes it. Called outside this crate by the fuzz
    /// target `read_udev_event`.
    #[must_use]
    pub const fn subsystem_hash(&self) -> u32 {
        self.subsystem_hash
    }

    /// What happened to the device.
    #[must_use]
    pub const fn action(&self) -> Action {
        self.action
    }

    /// The device's path under `/sys`. Called outside this crate by the
    /// fuzz target `read_udev_event`.
    #[must_use]
    pub const fn devpath(&self) -> &'a [u8] {
        self.devpath
    }

    /// The subsystem the device belongs to: `net`, `drm`, `block`.
    #[must_use]
    pub const fn subsystem(&self) -> &'a [u8] {
        self.subsystem
    }

    /// The kernel's count of its announcements, this one's. Called outside
    /// this crate by the fuzz target `read_udev_event`.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The value of the field named `key`, where one is.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&'a [u8]> {
        self.fields
            .iter()
            .find(|(name, _)| *name == key.as_bytes())
            .map(|(_, value)| *value)
    }

    /// Every field, `ACTION`, `DEVPATH`, `SUBSYSTEM` and `SEQNUM` among
    /// them, as key and value in udev's order. Called outside this crate by
    /// the fuzz target `read_udev_event`.
    #[must_use]
    pub fn fields(&self) -> &[(&'a [u8], &'a [u8])] {
        &self.fields
    }
}

impl Described for Event<'_> {
    fn action(&self) -> Action {
        self.action
    }

    fn devpath(&self) -> &[u8] {
        self.devpath
    }

    fn subsystem(&self) -> &[u8] {
        self.subsystem
    }

    fn field(&self, key: &str) -> Option<&[u8]> {
        Event::field(self, key)
    }
}

/// The hash libudev's header carries of a subsystem's name: `MurmurHash2`
/// of its bytes, seed nought (libudev's `string_hash32`), each word of four
/// read in the machine's order, as libudev reads it.
#[must_use]
pub fn subsystem_hash(name: &str) -> u32 {
    const MULTIPLIER: u32 = 0x5bd1_e995;
    let bytes = name.as_bytes();
    // libudev hashes a C string's length as an unsigned int.
    let mut hash = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    let (words, rest) = bytes.as_chunks::<4>();
    for word in words {
        let mut mixed = u32::from_ne_bytes(*word).wrapping_mul(MULTIPLIER);
        mixed ^= mixed >> 24;
        mixed = mixed.wrapping_mul(MULTIPLIER);
        hash = hash.wrapping_mul(MULTIPLIER) ^ mixed;
    }
    if !rest.is_empty() {
        // The one to three bytes left, the first the lowest: a word of
        // them in little-endian order, nought above them.
        let mut tail = [0_u8; 4];
        for (into, &byte) in tail.iter_mut().zip(rest) {
            *into = byte;
        }
        hash ^= u32::from_le_bytes(tail);
        hash = hash.wrapping_mul(MULTIPLIER);
    }
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(MULTIPLIER);
    hash ^ (hash >> 15)
}

/// The program a socket of udev's group is given: a message of libudev's
/// magic whose subsystem hash is `subsystem`'s kept whole, every other
/// dropped before it is queued. libudev's own keeps a message of another
/// magic for its reader to refuse; this drops it at once.
#[must_use]
pub(crate) fn filter(subsystem: &str) -> [Instruction; 6] {
    [
        Instruction::load(Size::Word, MAGIC_AT),
        // Another magic: to the drop, three on.
        Instruction::jump_if_equal(MAGIC, 0, 3),
        Instruction::load(Size::Word, SUBSYSTEM_AT),
        Instruction::jump_if_equal(subsystem_hash(subsystem), 0, 1),
        Instruction::accept(),
        Instruction::reject(),
    ]
}

/// Has `socket` hear only `subsystem`'s events, each with the credentials
/// of who sent it: its filter locked, so that nothing later replaces or
/// removes it. Called outside this crate by atomos-compositor's unit tests
/// of `kms::udev` and atomos-network-manager's test `program`.
///
/// # Errors
///
/// What the kernel answered; [`Errno::INVAL`] for a program the kernel
/// would not take, which `filter`'s never is.
pub fn restrict(socket: impl AsFd, subsystem: &str) -> Result<(), Errno> {
    sockopt::set_socket_passcred(&socket, true)?;
    let filter = Filter::new(&filter(subsystem)).map_err(|_| Errno::INVAL)?;
    socket_filter::attach_and_lock(&socket, &filter)
}

/// A socket in udev's group that hears `subsystem`'s events from now on,
/// [`restrict`]ed to them, and does not wait: no privilege is needed to
/// listen.
///
/// # Errors
///
/// What the kernel answered: `EPROTONOSUPPORT` for one without netlink.
pub fn open(subsystem: &str) -> Result<OwnedFd, Errno> {
    let socket = super::socket(KOBJECT_UEVENT, Waiting::Returns)?;
    restrict(&socket, subsystem)?;
    crate::net::bind(&socket, &SocketAddrNetlink::new(0, 1 << (UDEV_GROUP - 1)))?;
    Ok(socket)
}

/// What one read of a socket of udev's group gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard<'a> {
    /// An event of root's -- udev's --, read.
    Event(Event<'a>),
    /// A datagram of root's that is no event of udev's, and why.
    Refused(Refusal),
    /// A datagram of another user's, or of a sender the kernel did not
    /// name, passed over unread, as libudev passes it over: the user, where
    /// named.
    Foreign(Option<u32>),
    /// Events were lost: the socket's buffer ran over (`ENOBUFS`) in a
    /// burst -- udev's coldplug makes one --, or one was longer than the
    /// buffer held. What they said is to be read again from the kernel.
    Lost,
    /// Nothing was read: the end of a stream a test sends on. A netlink
    /// socket never ends, and the filter of one that listens drops an
    /// empty datagram, which is no message of libudev's.
    Ended,
}

/// Hands `each` what every datagram `socket` has queued is, one after
/// the other, until none is left or the socket ended, without waiting.
///
/// # Errors
///
/// What the kernel answered, but `EAGAIN`, which ends the queue, and
/// `ENOBUFS`, which is [`Heard::Lost`] and read on: `ENOTSOCK` for no
/// socket. What was handed before it stays handed.
pub fn for_each_queued(socket: impl AsFd, each: impl FnMut(&Heard<'_>)) -> Result<(), Errno> {
    uevent::for_each_received::<UdevGroup>(
        |buffer| received(&socket, buffer),
        &mut vec![0_u8; LONGEST],
        each,
    )
}

/// Every event `socket` has queued read without waiting, and judged by
/// `matchers`: for each of them, whether an event of root's it matches was
/// heard -- or one lost or not read, which may have been. Another user's
/// message is passed over.
///
/// # Errors
///
/// [`Unheard::Ended`] where the socket ended, and [`Unheard::Failed`]
/// where it could not be read.
pub fn drain<const N: usize>(
    socket: impl AsFd,
    matchers: [&Matcher<'_>; N],
) -> Result<[bool; N], Unheard> {
    uevent::drained::<UdevGroup, N>(
        |buffer| received(&socket, buffer),
        &mut vec![0_u8; LONGEST],
        matchers,
    )
}

/// One datagram of `socket` received into `buffer` without waiting: its
/// whole length (`MSG_TRUNC`), so that one longer than the buffer is lost,
/// never read as its cut prefix, and its sender's user, where the kernel
/// names one.
fn received(socket: impl AsFd, buffer: &mut [u8]) -> Result<(usize, Option<u32>), Errno> {
    let received = crate::net::recvmsg(&socket, buffer, RecvFlags::DONTWAIT | RecvFlags::TRUNC)?;
    let sender = received.credentials.map(|sender| sender.uid.as_raw());
    Ok((received.full_length, sender))
}

/// udev's group.
struct UdevGroup;

impl Group for UdevGroup {
    type Received = (usize, Option<u32>);
    type Heard<'b> = Heard<'b>;

    fn heard(
        received: Result<(usize, Option<u32>), Errno>,
        buffer: &[u8],
    ) -> Result<Option<Heard<'_>>, Errno> {
        heard(received, buffer)
    }

    fn judged<'h>(heard: &'h Heard<'_>) -> Judged<'h> {
        match heard {
            Heard::Event(event) => Judged::Read(event),
            Heard::Refused(_) | Heard::Lost => Judged::Unknown,
            Heard::Foreign(_) => Judged::Passed,
            Heard::Ended => Judged::Ended,
        }
    }
}

/// What a read that answered `received` -- the datagram's length and its
/// sender, its bytes put in `buffer` -- heard.
fn heard(
    received: Result<(usize, Option<u32>), Errno>,
    buffer: &[u8],
) -> Result<Option<Heard<'_>>, Errno> {
    match received {
        Ok((0, _)) => Ok(Some(Heard::Ended)),
        Ok((_, sender)) if sender != Some(0) => Ok(Some(Heard::Foreign(sender))),
        Ok((came, _)) => Ok(Some(buffer.get(..came).map_or(Heard::Lost, |message| {
            Event::read(message).map_or_else(Heard::Refused, Heard::Event)
        }))),
        Err(Errno::NOBUFS) => Ok(Some(Heard::Lost)),
        Err(Errno::AGAIN) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use atomos_syscall_process::Errno;
    use atomos_testkit::udev::event;
    use proptest::prelude::{any, prop, prop_assert, prop_assert_eq, proptest};

    use super::{
        Action, Event, HEADER, Heard, Matcher, Refusal, UdevGroup, Unheard, drain, filter,
        for_each_queued, heard, open, restrict, subsystem_hash, uevent,
    };
    use crate::net::filter::{Filter, Instruction, Size, attach_and_lock};

    /// The four fields every event carries, of a card added.
    const ALWAYS: [&[u8]; 4] = [
        b"ACTION=add",
        b"DEVPATH=/devices/virtual/net/x",
        b"SUBSYSTEM=net",
        b"SEQNUM=1",
    ];

    /// A network card given its name, as udev sends it once it has handled
    /// the card's `move`: the fields systemd 257's udev sends of a
    /// virtio card on a QEMU guest.
    fn card_named() -> Vec<u8> {
        event(
            "net",
            &[
                b"ACTION=move",
                b"DEVPATH=/devices/pci0000:00/0000:00:02.0/virtio0/net/enp0s2",
                b"SUBSYSTEM=net",
                b"DEVPATH_OLD=/devices/pci0000:00/0000:00:02.0/virtio0/net/eth0",
                b"INTERFACE=enp0s2",
                b"IFINDEX=2",
                b"SEQNUM=2817",
                b"USEC_INITIALIZED=1834211",
                b"ID_NET_NAME_PATH=enp0s2",
                b"ID_NET_DRIVER=virtio_net",
            ],
        )
    }

    /// A battery's change of charge as udev sends it.
    fn battery() -> Vec<u8> {
        event(
            "power_supply",
            &[
                b"ACTION=change",
                b"DEVPATH=/devices/LNXSYSTM:00/LNXSYBUS:00/PNP0C0A:00/power_supply/BAT0",
                b"SUBSYSTEM=power_supply",
                b"POWER_SUPPLY_CAPACITY=87",
                b"SEQNUM=2818",
            ],
        )
    }

    #[test]
    fn libudev_s_own_hashes_are_made() {
        // As libudev 1.7.10 puts them into the filter it attaches
        // (`udev_monitor_filter_update`, read back with SO_GET_FILTER).
        assert_eq!(subsystem_hash("drm"), 0x1666_4179);
        assert_eq!(subsystem_hash("power_supply"), 0xb1ac_bcca);
        assert_eq!(subsystem_hash("input"), 0xc1a2_8470);
        // As Austin Appleby's reference MurmurHash2, written apart from
        // this one, makes it.
        assert_eq!(subsystem_hash("net"), 0xa74d_3cc8);
    }

    #[test]
    fn a_card_named_is_read_with_every_field_in_udev_s_order() {
        let bytes = card_named();
        let event = Event::read(&bytes).expect("an event");
        assert_eq!(event.subsystem_hash(), 0xa74d_3cc8);
        assert_eq!(event.action(), Action::Move);
        assert_eq!(
            event.devpath(),
            b"/devices/pci0000:00/0000:00:02.0/virtio0/net/enp0s2"
        );
        assert_eq!(event.subsystem(), b"net");
        assert_eq!(event.sequence(), 2817);
        assert_eq!(event.field("INTERFACE"), Some(&b"enp0s2"[..]));
        assert_eq!(event.field("NONE"), None);
        assert_eq!(event.fields().len(), 10);
        assert_eq!(event.fields()[3].0, b"DEVPATH_OLD");
    }

    #[test]
    fn an_event_systemd_s_udev_sent_is_read_whole() {
        // Captured from udev's group on atomos-build (Debian trixie, udev
        // 257) on 2026-12-23: /dev/kvm's change as a guest started, sent
        // by root.
        let captured = include_bytes!("../../../tests/fixtures/udev/misc-kvm-change.bin");
        let event = Event::read(captured).expect("udev's own event");
        // The hash udev put into the header is the one made here.
        assert_eq!(event.subsystem_hash(), 0x4b1a_4e75);
        assert_eq!(subsystem_hash("misc"), 0x4b1a_4e75);
        assert_eq!(event.action(), Action::Change);
        assert_eq!(event.devpath(), b"/devices/virtual/misc/kvm");
        assert_eq!(event.subsystem(), b"misc");
        assert_eq!(event.sequence(), 9125);
        assert_eq!(event.fields().len(), 16);
        assert_eq!(
            event.fields()[0],
            (&b"UDEV_DATABASE_VERSION"[..], &b"1"[..])
        );
        assert_eq!(event.field("TAGS"), Some(&b":uaccess:seat:"[..]));
    }

    /// Verifies: REQ-NETLINK-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_matcher_judges_udev_s_event_as_it_judges_the_kernel_s_announcement() {
        let bytes = card_named();
        let card = Event::read(&bytes).expect("an event");
        assert!(Matcher::Subsystem(&[b"net"]).matches(&card));
        assert!(!Matcher::Subsystem(&[b"usb"]).matches(&card));
        assert!(Matcher::Action(&[Action::Move]).matches(&card));
        assert!(Matcher::Under(b"/devices/pci0000:00/").matches(&card));
        assert!(Matcher::Field("INTERFACE", b"enp0s2").matches(&card));
        assert!(!Matcher::Field("INTERFACE", b"eth0").matches(&card));
    }

    #[test]
    fn every_action_is_read_by_its_word() {
        for action in Action::ALL {
            let word = format!("ACTION={}", action.word());
            let mut fields = ALWAYS;
            fields[0] = word.as_bytes();
            let bytes = event("net", &fields);
            assert_eq!(Event::read(&bytes).map(|event| event.action()), Ok(action));
        }
    }

    #[test]
    fn a_value_is_bytes_kept_whole() {
        let mut fields = ALWAYS.to_vec();
        fields.extend([
            &b"ID_MODEL=a=b"[..],
            b"NAME=\xff\xfe",
            b"EMPTY=",
            b"LINES=one\ntwo",
        ]);
        let bytes = event("net", &fields);
        let event = Event::read(&bytes).expect("an event");
        assert_eq!(event.field("ID_MODEL"), Some(&b"a=b"[..]));
        assert_eq!(event.field("NAME"), Some(&b"\xff\xfe"[..]));
        assert_eq!(event.field("EMPTY"), Some(&b""[..]));
        assert_eq!(event.field("LINES"), Some(&b"one\ntwo"[..]));
    }

    /// `good` with the 32-bit word at `at` set to `value` in the machine's
    /// order.
    fn with_word(good: &[u8], at: usize, value: u32) -> Vec<u8> {
        let mut bytes = good.to_vec();
        bytes[at..at + 4].copy_from_slice(&value.to_ne_bytes());
        bytes
    }

    #[test]
    fn a_header_that_is_not_libudev_s_or_does_not_fit_is_refused() {
        // The kernel's own form, and too short to be a header.
        assert_eq!(
            Event::read(b"add@/devices/x\0ACTION=add\0SUBSYSTEM=net\0padding to the header\0"),
            Err(Refusal::Prefix)
        );
        assert_eq!(Event::read(b"libudev\0"), Err(Refusal::Prefix));
        let good = card_named();
        let mut magic = good.clone();
        magic[8] ^= 1;
        assert_eq!(Event::read(&magic), Err(Refusal::Magic));
        let length = u32::try_from(good.len() - HEADER).expect("small");
        for (at, value) in [
            // A header shorter than its own.
            (12, 39),
            // The fields inside the header.
            (16, 36),
            // Fields longer, or shorter, than the message holds.
            (20, length + 1),
            (20, length - 1),
            (16, u32::MAX),
            (20, u32::MAX),
        ] {
            assert_eq!(
                Event::read(&with_word(&good, at, value)),
                Err(Refusal::Header),
                "{at}: {value}"
            );
        }
        // A larger header, the fields after it, is read.
        let mut larger = with_word(&with_word(&good, 12, 44), 16, 44);
        larger.splice(40..40, [0; 4]);
        assert_eq!(Event::read(&larger).map(|event| event.sequence()), Ok(2817));
        // No fields at all, and fields whose last is not ended.
        let empty = with_word(&good[..HEADER], 20, 0);
        assert_eq!(Event::read(&empty), Err(Refusal::Unterminated));
        let cut = with_word(&good[..good.len() - 1], 20, length - 1);
        assert_eq!(Event::read(&cut), Err(Refusal::Unterminated));
    }

    #[test]
    fn fields_that_are_not_udev_s_refuse_the_event() {
        for (wrong, refusal) in [
            (&b"LONELY"[..], Refusal::Field { index: 4 }),
            (b"=value", Refusal::Field { index: 4 }),
            (b"", Refusal::Field { index: 4 }),
            (b"SEQNUM=2", Refusal::Repeated { index: 4 }),
        ] {
            let mut fields = ALWAYS.to_vec();
            fields.push(wrong);
            assert_eq!(
                Event::read(&event("net", &fields)),
                Err(refusal),
                "{wrong:?}"
            );
        }
        for (missing, key) in [
            (0, "ACTION"),
            (1, "DEVPATH"),
            (2, "SUBSYSTEM"),
            (3, "SEQNUM"),
        ] {
            let mut fields = ALWAYS.to_vec();
            fields.remove(missing);
            assert_eq!(
                Event::read(&event("net", &fields)),
                Err(Refusal::Missing { key })
            );
        }
        for (place, wrong, refusal) in [
            (0, &b"ACTION=renamed"[..], Refusal::Action),
            (1, b"DEVPATH=devices/x", Refusal::Devpath),
            (1, b"DEVPATH=", Refusal::Devpath),
            (3, b"SEQNUM=0", Refusal::Sequence),
            (3, b"SEQNUM=", Refusal::Sequence),
            (3, b"SEQNUM=+1", Refusal::Sequence),
            (3, b"SEQNUM=18446744073709551616", Refusal::Sequence),
            (3, b"SEQNUM=\xff", Refusal::Sequence),
        ] {
            let mut fields = ALWAYS;
            fields[place] = wrong;
            assert_eq!(
                Event::read(&event("net", &fields)),
                Err(refusal),
                "{wrong:?}"
            );
        }
        assert_eq!(
            Refusal::Repeated { index: 4 }.to_string(),
            "field 4 of an event gives a key again"
        );
    }

    #[test]
    fn the_filter_is_libudev_s_but_drops_a_message_of_another_magic() {
        // libudev 1.7.10's filter for "drm", read back from its socket:
        // `ld [8]; jeq #0xfeedcafe, 1, 0; ret #-1; ld [24];`
        // `jeq #0x16664179, 0, 1; ret #-1; ret #0; ret #-1`. The magic's
        // refusal here drops where libudev's keeps.
        let expected = [
            Instruction::load(Size::Word, 8),
            Instruction::jump_if_equal(0xfeed_cafe, 0, 3),
            Instruction::load(Size::Word, 24),
            Instruction::jump_if_equal(0x1666_4179, 0, 1),
            Instruction::accept(),
            Instruction::reject(),
        ];
        assert_eq!(filter("drm"), expected);
    }

    #[test]
    fn a_read_is_an_event_of_root_s_or_said_for_what_it_is() {
        let card = card_named();
        let event = Event::read(&card).expect("an event");
        assert_eq!(
            heard(Ok((card.len(), Some(0))), &card),
            Ok(Some(Heard::Event(event)))
        );
        // Another user's, or a sender not named: passed over unread.
        assert_eq!(
            heard(Ok((card.len(), Some(1000))), &card),
            Ok(Some(Heard::Foreign(Some(1000))))
        );
        assert_eq!(
            heard(Ok((card.len(), None)), &card),
            Ok(Some(Heard::Foreign(None)))
        );
        assert_eq!(
            heard(Ok((7, Some(0))), &card),
            Ok(Some(Heard::Refused(Refusal::Prefix)))
        );
        // Longer than the buffer, or lost to an overrun: lost.
        assert_eq!(
            heard(Ok((card.len() + 1, Some(0))), &card),
            Ok(Some(Heard::Lost))
        );
        assert_eq!(heard(Err(Errno::NOBUFS), &card), Ok(Some(Heard::Lost)));
        assert_eq!(heard(Err(Errno::AGAIN), &card), Ok(None));
        // Nothing read, whoever is named: the end of a stream.
        assert_eq!(heard(Ok((0, None)), &card), Ok(Some(Heard::Ended)));
        assert_eq!(heard(Ok((0, Some(0))), &card), Ok(Some(Heard::Ended)));
        assert_eq!(heard(Err(Errno::BADF), &card), Err(Errno::BADF));
    }

    /// What a queue answers to one read: a datagram and its sender.
    type Answer = Result<(Vec<u8>, Option<u32>), Errno>;

    /// A queue that answers `answers` in turn, then that it holds nothing
    /// more, as the kernel receives with `MSG_TRUNC`: what fits put in the
    /// buffer, the datagram's whole length answered.
    fn queue(
        answers: &mut std::vec::IntoIter<Answer>,
    ) -> impl FnMut(&mut [u8]) -> Result<(usize, Option<u32>), Errno> + '_ {
        |buffer| {
            let (message, sender) = answers.next().unwrap_or(Err(Errno::AGAIN))?;
            let put = message.len().min(buffer.len());
            buffer[..put].copy_from_slice(&message[..put]);
            Ok((message.len(), sender))
        }
    }

    /// What the walk of a queue that answers `answers` hands, each said in
    /// words; and how many answers it left unread.
    fn handed(answers: Vec<Answer>) -> (Vec<String>, usize) {
        let mut answers = answers.into_iter();
        let mut said = Vec::new();
        let ended = uevent::for_each_received::<UdevGroup>(
            queue(&mut answers),
            &mut vec![0_u8; super::LONGEST],
            |heard| {
                said.push(match heard {
                    Heard::Event(event) => format!("{:?}", event.action()),
                    other => format!("{other:?}"),
                });
            },
        );
        said.push(format!("{ended:?}"));
        (said, answers.len())
    }

    /// What a drain of a queue that answers `answers` says, judged by
    /// `matchers`.
    fn drained<const N: usize>(
        answers: Vec<Answer>,
        matchers: [&Matcher<'_>; N],
    ) -> Result<[bool; N], Unheard> {
        let mut answers = answers.into_iter();
        uevent::drained::<UdevGroup, N>(
            queue(&mut answers),
            &mut vec![0_u8; super::LONGEST],
            matchers,
        )
    }

    /// Verifies: REQ-NETLINK-13. Technique: partition. Oracle: specification.
    /// A drain of udev's group: root's events judged by each matcher;
    /// another user's passed over; a loss and a refusal of root's counting
    /// for every matcher; an end and a failure said.
    #[test]
    fn a_drain_of_udev_s_group_judges_root_s_events_alone() {
        const NET: Matcher<'_> = Matcher::Subsystem(&[b"net"]);
        const BATTERY: Matcher<'_> = Matcher::Subsystem(&[b"power_supply"]);
        let card = || Ok((card_named(), Some(0)));
        assert_eq!(drained(vec![card()], [&NET, &BATTERY]), Ok([true, false]));
        assert_eq!(
            drained(vec![Ok((battery(), Some(1000))), card()], [&NET, &BATTERY]),
            Ok([true, false])
        );
        assert_eq!(drained(vec![Ok((battery(), Some(0)))], [&NET]), Ok([false]));
        for unknown in [Err(Errno::NOBUFS), Ok((b"kernel".to_vec(), Some(0)))] {
            assert_eq!(drained(vec![unknown], [&NET, &BATTERY]), Ok([true, true]));
        }
        assert_eq!(
            drained(vec![card(), Ok((Vec::new(), None))], [&NET]),
            Err(Unheard::Ended)
        );
        assert_eq!(
            drained(vec![Err(Errno::BADF)], [&NET]),
            Err(Unheard::Failed(Errno::BADF))
        );
        // Over a socket of the test's, restricted as `open` restricts one:
        // the test's own event is another user's, unless it runs as root.
        let (_directory, reader, writer) = restricted();
        writer.send(&card_named()).expect("sent");
        let uid = crate::process::getuid().as_raw();
        assert_eq!(drain(&reader, [&NET]), Ok([uid == 0]));
    }

    #[test]
    fn every_datagram_queued_is_handed_on_in_order_past_a_loss() {
        let (said, left) = handed(vec![
            Ok((battery(), Some(1000))),
            Err(Errno::NOBUFS),
            Ok((b"kernel".to_vec(), Some(0))),
            Ok((battery(), Some(0))),
            Ok((card_named(), Some(0))),
        ]);
        assert_eq!(
            said,
            [
                "Foreign(Some(1000))",
                "Lost",
                "Refused(Prefix)",
                "Change",
                "Move",
                "Ok(())"
            ]
        );
        assert_eq!(left, 0);
        // An event of root's longer than the buffer: lost, to be read
        // again from the kernel, never read as the part that fit -- which
        // here would be a whole event of its own.
        let mut longer = card_named();
        longer.resize(super::LONGEST + 1, 0);
        let (said, left) = handed(vec![Ok((longer, Some(0))), Ok((card_named(), Some(0)))]);
        assert_eq!(said, ["Lost", "Move", "Ok(())"]);
        assert_eq!(left, 0);
        // A socket that cannot be read ends the queue, what came before it
        // handed, what is behind it not.
        let (said, left) = handed(vec![
            Ok((card_named(), Some(0))),
            Err(Errno::BADF),
            Ok((card_named(), Some(0))),
        ]);
        assert_eq!(said, ["Move", "Err(EBADF (9): Bad file descriptor)"]);
        assert_eq!(left, 1);
        // An end ends the queue, and what is behind it is not read.
        let (said, left) = handed(vec![
            Ok((card_named(), Some(0))),
            Ok((Vec::new(), None)),
            Ok((card_named(), Some(0))),
        ]);
        assert_eq!(said, ["Move", "Ended", "Ok(())"]);
        assert_eq!(left, 1);
    }

    /// A datagram socket of the tests' own given udev's filter for `net`,
    /// as a socket of the group is, and one to send to it from.
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests play udev's monitor through a datagram socket connected to the one they judge (ci/datagram-senders.tsv)"
    )]
    fn restricted() -> (
        atomos_testkit::shallow::Directory,
        UnixDatagram,
        UnixDatagram,
    ) {
        let directory = atomos_testkit::shallow::directory("syscall-udev")
            .expect("a directory of the test's own");
        let reader = UnixDatagram::bind(directory.path().join("udev")).expect("bound");
        restrict(&reader, "net").expect("restricted");
        let writer = UnixDatagram::unbound().expect("a socket");
        writer
            .connect(directory.path().join("udev"))
            .expect("connected");
        (directory, reader, writer)
    }

    #[test]
    fn a_restricted_socket_queues_its_subsystem_s_events_alone_each_with_its_sender() {
        let (_directory, reader, writer) = restricted();
        let mut magic = card_named();
        magic[8] ^= 1;
        for _ in 0..10 {
            writer.send(&battery()).expect("sent");
            // The kernel's own form, and another magic, are dropped too.
            writer
                .send(b"add@/devices/x\0SUBSYSTEM=net\0")
                .expect("sent");
            writer.send(&magic).expect("sent");
        }
        writer.send(&card_named()).expect("sent");
        let mut handed = Vec::new();
        for_each_queued(&reader, |heard| handed.push(format!("{heard:?}"))).expect("read");
        // Ours is no root's, unless the test runs as root: the sender is
        // said either way, and udev's event the only one queued.
        let uid = crate::process::getuid().as_raw();
        let card = card_named();
        let ours = Heard::Event(Event::read(&card).expect("an event"));
        let as_root = handed == [format!("{ours:?}")];
        let as_another = handed == [format!("{:?}", Heard::Foreign(Some(uid)))];
        assert_eq!((as_root, as_another), (uid == 0, uid != 0), "{handed:?}");
        // No socket at all: the kernel's answer.
        let file = tempfile::tempfile().expect("a file");
        assert_eq!(for_each_queued(&file, |_| ()), Err(Errno::NOTSOCK));
    }

    /// Verifies: REQ-SYSCALL-2. Technique: state transition. Oracle: specification.
    #[test]
    fn a_socket_of_udev_s_group_keeps_its_filter_locked() {
        // The socket `open` makes, its filter locked: the kernel refuses
        // another in its place (EPERM), whatever it would keep.
        let socket = open("net").expect("udev's group");
        let everything = Filter::new(&[Instruction::accept()]).expect("a filter");
        assert_eq!(attach_and_lock(&socket, &everything), Err(Errno::PERM));
        // And the filter stays the one `filter` makes: a battery's event
        // is dropped, a card's kept, on a socket restricted as `open`
        // restricts it.
        let (_directory, reader, writer) = restricted();
        assert_eq!(attach_and_lock(&reader, &everything), Err(Errno::PERM));
        writer.send(&battery()).expect("sent");
        writer.send(&card_named()).expect("sent");
        let mut buffer = vec![0_u8; 8192];
        let length = reader.recv(&mut buffer).expect("the card's");
        assert_eq!(&buffer[..length], card_named().as_slice());
    }

    #[test]
    fn udev_s_group_is_listened_to_without_a_privilege() {
        let socket = open("net").expect("udev's group");
        // A socket that is read, whatever udev handled just now.
        assert_eq!(for_each_queued(&socket, |_| ()), Ok(()));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_field_is_read_where_it_holds_a_key_and_an_equals_sign_and_refused_where_not(
            rest in prop::collection::vec(1_u8..=255, 0..64),
            header in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            // A key of its own, which no field every event carries has.
            let field = [&b"x"[..], &rest].concat();
            let mut fields = ALWAYS.to_vec();
            fields.push(&field);
            let bytes = event("net", &fields);
            let expected = field
                .iter()
                .position(|byte| *byte == b'=')
                .map(|at| (&field[..at], &field[at + 1..]))
                .ok_or(Refusal::Field { index: 4 });
            let read = Event::read(&bytes).map(|event| event.fields()[4]);
            prop_assert_eq!(read, expected);
            // Fewer bytes than libudev's header are never an event.
            prop_assert!(Event::read(&header).is_err());
        }

        #[test]
        fn the_fields_udev_sends_are_read_back_in_its_order(
            extra in prop::collection::btree_map(
                "X_[A-Z_]{1,12}",
                prop::collection::vec(1_u8..=255, 0..24),
                0..8,
            ),
            action in 0_usize..8,
            sequence in 1_u64..,
        ) {
            let action = Action::ALL[action];
            let mut written = vec![
                (b"ACTION".to_vec(), action.word().as_bytes().to_vec()),
                (b"DEVPATH".to_vec(), b"/devices/virtual/net/x".to_vec()),
                (b"SUBSYSTEM".to_vec(), b"net".to_vec()),
                (b"SEQNUM".to_vec(), sequence.to_string().into_bytes()),
            ];
            written.extend(extra.into_iter().map(|(key, value)| (key.into_bytes(), value)));
            let joined = written
                .iter()
                .map(|(key, value)| [key.as_slice(), b"=", value].concat())
                .collect::<Vec<_>>();
            let borrowed = joined.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let bytes = event("net", &borrowed);
            let event = Event::read(&bytes).expect("an event");
            prop_assert_eq!(event.action(), action);
            prop_assert_eq!(event.sequence(), sequence);
            let read = event
                .fields()
                .iter()
                .map(|(key, value)| (key.to_vec(), value.to_vec()))
                .collect::<Vec<_>>();
            prop_assert_eq!(read, written);
        }
    }
}
