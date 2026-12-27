// SPDX-License-Identifier: GPL-3.0-or-later

//! Hot plug as udev says it: a device's event on udev's monitor group of
//! `NETLINK_KOBJECT_UEVENT`, read as libudev, `GUdev` and Mutter read it.
//!
//! udev sends each event it has handled to its group (2) as a message of
//! libudev's own (`sd-device-monitor`): the header `libudev`, a magic in
//! network order, the header's size, where the properties are and how
//! long, and hashes of the device's subsystem and type in network order;
//! then the properties, each a `KEY=value` string ended by a nought. The
//! kernel's own group (1) carries every device's event of the machine as
//! it happens -- a battery's charge, a backlight, USB and thermal events
//! alike -- and would wake the compositor for each.
//!
//! So the socket is given what libudev gives it
//! (`udev_monitor_filter_update`): a classic BPF program the kernel runs on
//! each message before it is queued, which keeps only a message of
//! libudev's magic whose subsystem hash is the one asked for, `drm`; any
//! other never wakes the compositor (desktop-quality SP-11). A message that
//! passes is taken only from root -- udev -- by the credentials the kernel
//! adds to it, as libudev ignores any other sender; and what it says is
//! taken as a hint and nothing more: on a hot plug the compositor reads
//! the connectors from the device again, and only what the device says
//! counts.

use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall::net::filter::{self as socket_filter, Filter, Instruction, Size};
use atomos_syscall::net::sockopt;
use atomos_syscall::net::{self, RecvFlags, Waiting, netlink};
use atomos_syscall_process::Errno;

/// udev's monitor group of `NETLINK_KOBJECT_UEVENT`
/// (`MONITOR_GROUP_UDEV`).
pub const GROUP: u32 = 2;

/// The subsystem of a DRM card's events.
pub const DRM: &str = "drm";

/// The first bytes of libudev's message: its name and a nought.
const PREFIX: &[u8; 8] = b"libudev\0";

/// libudev's magic (`UDEV_MONITOR_MAGIC`), in network order in the
/// message.
const MAGIC: u32 = 0xfeed_cafe;

/// The bytes of libudev's header (`monitor_netlink_header`): eight of the
/// prefix, then eight 32-bit words.
const HEADER: usize = 40;

/// Where in the message the magic is.
const MAGIC_AT: u16 = 8;

/// Where in the message the subsystem's hash is.
const SUBSYSTEM_AT: u16 = 24;

/// The most bytes a message takes: libudev's receive buffer.
const SPACE: usize = 8192;

/// Why bytes are no udev message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It does not start with `libudev` and a nought: the kernel's own
    /// form, or none.
    #[error("not libudev's message")]
    Prefix,
    /// Its magic is not libudev's.
    #[error("libudev's message of another magic")]
    Magic,
    /// Its header says a size or a place of its properties the message
    /// does not hold.
    #[error("a libudev header that does not fit its message")]
    Header,
    /// A property is no UTF-8.
    #[error("a property of a libudev message is not UTF-8")]
    Text,
}

/// A device's event as udev sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event<'a> {
    /// The hash of the device's subsystem the header carries
    /// ([`subsystem_hash`]).
    pub subsystem_hash: u32,
    /// The properties, `KEY` and value, in udev's order; a string without
    /// `=` is passed over.
    pub properties: Vec<(&'a str, &'a str)>,
}

impl Event<'_> {
    /// The value of the property `key`, the first where there are several.
    #[must_use]
    pub fn property(&self, key: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|(name, _)| *name == key)
            .map(|&(_, value)| value)
    }

    /// Whether it says a connector of the DRM card of device number
    /// `major`:`minor` may have changed: a `change` of the card with
    /// `HOTPLUG=1`.
    #[must_use]
    pub fn is_hotplug_of(&self, major: u32, minor: u32) -> bool {
        let number = |key| {
            self.property(key)
                .and_then(|value| value.parse::<u32>().ok())
        };
        self.property("ACTION") == Some("change")
            && self.property("SUBSYSTEM") == Some(DRM)
            && self.property("HOTPLUG") == Some("1")
            && number("MAJOR") == Some(major)
            && number("MINOR") == Some(minor)
    }
}

/// The message `bytes` hold, as one datagram of udev's group brings it.
///
/// # Errors
///
/// [`Error`]: no libudev prefix or magic, a header that does not fit the
/// message, or a property that is not UTF-8.
pub fn read(bytes: &[u8]) -> Result<Event<'_>, Error> {
    let header: &[u8; HEADER] = bytes.first_chunk().ok_or(Error::Prefix)?;
    if header[..PREFIX.len()] != *PREFIX {
        return Err(Error::Prefix);
    }
    let word = |at: usize| [header[at], header[at + 1], header[at + 2], header[at + 3]];
    if u32::from_be_bytes(word(usize::from(MAGIC_AT))) != MAGIC {
        return Err(Error::Magic);
    }
    // The sender's own sizes, in its order -- the machine's.
    let size = |at: usize| usize::try_from(u32::from_ne_bytes(word(at))).unwrap_or(usize::MAX);
    let (header_size, offset, length) = (size(12), size(16), size(20));
    let properties = (header_size >= HEADER && offset >= header_size)
        .then(|| offset.checked_add(length))
        .flatten()
        .and_then(|end| bytes.get(offset..end))
        .ok_or(Error::Header)?;
    let mut read = Vec::new();
    for string in properties.split(|&byte| byte == 0) {
        if string.is_empty() {
            continue;
        }
        let string = std::str::from_utf8(string).map_err(|_| Error::Text)?;
        if let Some(property) = string.split_once('=') {
            read.push(property);
        }
    }
    Ok(Event {
        subsystem_hash: u32::from_be_bytes(word(usize::from(SUBSYSTEM_AT))),
        properties: read,
    })
}

/// The hash libudev's header carries of a subsystem's name: `MurmurHash2`
/// of its bytes, seed nought (`string_hash32`), its words read as the
/// machine reads them -- little-endian, on every machine atomos is built
/// for.
#[must_use]
pub fn subsystem_hash(name: &str) -> u32 {
    const MULTIPLIER: u32 = 0x5bd1_e995;
    let bytes = name.as_bytes();
    // libudev hashes a C string's length as an unsigned int.
    let mut hash = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    let (words, rest) = bytes.as_chunks::<4>();
    for word in words {
        let mut mixed = u32::from_le_bytes(*word).wrapping_mul(MULTIPLIER);
        mixed ^= mixed >> 24;
        mixed = mixed.wrapping_mul(MULTIPLIER);
        hash = hash.wrapping_mul(MULTIPLIER) ^ mixed;
    }
    if !rest.is_empty() {
        for (place, &byte) in rest.iter().enumerate().rev() {
            hash ^= u32::from(byte) << (8 * place);
        }
        hash = hash.wrapping_mul(MULTIPLIER);
    }
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(MULTIPLIER);
    hash ^ (hash >> 15)
}

/// The program a socket of udev's group is given: a message of libudev's
/// magic whose subsystem hash is `subsystem`'s kept whole, every other
/// dropped before it is queued.
#[must_use]
pub fn filter(subsystem: &str) -> [Instruction; 6] {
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

/// Has `socket` hear only `subsystem`'s messages, each with who sent it:
/// its filter locked, so that nothing later replaces or removes it.
///
/// # Errors
///
/// What the kernel answered; [`Errno::INVAL`] for a program the kernel
/// would not take, which `filter`'s never is.
pub fn listen(socket: impl AsFd, subsystem: &str) -> Result<(), Errno> {
    sockopt::set_socket_passcred(&socket, true)?;
    let filter = Filter::new(&filter(subsystem)).map_err(|_| Errno::INVAL)?;
    socket_filter::attach_and_lock(&socket, &filter)
}

/// A socket of udev's group that hears only `subsystem`'s messages, and
/// does not wait: no privilege is needed to listen.
///
/// # Errors
///
/// What the kernel answered.
pub fn open(subsystem: &str) -> Result<OwnedFd, Errno> {
    let socket = netlink::socket(netlink::KOBJECT_UEVENT, Waiting::Returns)?;
    listen(&socket, subsystem)?;
    net::bind(
        &socket,
        &netlink::SocketAddrNetlink::new(0, 1 << (GROUP - 1)),
    )?;
    Ok(socket)
}

/// Whether the message `bytes`, sent by a process of the user `sender`,
/// says a connector of the card `major`:`minor` may have changed: only
/// root's -- udev's -- is heard, and none whose sender is not said.
#[must_use]
pub fn says_hot_plug(bytes: &[u8], sender: Option<u32>, major: u32, minor: u32) -> bool {
    sender == Some(0) && read(bytes).is_ok_and(|event| event.is_hotplug_of(major, minor))
}

/// Whether the messages `socket` has queued say a connector of the card
/// `major`:`minor` may have changed; all of them are read.
#[must_use]
pub fn hot_plugged(socket: impl AsFd, major: u32, minor: u32) -> bool {
    heard(
        |bytes| {
            let received = net::recvmsg(&socket, bytes, RecvFlags::DONTWAIT)?;
            let sender = received.credentials.map(|sender| sender.uid.as_raw());
            Ok((received.length, sender))
        },
        major,
        minor,
    )
}

/// Whether the messages `receive` hands, one a call -- how many bytes of
/// those it is given it wrote, and the user who sent them -- until it
/// fails, say a connector of the card `major`:`minor` may have changed. A
/// queue that overflowed in a storm (`ENOBUFS`) says so too: one of those
/// lost may have been the card's. Any other failure -- nothing more, or a
/// socket that cannot be read -- ends the reading, and what was read is
/// the answer.
fn heard(
    mut receive: impl FnMut(&mut [u8]) -> Result<(usize, Option<u32>), Errno>,
    major: u32,
    minor: u32,
) -> bool {
    let mut plugged = false;
    let mut bytes = vec![0_u8; SPACE];
    loop {
        match receive(&mut bytes) {
            Ok((length, sender)) => {
                let message = bytes.get(..length).unwrap_or_default();
                plugged |= says_hot_plug(message, sender, major, minor);
            }
            Err(Errno::NOBUFS) => plugged = true,
            Err(_) => return plugged,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::os::fd::OwnedFd;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_event_loop::{EventLoop, Generic, PostAction};
    use atomos_syscall::net::filter::{Filter, Instruction, Size, attach_and_lock};
    use atomos_syscall::net::{self, AddressFamily, SocketAddrUnix, SocketType};
    use atomos_syscall::process;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::{any, prop, proptest};

    use super::{
        DRM, Error, HEADER, MAGIC, PREFIX, filter, heard, hot_plugged, listen, open, read,
        says_hot_plug, subsystem_hash,
    };

    /// A message as udev sends it of a device of `subsystem` with
    /// `properties`.
    fn message(subsystem: &str, properties: &[&str]) -> Vec<u8> {
        let mut text = Vec::new();
        for property in properties {
            text.extend(property.as_bytes());
            text.push(0);
        }
        let mut bytes = PREFIX.to_vec();
        bytes.extend(MAGIC.to_be_bytes());
        let size = |value: usize| u32::try_from(value).expect("small").to_ne_bytes();
        bytes.extend(size(HEADER));
        bytes.extend(size(HEADER));
        bytes.extend(size(text.len()));
        bytes.extend(subsystem_hash(subsystem).to_be_bytes());
        bytes.extend([0; 12]);
        bytes.extend(text);
        bytes
    }

    /// A hot plug of card 0 as udev sends it.
    fn hot_plug() -> Vec<u8> {
        message(
            DRM,
            &[
                "ACTION=change",
                "DEVPATH=/devices/pci0000:00/0000:00:02.0/drm/card0",
                "SUBSYSTEM=drm",
                "HOTPLUG=1",
                "CONNECTOR=95",
                "DEVNAME=/dev/dri/card0",
                "DEVTYPE=drm_minor",
                "SEQNUM=4242",
                "MAJOR=226",
                "MINOR=0",
            ],
        )
    }

    /// A battery's change of charge as udev sends it.
    fn battery() -> Vec<u8> {
        message(
            "power_supply",
            &[
                "ACTION=change",
                "DEVPATH=/devices/LNXSYSTM:00/LNXSYBUS:00/PNP0C0A:00/power_supply/BAT0",
                "SUBSYSTEM=power_supply",
                "POWER_SUPPLY_CAPACITY=87",
            ],
        )
    }

    /// Root, as udev is.
    const ROOT: Option<u32> = Some(0);

    #[test]
    fn libudev_s_own_hashes_are_made() {
        // As libudev 1.7.10 puts them into the filter it attaches
        // (`udev_monitor_filter_update`, read back with SO_GET_FILTER).
        assert_eq!(subsystem_hash("drm"), 0x1666_4179);
        assert_eq!(subsystem_hash("power_supply"), 0xb1ac_bcca);
        assert_eq!(subsystem_hash("input"), 0xc1a2_8470);
    }

    #[test]
    fn a_card_s_hot_plug_is_read_and_heard_from_root_for_that_card_alone() {
        let bytes = hot_plug();
        let event = read(&bytes).expect("a message");
        assert_eq!(event.subsystem_hash, subsystem_hash(DRM));
        assert_eq!(event.property("CONNECTOR"), Some("95"));
        assert_eq!(event.property("NONE"), None);
        assert!(event.is_hotplug_of(226, 0));
        assert!(!event.is_hotplug_of(226, 1));
        assert!(!event.is_hotplug_of(227, 0));
        assert!(says_hot_plug(&bytes, ROOT, 226, 0));
        assert!(!says_hot_plug(&bytes, ROOT, 226, 1));
        // Not from root, or from no one said: not heard.
        assert!(!says_hot_plug(&bytes, Some(1000), 226, 0));
        assert!(!says_hot_plug(&bytes, None, 226, 0));
    }

    #[test]
    fn every_message_queued_is_read_and_a_queue_overflowed_is_a_hot_plug() {
        type Answer = Result<(Vec<u8>, Option<u32>), Errno>;
        /// Whether a queue that answers `answers` in turn, then that it
        /// holds nothing more, says a hot plug of card 226:0; and how many
        /// answers were left unread.
        fn heard_of(answers: Vec<Answer>) -> (bool, usize) {
            let mut answers = answers.into_iter();
            let plugged = heard(
                |bytes| {
                    let (message, sender) = answers.next().unwrap_or(Err(Errno::AGAIN))?;
                    bytes[..message.len()].copy_from_slice(&message);
                    Ok((message.len(), sender))
                },
                226,
                0,
            );
            (plugged, answers.len())
        }
        let others = || [Ok((battery(), ROOT)), Ok((hot_plug(), Some(1000)))];
        assert_eq!(heard_of(others().into()), (false, 0));
        // A hot plug behind the others is read too.
        let mut behind = Vec::from(others());
        behind.push(Ok((hot_plug(), ROOT)));
        assert_eq!(heard_of(behind), (true, 0));
        // A socket that cannot be read ends the reading.
        let mut broken = Vec::from(others());
        broken.extend([Err(Errno::BADF), Ok((hot_plug(), ROOT))]);
        assert_eq!(heard_of(broken), (false, 1));
        // A message lost to an overflow may have been the card's, and the
        // queue is read on.
        let mut overflowed = vec![Err(Errno::NOBUFS)];
        overflowed.extend(others());
        assert_eq!(heard_of(overflowed), (true, 0));
    }

    #[test]
    fn other_events_of_the_card_are_no_hot_plug() {
        for (from, to) in [
            ("HOTPLUG=1", "HOTPLUG=0"),
            ("SUBSYSTEM=drm", "SUBSYSTEM=input"),
            ("ACTION=change", "ACTION=add"),
            ("MINOR=0", "MINOR=zero"),
            ("MAJOR=226", "NOMAJOR=226"),
        ] {
            let properties = [
                "ACTION=change",
                "SUBSYSTEM=drm",
                "HOTPLUG=1",
                "MAJOR=226",
                "MINOR=0",
            ]
            .map(|property| if property == from { to } else { property });
            let bytes = message(DRM, &properties);
            assert!(!says_hot_plug(&bytes, ROOT, 226, 0), "{to}");
        }
        assert!(!says_hot_plug(&battery(), ROOT, 226, 0));
    }

    #[test]
    fn a_string_without_an_equals_sign_is_passed_over() {
        let bytes = message(DRM, &["LONELY", "A=b=c", ""]);
        assert_eq!(read(&bytes).expect("a message").properties, [("A", "b=c")]);
    }

    #[test]
    fn what_is_no_libudev_message_is_refused() {
        // The kernel's own form.
        assert_eq!(
            read(b"change@/devices/x\0ACTION=change\0SUBSYSTEM=drm\0padding to the header\0"),
            Err(Error::Prefix)
        );
        assert_eq!(read(b"libudev\0"), Err(Error::Prefix));
        let good = hot_plug();
        let mut magic = good.clone();
        magic[8] ^= 1;
        assert_eq!(read(&magic), Err(Error::Magic));
        for (at, value) in [
            (12, 39_u32),
            (16, 36),
            (20, 100_000),
            (16, u32::MAX),
            (20, u32::MAX),
        ] {
            let mut cut = good.clone();
            cut[at..at + 4].copy_from_slice(&value.to_ne_bytes());
            assert_eq!(read(&cut), Err(Error::Header), "{at}: {value}");
        }
        let mut text = good;
        let last = text.len() - 2;
        text[last] = 0xff;
        assert_eq!(read(&text), Err(Error::Text));
        assert_eq!(
            Error::Header.to_string(),
            "a libudev header that does not fit its message"
        );
    }

    #[test]
    fn the_filter_is_libudev_s_but_drops_a_message_of_another_magic() {
        // libudev 1.7.10's filter for "drm", read back from its socket:
        // ld [8]; jeq #0xfeedcafe, 1, 0; ret #-1; ld [24];
        // jeq #0x16664179, 0, 1; ret #-1; ret #0; ret #-1. The magic's
        // refusal here drops where libudev's keeps.
        let program = filter(DRM);
        let expected = [
            Instruction::load(Size::Word, 8),
            Instruction::jump_if_equal(0xfeed_cafe, 0, 3),
            Instruction::load(Size::Word, 24),
            Instruction::jump_if_equal(0x1666_4179, 0, 1),
            Instruction::accept(),
            Instruction::reject(),
        ];
        assert_eq!(program, expected);
    }

    /// A datagram socket of the tests' own bound in a directory, given the
    /// filter of udev's group for `DRM` as the compositor's socket is, and
    /// one to send to it from.
    fn filtered() -> (tempfile::TempDir, SocketAddrUnix, OwnedFd, OwnedFd) {
        let directory = tempfile::tempdir().expect("a directory");
        let path = SocketAddrUnix::new(directory.path().join("udev")).expect("short");
        let reader = net::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("a socket");
        net::bind(&reader, &path).expect("bound");
        listen(&reader, DRM).expect("filtered");
        let writer = net::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("a socket");
        (directory, path, reader, writer)
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests play udev's monitor, a kernel uevent sent to the compositor's filtered socket (ci/raw-datagram-senders.tsv)"
    )]
    fn a_battery_s_events_never_wake_the_compositor_and_a_card_s_wake_it_once() {
        let (_directory, path, reader, writer) = filtered();
        let mut events = EventLoop::<Rc<Cell<usize>>>::new().expect("a loop");
        let woken = Rc::new(Cell::new(0));
        let socket = reader.try_clone().expect("the socket again");
        events
            .handle()
            .insert_source(
                Generic::new(reader),
                move |(), woken: &mut Rc<Cell<usize>>| {
                    woken.set(woken.get() + 1);
                    // Ours is no root: heard, and not believed.
                    let said = hot_plugged(&socket, 226, 0);
                    assert_eq!(said, process::getuid().as_raw() == 0);
                    Ok(PostAction::Continue)
                },
            )
            .expect("watched");
        let mut state = Rc::clone(&woken);
        for _ in 0..100 {
            net::sendto(&writer, &battery(), &path).expect("sent");
            // The kernel's own form, and another magic, are dropped too.
            net::sendto(&writer, b"change@/devices/x\0SUBSYSTEM=drm\0", &path).expect("sent");
        }
        // A datagram is queued, or dropped by the filter, before its send
        // returns: what would wake the loop is there to be seen at once.
        events
            .dispatch(Some(Duration::ZERO), &mut state)
            .expect("turned");
        assert_eq!(woken.get(), 0, "a battery's event woke the compositor");
        net::sendto(&writer, &hot_plug(), &path).expect("sent");
        events
            .dispatch(Some(Timeout::Answer.duration()), &mut state)
            .expect("turned");
        assert_eq!(woken.get(), 1);
        events
            .dispatch(Some(Duration::ZERO), &mut state)
            .expect("turned");
        assert_eq!(woken.get(), 1, "read whole at the one wake");
    }

    #[test]
    fn udev_s_group_is_listened_to_without_a_privilege() {
        let socket = open(DRM).expect("udev's group");
        // Nothing has come: nothing is said.
        assert!(!hot_plugged(&socket, 226, 0));
    }

    /// Verifies: REQ-SYSCALL-2. Technique: state transition. Oracle: specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests play udev's monitor, a kernel uevent sent to the compositor's filtered socket (ci/raw-datagram-senders.tsv)"
    )]
    fn the_compositor_s_udev_socket_keeps_its_filter_locked() {
        // The socket `open` makes, its filter locked: the kernel refuses
        // another in its place (EPERM), whatever it would keep.
        let socket = open(DRM).expect("udev's group");
        let everything = Filter::new(&[Instruction::accept()]).expect("a filter");
        assert_eq!(attach_and_lock(&socket, &everything), Err(Errno::PERM));
        // And the filter stays the one `filter` makes: a battery's event
        // is dropped, a card's kept, on a socket made as `open` makes it.
        let (_directory, path, reader, writer) = filtered();
        assert_eq!(attach_and_lock(&reader, &everything), Err(Errno::PERM));
        net::sendto(&writer, &battery(), &path).expect("sent");
        net::sendto(&writer, &hot_plug(), &path).expect("sent");
        let mut buffer = vec![0_u8; 8192];
        let (length, _) =
            net::recv(&reader, &mut buffer, net::RecvFlags::DONTWAIT).expect("the card's");
        assert_eq!(&buffer[..length], hot_plug().as_slice());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_datagram_is_a_udev_message_or_refused_and_its_properties_strings_of_it(
            properties in prop::collection::vec(any::<u8>(), 0..256),
            header in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            let mut bytes = message(DRM, &[]);
            let length = u32::try_from(properties.len()).expect("small");
            bytes[20..24].copy_from_slice(&length.to_ne_bytes());
            bytes.extend(&properties);
            for candidate in [bytes, header] {
                if let Ok(event) = read(&candidate) {
                    for (key, value) in &event.properties {
                        assert!(!key.contains('\0') && !value.contains('\0'));
                        assert!(!key.contains('='));
                    }
                }
            }
        }
    }
}
