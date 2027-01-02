// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The kernel's announcements of its devices, as its own group of
//! `NETLINK_KOBJECT_UEVENT` carries them: the one listener and the one
//! reader of them in atomos.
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
//! protocol's `NL_CFG_F_NONROOT_RECV`), and which only a process holding
//! `CAP_NET_ADMIN` over the socket's network namespace may send to: an
//! announcement heard is the kernel's, or one root made. udev's group,
//! the second, carries libudev's own form, read by [`super::udev`].
//!
//! **udev's database** ([`Record`]): what udev made of a device it
//! handled -- among it what libblkid read off a disk, its file system's
//! type and label -- is kept in a record of its own under [`DATABASE`],
//! one line per entry (systemd's `device_update_db`,
//! `src/libsystemd/sd-device/device-private.c`): a letter, `:`, the
//! entry, and a newline. Its properties are the `E:` lines, each the same
//! `KEY=VALUE` an announcement's field is and read by the same reader of
//! a field; the other letters -- `S:` a link, `L:` a link's priority, `G:`
//! and `Q:` the tags, `I:` when it was first handled, `V:` the record's
//! version, and any a newer udev adds -- are passed over. udev writes the
//! record before it tells its own group of the event, so a listener of
//! that group reads the record whole.
//!
//! **What a listener hears** is said once, as a [`Matcher`]: a value its
//! caller composes of a device's subsystem (one of a set), the start of its
//! path, the action announced and a field's value, all or any of them --
//! never code each caller writes. A matcher judges an announcement of
//! either group ([`Described`]), and it is the socket's filter too
//! ([`Matcher::program`]): a classic BPF program the kernel runs on each
//! announcement before it is queued, which drops what the matcher cannot
//! match, so that another device's announcement -- a battery's charge for
//! a watch of the monitors -- never wakes the listener. The kernel's form
//! has no field at a fixed place, so the program finds the header's end
//! itself, a word at a time, and takes the `SUBSYSTEM` field from where
//! the kernel's order puts it; what it cannot place -- a header longer
//! than it looks through, a field not where the kernel puts it -- it keeps,
//! for the reader to judge. A datagram that ends before a byte the program
//! reads, which no announcement of the kernel's does, the kernel drops.
//! [`listen`] opens a socket with it, and [`drain`] reads
//! every announcement queued and says which of its caller's matchers one
//! matched; an announcement lost to a burst (`ENOBUFS`), or one that could
//! not be read, may have been any of them, and counts for each.

use std::collections::BTreeSet;
use std::os::fd::{AsFd, OwnedFd};
use std::time::{Duration, Instant};

use atomos_syscall_process::Errno;

use super::{KOBJECT_UEVENT, SocketAddrNetlink};
use crate::net::filter::{self as socket_filter, Filter, Instruction, Size};
use crate::net::{RecvFlags, Waiting};

/// The kernel's multicast group of `NETLINK_KOBJECT_UEVENT`: its own
/// announcements, which a process without privilege may hear.
pub const KERNEL_GROUP: u32 = 1;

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
    pub const ALL: [Self; 8] = [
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
    pub(super) fn named(name: &[u8]) -> Option<Self> {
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
        let (action, devpath) = header
            .iter()
            .position(|byte| *byte == b'@')
            .map(|at| (&header[..at], &header[at + 1..]))
            .and_then(|(action, devpath)| Some((Action::named(action)?, devpath)))
            .filter(|(_, devpath)| devpath.starts_with(b"/"))
            .ok_or(Refusal::Header)?;
        let fields = strings
            .enumerate()
            .map(|(index, field)| key_and_value(field).ok_or(Refusal::Field { index }))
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

    /// The device's path under `/sys`, from its slash.
    #[must_use]
    pub const fn devpath(&self) -> &'a [u8] {
        self.devpath
    }

    /// The subsystem the device belongs to: `block`, `usb`, `power_supply`.
    #[must_use]
    pub const fn subsystem(&self) -> &'a [u8] {
        self.subsystem
    }

    /// The kernel's count of the announcements it made, this one's.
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
    /// them, as key and value in the order the kernel wrote them.
    #[must_use]
    pub fn fields(&self) -> &[(&'a [u8], &'a [u8])] {
        &self.fields
    }
}

/// A field of the `KEY=VALUE` form the kernel's announcements, udev's
/// events and udev's database all write: its key, before the first `=`
/// and never empty, and its value, every byte after it; `None` for one
/// that is no such field. The one reader of the form in atomos.
#[must_use]
pub(crate) fn key_and_value(field: &[u8]) -> Option<(&[u8], &[u8])> {
    field
        .iter()
        .position(|byte| *byte == b'=')
        .filter(|at| *at > 0)
        .map(|at| (&field[..at], &field[at + 1..]))
}

/// Where udev keeps its database: a record for each device it handled.
pub const DATABASE: &str = "/run/udev/data";

/// The record udev keeps of the block device numbered `major`:`minor`:
/// [`DATABASE`]`/b<major>:<minor>`, as systemd's `device_get_device_id`
/// names a device by its number.
#[must_use]
pub fn record_path(major: u32, minor: u32) -> String {
    format!("{DATABASE}/b{major}:{minor}")
}

/// Why bytes are no record of udev's database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum DatabaseRefusal {
    /// The last byte of a record that holds any is no newline: cut off,
    /// or not udev's.
    #[error("a record of udev's database does not end with a newline")]
    Unterminated,
    /// A line holds a NUL, which udev never writes.
    #[error("line {index} of a record of udev's database holds a NUL")]
    Nul {
        /// Its place among the lines, from nought.
        index: usize,
    },
    /// A line is not a letter, `:` and its entry.
    #[error("line {index} of a record of udev's database is not a letter, `:` and its entry")]
    Line {
        /// Its place among the lines, from nought.
        index: usize,
    },
    /// A property's line is not `E:KEY=VALUE`, its key not empty.
    #[error("line {index} of a record of udev's database is a property that is not KEY=VALUE")]
    Property {
        /// Its place among the lines, from nought.
        index: usize,
    },
    /// A property's key is given again, which udev never writes.
    #[error("line {index} of a record of udev's database gives a property's key again")]
    Repeated {
        /// Its place among the lines, from nought.
        index: usize,
    },
    /// The time the device was first handled (`I:`) is no number of
    /// microseconds, or is given again.
    #[error("line {index} of a record of udev's database is no single time of its first handling")]
    FirstHandled {
        /// Its place among the lines, from nought.
        index: usize,
    },
}

/// One record of udev's database, read: its properties, each key and value
/// in the order udev wrote them, and when udev first handled the device.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Record<'a> {
    properties: Vec<(&'a [u8], &'a [u8])>,
    first_handled: Option<u64>,
}

impl<'a> Record<'a> {
    /// The record `bytes` is, as udev writes one; an empty file is a record
    /// of no properties.
    ///
    /// # Errors
    ///
    /// A [`DatabaseRefusal`] that says what udev never writes: no newline at
    /// the end, a NUL, a line that is no letter, `:` and an entry, a
    /// property that is no `KEY=VALUE`, a key given twice, a time of the
    /// first handling that is no number or is given twice.
    pub fn read(bytes: &'a [u8]) -> Result<Self, DatabaseRefusal> {
        let Some((last, ended)) = bytes.split_last() else {
            return Ok(Self::default());
        };
        if *last != b'\n' {
            return Err(DatabaseRefusal::Unterminated);
        }
        let mut properties: Vec<(&'a [u8], &'a [u8])> = Vec::new();
        let mut keys = BTreeSet::new();
        let mut first_handled = None;
        for (index, line) in ended.split(|byte| *byte == b'\n').enumerate() {
            if line.contains(&0) {
                return Err(DatabaseRefusal::Nul { index });
            }
            let (letter, entry) = match line {
                [letter, b':', entry @ ..] if letter.is_ascii_alphabetic() => (*letter, entry),
                _ => return Err(DatabaseRefusal::Line { index }),
            };
            if letter == b'I' {
                let stamp = std::str::from_utf8(entry)
                    .ok()
                    .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
                    .and_then(|digits| digits.parse::<u64>().ok());
                if stamp.is_none() || first_handled.is_some() {
                    return Err(DatabaseRefusal::FirstHandled { index });
                }
                first_handled = stamp;
                continue;
            }
            if letter != b'E' {
                continue;
            }
            let property = key_and_value(entry).ok_or(DatabaseRefusal::Property { index })?;
            if !keys.insert(property.0) {
                return Err(DatabaseRefusal::Repeated { index });
            }
            properties.push(property);
        }
        Ok(Self {
            properties,
            first_handled,
        })
    }

    /// When udev first handled the device (`I:`), in microseconds of
    /// `CLOCK_MONOTONIC`; none where the record does not say.
    #[must_use]
    pub const fn first_handled(&self) -> Option<u64> {
        self.first_handled
    }

    /// The value of the property named `key`, where the record holds one.
    #[must_use]
    pub fn property(&self, key: &str) -> Option<&'a [u8]> {
        self.properties
            .iter()
            .find(|(name, _)| *name == key.as_bytes())
            .map(|(_, value)| *value)
    }

    /// Every property, as key and value in the order udev wrote them.
    #[must_use]
    pub fn properties(&self) -> &[(&'a [u8], &'a [u8])] {
        &self.properties
    }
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
    /// Nothing was read: the end of a stream a test announces on. A
    /// netlink socket never ends; an empty datagram, which only a sender
    /// holding `CAP_NET_ADMIN` could send, reads as an end too.
    Ended,
}

/// What an announcement of a device says of it, in either group's form:
/// the kernel's ([`Announcement`]) or udev's ([`super::udev::Event`]) --
/// what a [`Matcher`] judges.
pub trait Described {
    /// What happened to the device.
    fn action(&self) -> Action;

    /// The device's path under `/sys`, from its slash.
    fn devpath(&self) -> &[u8];

    /// The subsystem the device belongs to.
    fn subsystem(&self) -> &[u8];

    /// The value of the field named `key`, where one is.
    fn field(&self, key: &str) -> Option<&[u8]>;
}

impl Described for Announcement<'_> {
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
        Announcement::field(self, key)
    }
}

/// Which announcements a listener hears: a value its caller composes, which
/// judges an announcement ([`matches`](Self::matches)) and is the socket's
/// filter ([`program`](Self::program)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Matcher<'a> {
    /// Of a device of one of these subsystems: `usb`, `hwmon`.
    Subsystem(&'a [&'a [u8]]),
    /// Of a device whose path under `/sys` begins with these bytes:
    /// `/devices/system/edac/`, where the memory controllers are.
    Under(&'a [u8]),
    /// Announcing one of these actions.
    Action(&'a [Action]),
    /// Carrying the field named by the first with the second its value:
    /// `DEVTYPE` and `usb_device`.
    Field(&'a str, &'a [u8]),
    /// Matched by every one of these; by any announcement where there is
    /// none.
    All(&'a [Matcher<'a>]),
    /// Matched by one of these at least; by no announcement where there is
    /// none.
    Any(&'a [Matcher<'a>]),
}

impl Matcher<'_> {
    /// Whether `described` is an announcement it matches.
    #[must_use]
    pub fn matches(&self, described: &(impl Described + ?Sized)) -> bool {
        match *self {
            Self::Subsystem(names) => names.contains(&described.subsystem()),
            Self::Under(start) => described.devpath().starts_with(start),
            Self::Action(actions) => actions.contains(&described.action()),
            Self::Field(key, value) => described.field(key) == Some(value),
            Self::All(each) => each.iter().all(|matcher| matcher.matches(described)),
            Self::Any(each) => each.iter().any(|matcher| matcher.matches(described)),
        }
    }

    /// The socket's filter that keeps, of the announcements in the
    /// kernel's form, every one it matches, and drops what it does not
    /// where the program can tell (the module's doc): what the program
    /// cannot place, and a field's value, it keeps for the reader to judge.
    /// A matcher too large for the kernel's 4,096 instructions keeps
    /// everything.
    #[must_use]
    pub fn program(&self) -> Vec<Instruction> {
        let mut program = Program::default();
        let expression = program.label();
        if self.asks_the_subsystem() {
            program.header_scanned(expression);
        }
        program.place(expression);
        let (kept, dropped) = (program.label(), program.label());
        program.judged(self, kept, dropped);
        program.place(kept);
        program.push(Instruction::accept());
        program.place(dropped);
        program.push(Instruction::reject());
        let assembled = program.assembled();
        if assembled.len() > socket_filter::LONGEST {
            return vec![Instruction::accept()];
        }
        assembled
    }

    /// Whether a subsystem is asked anywhere in it.
    fn asks_the_subsystem(&self) -> bool {
        match *self {
            Self::Subsystem(_) => true,
            Self::Under(_) | Self::Action(_) | Self::Field(..) => false,
            Self::All(each) | Self::Any(each) => each.iter().any(Self::asks_the_subsystem),
        }
    }
}

/// The first place of a word the header's end is looked for in: the
/// shortest header, `add@/`, ends at the fifth byte or later.
const SCANNED_FROM: u16 = 4;

/// The words the header's end is looked for in, from [`SCANNED_FROM`]: up
/// to its 516th byte, a device's path of up to 508 bytes, the longest sysfs
/// holds by far -- a USB device behind a dock's hubs and bridges is about
/// 150. A program of these words is 1,664 instructions, which the kernel
/// keeps in about 30 KiB of the socket's own memory (`optmem_max`, 128 KiB).
const SCANNED_WORDS: u16 = 128;

/// The most loads one comparison of a program makes: a jump past the
/// rest of them and its unconditional jump is at most 255 instructions.
const LONGEST_COMPARISON: usize = 127;

/// Where `SUBSYSTEM=` begins in an announcement of the kernel's whose
/// header ends at `end`: past the header, `ACTION=`, the action and its
/// NUL, `DEVPATH=`, the path and its NUL -- the action and the path being
/// the header's, `end` minus one bytes together.
fn subsystem_after(end: u16) -> u32 {
    2 * u32::from(end) + 17
}

/// A program of a socket's filter as it is laid out: instructions, and
/// jumps on to places named before they are laid.
#[derive(Default)]
struct Program {
    steps: Vec<Step>,
    places: Vec<usize>,
}

/// One instruction of a [`Program`] as it is laid out.
enum Step {
    /// One as it is.
    Laid(Instruction),
    /// An unconditional jump (`BPF_JA`) to a place, by its name.
    On(usize),
}

/// Where a comparison of a [`Program`] reads the packet.
#[derive(Clone, Copy)]
enum Place {
    /// At a fixed offset.
    At(u16),
    /// At an offset past the index register.
    Past(u16),
}

impl Program {
    /// A place to jump to, named now and laid later.
    fn label(&mut self) -> usize {
        self.places.push(usize::MAX);
        self.places.len() - 1
    }

    /// The place `label` laid here.
    fn place(&mut self, label: usize) {
        self.places[label] = self.steps.len();
    }

    /// `instruction` laid.
    fn push(&mut self, instruction: Instruction) {
        self.steps.push(Step::Laid(instruction));
    }

    /// An unconditional jump to `label`.
    fn on(&mut self, label: usize) {
        self.steps.push(Step::On(label));
    }

    /// The instructions, each unconditional jump given its offset.
    fn assembled(&self) -> Vec<Instruction> {
        self.steps
            .iter()
            .enumerate()
            .map(|(at, step)| match step {
                Step::Laid(instruction) => *instruction,
                // A label behind its jump is never laid; past the jumps'
                // reach, the filter refuses it.
                Step::On(label) => Instruction::jump(
                    self.places[*label]
                        .checked_sub(at + 1)
                        .and_then(|offset| u32::try_from(offset).ok())
                        .unwrap_or(u32::MAX),
                ),
            })
            .collect()
    }

    /// `bytes` compared with the packet's at `place`, word by word, then a
    /// half-word and a byte: on to `then` where they all are the same,
    /// past the comparison where one is not. A comparison too long for a
    /// conditional jump's 255 goes on to `then`.
    fn compared(&mut self, place: Place, bytes: &[u8], then: usize) {
        let mut chunks: Vec<(Size, u16, u32)> = Vec::new();
        let mut offset: u16 = 0;
        let mut left = bytes;
        while let Some((size, taken, value)) = match *left {
            [a, b, c, d, ..] => Some((Size::Word, 4, u32::from_be_bytes([a, b, c, d]))),
            [a, b, ..] => Some((Size::Half, 2, u32::from(u16::from_be_bytes([a, b])))),
            [a] => Some((Size::Byte, 1, u32::from(a))),
            [] => None,
        } {
            chunks.push((size, offset, value));
            offset = offset.saturating_add(taken);
            left = &left[usize::from(taken)..];
        }
        if chunks.len() > LONGEST_COMPARISON {
            self.on(then);
            return;
        }
        let count = chunks.len();
        for (index, (size, offset, value)) in chunks.into_iter().enumerate() {
            self.push(match place {
                Place::At(base) => Instruction::load(size, base.saturating_add(offset)),
                Place::Past(base) => Instruction::load_indexed(size, base.saturating_add(offset)),
            });
            // Past the comparisons left and the unconditional jump to
            // `then`.
            let past = u8::try_from(2 * (count - 1 - index) + 1).unwrap_or(u8::MAX);
            self.push(Instruction::jump_if_equal(value, 0, past));
        }
        self.on(then);
    }

    /// The scan for the header's end: in each word from [`SCANNED_FROM`]
    /// on, its first NUL, at which the index register is set to where
    /// `SUBSYSTEM=` begins ([`subsystem_after`]) and the program goes on
    /// to `then`; where none is found, the index register is nought, at
    /// which no `SUBSYSTEM=` begins, and the program goes on to `then` too.
    fn header_scanned(&mut self, then: usize) {
        const BYTES: [u32; 4] = [0xff00_0000, 0x00ff_0000, 0x0000_ff00, 0x0000_00ff];
        for word in 0..SCANNED_WORDS {
            let first = SCANNED_FROM + 4 * word;
            self.push(Instruction::load(Size::Word, first));
            // A byte set goes on to the next; a byte of nought to its own
            // setting of the index, two instructions each, past the tests
            // left; the last byte set to the next word.
            self.push(Instruction::jump_if_any_set(BYTES[0], 0, 3));
            self.push(Instruction::jump_if_any_set(BYTES[1], 0, 4));
            self.push(Instruction::jump_if_any_set(BYTES[2], 0, 5));
            self.push(Instruction::jump_if_any_set(BYTES[3], 8, 6));
            for byte in 0..4 {
                self.push(Instruction::set_index(subsystem_after(first + byte)));
                self.on(then);
            }
        }
        self.push(Instruction::set_index(0));
    }

    /// `matcher` judged of the announcement: on to `kept` where it may
    /// match, to `dropped` where it cannot.
    fn judged(&mut self, matcher: &Matcher<'_>, kept: usize, dropped: usize) {
        match *matcher {
            Matcher::Subsystem(names) => self.subsystem_judged(names, kept, dropped),
            Matcher::Under(start) => self.path_judged(start, kept, dropped),
            Matcher::Action(actions) => {
                // The header's first word and `@`, each action's of the
                // kernel's; an action of no such word is not placed.
                for action in Action::ALL {
                    let word = [action.word().as_bytes(), b"@"].concat();
                    let then = if actions.contains(&action) {
                        kept
                    } else {
                        dropped
                    };
                    self.compared(Place::At(0), &word, then);
                }
                self.on(kept);
            }
            // Where a field stands no program can tell.
            Matcher::Field(..) => self.on(kept),
            Matcher::All(each) => {
                for (index, matcher) in each.iter().enumerate() {
                    if index + 1 == each.len() {
                        self.judged(matcher, kept, dropped);
                    } else {
                        let next = self.label();
                        self.judged(matcher, next, dropped);
                        self.place(next);
                    }
                }
                if each.is_empty() {
                    self.on(kept);
                }
            }
            Matcher::Any(each) => {
                for (index, matcher) in each.iter().enumerate() {
                    if index + 1 == each.len() {
                        self.judged(matcher, kept, dropped);
                    } else {
                        let next = self.label();
                        self.judged(matcher, kept, next);
                        self.place(next);
                    }
                }
                if each.is_empty() {
                    self.on(dropped);
                }
            }
        }
    }

    /// The path judged by its `start`, where the header's `@` is after an
    /// action of three, four, six or seven letters: kept where it begins
    /// so, dropped where not; kept where no `@` is there.
    fn path_judged(&mut self, start: &[u8], kept: usize, dropped: usize) {
        for at in [3_u16, 4, 6, 7] {
            let after = self.label();
            self.push(Instruction::load(Size::Byte, at));
            self.push(Instruction::jump_if_equal(u32::from(b'@'), 1, 0));
            self.on(after);
            self.compared(Place::At(at + 1), start, kept);
            self.on(dropped);
            self.place(after);
        }
        self.on(kept);
    }

    /// The subsystem judged against `names` where the index register says
    /// `SUBSYSTEM=` begins: kept where it is one of them, dropped where
    /// not; kept where the packet holds too few bytes past it or no
    /// `SUBSYSTEM=` is there.
    fn subsystem_judged(&mut self, names: &[&[u8]], kept: usize, dropped: usize) {
        const KEY: &[u8] = b"SUBSYSTEM=";
        let longest = names.iter().map(|name| name.len()).max().unwrap_or(0);
        let needed = u32::try_from(KEY.len() + longest + 1).unwrap_or(u32::MAX);
        // The bytes past the index: more than any packet holds where it is
        // past the end, as the subtraction wraps.
        self.push(Instruction::load_length());
        self.push(Instruction::subtract_index());
        self.push(Instruction::jump_if_greater(u32::from(u16::MAX), 0, 1));
        self.on(kept);
        self.push(Instruction::jump_if_at_least(needed, 1, 0));
        self.on(kept);
        let names_judged = self.label();
        self.compared(Place::Past(0), KEY, names_judged);
        self.on(kept);
        self.place(names_judged);
        let value_at = u16::try_from(KEY.len()).unwrap_or(u16::MAX);
        for name in names {
            self.compared(Place::Past(value_at), &[*name, &b"\0"[..]].concat(), kept);
        }
        self.on(dropped);
    }
}

/// Has `socket` keep, of the announcements that come to it, those
/// `matcher` may match ([`Matcher::program`]): its filter locked, so that
/// nothing later replaces or removes it.
///
/// # Errors
///
/// What the kernel answered: `ENOMEM` where the socket's memory
/// (`optmem_max`) holds no such program; [`Errno::INVAL`] for a program
/// the kernel would not take, which a matcher's never is.
pub fn restrict(socket: impl AsFd, matcher: &Matcher<'_>) -> Result<(), Errno> {
    let filter = Filter::new(&matcher.program()).map_err(|_| Errno::INVAL)?;
    socket_filter::attach_and_lock(&socket, &filter)
}

/// A socket in the kernel's group of `NETLINK_KOBJECT_UEVENT` that hears,
/// from now on, every announcement `matcher` may match and no other
/// ([`restrict`]); its calls wait as `waiting` says. No privilege is needed
/// to listen.
///
/// # Errors
///
/// What the kernel answered: `EPROTONOSUPPORT` for one without netlink,
/// `ENOMEM` where the socket's memory holds no such filter ([`restrict`]).
pub fn listen(waiting: Waiting, matcher: &Matcher<'_>) -> Result<OwnedFd, Errno> {
    let socket = super::socket(KOBJECT_UEVENT, waiting)?;
    restrict(&socket, matcher)?;
    crate::net::bind(&socket, &SocketAddrNetlink::new(0, KERNEL_GROUP))?;
    Ok(socket)
}

/// Why a drain of a socket of announcements stopped short.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Unheard {
    /// The socket ended ([`Heard::Ended`]).
    #[error("the announcements ended")]
    Ended,
    /// It could not be read.
    #[error("the announcements could not be read")]
    Failed(#[source] Errno),
}

/// The least time a listener leaves between two rounds its announcements
/// make due: once a drain made one due ([`Spacing::kept`]), the socket is
/// left unread until the time passes ([`Spacing::held`]), and whatever came
/// meanwhile is one drain, one round. A sender that floods the group --
/// with announcements a matcher matches, or with what no reader can place,
/// which counts for every matcher -- so makes at most one round each
/// spacing, never one each announcement; what the socket's buffer cannot
/// hold meanwhile is lost (`ENOBUFS`), which is one more reason for the
/// same round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spacing {
    least: Duration,
    last: Option<Instant>,
}

impl Spacing {
    /// A spacing of `least`, no round made yet.
    #[must_use]
    pub const fn new(least: Duration) -> Self {
        Self { least, last: None }
    }

    /// How long, at `now`, the socket is still left unread; `None` where
    /// it is read.
    #[must_use]
    pub fn held(&self, now: Instant) -> Option<Duration> {
        let since = now.saturating_duration_since(self.last?);
        self.least.checked_sub(since).filter(|left| !left.is_zero())
    }

    /// A round the announcements made due at `now`.
    pub fn kept(&mut self, now: Instant) {
        self.last = Some(now);
    }
}

/// A group's datagrams as its reader reads them -- the kernel's
/// ([`KernelGroup`]) and udev's -- for the one walk of a queue
/// ([`for_each_received`]) and the one drain ([`drained`]).
pub(super) trait Group {
    /// What a receive answers: the datagram's length and what else the
    /// group's reader asks of it.
    type Received;

    /// What one read heard, its bytes borrowed from the buffer.
    type Heard<'b>;

    /// What a read that answered `received`, its bytes put in `buffer`,
    /// heard; none where none was queued.
    ///
    /// # Errors
    ///
    /// The kernel's answer, where it is no datagram, a loss or nothing
    /// queued.
    fn heard(
        received: Result<Self::Received, Errno>,
        buffer: &[u8],
    ) -> Result<Option<Self::Heard<'_>>, Errno>;

    /// What `heard` is to a drain.
    fn judged<'h>(heard: &'h Self::Heard<'_>) -> Judged<'h>;
}

/// What one datagram heard is to a drain.
pub(super) enum Judged<'h> {
    /// An announcement read, which each matcher judges.
    Read(&'h dyn Described),
    /// Lost, or not read: it may have been any matcher's.
    Unknown,
    /// Passed over unread: another sender's.
    Passed,
    /// The end of the datagrams.
    Ended,
}

/// The kernel's own group.
struct KernelGroup;

impl Group for KernelGroup {
    type Received = (usize, usize);
    type Heard<'b> = Heard<'b>;

    fn heard(
        received: Result<(usize, usize), Errno>,
        buffer: &[u8],
    ) -> Result<Option<Heard<'_>>, Errno> {
        heard(received, buffer)
    }

    fn judged<'h>(heard: &'h Heard<'_>) -> Judged<'h> {
        match heard {
            Heard::Announced(announcement) => Judged::Read(announcement),
            Heard::Refused(_) | Heard::Lost => Judged::Unknown,
            Heard::Ended => Judged::Ended,
        }
    }
}

/// Every announcement `socket` has queued read into `buffer` without
/// waiting, and judged by `matchers`: for each of them, whether one it
/// matches was heard -- or one lost or not read, which may have been.
///
/// # Errors
///
/// [`Unheard::Ended`] where the socket ended, and [`Unheard::Failed`]
/// where it could not be read.
pub fn drain<const N: usize>(
    socket: impl AsFd,
    buffer: &mut [u8],
    matchers: [&Matcher<'_>; N],
) -> Result<[bool; N], Unheard> {
    drained::<KernelGroup, N>(
        |buffer| crate::net::recv(&socket, buffer, RecvFlags::DONTWAIT | RecvFlags::TRUNC),
        buffer,
        matchers,
    )
}

/// What a drain says of the datagrams `receive` hands, read into `buffer`
/// as `G`'s reader reads them and judged by `matchers`.
pub(super) fn drained<G: Group, const N: usize>(
    receive: impl FnMut(&mut [u8]) -> Result<G::Received, Errno>,
    buffer: &mut [u8],
    matchers: [&Matcher<'_>; N],
) -> Result<[bool; N], Unheard> {
    let mut matched = [false; N];
    let mut ended = false;
    for_each_received::<G>(receive, buffer, |heard| match G::judged(heard) {
        Judged::Read(described) => {
            for (one, matcher) in matched.iter_mut().zip(matchers) {
                *one |= matcher.matches(described);
            }
        }
        Judged::Unknown => matched = [true; N],
        Judged::Passed => {}
        Judged::Ended => ended = true,
    })
    .map_err(Unheard::Failed)?;
    if ended {
        return Err(Unheard::Ended);
    }
    Ok(matched)
}

/// Hands `each` what every datagram `socket` has queued is, read into
/// `buffer`, one after the other in the order they came, until none is
/// left or the socket ended, without waiting.
///
/// # Errors
///
/// What the kernel answered, but `EAGAIN`, which ends the queue, and
/// `ENOBUFS`, which is [`Heard::Lost`] and read on: `ENOTSOCK` for no
/// socket. What was handed before it stays handed.
pub fn for_each_queued(
    socket: impl AsFd,
    buffer: &mut [u8],
    each: impl FnMut(&Heard<'_>),
) -> Result<(), Errno> {
    for_each_received::<KernelGroup>(
        |buffer| crate::net::recv(&socket, buffer, RecvFlags::DONTWAIT | RecvFlags::TRUNC),
        buffer,
        each,
    )
}

/// Hands `each` what every datagram `receive` hands is, as `G`'s reader
/// reads it from `buffer` -- one a call --, until it says none is left, the
/// datagrams ended or it fails.
pub(super) fn for_each_received<G: Group>(
    mut receive: impl FnMut(&mut [u8]) -> Result<G::Received, Errno>,
    buffer: &mut [u8],
    mut each: impl FnMut(&G::Heard<'_>),
) -> Result<(), Errno> {
    loop {
        let received = receive(&mut *buffer);
        let Some(heard) = G::heard(received, buffer)? else {
            return Ok(());
        };
        each(&heard);
        if matches!(G::judged(&heard), Judged::Ended) {
            return Ok(());
        }
    }
}

/// What a read of `recv(2)` that answered `received`, its bytes put in
/// `buffer`, heard.
fn heard(
    received: Result<(usize, usize), Errno>,
    buffer: &[u8],
) -> Result<Option<Heard<'_>>, Errno> {
    match received {
        Ok((0, _)) => Ok(Some(Heard::Ended)),
        Ok((put, came)) if came > put => Ok(Some(Heard::Lost)),
        Ok((put, _)) => Ok(Some(
            Announcement::read(&buffer[..put]).map_or_else(Heard::Refused, Heard::Announced),
        )),
        Err(Errno::NOBUFS) => Ok(Some(Heard::Lost)),
        Err(Errno::AGAIN) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixDatagram, UnixStream};
    use std::time::{Duration, Instant};

    use atomos_syscall_process::Errno;
    use atomos_testkit::uevent::announcement;
    use proptest::prelude::{any, prop, prop_assert, prop_assert_eq, proptest};

    use super::{Action, Announcement, Heard, LONGEST, Matcher, Refusal, Spacing, Unheard};
    use crate::net::Waiting;
    use crate::net::filter::Instruction;

    /// Matchers as the listeners compose them, each with whether the
    /// kernel keeps exactly what it matches: all but one that asks a
    /// field's value.
    const MATCHERS: [(Matcher<'static>, bool); 6] = [
        (Matcher::Subsystem(&[b"usb", b"thunderbolt"]), true),
        (
            Matcher::Any(&[
                Matcher::Subsystem(&[b"hwmon"]),
                Matcher::Under(b"/devices/system/edac/"),
            ]),
            true,
        ),
        (
            Matcher::All(&[
                Matcher::Any(&[
                    Matcher::Subsystem(&[b"hwmon"]),
                    Matcher::Under(b"/devices/system/edac/"),
                ]),
                Matcher::Action(&[Action::Add, Action::Remove, Action::Move]),
            ]),
            true,
        ),
        (Matcher::Subsystem(&[b"power_supply"]), true),
        (
            Matcher::Any(&[
                Matcher::Action(&[Action::Add]),
                Matcher::All(&[
                    Matcher::Subsystem(&[b"block"]),
                    Matcher::Action(&[Action::Change]),
                ]),
            ]),
            true,
        ),
        (
            Matcher::All(&[
                Matcher::Subsystem(&[b"usb"]),
                Matcher::Action(&[Action::Add]),
                Matcher::Field("DEVTYPE", b"usb_device"),
            ]),
            false,
        ),
    ];

    /// Verifies: REQ-NETLINK-13. Technique: boundary. Oracle: specification.
    /// A spacing leaves the socket unread from a round on for its time,
    /// and no longer: read before any round, held for what is left of it
    /// just after, read again at its end and past it.
    #[test]
    fn a_spacing_holds_the_socket_for_its_time_after_a_round_and_no_longer() {
        let least = Duration::from_millis(250);
        let start = Instant::now();
        let mut spacing = Spacing::new(least);
        assert_eq!(spacing.held(start), None);
        spacing.kept(start);
        assert_eq!(spacing.held(start), Some(least));
        let early = start + Duration::from_millis(100);
        assert_eq!(spacing.held(early), Some(Duration::from_millis(150)));
        assert_eq!(spacing.held(start + least), None);
        assert_eq!(spacing.held(start + 2 * least), None);
        // A clock read before the round: all of it left.
        let mut later = Spacing::new(least);
        later.kept(early);
        assert_eq!(later.held(start), Some(least));
    }

    #[test]
    fn a_disk_s_announcement_reads_as_the_kernel_wrote_it() {
        // As `udevadm monitor --kernel --property` shows a virtio disk
        // hot-added to a guest of Debian's 6.12.
        let message = announcement(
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
            let message = announcement(action.word(), "/devices/virtual/net/lo", "net", &[]);
            assert_eq!(
                Announcement::read(&message).map(|read| read.action()),
                Ok(action)
            );
        }
        let message = announcement("added", "/devices/virtual/net/lo", "net", &[]);
        assert_eq!(Announcement::read(&message), Err(Refusal::Header));
    }

    #[test]
    fn what_the_kernel_never_sends_is_refused_with_why() {
        let whole = announcement("change", "/devices/LNXSYSTM:00/AC", "power_supply", &[]);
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

    #[test]
    fn a_read_says_an_announcement_a_refusal_a_loss_an_end_or_nothing() {
        let (sent, heard) = UnixDatagram::pair().expect("a pair");
        heard.set_nonblocking(true).expect("not waiting");
        let heard = OwnedFd::from(heard);
        let mut buffer = vec![0_u8; LONGEST];
        let queued = |socket: &OwnedFd, buffer: &mut [u8]| {
            let mut said = Vec::new();
            let read = super::for_each_queued(socket, buffer, |heard| {
                said.push(match heard {
                    Heard::Announced(announcement) => format!("{:?}", announcement.devpath()),
                    other => format!("{other:?}"),
                });
            });
            (said, read)
        };
        assert_eq!(queued(&heard, &mut buffer), (vec![], Ok(())));
        let disk = announcement("add", "/devices/virtual/block/loop9", "block", &[]);
        sent.send(&disk).expect("sent");
        sent.send(b"libudev\0").expect("sent");
        sent.send(&vec![b'a'; LONGEST + 1]).expect("sent");
        sent.send(&disk).expect("sent");
        // Longer than the buffer: what it said is not known, so it is lost;
        // what comes after it is read on, in order.
        assert_eq!(
            queued(&heard, &mut buffer),
            (
                vec![
                    format!("{:?}", b"/devices/virtual/block/loop9"),
                    "Refused(Header)".to_owned(),
                    "Lost".to_owned(),
                    format!("{:?}", b"/devices/virtual/block/loop9"),
                ],
                Ok(())
            )
        );
        // A stream's end is an end, and ends the queue: the socket shut
        // for writing, which a copy of its descriptor in a child another
        // test spawns meanwhile does not keep open, as it would a close.
        let (written, read) = UnixStream::pair().expect("a pair");
        written.shutdown(Shutdown::Write).expect("shut");
        let read = OwnedFd::from(read);
        assert_eq!(
            queued(&read, &mut buffer),
            (vec!["Ended".to_owned()], Ok(()))
        );
        // What is no socket is said by the kernel's answer.
        let (pipe, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"x").expect("written");
        let pipe = OwnedFd::from(pipe);
        assert_eq!(queued(&pipe, &mut buffer), (vec![], Err(Errno::NOTSOCK)));
    }

    #[test]
    fn a_burst_the_socket_s_buffer_ran_over_by_is_lost_and_said_so() {
        // `ENOBUFS`, as the kernel answers once announcements were dropped
        // for want of room -- a burst no unprivileged test can make.
        assert_eq!(super::heard(Err(Errno::NOBUFS), &[]), Ok(Some(Heard::Lost)));
        assert_eq!(super::heard(Err(Errno::AGAIN), &[]), Ok(None));
        assert_eq!(super::heard(Err(Errno::BADF), &[]), Err(Errno::BADF));
        assert_eq!(super::heard(Ok((0, 0)), &[]), Ok(Some(Heard::Ended)));
        assert_eq!(super::heard(Ok((4, 9)), b"add@"), Ok(Some(Heard::Lost)));
    }

    /// What a queue answers to one read: a datagram, or the kernel's error.
    type Answer = Result<Vec<u8>, Errno>;

    /// What `drained` says of a queue that answers `answers` in turn, then
    /// that it holds nothing more, judged by `matchers`.
    fn drained<const N: usize>(
        answers: Vec<Answer>,
        matchers: [&Matcher<'_>; N],
    ) -> Result<[bool; N], Unheard> {
        let mut answers = answers.into_iter();
        let mut buffer = vec![0_u8; LONGEST];
        super::drained::<super::KernelGroup, N>(
            |buffer| {
                // As the kernel receives with `MSG_TRUNC`: what fits put in
                // the buffer, the datagram's whole length answered.
                let message = answers.next().unwrap_or(Err(Errno::AGAIN))?;
                let put = message.len().min(buffer.len());
                buffer[..put].copy_from_slice(&message[..put]);
                Ok((put, message.len()))
            },
            &mut buffer,
            matchers,
        )
    }

    /// Verifies: REQ-NETLINK-13. Technique: partition. Oracle: specification.
    /// A drain's every outcome (netlink(7), recv(2)): announcements judged
    /// by each matcher; a burst lost (`ENOBUFS`), one cut short and one
    /// refused each count for every matcher; nothing queued (`EAGAIN`)
    /// ends it; an empty read is the end, a failure the kernel's answer.
    #[test]
    fn a_drain_says_for_each_matcher_whether_one_it_matches_or_one_lost_was_heard() {
        const USB: Matcher<'_> = Matcher::Subsystem(&[b"usb"]);
        const ADDED: Matcher<'_> = Matcher::Action(&[Action::Add]);
        let usb = || Ok(announcement("change", "/devices/usb1/1-1", "usb", &[]));
        let disk = || {
            Ok(announcement(
                "add",
                "/devices/virtual/block/vdb",
                "block",
                &[],
            ))
        };
        assert_eq!(drained(vec![], [&USB, &ADDED]), Ok([false, false]));
        assert_eq!(drained(vec![usb()], [&USB, &ADDED]), Ok([true, false]));
        assert_eq!(
            drained(vec![disk(), usb()], [&USB, &ADDED]),
            Ok([true, true])
        );
        assert_eq!(drained(vec![disk()], [&USB]), Ok([false]));
        for lost in [
            Err(Errno::NOBUFS),
            Ok(vec![b'a'; LONGEST + 1]),
            Ok(b"libudev\0".to_vec()),
        ] {
            assert_eq!(
                drained(vec![disk(), lost], [&USB, &ADDED]),
                Ok([true, true])
            );
        }
        assert_eq!(
            drained(vec![usb(), Ok(Vec::new()), usb()], [&USB]),
            Err(Unheard::Ended)
        );
        assert_eq!(
            drained(vec![usb(), Err(Errno::BADF)], [&USB]),
            Err(Unheard::Failed(Errno::BADF))
        );
        assert_eq!(Unheard::Ended.to_string(), "the announcements ended");
        assert_eq!(
            Unheard::Failed(Errno::BADF).to_string(),
            "the announcements could not be read"
        );
        // Over a socket, as a caller drains one.
        let (sent, heard) = UnixDatagram::pair().expect("a pair");
        heard.set_nonblocking(true).expect("not waiting");
        sent.send(&disk().expect("bytes")).expect("sent");
        let mut buffer = vec![0_u8; LONGEST];
        assert_eq!(
            super::drain(&heard, &mut buffer, [&USB, &ADDED]),
            Ok([false, true])
        );
        assert_eq!(
            super::drain(&heard, &mut buffer, [&USB, &ADDED]),
            Ok([false, false])
        );
    }

    /// Verifies: REQ-NETLINK-13. Technique: decision-table. Oracle: specification.
    /// Each kind of matcher and their compositions, near misses beside each
    /// rule: a subsystem that only begins like one of the set, a field that
    /// says `SUBSYSTEM=usb` in its value, a path that only begins like a
    /// place, an action of another word, a field's other value.
    #[test]
    fn each_matcher_matches_its_announcements_and_its_near_misses_not() {
        const BUS: Matcher<'_> = Matcher::Subsystem(&[b"usb", b"thunderbolt"]);
        const CONTROLLERS: Matcher<'_> = Matcher::Under(b"/devices/system/edac/");
        const CAME_OR_WENT: Matcher<'_> =
            Matcher::Action(&[Action::Add, Action::Remove, Action::Move]);
        const DEVICE: Matcher<'_> = Matcher::Field("DEVTYPE", b"usb_device");
        const WATCHED: Matcher<'_> = Matcher::Any(&[Matcher::Subsystem(&[b"hwmon"]), CONTROLLERS]);
        const LISTED: Matcher<'_> = Matcher::All(&[WATCHED, CAME_OR_WENT]);
        let bytes = [
            announcement("add", "/devices/usb1/1-1", "usb", &["DEVTYPE=usb_device"]),
            announcement("add", "/devices/domain0/0-0", "thunderbolt", &[]),
            announcement(
                "add",
                "/devices/usb1/1-1/usbmisc/lp0",
                "usbmisc",
                &["NAME=SUBSYSTEM=usb", "DEVTYPE=usb_interface"],
            ),
            announcement("change", "/devices/virtual/hwmon/hwmon2", "hwmon", &[]),
            announcement("add", "/devices/system/edac/mc/mc0", "mc0", &[]),
            announcement("add", "/devices/system/edacs", "edac", &[]),
            announcement("change", "/devices/system/edac", "edac", &[]),
            announcement("change", "/devices/LNXSYSTM:00/BAT0", "power_supply", &[]),
        ];
        let read = bytes
            .each_ref()
            .map(|message| Announcement::read(message).expect("the kernel's form"));
        let [
            usb,
            thunderbolt,
            usbmisc,
            monitor,
            controller,
            edacs,
            edac,
            supply,
        ] = &read;
        for (matcher, matching, missing) in [
            (BUS, vec![usb, thunderbolt], vec![usbmisc, monitor, supply]),
            (CONTROLLERS, vec![controller], vec![edacs, edac, monitor]),
            (
                CAME_OR_WENT,
                vec![usb, controller, edacs],
                vec![monitor, edac, supply],
            ),
            (DEVICE, vec![usb], vec![usbmisc, thunderbolt]),
            (
                WATCHED,
                vec![monitor, controller],
                vec![edacs, edac, supply, usb],
            ),
            (LISTED, vec![controller], vec![monitor, edacs, supply]),
            (Matcher::All(&[]), vec![usb, supply], vec![]),
            (Matcher::Any(&[]), vec![], vec![usb, supply]),
        ] {
            for announcement in matching {
                assert!(
                    matcher.matches(announcement),
                    "{matcher:?}: {announcement:?}"
                );
            }
            for announcement in missing {
                assert!(
                    !matcher.matches(announcement),
                    "{matcher:?}: {announcement:?}"
                );
            }
        }
    }

    /// Whether a socket restricted to `matcher` keeps `message`: sent on a
    /// datagram socket pair, whose sender hands it to the receiver's queue
    /// -- through its filter -- within the send.
    fn kept_by(matcher: &Matcher<'_>, message: &[u8]) -> bool {
        let (sent, heard) = UnixDatagram::pair().expect("a pair");
        heard.set_nonblocking(true).expect("not waiting");
        super::restrict(&heard, matcher).expect("restricted");
        sent.send(message).expect("sent");
        let mut buffer = vec![0_u8; LONGEST];
        match heard.recv(&mut buffer) {
            Ok(length) => {
                assert_eq!(&buffer[..length], message);
                true
            }
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
                false
            }
        }
    }

    /// Verifies: REQ-SYSCALL-127. Technique: decision-table. Oracle: observation.
    /// The program the kernel runs on each announcement before it is
    /// queued keeps what the matcher matches, drops what it does not, and
    /// keeps what it cannot place: a header past the words it looks
    /// through, `SUBSYSTEM` not where the kernel's order puts it, too few
    /// bytes past it, a field's value, a comparison too long for its jumps.
    #[test]
    fn the_kernel_keeps_for_a_listener_what_its_matcher_may_match_and_drops_the_rest() {
        const WATCHED: Matcher<'_> = Matcher::Any(&[
            Matcher::Subsystem(&[b"hwmon"]),
            Matcher::Under(b"/devices/system/edac/"),
        ]);
        let monitor = announcement(
            "change",
            "/devices/platform/nct6775.656/hwmon/hwmon2",
            "hwmon",
            &[],
        );
        assert!(kept_by(&WATCHED, &monitor));
        for action in Action::ALL {
            let controller = announcement(action.word(), "/devices/system/edac/mc/mc0", "mc0", &[]);
            assert!(kept_by(&WATCHED, &controller), "{action:?}");
        }
        for dropped in [
            announcement("change", "/devices/LNXSYSTM:00/BAT0", "power_supply", &[]),
            announcement("add", "/devices/system/edacs", "edac", &[]),
            announcement("add", "/devices/virtual/hwmon/hwmon9", "hwmo", &[]),
            announcement("add", "/devices/virtual/hwmon/hwmon9", "hwmonx", &[]),
            announcement("add", "/devices/x", "usb", &["NAME=SUBSYSTEM=hwmon"]),
        ] {
            assert!(
                !kept_by(&WATCHED, &dropped),
                "{:?}",
                String::from_utf8_lossy(&dropped)
            );
        }
        // A path longer than the words looked through: kept, as are a
        // header of no `@` where an action's would stand and `SUBSYSTEM`
        // after another field, both no announcement of the kernel's.
        let deep = format!("/devices/{}", "a/".repeat(260));
        assert!(kept_by(
            &WATCHED,
            &announcement("add", &deep, "power_supply", &[])
        ));
        assert!(kept_by(
            &WATCHED,
            b"plugged@/devices/x\0ACTION=add\0SUBSYSTEM=usb\0"
        ));
        assert!(kept_by(
            &WATCHED,
            b"add@/x\0ACTION=add\0DEVPATH=/x\0SEQNUM=1\0SUBSYSTEM=usb\0"
        ));
        // Too few bytes past `SUBSYSTEM=` for the longest name and its NUL,
        // and its start past the end: kept.
        let named = Matcher::Subsystem(&[b"a_subsystem_of_a_long_name_indeed"]);
        assert!(kept_by(&named, &announcement("add", "/x", "usb", &[])));
        assert!(kept_by(&named, b"add@/devices/a/long/path\0ACTION=add\0"));
        // A field's value, which stands nowhere fixed: kept.
        let device = Matcher::All(&[
            Matcher::Subsystem(&[b"usb"]),
            Matcher::Field("DEVTYPE", b"x"),
        ]);
        assert!(kept_by(
            &device,
            &announcement("add", "/x", "usb", &["DEVTYPE=y"])
        ));
        assert!(!kept_by(
            &device,
            &announcement("add", "/x", "block", &["DEVTYPE=x"])
        ));
        // A start too long for one comparison's jumps: kept.
        let far = [b'/'; 600];
        let under = Matcher::Under(&far);
        assert!(kept_by(&under, &announcement("add", "/x", "usb", &[])));
        // Actions, each placed by its word.
        let added = Matcher::Action(&[Action::Add, Action::Offline]);
        assert!(kept_by(&added, &announcement("add", "/x", "usb", &[])));
        assert!(kept_by(&added, &announcement("offline", "/x", "cpu", &[])));
        assert!(!kept_by(&added, &announcement("online", "/x", "cpu", &[])));
        assert!(!kept_by(
            &Matcher::Any(&[]),
            &announcement("add", "/x", "usb", &[])
        ));
        assert!(kept_by(
            &Matcher::All(&[]),
            &announcement("add", "/x", "usb", &[])
        ));
    }

    /// Verifies: REQ-SYSCALL-127. Technique: boundary. Oracle: observation.
    /// A matcher's program fits the kernel's 4,096 instructions, and one
    /// that would not keeps everything, which the kernel takes too.
    #[test]
    fn a_matcher_too_large_for_the_kernel_keeps_everything() {
        let long = [b'/'; 400];
        let unders = [Matcher::Under(&long); 12];
        let large = Matcher::Any(&unders);
        assert_eq!(large.program(), [Instruction::accept()]);
        assert!(kept_by(&large, &announcement("add", "/x", "usb", &[])));
        let all = Matcher::Any(&[
            Matcher::Subsystem(&[b"usb", b"thunderbolt", b"power_supply", b"hwmon", b"block"]),
            Matcher::Under(b"/devices/system/edac/"),
            Matcher::Action(&Action::ALL),
        ]);
        assert!(all.program().len() <= crate::net::filter::LONGEST);
        assert!(all.program().len() > 1600, "{}", all.program().len());
    }

    #[test]
    fn the_kernel_s_group_is_joined_without_privilege_with_its_filter() {
        // The longest program a matcher of the subsystem makes, taken by
        // the kernel for a netlink socket and held in its memory.
        let all = Matcher::Any(&[
            Matcher::Subsystem(&[b"usb", b"thunderbolt", b"power_supply", b"hwmon", b"block"]),
            Matcher::Under(b"/devices/system/edac/"),
            Matcher::Action(&Action::ALL),
        ]);
        let socket = super::listen(Waiting::Returns, &all).expect("a socket in the kernel's group");
        let mut buffer = vec![0_u8; LONGEST];
        // Nothing waits, or an announcement this machine just made, read.
        let mut heard = Vec::new();
        let read =
            super::for_each_queued(&socket, &mut buffer, |one| heard.push(format!("{one:?}")));
        assert_eq!(read, Ok(()));
        heard.retain(|one| !one.starts_with("Announced(") && one != "Lost");
        assert!(heard.is_empty(), "{heard:?}");
        // Its filter is locked: no other takes its place.
        let everything =
            crate::net::filter::Filter::new(&[Instruction::accept()]).expect("a filter");
        assert_eq!(
            crate::net::filter::attach_and_lock(&socket, &everything),
            Err(Errno::PERM)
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

        /// Verifies: REQ-NETLINK-13. Technique: property. Oracle: specification.
        /// Every announcement written to a socket is handed over by the
        /// walk of its queue, whole, in the order it was written.
        #[test]
        fn a_queue_hands_over_every_announcement_written_in_order(
            written in prop::collection::vec(
                (0..Action::ALL.len(), prop::collection::vec(1_u8.., 0..48), "[a-z_]{1,12}"),
                0..8,
            ),
        ) {
            let (sent, heard) = UnixDatagram::pair().expect("a pair");
            heard.set_nonblocking(true).expect("not waiting");
            let mut messages = Vec::new();
            for (action, devpath, subsystem) in &written {
                let mut path = b"/".to_vec();
                path.extend(devpath);
                let mut message = Action::ALL[*action].word().as_bytes().to_vec();
                message.push(b'@');
                message.extend(&path);
                message.push(0);
                let fields: [(&[u8], &[u8]); 4] = [
                    (b"ACTION", Action::ALL[*action].word().as_bytes()),
                    (b"DEVPATH", &path),
                    (b"SUBSYSTEM", subsystem.as_bytes()),
                    (b"SEQNUM", b"7"),
                ];
                for (key, value) in fields {
                    message.extend([key, b"=", value, b"\0"].concat());
                }
                sent.send(&message).expect("sent");
                messages.push(message);
            }
            let expected: Vec<String> = messages
                .iter()
                .map(|message| {
                    let read = Announcement::read(message).expect("the kernel's form");
                    format!("{:?}", Heard::Announced(read))
                })
                .collect();
            let mut buffer = vec![0_u8; LONGEST];
            let mut handed = Vec::new();
            super::for_each_queued(&heard, &mut buffer, |one| handed.push(format!("{one:?}")))
                .expect("drained");
            prop_assert_eq!(handed, expected);
        }

        /// Verifies: REQ-SYSCALL-127. Technique: property, differential. Oracle: observation.
        /// The kernel, running a matcher's program on an announcement in
        /// its form, keeps every one the matcher matches; of a matcher that
        /// asks no field's value, exactly those, wherever its header ends
        /// within the words the program looks through.
        #[test]
        fn the_kernel_keeps_exactly_what_a_matcher_matches(
            action in 0..Action::ALL.len(),
            place in 0_usize..4,
            rest in "[a-z0-9/:._-]{0,40}",
            subsystem in 0_usize..8,
            between in prop::collection::vec(0_usize..4, 0..3),
            matcher in 0_usize..MATCHERS.len(),
        ) {
            const PLACES: [&str; 4] = ["/devices/system/edac/", "/devices/system/edacs", "/devices/usb1/", "/"];
            const SUBSYSTEMS: [&str; 8] =
                ["usb", "usbmisc", "thunderbolt", "hwmon", "hwmo", "power_supply", "block", "mc0"];
            const BETWEEN: [&str; 4] =
                ["NAME=SUBSYSTEM=usb", "DEVTYPE=usb_device", "DEVTYPE=disk", "MODALIAS=usb:ic08"];
            let devpath = format!("{}{rest}", PLACES[place]);
            let between: Vec<&str> = between.iter().map(|field| BETWEEN[*field]).collect();
            let message = announcement(Action::ALL[action].word(), &devpath, SUBSYSTEMS[subsystem], &between);
            let read = Announcement::read(&message).expect("the kernel's form");
            let (matcher, exact) = MATCHERS[matcher];
            let kept = kept_by(&matcher, &message);
            prop_assert!(kept || !matcher.matches(&read), "{matcher:?}");
            if exact {
                prop_assert_eq!(kept, matcher.matches(&read), "{:?}", matcher);
            }
        }
    }

    mod database {
        use std::collections::BTreeMap;

        use proptest::prelude::{Strategy as _, prop, prop_assert_eq, proptest};

        use super::super::{DATABASE, DatabaseRefusal, Record, key_and_value, record_path};

        /// A USB stick's partition as systemd 257's udev writes its record
        /// (`device_update_db`): its links, their priority, when it was
        /// first handled, its properties, its tags and the record's version.
        const STICK: &[u8] = b"S:disk/by-uuid/1A2B-3C4D\n\
            S:disk/by-label/FOTOS\n\
            S:disk/by-id/usb-Generic_Flash_Disk_7E1A-0:0-part1\n\
            L:0\n\
            I:9318204\n\
            E:ID_FS_LABEL=FOTOS\n\
            E:ID_FS_LABEL_ENC=FOTOS\n\
            E:ID_FS_UUID=1A2B-3C4D\n\
            E:ID_FS_VERSION=FAT32\n\
            E:ID_FS_TYPE=vfat\n\
            E:ID_FS_USAGE=filesystem\n\
            E:ID_BUS=usb\n\
            E:ID_PART_ENTRY_SCHEME=dos\n\
            G:systemd\n\
            Q:systemd\n\
            V:1\n";

        /// Verifies: REQ-NETLINK-50. Technique: partition. Oracle: specification.
        /// Each kind of line a record holds -- a link, a priority, a time, a
        /// property, a tag, the version -- and a letter no udev writes yet:
        /// the properties are read, in udev's order, and the time of its
        /// first handling; systemd's
        /// `device_update_db` and `device_read_db_internal_filename`.
        #[test]
        fn a_stick_s_record_reads_its_properties_in_udev_s_order() {
            let record = Record::read(STICK).expect("a record");
            assert_eq!(
                record.first_handled(),
                Some(9_318_204),
                "when it was first handled"
            );
            assert_eq!(
                Record::read(b"E:A=1\n").expect("read").first_handled(),
                None
            );
            assert_eq!(record.property("ID_FS_TYPE"), Some(&b"vfat"[..]));
            assert_eq!(record.property("ID_FS_LABEL"), Some(&b"FOTOS"[..]));
            assert_eq!(record.property("ID_FS_USAGE"), Some(&b"filesystem"[..]));
            assert_eq!(record.property("DEVNAME"), None);
            assert_eq!(record.properties().len(), 8);
            assert_eq!(record.properties()[0], (&b"ID_FS_LABEL"[..], &b"FOTOS"[..]));
            assert_eq!(
                record.properties()[7],
                (&b"ID_PART_ENTRY_SCHEME"[..], &b"dos"[..])
            );
            let newer = Record::read(b"E:A=1\nZ:what a newer udev keeps\nE:B=c=d\n").expect("read");
            assert_eq!(newer.property("B"), Some(&b"c=d"[..]), "an = in a value");
            assert_eq!(newer.properties().len(), 2);
            assert_eq!(Record::read(b""), Ok(Record::default()), "an empty record");
            assert_eq!(
                Record::read(b"E:EMPTY=\n").expect("read").property("EMPTY"),
                Some(&b""[..])
            );
        }

        /// Verifies: REQ-NETLINK-50. Technique: partition, boundary-value. Oracle: specification.
        /// What udev never writes, each refused with why: a record cut short
        /// anywhere inside its last line, a NUL, a line of no letter or no
        /// `:`, an empty line, a property that is no `KEY=VALUE`, a key
        /// given twice.
        #[test]
        fn what_udev_never_writes_is_refused_with_why() {
            assert_eq!(
                Record::read(&STICK[..STICK.len() - 1]),
                Err(DatabaseRefusal::Unterminated)
            );
            assert_eq!(Record::read(b"E:A=1"), Err(DatabaseRefusal::Unterminated));
            assert_eq!(
                Record::read(b"E:A=1\nE:B=\0\n"),
                Err(DatabaseRefusal::Nul { index: 1 })
            );
            for (line, index) in [
                (&b"E\n"[..], 0),
                (b"E:A=1\n\n", 1),
                (b"EA=1\n", 0),
                (b":A=1\n", 0),
                (b"1:A=1\n", 0),
                (b"\xc3\x89:A=1\n", 0),
            ] {
                assert_eq!(
                    Record::read(line),
                    Err(DatabaseRefusal::Line { index }),
                    "{line:?}"
                );
            }
            assert_eq!(
                Record::read(b"S:x\nE:NOVALUE\n"),
                Err(DatabaseRefusal::Property { index: 1 })
            );
            assert_eq!(
                Record::read(b"E:=value\n"),
                Err(DatabaseRefusal::Property { index: 0 })
            );
            assert_eq!(
                Record::read(b"E:ID_FS_TYPE=vfat\nG:x\nE:ID_FS_TYPE=jfs\n"),
                Err(DatabaseRefusal::Repeated { index: 2 })
            );
            assert_eq!(
                DatabaseRefusal::Repeated { index: 2 }.to_string(),
                "line 2 of a record of udev's database gives a property's key again"
            );
            for (record, index) in [
                (&b"I:12a\n"[..], 0),
                (b"I:\n", 0),
                (b"I:-1\n", 0),
                (b"I:99999999999999999999\n", 0),
                (b"I:1\nE:A=1\nI:2\n", 2),
            ] {
                assert_eq!(
                    Record::read(record),
                    Err(DatabaseRefusal::FirstHandled { index }),
                    "{}",
                    String::from_utf8_lossy(record)
                );
            }
        }

        /// Verifies: REQ-NETLINK-50. Technique: partition. Oracle: specification.
        /// A block device's record is named by its numbers below udev's
        /// database, as systemd's `device_get_device_id` names it (`b8:17`),
        /// and a field is read by the one reader of `KEY=VALUE`.
        #[test]
        fn a_block_device_s_record_is_named_by_its_numbers() {
            assert_eq!(DATABASE, "/run/udev/data");
            assert_eq!(record_path(8, 17), "/run/udev/data/b8:17");
            assert_eq!(record_path(179, 0), "/run/udev/data/b179:0");
            assert_eq!(key_and_value(b"A=b=c"), Some((&b"A"[..], &b"b=c"[..])));
            assert_eq!(key_and_value(b"=b"), None);
            assert_eq!(key_and_value(b"A"), None);
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            /// Verifies: REQ-NETLINK-50. Technique: property. Oracle: invariant.
            /// A record written as udev writes one from any properties --
            /// keys of any bytes but `=`, a NUL and a newline, values of any
            /// but the last two -- among lines of the other letters, and
            /// the time of its first handling or none, reads back the same
            /// properties in the same order, and the same time.
            #[test]
            fn any_record_udev_could_write_reads_back_its_properties(
                properties in prop::collection::btree_map(
                    prop::collection::vec(prop::num::u8::ANY.prop_filter(
                        "a key's byte",
                        |byte| ![b'=', 0, b'\n'].contains(byte),
                    ), 1..16),
                    prop::collection::vec(prop::num::u8::ANY.prop_filter(
                        "a value's byte",
                        |byte| ![0, b'\n'].contains(byte),
                    ), 0..32),
                    0..12,
                ),
                others in prop::collection::vec(
                    (
                        prop::sample::select(vec![b'S', b'L', b'G', b'Q', b'V', b'W']),
                        prop::collection::vec(prop::num::u8::ANY.prop_filter(
                            "an entry's byte",
                            |byte| ![0, b'\n'].contains(byte),
                        ), 0..24),
                    ),
                    0..6,
                ),
                first_handled in prop::option::of(prop::num::u64::ANY),
            ) {
                let properties: BTreeMap<Vec<u8>, Vec<u8>> = properties;
                let mut written = Vec::new();
                if let Some(first_handled) = first_handled {
                    written.extend(format!("I:{first_handled}\n").bytes());
                }
                for ((letter, entry), (key, value)) in others.iter().zip(&properties) {
                    written.extend([*letter, b':']);
                    written.extend(entry);
                    written.push(b'\n');
                    written.extend(b"E:");
                    written.extend(key);
                    written.push(b'=');
                    written.extend(value);
                    written.push(b'\n');
                }
                for (key, value) in properties.iter().skip(others.len()) {
                    written.extend(b"E:");
                    written.extend(key);
                    written.push(b'=');
                    written.extend(value);
                    written.push(b'\n');
                }
                let record = Record::read(&written).expect("a record udev could write");
                prop_assert_eq!(record.first_handled(), first_handled);
                prop_assert_eq!(record.properties().len(), properties.len());
                for ((key, value), (read_key, read_value)) in properties.iter().zip(record.properties()) {
                    prop_assert_eq!(&key[..], *read_key);
                    prop_assert_eq!(&value[..], *read_value);
                }
            }
        }
    }
}
