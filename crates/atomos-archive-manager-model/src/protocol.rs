// SPDX-License-Identifier: GPL-3.0-or-later

//! The protocol the engine speaks with its archive reader,
//! `atomos-archive-reader` (decision 0114 as amended 2026-12-20, decision
//! 0139): fixed binary messages, each one datagram of a `SOCK_SEQPACKET`
//! socket, at most [`MAXIMUM_MESSAGE`] bytes.
//!
//! The reader is handed the archive as a read-only descriptor and parses
//! it; the engine parses nothing of the archive and reads only these
//! messages, each of a fixed layout whose every field is bounded before it
//! is used. A datagram is a message or nothing: the socket keeps the
//! boundaries, and a message longer than the bound is refused by the one
//! channel of the desktop's helpers before a byte of it is read
//! (`atomos_confinement::channel`, decision 0350), each side reading the
//! other's by its kind of message: [`Requests`], [`Answers`].
//!
//! A request is a message of its own. A message of the reader's holds one
//! answer or more, back to back ([`Answer::read_message`]): each answer
//! ends where its fields do -- data and a failure's detail carry their
//! length -- so that the many small answers of a listing, or of an
//! extraction of small files, cross the channel in few messages rather
//! than one each (measurement 0195). An answer never spans two messages.
//!
//! # The messages
//!
//! Every integer is little-endian; the first byte names the message.
//!
//! The engine's requests ([`Request`]):
//!
//! - `0x01` **List**: the entries' bound, a `u64`, and the format the
//!   archive's name says, its container's and its compression's codes, or
//!   two bytes `0xff` where it says none. The reader reads the
//!   archive through and answers its [`Answer::Format`], then an
//!   [`Answer::Member`] for each entry -- at most the bound, beyond which it
//!   fails with [`Failure::TooManyEntries`] -- with [`Answer::Progress`]
//!   between them, and [`Answer::Listed`].
//! - `0x02` **Choose**: up to [`MAXIMUM_CHOSEN`] entries' places, `u64`s,
//!   rising across every Choose of one read.
//! - `0x03` **Read**: the [`Mode`], a byte, and the archive's format as
//!   its listing said, its container's and its compression's codes. The
//!   reader reads the entries
//!   chosen in the archive's order: for each an [`Answer::Begin`], its data
//!   as [`Answer::Data`] -- decoded, or none where only checked -- and an
//!   [`Answer::End`] once the data is whole and its checks hold; a ZIP
//!   entry to be copied as it is stored is an [`Answer::Stored`] alone.
//!   Then [`Answer::Done`], and the choice is empty again.
//!
//! The reader's answers ([`Answer`]) are `0x81` and up; any of them may be
//! an [`Answer::Failed`], after which the reader answers nothing more
//! until the next request.
//!
//! A reader that a hostile archive took over writes what it likes: the
//! engine refuses a message that does not read here, as much as one that
//! reads but is out of turn, and ends that reader (`reading`).
//!
//! The engine reads a message's answers one at a time where it received
//! them ([`Answer::read_at`]), and an [`Answer::Data`] borrows its bytes
//! from the message, so that the engine writes an entry's data from the
//! message the kernel copied it into and copies it no further (measurement
//! 0195). An answer that does not read ends the reader where the engine
//! comes to it, and with it the work the message was for: what the
//! message's answers before it gave -- members, data in a file staged --
//! is dropped with the work, as it is at any other failure of the reader.

use std::fmt;

use atomos_archive::zip::{self, Encryption, Method, Stored, System};
use atomos_confinement::channel::Messages;
use atomos_syscall::fs::FileType;

use crate::format::{Compression, Container, Format};
use crate::time::{Civil, Modified};

/// The bytes of a message at most: a datagram the reader writes and the
/// engine reads whole.
pub const MAXIMUM_MESSAGE: usize = 64 << 10;

/// The places one Choose carries at most: what fits a message after its
/// tag.
pub const MAXIMUM_CHOSEN: usize = (MAXIMUM_MESSAGE - 1) / 8;

/// The bytes of an entry's name or link a [`Answer::Member`] carries at
/// most: a longer one is cut there, its whole length said beside it, and
/// refused by the engine as too long. Twice the one bound of a member's
/// name ([`atomos_archive::name::NAME_BYTES`], Linux's `PATH_MAX`), so that
/// a name within the engine's own limit always arrives whole.
pub const MAXIMUM_NAME: usize = 2 * atomos_archive::name::NAME_BYTES;

/// The bytes of a failure's detail at most: what the reader says of a
/// damaged archive, cut at a character's boundary.
pub const MAXIMUM_DETAIL: usize = 1 << 10;

/// The first byte of an [`Answer::Data`], before its length, a `u16`: a
/// reader writes its data after them in a buffer of its own, rather than
/// through [`Answer::bytes`], which copies it.
pub const DATA: u8 = 0x86;

/// The bytes of data an [`Answer::Data`] carries at most: what fits a
/// message after its tag and its length.
pub const MAXIMUM_DATA: usize = MAXIMUM_MESSAGE - 3;

/// A request of the engine's.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Request {
    /// List the archive, at most `entries` of them.
    List {
        /// The entries' bound.
        entries: u64,
        /// The format the archive's name says, where it says one: what
        /// tells raw LZMA, which has no magic number, and a tar archive
        /// holding nothing, whose first block is its end. The reader is
        /// handed a descriptor, and knows no name.
        named: Option<Format>,
    },
    /// Choose the entries at these places for the next read.
    Choose {
        /// Their places, rising: 1 to [`MAXIMUM_CHOSEN`] of them.
        positions: Vec<u64>,
    },
    /// Read the entries chosen.
    Read {
        /// How.
        mode: Mode,
        /// The archive's format, as its listing said: a reader started
        /// after the one that listed it -- that one ended -- reads it
        /// without telling it again.
        format: Format,
    },
}

/// How a read hands on the entries chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Their data, decoded and checked.
    Decoded,
    /// Their data decoded and checked, and none of it sent: a test of
    /// the archive's integrity.
    Checked,
    /// A ZIP archive's entries as they are stored, for a copy: their
    /// records, and no data.
    Stored,
}

impl Mode {
    /// Every mode, in the order of its code.
    pub(crate) const ALL: [Self; 3] = [Self::Decoded, Self::Checked, Self::Stored];

    /// Its byte.
    #[must_use]
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Decoded => 0,
            Self::Checked => 1,
            Self::Stored => 2,
        }
    }
}

/// What an entry is, as the reader says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemberKind {
    /// A regular file.
    File,
    /// A folder.
    Folder,
    /// A symbolic link; its link is the target.
    SymbolicLink,
    /// A hard link; its link is the name of the entry it links.
    HardLink,
    /// A device, a pipe or another special file.
    Special,
}

impl MemberKind {
    /// Every kind, in the order of its code.
    pub(crate) const ALL: [Self; 5] = [
        Self::File,
        Self::Folder,
        Self::SymbolicLink,
        Self::HardLink,
        Self::Special,
    ];

    /// Its byte.
    #[must_use]
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::File => 0,
            Self::Folder => 1,
            Self::SymbolicLink => 2,
            Self::HardLink => 3,
            Self::Special => 4,
        }
    }
}

/// Bytes the reader read from an archive -- a name, a link -- with their
/// whole length: at most [`MAXIMUM_NAME`] of them are carried, and a longer
/// one is cut.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Named {
    /// Its bytes, the first [`MAXIMUM_NAME`] at most.
    pub bytes: Vec<u8>,
    /// Its whole length.
    pub length: u64,
}

impl Named {
    /// `bytes`, cut where they are longer than a message carries.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes[..bytes.len().min(MAXIMUM_NAME)].to_vec(),
            length: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        }
    }

    /// Whether it was cut.
    #[must_use]
    pub(crate) fn is_cut(&self) -> bool {
        u64::try_from(self.bytes.len()) != Ok(self.length)
    }
}

/// One entry, as the reader read it: nothing of it is checked by the
/// reader that the engine does not check again.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Member {
    /// Its place in the archive, from 0.
    pub position: u64,
    /// What it is.
    pub kind: MemberKind,
    /// Its name, as its archive writes it, a ZIP archive's in UTF-8.
    pub name: Named,
    /// Its link's target or original; empty for other kinds.
    pub link: Named,
    /// Its size, where the archive says it.
    pub size: Option<u64>,
    /// Its size in the archive, where the format compresses each entry.
    pub packed: Option<u64>,
    /// When it was modified, where the archive says it.
    pub modified: Option<Modified>,
    /// Its permission bits, where the archive keeps them.
    pub mode: Option<u32>,
    /// Whether it is encrypted.
    pub encrypted: bool,
}

/// A ZIP entry's record, for a copy as it is stored: its place in the
/// archive, and what the writer copies it by
/// (`atomos_archive::zip::Writer::copy`) -- what its headers say
/// and where its stored bytes are.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Record {
    /// Its place in the archive.
    pub position: u64,
    /// What the writer copies it by.
    pub stored: Stored,
}

/// Why the reader could not do what it was asked.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Failure {
    /// The archive is of no type the reader reads.
    Unsupported,
    /// It cannot be read through: what the reader said of it.
    Damaged {
        /// The reader's words, at most [`MAXIMUM_DETAIL`] bytes.
        detail: String,
    },
    /// It has more entries than the bound.
    TooManyEntries {
        /// The bound.
        limit: u64,
    },
    /// It ends before an entry chosen: it changed since it was listed.
    Changed,
    /// A chosen entry is encrypted, which is not read; or, while the
    /// archive is listed, its names are.
    Encrypted,
    /// The request was not one the reader takes then: out of turn, or a
    /// place chosen twice or falling.
    Request,
}

impl Failure {
    /// Its byte.
    #[must_use]
    pub(crate) fn code(&self) -> u8 {
        match self {
            Self::Unsupported => 0,
            Self::Damaged { .. } => 1,
            Self::TooManyEntries { .. } => 2,
            Self::Changed => 3,
            Self::Encrypted => 4,
            Self::Request => 5,
        }
    }

    /// The failure of an archive the reader could not read through, said
    /// in at most [`MAXIMUM_DETAIL`] bytes of `detail`, each a printable
    /// character: a control character of the archive's -- a name's -- is
    /// a replacement character, so that nothing the archive wrote can
    /// move a terminal's cursor or a line of the journal.
    #[must_use]
    pub fn damaged(detail: &str) -> Self {
        let mut said = String::new();
        for character in detail.chars() {
            let character = if character.is_control() {
                char::REPLACEMENT_CHARACTER
            } else {
                character
            };
            if said.len() + character.len_utf8() > MAXIMUM_DETAIL {
                break;
            }
            said.push(character);
        }
        Self::Damaged { detail: said }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => formatter.write_str("it is no archive of a type that is read"),
            Self::Damaged { detail } => formatter.write_str(detail),
            Self::TooManyEntries { limit } => write!(formatter, "it has more than {limit} entries"),
            Self::Changed => formatter.write_str("it no longer holds an entry it was listed with"),
            Self::Encrypted => formatter.write_str("an entry chosen is encrypted"),
            Self::Request => formatter.write_str("the reader was asked out of turn"),
        }
    }
}

/// An answer of the reader's, its data borrowed from the message it was
/// read from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Answer<'a> {
    /// The archive's format: the first answer to a List.
    Format(Format),
    /// One entry listed.
    Member(Member),
    /// How far the work has come: the bytes of the archive read since
    /// the request began. A reader says it as it reads and as it decodes,
    /// so that one at work is never silent for its deadline.
    Progress {
        /// The bytes.
        bytes: u64,
    },
    /// The listing is whole: the places it counted, entries or not.
    Listed {
        /// The places.
        count: u64,
    },
    /// The data of the entry chosen at `position` follows.
    Begin {
        /// Its place.
        position: u64,
    },
    /// A piece of the entry's data: 1 to [`MAXIMUM_DATA`] bytes.
    Data(&'a [u8]),
    /// A ZIP entry chosen, as it is stored.
    Stored(Record),
    /// The entry's data is whole and its checks hold.
    End {
        /// Its place.
        position: u64,
    },
    /// The read is done.
    Done,
    /// The request failed.
    Failed(Failure),
}

/// A message that does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// No message, or one longer than [`MAXIMUM_MESSAGE`].
    #[error("a message of {length} bytes is outside 1 to 65536")]
    Length {
        /// Its length.
        length: usize,
    },
    /// Its first byte names no message.
    #[error("the tag {tag:#04x} names no message")]
    Tag {
        /// The byte.
        tag: u8,
    },
    /// It ends before its fields do, or goes on after them.
    #[error("it is not as long as its fields")]
    Size,
    /// A field holds a value it cannot hold.
    #[error("its field {field} holds a value it cannot")]
    Field {
        /// The field.
        field: &'static str,
    },
}

/// The engine's requests, as the reader reads them from its channel: one
/// a message, no descriptor beside it.
#[derive(Debug, Clone, Copy)]
pub struct Requests;

impl Messages for Requests {
    const LONGEST: usize = MAXIMUM_MESSAGE;
    type Message<'a> = Request;
    type Malformed = Malformed;

    fn read(bytes: &[u8]) -> Result<Request, Malformed> {
        Request::read(bytes)
    }

    fn descriptors(_: &Request) -> &'static [FileType] {
        &[]
    }
}

/// The reader's answers, as the engine reads them from its channel: a
/// message of one answer or more, each read through once before the
/// engine takes them one at a time where they were received
/// ([`Answer::read_at`]), no descriptor beside it.
#[derive(Debug, Clone, Copy)]
pub struct Answers;

impl Messages for Answers {
    const LONGEST: usize = MAXIMUM_MESSAGE;
    type Message<'a> = &'a [u8];
    type Malformed = Malformed;

    fn read(bytes: &[u8]) -> Result<&[u8], Malformed> {
        let mut at = 0;
        loop {
            Answer::read_at(bytes, &mut at)?;
            if at == bytes.len() {
                return Ok(bytes);
            }
        }
    }

    fn descriptors(_: &&[u8]) -> &'static [FileType] {
        &[]
    }
}

/// The tags: each message's first byte, the requests' below `0x80` and
/// the answers' above it.
mod tag {
    /// The engine's List.
    pub(super) const LIST: u8 = 0x01;
    /// The engine's Choose.
    pub(super) const CHOOSE: u8 = 0x02;
    /// The engine's Read.
    pub(super) const READ: u8 = 0x03;
    /// The reader's Format.
    pub(super) const FORMAT: u8 = 0x81;
    /// The reader's Member.
    pub(super) const MEMBER: u8 = 0x82;
    /// The reader's Progress.
    pub(super) const PROGRESS: u8 = 0x83;
    /// The reader's Listed.
    pub(super) const LISTED: u8 = 0x84;
    /// The reader's Begin.
    pub(super) const BEGIN: u8 = 0x85;
    /// The reader's Data.
    pub(super) const DATA: u8 = super::DATA;
    /// The reader's Stored.
    pub(super) const STORED: u8 = 0x87;
    /// The reader's End.
    pub(super) const END: u8 = 0x88;
    /// The reader's Done.
    pub(super) const DONE: u8 = 0x89;
    /// The reader's Failed.
    pub(super) const FAILED: u8 = 0x8a;
}

/// A member's flags: which optional fields it carries.
mod present {
    /// Its size.
    pub(super) const SIZE: u8 = 1;
    /// Its size in the archive.
    pub(super) const PACKED: u8 = 1 << 1;
    /// Its permission bits.
    pub(super) const MODE: u8 = 1 << 2;
    /// Whether it is encrypted.
    pub(super) const ENCRYPTED: u8 = 1 << 3;
    /// Every flag a member may carry.
    pub(super) const ALL: u8 = SIZE | PACKED | MODE | ENCRYPTED;
}

impl Request {
    /// The request as the engine writes it.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Out::default();
        match self {
            Self::List { entries, named } => {
                out.u8(tag::LIST);
                out.u64(*entries);
                let (container, compression) = named.map_or((NONE, NONE), |format| {
                    (
                        container_code(format.container),
                        compression_code(format.compression),
                    )
                });
                out.u8(container);
                out.u8(compression);
            }
            Self::Choose { positions } => {
                out.u8(tag::CHOOSE);
                for position in positions {
                    out.u64(*position);
                }
            }
            Self::Read { mode, format } => {
                out.u8(tag::READ);
                out.u8(mode.code());
                out.u8(container_code(format.container));
                out.u8(compression_code(format.compression));
            }
        }
        out.0
    }

    /// A request as the reader reads it.
    ///
    /// # Errors
    ///
    /// The [`Malformed`] of bytes that are no request.
    pub fn read(input: &[u8]) -> Result<Self, Malformed> {
        let mut cursor = Cursor::of(input)?;
        let request = match cursor.u8()? {
            tag::LIST => Self::List {
                entries: cursor.u64()?,
                named: match (cursor.u8()?, cursor.u8()?) {
                    (NONE, NONE) => None,
                    (container, compression) => Some(format(container, compression)?),
                },
            },
            tag::CHOOSE => {
                let mut positions = Vec::with_capacity(cursor.left() / 8);
                while cursor.left() > 0 {
                    positions.push(cursor.u64()?);
                }
                if positions.is_empty() || !positions.is_sorted_by(|one, two| one < two) {
                    return Err(Malformed::Field { field: "positions" });
                }
                Self::Choose { positions }
            }
            tag::READ => Self::Read {
                mode: *Mode::ALL
                    .get(usize::from(cursor.u8()?))
                    .ok_or(Malformed::Field { field: "mode" })?,
                format: format(cursor.u8()?, cursor.u8()?)?,
            },
            other => return Err(Malformed::Tag { tag: other }),
        };
        cursor.finished()?;
        Ok(request)
    }
}

impl<'a> Answer<'a> {
    /// The answer as the reader writes it.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    /// The answer written after what `into` holds, as [`Answer::bytes`]
    /// writes it.
    pub fn write(&self, into: &mut Vec<u8>) {
        let mut out = Out(std::mem::take(into));
        match self {
            Self::Format(format) => {
                out.u8(tag::FORMAT);
                out.u8(container_code(format.container));
                out.u8(compression_code(format.compression));
            }
            Self::Member(member) => member_bytes(&mut out, member),
            Self::Progress { bytes } => {
                out.u8(tag::PROGRESS);
                out.u64(*bytes);
            }
            Self::Listed { count } => {
                out.u8(tag::LISTED);
                out.u64(*count);
            }
            Self::Begin { position } => {
                out.u8(tag::BEGIN);
                out.u64(*position);
            }
            Self::Data(data) => {
                out.u8(tag::DATA);
                out.u16(u16::try_from(data.len()).unwrap_or(u16::MAX));
                out.0.extend_from_slice(data);
            }
            Self::Stored(record) => record_bytes(&mut out, record),
            Self::End { position } => {
                out.u8(tag::END);
                out.u64(*position);
            }
            Self::Done => out.u8(tag::DONE),
            Self::Failed(failure) => {
                out.u8(tag::FAILED);
                out.u8(failure.code());
                match failure {
                    Failure::Damaged { detail } => {
                        out.u16(u16::try_from(detail.len()).unwrap_or(u16::MAX));
                        out.0.extend_from_slice(detail.as_bytes());
                    }
                    Failure::TooManyEntries { limit } => out.u64(*limit),
                    _ => {}
                }
            }
        }
        *into = out.0;
    }

    /// The answers of a message of the reader's, in their order, each read
    /// by [`Answer::read_at`].
    ///
    /// # Errors
    ///
    /// The [`Malformed`] of the first bytes that are no answer, or of an
    /// answer whose fields break its bounds.
    pub fn read_message(input: &'a [u8]) -> Result<Vec<Self>, Malformed> {
        let mut at = 0;
        let mut answers = Vec::new();
        loop {
            answers.push(Self::read_at(input, &mut at)?);
            if at == input.len() {
                return Ok(answers);
            }
        }
    }

    /// The answer of the message `input` that starts at `at`, and `at`
    /// moved past it: a message is read one answer at a time, where it was
    /// received, an [`Answer::Data`] borrowing its bytes from it.
    ///
    /// # Errors
    ///
    /// [`Malformed::Length`] for a message of no bytes or of more than
    /// [`MAXIMUM_MESSAGE`], and [`Malformed::Size`] where nothing of it is
    /// left at `at`; otherwise the [`Malformed`] of bytes that are no
    /// answer, or of an answer whose fields break its bounds.
    pub fn read_at(input: &'a [u8], at: &mut usize) -> Result<Self, Malformed> {
        let mut cursor = Cursor::of(input)?;
        cursor.take(*at)?;
        if cursor.left() == 0 {
            return Err(Malformed::Size);
        }
        let answer = Self::next(&mut cursor)?;
        *at = input.len() - cursor.left();
        Ok(answer)
    }

    /// The next answer `cursor` holds.
    fn next(cursor: &mut Cursor<'a>) -> Result<Self, Malformed> {
        Ok(match cursor.u8()? {
            tag::FORMAT => Self::Format(format(cursor.u8()?, cursor.u8()?)?),
            tag::MEMBER => Self::Member(member(cursor)?),
            tag::PROGRESS => Self::Progress {
                bytes: cursor.u64()?,
            },
            tag::LISTED => Self::Listed {
                count: cursor.u64()?,
            },
            tag::BEGIN => Self::Begin {
                position: cursor.u64()?,
            },
            tag::DATA => {
                let length = usize::from(cursor.u16()?);
                if length == 0 {
                    return Err(Malformed::Field { field: "data" });
                }
                Self::Data(cursor.take(length)?)
            }
            tag::STORED => Self::Stored(record(cursor)?),
            tag::END => Self::End {
                position: cursor.u64()?,
            },
            tag::DONE => Self::Done,
            tag::FAILED => Self::Failed(failure(cursor)?),
            other => return Err(Malformed::Tag { tag: other }),
        })
    }
}

/// The byte of a format not said.
const NONE: u8 = 0xff;

/// The format of a container's and a compression's codes: a ZIP archive's
/// stream and a 7z archive's are never compressed.
fn format(container: u8, compression: u8) -> Result<Format, Malformed> {
    let container = *CONTAINERS
        .get(usize::from(container))
        .ok_or(Malformed::Field { field: "container" })?;
    let compression = *COMPRESSIONS
        .get(usize::from(compression))
        .ok_or(Malformed::Field {
            field: "compression",
        })?;
    if matches!(container, Container::Zip | Container::SevenZ) && compression != Compression::None {
        return Err(Malformed::Field {
            field: "compression",
        });
    }
    Ok(Format {
        container,
        compression,
    })
}

/// The containers, in the order of their codes.
const CONTAINERS: [Container; 4] = [
    Container::Tar,
    Container::Zip,
    Container::Single,
    Container::SevenZ,
];

/// The compressions, in the order of their codes.
const COMPRESSIONS: [Compression; 6] = [
    Compression::None,
    Compression::Gzip,
    Compression::Bzip2,
    Compression::Xz,
    Compression::Lzma,
    Compression::Zstd,
];

/// The code of `container`: its place in [`CONTAINERS`].
fn container_code(container: Container) -> u8 {
    match container {
        Container::Tar => 0,
        Container::Zip => 1,
        Container::Single => 2,
        Container::SevenZ => 3,
    }
}

/// The code of `compression`: its place in [`COMPRESSIONS`].
fn compression_code(compression: Compression) -> u8 {
    match compression {
        Compression::None => 0,
        Compression::Gzip => 1,
        Compression::Bzip2 => 2,
        Compression::Xz => 3,
        Compression::Lzma => 4,
        Compression::Zstd => 5,
    }
}

/// A member's message: its place, kind, flags, size, packed size, mode,
/// time, then its name and its link, each a whole length, a carried
/// length and the bytes carried.
fn member_bytes(out: &mut Out, member: &Member) {
    out.u8(tag::MEMBER);
    out.u64(member.position);
    out.u8(member.kind.code());
    let mut flags = 0;
    for (set, flag) in [
        (member.size.is_some(), present::SIZE),
        (member.packed.is_some(), present::PACKED),
        (member.mode.is_some(), present::MODE),
        (member.encrypted, present::ENCRYPTED),
    ] {
        if set {
            flags |= flag;
        }
    }
    out.u8(flags);
    out.u64(member.size.unwrap_or(0));
    out.u64(member.packed.unwrap_or(0));
    out.u32(member.mode.unwrap_or(0));
    modified_bytes(out, member.modified);
    for named in [&member.name, &member.link] {
        out.u64(named.length);
        out.u16(u16::try_from(named.bytes.len()).unwrap_or(u16::MAX));
        out.0.extend_from_slice(&named.bytes);
    }
}

/// A time: 0 none, 1 seconds since the epoch, 2 a wall clock's date and
/// time; nine bytes always, unused ones nought.
fn modified_bytes(out: &mut Out, modified: Option<Modified>) {
    match modified {
        None => {
            out.u8(0);
            out.u64(0);
        }
        Some(Modified::Unix(seconds)) => {
            out.u8(1);
            out.u64(u64::from_le_bytes(seconds.to_le_bytes()));
        }
        Some(Modified::Local(civil)) => {
            out.u8(2);
            out.u16(civil.year);
            for part in [
                civil.month,
                civil.day,
                civil.hour,
                civil.minute,
                civil.second,
            ] {
                out.u8(part);
            }
            out.u8(0);
        }
    }
}

/// A member read.
fn member(cursor: &mut Cursor<'_>) -> Result<Member, Malformed> {
    let position = cursor.u64()?;
    let kind = *MemberKind::ALL
        .get(usize::from(cursor.u8()?))
        .ok_or(Malformed::Field { field: "kind" })?;
    let flags = cursor.u8()?;
    if flags & !present::ALL != 0 {
        return Err(Malformed::Field { field: "flags" });
    }
    let size = optional(cursor.u64()?, flags & present::SIZE != 0, "size")?;
    let packed = optional(cursor.u64()?, flags & present::PACKED != 0, "packed")?;
    let mode = optional(cursor.u32()?, flags & present::MODE != 0, "mode")?;
    let modified = modified(cursor)?;
    let name = named(cursor, "name")?;
    let link = named(cursor, "link")?;
    let linked = matches!(kind, MemberKind::SymbolicLink | MemberKind::HardLink);
    if !linked && link.length != 0 {
        return Err(Malformed::Field { field: "link" });
    }
    Ok(Member {
        position,
        kind,
        name,
        link,
        size,
        packed,
        modified,
        mode,
        encrypted: flags & present::ENCRYPTED != 0,
    })
}

/// `value` where `present`; nothing where not, and then it must be
/// nought, so that one member is written one way.
fn optional<T: Default + PartialEq>(
    value: T,
    present: bool,
    field: &'static str,
) -> Result<Option<T>, Malformed> {
    if present {
        Ok(Some(value))
    } else if value == T::default() {
        Ok(None)
    } else {
        Err(Malformed::Field { field })
    }
}

/// A time read.
fn modified(cursor: &mut Cursor<'_>) -> Result<Option<Modified>, Malformed> {
    let field = Malformed::Field { field: "modified" };
    match cursor.u8()? {
        0 => (cursor.u64()? == 0).then_some(None).ok_or(field),
        1 => Ok(Some(Modified::Unix(i64::from_le_bytes(
            cursor.u64()?.to_le_bytes(),
        )))),
        2 => {
            let civil = Civil {
                year: cursor.u16()?,
                month: cursor.u8()?,
                day: cursor.u8()?,
                hour: cursor.u8()?,
                minute: cursor.u8()?,
                second: cursor.u8()?,
            };
            (cursor.u8()? == 0)
                .then_some(Some(Modified::Local(civil)))
                .ok_or(field)
        }
        _ => Err(field),
    }
}

/// A name or a link read: its carried bytes at most [`MAXIMUM_NAME`] and
/// at most its whole length, all of it where it is no longer than they
/// can be.
fn named(cursor: &mut Cursor<'_>, field: &'static str) -> Result<Named, Malformed> {
    let length = cursor.u64()?;
    let carried = usize::from(cursor.u16()?);
    let whole = usize::try_from(length).map_or(MAXIMUM_NAME, |whole| whole.min(MAXIMUM_NAME));
    if carried != whole {
        return Err(Malformed::Field { field });
    }
    Ok(Named {
        bytes: cursor.take(carried)?.to_vec(),
        length,
    })
}

/// A record's message.
fn record_bytes(out: &mut Out, record: &Record) {
    let stored = &record.stored;
    out.u8(tag::STORED);
    out.u64(record.position);
    out.u8(match stored.kind {
        zip::Kind::File => 0,
        zip::Kind::Directory => 1,
        zip::Kind::Symlink => 2,
    });
    out.u16(stored.method.code());
    let (encryption, version, bits) = match stored.encryption {
        None => (0, 0, 0),
        Some(Encryption::Traditional) => (1, 0, 0),
        Some(Encryption::Aes { version, bits }) => (2, version, bits),
        Some(Encryption::Strong) => (3, 0, 0),
    };
    out.u8(encryption);
    out.u16(version);
    out.u16(bits);
    out.u8(stored.system.code());
    out.u32(stored.attributes);
    out.u16(stored.flags);
    out.u16(stored.dos.0);
    out.u16(stored.dos.1);
    out.u8(u8::from(stored.mtime.is_some()));
    out.u64(u64::from_le_bytes(stored.mtime.unwrap_or(0).to_le_bytes()));
    out.u32(stored.crc32);
    out.u64(stored.size);
    out.u64(stored.compressed);
    out.u64(stored.at);
}

/// A record read.
fn record(cursor: &mut Cursor<'_>) -> Result<Record, Malformed> {
    let position = cursor.u64()?;
    let kind = match cursor.u8()? {
        0 => zip::Kind::File,
        1 => zip::Kind::Directory,
        2 => zip::Kind::Symlink,
        _ => return Err(Malformed::Field { field: "kind" }),
    };
    let method = Method::of(cursor.u16()?);
    let encryption = match (cursor.u8()?, cursor.u16()?, cursor.u16()?) {
        (0, 0, 0) => None,
        (1, 0, 0) => Some(Encryption::Traditional),
        (2, version @ 1..=2, bits @ (128 | 192 | 256)) => Some(Encryption::Aes { version, bits }),
        (3, 0, 0) => Some(Encryption::Strong),
        _ => {
            return Err(Malformed::Field {
                field: "encryption",
            });
        }
    };
    let system = System::of(cursor.u8()?);
    let attributes = cursor.u32()?;
    let flags = cursor.u16()?;
    let dos = (cursor.u16()?, cursor.u16()?);
    let timed = cursor.u8()?;
    let mtime = i64::from_le_bytes(cursor.u64()?.to_le_bytes());
    let mtime = match timed {
        0 => optional(mtime, false, "mtime")?,
        1 => Some(mtime),
        _ => return Err(Malformed::Field { field: "mtime" }),
    };
    let stored = Stored {
        kind,
        method,
        encryption,
        system,
        attributes,
        flags,
        dos,
        mtime,
        crc32: cursor.u32()?,
        size: cursor.u64()?,
        compressed: cursor.u64()?,
        at: cursor.u64()?,
    };
    if stored.at.checked_add(stored.compressed).is_none() {
        return Err(Malformed::Field { field: "at" });
    }
    Ok(Record { position, stored })
}

/// A failure read: its detail UTF-8 of at most [`MAXIMUM_DETAIL`] bytes,
/// none a control character.
fn failure(cursor: &mut Cursor<'_>) -> Result<Failure, Malformed> {
    Ok(match cursor.u8()? {
        0 => Failure::Unsupported,
        1 => {
            let length = usize::from(cursor.u16()?);
            let detail = cursor.take(length)?;
            let detail = std::str::from_utf8(detail)
                .ok()
                .filter(|detail| detail.len() <= MAXIMUM_DETAIL)
                .filter(|detail| !detail.chars().any(char::is_control))
                .ok_or(Malformed::Field { field: "detail" })?;
            Failure::Damaged {
                detail: detail.to_owned(),
            }
        }
        2 => Failure::TooManyEntries {
            limit: cursor.u64()?,
        },
        3 => Failure::Changed,
        4 => Failure::Encrypted,
        5 => Failure::Request,
        _ => return Err(Malformed::Field { field: "failure" }),
    })
}

/// A message being written.
#[derive(Default)]
struct Out(Vec<u8>);

impl Out {
    /// A byte.
    fn u8(&mut self, value: u8) {
        self.0.push(value);
    }

    /// Two, little-endian.
    fn u16(&mut self, value: u16) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    /// Four.
    fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    /// Eight.
    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }
}

/// A message being read: every read checked against its length.
struct Cursor<'a> {
    /// What is left of it.
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    /// A cursor over `bytes`, a message: 1 to [`MAXIMUM_MESSAGE`] of them.
    fn of(bytes: &'a [u8]) -> Result<Self, Malformed> {
        if bytes.is_empty() || bytes.len() > MAXIMUM_MESSAGE {
            return Err(Malformed::Length {
                length: bytes.len(),
            });
        }
        Ok(Self { bytes })
    }

    /// The next `length` bytes.
    fn take(&mut self, length: usize) -> Result<&'a [u8], Malformed> {
        if length > self.bytes.len() {
            return Err(Malformed::Size);
        }
        let (taken, left) = self.bytes.split_at(length);
        self.bytes = left;
        Ok(taken)
    }

    /// The next `N` bytes, as an array.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        let mut array = [0; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    /// A byte.
    fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(self.array::<1>()?[0])
    }

    /// Two.
    fn u16(&mut self) -> Result<u16, Malformed> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    /// Four.
    fn u32(&mut self) -> Result<u32, Malformed> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    /// Eight.
    fn u64(&mut self) -> Result<u64, Malformed> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// The bytes left.
    fn left(&self) -> usize {
        self.bytes.len()
    }

    /// Nothing where the message is read whole.
    fn finished(&self) -> Result<(), Malformed> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(Malformed::Size)
        }
    }
}

#[cfg(test)]
mod tests {
    //! The protocol's codec. Technique: a round trip over one example of
    //! each message and of each value class of its fields, its oracle that
    //! what is written reads back as itself and a message of answers back
    //! to back as each of them in turn; and equivalence partitioning of the
    //! malformations the module's layout names, each refused with the
    //! malformation it is, the layout above the oracle.

    use super::{
        Answer, Civil, Compression, Container, Encryption, Failure, Format, MAXIMUM_DATA,
        MAXIMUM_DETAIL, MAXIMUM_MESSAGE, MAXIMUM_NAME, Malformed, Member, MemberKind, Method, Mode,
        Modified, NONE, Named, Record, Request, Stored, System, present, tag, zip,
    };

    /// A member of every field given.
    fn member(kind: MemberKind, modified: Option<Modified>) -> Member {
        Member {
            position: 7,
            kind,
            name: Named::of(b"docs/a.txt"),
            link: Named::default(),
            size: Some(3),
            packed: Some(2),
            modified,
            mode: Some(0o644),
            encrypted: true,
        }
    }

    /// A record of every field given.
    fn record(encryption: Option<Encryption>, mtime: Option<i64>) -> Record {
        Record {
            position: 2,
            stored: Stored {
                kind: zip::Kind::File,
                method: Method::Deflated,
                encryption,
                system: System::Unix,
                attributes: 0o100_644 << 16,
                flags: 0x0800,
                dos: (0x5a21, 0x6000),
                mtime,
                crc32: 0xdead_beef,
                size: 10,
                compressed: 8,
                at: 30,
            },
        }
    }

    /// `record(None, None)` with `edit` made to what it stores.
    fn stored_as(edit: impl FnOnce(&mut Stored)) -> Record {
        let mut record = record(None, None);
        edit(&mut record.stored);
        record
    }

    /// One answer of each kind, and of each class of its fields.
    fn answers() -> Vec<Answer<'static>> {
        let civil = Civil {
            year: 1999,
            month: 12,
            day: 31,
            hour: 23,
            minute: 59,
            second: 58,
        };
        let mut answers = vec![
            Answer::Format(Format {
                container: Container::Single,
                compression: Compression::Zstd,
            }),
            Answer::Member(member(MemberKind::File, Some(Modified::Unix(-1)))),
            Answer::Member(member(MemberKind::Folder, Some(Modified::Local(civil)))),
            Answer::Member(Member {
                link: Named::of(&[b'x'; MAXIMUM_NAME + 1]),
                size: None,
                packed: None,
                mode: None,
                encrypted: false,
                ..member(MemberKind::SymbolicLink, None)
            }),
            Answer::Progress { bytes: 1 << 40 },
            Answer::Listed { count: 3 },
            Answer::Begin { position: 7 },
            Answer::Data(&[0xa5; MAXIMUM_DATA]),
            Answer::Data(b"x"),
            Answer::End { position: 7 },
            Answer::Done,
        ];
        for encryption in [
            None,
            Some(Encryption::Traditional),
            Some(Encryption::Aes {
                version: 2,
                bits: 256,
            }),
            Some(Encryption::Strong),
        ] {
            answers.push(Answer::Stored(record(encryption, Some(-5))));
        }
        answers.push(Answer::Stored(stored_as(|stored| {
            stored.kind = zip::Kind::Directory;
        })));
        answers.push(Answer::Stored(stored_as(|stored| {
            stored.kind = zip::Kind::Symlink;
        })));
        for failure in [
            Failure::Unsupported,
            Failure::damaged("cut short"),
            Failure::TooManyEntries { limit: 9 },
            Failure::Changed,
            Failure::Encrypted,
            Failure::Request,
        ] {
            answers.push(Answer::Failed(failure));
        }
        answers
    }

    #[test]
    fn every_answer_reads_back_as_itself_alone_and_back_to_back() {
        let mut message = Vec::new();
        let mut gathered = Vec::new();
        for answer in answers() {
            assert_eq!(
                Answer::read_message(&answer.bytes()),
                Ok(vec![answer.clone()]),
                "{answer:?}"
            );
            if message.len() + answer.bytes().len() > MAXIMUM_MESSAGE {
                assert_eq!(Answer::read_message(&message), Ok(gathered.clone()));
                message.clear();
                gathered.clear();
            }
            answer.write(&mut message);
            gathered.push(answer);
        }
        assert!(gathered.len() > 1, "answers gathered back to back");
        assert_eq!(Answer::read_message(&message), Ok(gathered));
    }

    #[test]
    fn a_message_is_read_one_answer_at_a_time_its_data_borrowed_where_it_lies() {
        let message: Vec<u8> = [
            Answer::Begin { position: 3 },
            Answer::Data(b"first"),
            Answer::Progress { bytes: 9 },
            Answer::Data(b"second"),
            Answer::End { position: 3 },
        ]
        .iter()
        .flat_map(Answer::bytes)
        .collect();
        let mut at = 0;
        let mut ends = Vec::new();
        let mut data = Vec::new();
        while at < message.len() {
            let answer = Answer::read_at(&message, &mut at).expect("an answer");
            ends.push(at);
            if let Answer::Data(bytes) = answer {
                // The piece is the message's own bytes, not a copy: it ends
                // where the answer does.
                let range = message.as_ptr_range();
                assert!(range.contains(&bytes.as_ptr()));
                assert_eq!(bytes.as_ptr_range().end, message[at..].as_ptr());
                data.push(bytes);
            }
        }
        assert_eq!(ends, [9, 17, 26, 35, 44]);
        assert_eq!(data, [&b"first"[..], &b"second"[..]]);
        // Nothing is left at the message's end, nor past it; and a message
        // of no bytes, or of more than a message holds, is none.
        assert_eq!(Answer::read_at(&message, &mut at), Err(Malformed::Size));
        assert_eq!(Answer::read_at(&message, &mut 45), Err(Malformed::Size));
        assert_eq!(ends.last(), Some(&at));
        assert_eq!(
            Answer::read_at(&[], &mut 0),
            Err(Malformed::Length { length: 0 })
        );
        assert_eq!(
            Answer::read_at(&vec![tag::DONE; MAXIMUM_MESSAGE + 1], &mut 0),
            Err(Malformed::Length {
                length: MAXIMUM_MESSAGE + 1
            })
        );
    }

    #[test]
    fn every_request_reads_back_as_itself() {
        let mut requests = vec![
            Request::List {
                entries: 100,
                named: None,
            },
            Request::List {
                entries: 1,
                named: Some(Format {
                    container: Container::Tar,
                    compression: Compression::Lzma,
                }),
            },
            Request::Choose {
                positions: vec![0, 4, u64::MAX],
            },
        ];
        for mode in Mode::ALL {
            requests.push(Request::Read {
                mode,
                format: Format {
                    container: Container::Zip,
                    compression: Compression::None,
                },
            });
        }
        requests.push(Request::Read {
            mode: Mode::Decoded,
            format: Format {
                container: Container::SevenZ,
                compression: Compression::None,
            },
        });
        for request in requests {
            assert_eq!(Request::read(&request.bytes()), Ok(request.clone()));
        }
    }

    /// The bytes of `answer` with `edit` applied.
    fn edited(answer: &Answer<'_>, edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut bytes = answer.bytes();
        edit(&mut bytes);
        bytes
    }

    /// A malformed message: what it breaks, its bytes, and what it is
    /// refused as.
    type Case = (&'static str, Vec<u8>, Malformed);

    /// Members that break their layout: tag 0, place 1..9, kind 9, flags
    /// 10, size 11..19, packed 19..27, mode 27..31, time 31..40, name 40...
    fn broken_members() -> Vec<Case> {
        let field = |field| Malformed::Field { field };
        let plain = Answer::Member(member(MemberKind::File, None));
        let link = Answer::Member(Member {
            link: Named::of(b"a"),
            ..member(MemberKind::SymbolicLink, None)
        });
        vec![
            (
                "an unknown kind",
                edited(&plain, |bytes| bytes[9] = 5),
                field("kind"),
            ),
            (
                "an unknown flag",
                edited(&plain, |bytes| bytes[10] |= 1 << 4),
                field("flags"),
            ),
            (
                "a size not present yet written",
                edited(&plain, |bytes| bytes[10] &= !present::SIZE),
                field("size"),
            ),
            (
                "an unknown time",
                edited(&plain, |bytes| bytes[31] = 3),
                field("modified"),
            ),
            (
                "no time with seconds",
                edited(&plain, |bytes| bytes[32] = 1),
                field("modified"),
            ),
            (
                "a wall clock with a ninth byte",
                edited(
                    &Answer::Member(member(
                        MemberKind::File,
                        Some(Modified::Local(Civil {
                            year: 2000,
                            month: 1,
                            day: 1,
                            hour: 0,
                            minute: 0,
                            second: 0,
                        })),
                    )),
                    |bytes| bytes[39] = 1,
                ),
                field("modified"),
            ),
            (
                "a name carried short of its length",
                edited(&plain, |bytes| bytes[40] += 1),
                field("name"),
            ),
            (
                "a link on a file",
                edited(&link, |bytes| bytes[9] = MemberKind::File.code()),
                field("link"),
            ),
        ]
    }

    /// Records that break their layout: tag 0, place 1..9, kind 9, method
    /// 10..12, encryption 12..17, system 17, attributes 18..22, flags
    /// 22..24, time and date 24..28, its timestamp 28..37.
    fn broken_records() -> Vec<Case> {
        let field = |field| Malformed::Field { field };
        let stored = Answer::Stored(record(None, None));
        vec![
            (
                "an unknown record kind",
                edited(&stored, |bytes| bytes[9] = 3),
                field("kind"),
            ),
            (
                "an AES of no strength",
                edited(&stored, |bytes| {
                    bytes[12..17].copy_from_slice(&[2, 1, 0, 64, 0]);
                }),
                field("encryption"),
            ),
            (
                "an unknown timestamp flag",
                edited(&stored, |bytes| bytes[28] = 2),
                field("mtime"),
            ),
            (
                "no timestamp with seconds",
                edited(&stored, |bytes| bytes[29] = 1),
                field("mtime"),
            ),
            (
                "stored bytes past what a place holds",
                Answer::Stored(stored_as(|stored| stored.at = u64::MAX)).bytes(),
                field("at"),
            ),
        ]
    }

    #[test]
    fn a_message_that_breaks_the_layout_is_refused_as_what_it_breaks() {
        let field = |field| Malformed::Field { field };
        let mut cases: Vec<Case> = vec![
            ("no message", Vec::new(), Malformed::Length { length: 0 }),
            (
                "a message past the bound",
                vec![tag::DONE; MAXIMUM_MESSAGE + 1],
                Malformed::Length {
                    length: MAXIMUM_MESSAGE + 1,
                },
            ),
            (
                "a request's tag",
                vec![tag::LIST],
                Malformed::Tag { tag: tag::LIST },
            ),
            ("a cut answer", vec![tag::BEGIN, 1, 2], Malformed::Size),
            (
                "an unknown container",
                vec![tag::FORMAT, 4, 0],
                field("container"),
            ),
            (
                "an unknown compression",
                vec![tag::FORMAT, 0, 6],
                field("compression"),
            ),
            (
                "a compressed ZIP stream",
                vec![tag::FORMAT, 1, 1],
                field("compression"),
            ),
            (
                "a compressed 7z stream",
                vec![tag::FORMAT, 3, 5],
                field("compression"),
            ),
            ("no data", vec![tag::DATA, 0, 0], field("data")),
            (
                "data short of its length",
                vec![tag::DATA, 2, 0, 1],
                Malformed::Size,
            ),
            ("an unknown failure", vec![tag::FAILED, 6], field("failure")),
            (
                "a detail of no UTF-8",
                vec![tag::FAILED, 1, 1, 0, 0xff],
                field("detail"),
            ),
            (
                "a control character",
                vec![tag::FAILED, 1, 1, 0, b'\n'],
                field("detail"),
            ),
            (
                "a detail past its bound",
                edited(&Answer::Failed(Failure::Request), |bytes| {
                    bytes[1] = 1;
                    bytes.extend_from_slice(&1025_u16.to_le_bytes());
                    bytes.extend_from_slice(&[b'x'; 1025]);
                }),
                field("detail"),
            ),
        ];
        cases.extend(broken_members());
        cases.extend(broken_records());
        for (what, bytes, malformed) in cases {
            assert_eq!(Answer::read_message(&bytes), Err(malformed), "{what}");
        }
        // A whole answer before the malformed one refuses the message.
        let mut two = Answer::Done.bytes();
        two.push(0x80);
        assert_eq!(
            Answer::read_message(&two),
            Err(Malformed::Tag { tag: 0x80 })
        );
    }

    #[test]
    fn a_request_that_breaks_the_layout_is_refused_as_what_it_breaks() {
        let field = |field| Malformed::Field { field };
        let cases: Vec<(&str, Vec<u8>, Malformed)> = vec![
            (
                "an answer's tag",
                vec![tag::DONE],
                Malformed::Tag { tag: tag::DONE },
            ),
            ("no places", vec![tag::CHOOSE], field("positions")),
            (
                "falling places",
                Request::Choose {
                    positions: vec![2, 1],
                }
                .bytes(),
                field("positions"),
            ),
            ("a cut place", vec![tag::CHOOSE, 1], Malformed::Size),
            ("an unknown mode", vec![tag::READ, 3, 0, 0], field("mode")),
            (
                "half a format said",
                vec![tag::LIST, 0, 0, 0, 0, 0, 0, 0, 0, NONE, 0],
                field("container"),
            ),
            (
                "a byte past its fields",
                vec![tag::READ, 0, 0, 0, 0],
                Malformed::Size,
            ),
        ];
        for (what, bytes, malformed) in cases {
            assert_eq!(Request::read(&bytes), Err(malformed), "{what}");
        }
    }

    #[test]
    fn a_failure_says_what_failed_and_a_detail_is_printable_and_bounded() {
        let said: Vec<String> = [
            Failure::Unsupported,
            Failure::damaged("bad\u{1b}[2Jheader\n"),
            Failure::TooManyEntries { limit: 4 },
            Failure::Changed,
            Failure::Encrypted,
            Failure::Request,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "it is no archive of a type that is read",
                "bad\u{fffd}[2Jheader\u{fffd}",
                "it has more than 4 entries",
                "it no longer holds an entry it was listed with",
                "an entry chosen is encrypted",
                "the reader was asked out of turn",
            ]
        );
        // Cut at a character's boundary: a two-byte character that would
        // cross the bound is left out whole.
        let long = format!("{}\u{e9}", "x".repeat(MAXIMUM_DETAIL - 1));
        let Failure::Damaged { detail } = Failure::damaged(&long) else {
            panic!("a damaged archive's failure");
        };
        assert_eq!(detail, "x".repeat(MAXIMUM_DETAIL - 1));
    }

    #[test]
    fn a_name_past_the_bound_is_carried_cut_with_its_whole_length() {
        let short = Named::of(b"a");
        assert!(!short.is_cut());
        let long = Named::of(&[b'n'; MAXIMUM_NAME + 5]);
        assert!(long.is_cut());
        assert_eq!(long.bytes.len(), MAXIMUM_NAME);
        assert_eq!(long.length, u64::try_from(MAXIMUM_NAME + 5).unwrap_or(0));
    }
}
