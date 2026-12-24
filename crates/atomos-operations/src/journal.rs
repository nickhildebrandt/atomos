// SPDX-License-Identifier: Apache-2.0

//! The journal of one piece of work: what it is, and each step of it that
//! has reached the disk, so that the work goes on from there after the
//! service, the session or the machine went down (decision 0335).
//!
//! **The file** is `<id>.journal` in the app's directory of operations:
//! its first line [`NAME`], which names its format and nothing more -- no
//! number of a version (CONTRIBUTING §13a) --, then a sequence of records,
//! each its payload's length and CRC-32C (both little-endian 32-bit
//! numbers) and the payload; the payload's first byte says what the record
//! is. A record is appended and the file's data synced (`fdatasync(2)`)
//! before the step it records is taken as done. The first record says the
//! work ([`Record::Begun`]), and the file's name is synced into its folder
//! before anything of the work is written.
//!
//! **A torn tail is cut off.** A power loss can leave the last record half
//! written, or a sector of it unwritten: [`read`] takes records up to the
//! first that is short, fails its CRC, does not decode or does not follow
//! the order a journal is written in, and says how long that valid part
//! is, which the service cuts the file to. Only a file of another first
//! line ([`Error::Foreign`]), or a journal whose first record cannot be
//! read ([`Error::Unbegun`]), is refused whole.
//!
//! **Plans are not lists.** A copy's items are walked in one order that a
//! second walk repeats (names sorted bytewise in every folder), so a
//! checkpoint says how many items are complete and how far the next one
//! is, whatever the number of files: a journal holds a constant number of
//! bytes a checkpoint.
//!
//! Every length it reads is bounded, and every path and word is held to
//! [`Work::checked`]; the reader is fuzzed (`fuzz/targets/read_operations_input.rs`).

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use crate::work::{self, Conflict, Copy, Kind, Words, Work};

/// A journal's first line, without its line feed: the format's name
/// alone, which its writer writes and its reader compares.
pub const NAME: &str = "atomos-operations-journal";

/// How many bytes a record's payload holds at the most: a work naming
/// [`work::SOURCES`] paths of [`work::PATH`] bytes would not fit, and is
/// refused when it is started (`Error::TooLarge`).
pub const RECORD: usize = 16 << 20;

/// How many bytes frame a record: its length and its CRC-32C.
const FRAME: usize = 8;

/// The identifier of the boot a step was taken in: the kernel's
/// `/proc/sys/kernel/random/boot_id`, its 16 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Boot(pub [u8; 16]);

impl Boot {
    /// Where the kernel says which boot this is.
    pub const KERNEL: &str = "/proc/sys/kernel/random/boot_id";

    /// The boot the kernel's `text` names: a UUID, its 32 hexadecimal
    /// digits in groups; none where it is not one.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let digits: Vec<u8> = text.trim().bytes().filter(|byte| *byte != b'-').collect();
        if digits.len() != 32 {
            return None;
        }
        let mut bytes = [0; 16];
        for (byte, pair) in bytes.iter_mut().zip(digits.chunks(2)) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        Some(Self(bytes))
    }

    /// The boot the file at `path` names: [`Boot::KERNEL`] on a machine.
    ///
    /// # Errors
    ///
    /// [`Unnamed`] where it cannot be read or names none.
    pub fn of(path: &Path) -> Result<Self, Unnamed> {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| Self::read(&text))
            .ok_or_else(|| Unnamed(path.display().to_string()))
    }
}

/// A file that does not say which boot this is.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0} does not say which boot this is")]
pub struct Unnamed(pub String);

/// The longest app identifier a journal holds: a bus name's (the D-Bus
/// specification's 255 bytes).
pub const APP: usize = 255;

/// Whose a piece of work is: an app's -- which alone sees it and acts on
/// it, beside the person's own programs -- or the person's own, handed
/// over by a program of theirs that runs as no app.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Owner {
    /// The person's.
    Person,
    /// The app's of this identifier.
    App(String),
}

/// What a source was when the work began, by which a resumption knows
/// it is the same: the file system's identifier (`statfs(2)`'s `f_fsid`,
/// kept across a reboot where `st_dev` is not), its inode, its size and
/// its time of modification. A folder's size is what the file system says
/// of it, and its time changes as names come and go in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Identity {
    /// The file system's identifier.
    pub filesystem: u64,
    /// The inode.
    pub inode: u64,
    /// The size, in bytes.
    pub size: u64,
    /// The time of modification, in seconds since the epoch.
    pub seconds: i64,
    /// And its nanoseconds.
    pub nanoseconds: u32,
}

impl Identity {
    /// Whether `other` is the same folder: a folder's size and time change
    /// as names come and go in it, its file system and inode do not.
    #[must_use]
    pub const fn same_folder(&self, other: &Self) -> bool {
        self.filesystem == other.filesystem && self.inode == other.inode
    }
}

/// What a copy's sources, in the work's order, and its destination were
/// once it started, by which a resumption -- handed them again -- knows
/// they are the same.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Identities {
    /// Each source's.
    pub sources: Vec<Identity>,
    /// The destination folder's.
    pub destination: Identity,
}

/// How far a piece of work has reached the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Checkpoint {
    /// How many items, in the walk's order, are complete on the disk.
    pub items: u64,
    /// How many bytes of the next item are on the disk.
    pub offset: u64,
    /// How many bytes of the whole work are.
    pub bytes: u64,
}

/// Why a piece of work stopped before its end, where the service stopped
/// it in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The person's session ended: the service was asked to stop.
    SessionEnd,
}

/// How a piece of work ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Its output is complete, published and on the disk.
    Finished,
    /// It failed, and what it had written is removed: why, said whole.
    Failed(String),
    /// The person cancelled it, and what it had written is removed.
    Cancelled,
}

/// One record of a journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// The work, as it was handed over, the boot it was handed over in, and
    /// the random token that names it and its staging: written before the
    /// app is answered, so that work still waiting in its queue survives
    /// too.
    Begun {
        /// The boot.
        boot: Boot,
        /// The token, 64 random bits.
        token: u64,
        /// Whose it is, as the kernel said of the caller.
        owner: Owner,
        /// The work.
        work: Work,
    },
    /// What each source and the destination were once the work started:
    /// written before anything of its output is.
    Identified(Identities),
    /// What was on the disk once a barrier returned.
    Checkpoint(Checkpoint),
    /// Every byte of the output is on the disk, under its staging names,
    /// each root's inode as said here: what remains is to publish them.
    Staged(Vec<u64>),
    /// Every root has its own name, and those names are on the disk.
    Published,
    /// The work goes on after an interruption: by the service itself after
    /// its own crash, or as the person asked.
    Resumed {
        /// Whether the service resumed it by itself.
        automatic: bool,
        /// The boot it goes on in.
        boot: Boot,
    },
    /// The work stopped in order, its staging kept.
    Interrupted(Cause),
    /// The work ended; nothing follows.
    Ended(Outcome),
}

/// Why a journal could not be read at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Its first line is not [`NAME`]: it is no journal.
    #[error("it does not begin with {NAME:?}, a journal's first line")]
    Foreign,
    /// Its first record is short, fails its CRC, does not decode or says
    /// no work.
    #[error("the journal does not begin with the work it records")]
    Unbegun,
}

/// A journal read: its records, and how many of its bytes hold them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Journal {
    /// The records, in order.
    pub records: Vec<Record>,
    /// How many bytes the records take: what the file is cut to.
    pub length: usize,
}

/// The journal `bytes` hold, up to its first record that cannot be read.
///
/// # Errors
///
/// [`Error::Foreign`] where they do not begin with a journal's first line,
/// [`Error::Unbegun`] where not even its first record says the work.
pub fn read(bytes: &[u8]) -> Result<Journal, Error> {
    let records_from = bytes
        .strip_prefix(NAME.as_bytes())
        .and_then(|rest| rest.strip_prefix(b"\n"))
        .ok_or(Error::Foreign)?;
    let mut records = Vec::new();
    let mut length = bytes.len() - records_from.len();
    while let Some((record, size)) = framed(&bytes[length..]) {
        let follows = match (records.last(), &record) {
            (None, Record::Begun { .. }) => true,
            (None | Some(Record::Ended(_)), _) | (Some(_), Record::Begun { .. }) => false,
            (Some(_), _) => true,
        };
        if !follows {
            break;
        }
        records.push(record);
        length += size;
    }
    if records.is_empty() {
        return Err(Error::Unbegun);
    }
    Ok(Journal { records, length })
}

/// The record that begins `bytes`, and how many bytes it takes with its
/// frame; none where it is short, too long, fails its CRC or does not
/// decode.
fn framed(bytes: &[u8]) -> Option<(Record, usize)> {
    let length = usize::try_from(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?)).ok()?;
    let sum = u32::from_le_bytes(bytes.get(4..FRAME)?.try_into().ok()?);
    if length > RECORD {
        return None;
    }
    let payload = bytes.get(FRAME..FRAME + length)?;
    if atomos_crc::CASTAGNOLI.checksum(payload) != sum {
        return None;
    }
    let mut reader = Reader(payload);
    let record = reader.record()?;
    reader.0.is_empty().then_some((record, FRAME + length))
}

impl Record {
    /// The bytes a journal that this record begins is made with: its
    /// first line, then the record framed.
    ///
    /// # Errors
    ///
    /// [`TooLarge`] where its payload is larger than [`RECORD`].
    pub fn beginning(&self) -> Result<Vec<u8>, TooLarge> {
        let mut bytes = Vec::from(NAME);
        bytes.push(b'\n');
        bytes.extend(self.framed()?);
        Ok(bytes)
    }

    /// The record as it is appended to a journal: framed.
    ///
    /// # Errors
    ///
    /// [`TooLarge`] where its payload is larger than [`RECORD`].
    pub fn framed(&self) -> Result<Vec<u8>, TooLarge> {
        let mut payload = Vec::new();
        self.write(&mut payload);
        if payload.len() > RECORD {
            return Err(TooLarge(payload.len()));
        }
        let length = u32::try_from(payload.len()).map_err(|_| TooLarge(payload.len()))?;
        let mut framed = Vec::with_capacity(FRAME + payload.len());
        framed.extend_from_slice(&length.to_le_bytes());
        framed.extend_from_slice(&atomos_crc::CASTAGNOLI.checksum(&payload).to_le_bytes());
        framed.extend_from_slice(&payload);
        Ok(framed)
    }

    /// Its payload, written to `out`.
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Begun {
                boot,
                token,
                owner,
                work,
            } => {
                out.push(1);
                out.extend_from_slice(&boot.0);
                out.extend_from_slice(&token.to_le_bytes());
                match owner {
                    Owner::Person => out.push(0),
                    Owner::App(app) => {
                        out.push(1);
                        write_bytes(out, app.as_bytes());
                    }
                }
                write_work(out, work);
            }
            Self::Identified(identities) => {
                out.push(8);
                write_count(out, identities.sources.len());
                for identity in identities.sources.iter().chain([&identities.destination]) {
                    for number in [identity.filesystem, identity.inode, identity.size] {
                        out.extend_from_slice(&number.to_le_bytes());
                    }
                    out.extend_from_slice(&identity.seconds.to_le_bytes());
                    out.extend_from_slice(&identity.nanoseconds.to_le_bytes());
                }
            }
            Self::Checkpoint(checkpoint) => {
                out.push(2);
                for number in [checkpoint.items, checkpoint.offset, checkpoint.bytes] {
                    out.extend_from_slice(&number.to_le_bytes());
                }
            }
            Self::Staged(inodes) => {
                out.push(3);
                write_count(out, inodes.len());
                for inode in inodes {
                    out.extend_from_slice(&inode.to_le_bytes());
                }
            }
            Self::Published => out.push(4),
            Self::Resumed { automatic, boot } => {
                out.push(5);
                out.push(u8::from(*automatic));
                out.extend_from_slice(&boot.0);
            }
            Self::Interrupted(Cause::SessionEnd) => out.extend_from_slice(&[6, 1]),
            Self::Ended(outcome) => {
                out.push(7);
                match outcome {
                    Outcome::Finished => out.push(1),
                    Outcome::Failed(why) => {
                        out.push(2);
                        write_bytes(out, why.as_bytes());
                    }
                    Outcome::Cancelled => out.push(3),
                }
            }
        }
    }
}

/// A record whose payload is larger than [`RECORD`], refused before it is
/// written: how large.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a journal's record of {0} bytes is larger than {RECORD}")]
pub struct TooLarge(pub usize);

/// `work`, written.
fn write_work(out: &mut Vec<u8>, work: &Work) {
    let Kind::Copy(copy) = &work.kind;
    out.push(1);
    write_count(out, copy.sources.len());
    for source in &copy.sources {
        write_bytes(out, source.as_os_str().as_bytes());
    }
    write_bytes(out, copy.destination.as_os_str().as_bytes());
    out.push(match copy.conflict {
        Conflict::Refuse => 1,
        Conflict::Replace => 2,
    });
    for word in [
        &work.words.title,
        &work.words.interrupted,
        &work.words.resume,
        &work.words.discard,
    ] {
        write_bytes(out, word.as_bytes());
    }
}

/// A count, as a 32-bit number: every count written is bounded far below.
fn write_count(out: &mut Vec<u8>, count: usize) {
    out.extend_from_slice(&u32::try_from(count).unwrap_or(u32::MAX).to_le_bytes());
}

/// `bytes`, after their length.
fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_count(out, bytes.len());
    out.extend_from_slice(bytes);
}

/// What remains of a payload being read.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, count: usize) -> Option<&[u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|byte| byte[0])
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn number(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }

    /// A count, no greater than `most`.
    fn count(&mut self, most: usize) -> Option<usize> {
        let count = usize::try_from(u32::from_le_bytes(self.array()?)).ok()?;
        (count <= most).then_some(count)
    }

    /// Bytes after their length, no more than `most`.
    fn bytes(&mut self, most: usize) -> Option<&[u8]> {
        let count = self.count(most)?;
        self.take(count)
    }

    fn path(&mut self) -> Option<PathBuf> {
        self.bytes(work::PATH)
            .map(|bytes| PathBuf::from(OsStr::from_bytes(bytes)))
    }

    fn text(&mut self, most: usize) -> Option<String> {
        String::from_utf8(self.bytes(most)?.to_vec()).ok()
    }

    fn boot(&mut self) -> Option<Boot> {
        self.array().map(Boot)
    }

    fn identity(&mut self) -> Option<Identity> {
        Some(Identity {
            filesystem: self.number()?,
            inode: self.number()?,
            size: self.number()?,
            seconds: i64::from_le_bytes(self.array()?),
            nanoseconds: u32::from_le_bytes(self.array()?),
        })
    }

    fn record(&mut self) -> Option<Record> {
        Some(match self.byte()? {
            1 => Record::Begun {
                boot: self.boot()?,
                token: self.number()?,
                owner: match self.byte()? {
                    0 => Owner::Person,
                    1 => Owner::App(self.text(APP)?),
                    _ => return None,
                },
                work: self.work()?,
            },
            8 => {
                let count = self.count(work::SOURCES)?;
                let mut sources = Vec::with_capacity(count.min(self.0.len() / 36));
                for _ in 0..count {
                    sources.push(self.identity()?);
                }
                Record::Identified(Identities {
                    sources,
                    destination: self.identity()?,
                })
            }
            2 => Record::Checkpoint(Checkpoint {
                items: self.number()?,
                offset: self.number()?,
                bytes: self.number()?,
            }),
            3 => {
                let count = self.count(work::SOURCES)?;
                let mut inodes = Vec::with_capacity(count.min(self.0.len() / 8));
                for _ in 0..count {
                    inodes.push(self.number()?);
                }
                Record::Staged(inodes)
            }
            4 => Record::Published,
            5 => Record::Resumed {
                automatic: match self.byte()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
                boot: self.boot()?,
            },
            6 => match self.byte()? {
                1 => Record::Interrupted(Cause::SessionEnd),
                _ => return None,
            },
            7 => Record::Ended(match self.byte()? {
                1 => Outcome::Finished,
                2 => Outcome::Failed(self.text(RECORD)?),
                3 => Outcome::Cancelled,
                _ => return None,
            }),
            _ => return None,
        })
    }

    fn work(&mut self) -> Option<Work> {
        if self.byte()? != 1 {
            return None;
        }
        let count = self.count(work::SOURCES)?;
        let mut sources = Vec::with_capacity(count.min(self.0.len() / 4));
        for _ in 0..count {
            sources.push(self.path()?);
        }
        let destination = self.path()?;
        let conflict = match self.byte()? {
            1 => Conflict::Refuse,
            2 => Conflict::Replace,
            _ => return None,
        };
        let words = Words {
            title: self.text(work::WORDS)?,
            interrupted: self.text(work::WORDS)?,
            resume: self.text(work::WORDS)?,
            discard: self.text(work::WORDS)?,
        };
        Work {
            kind: Kind::Copy(Copy {
                sources,
                destination,
                conflict,
            }),
            words,
        }
        .checked()
        .ok()
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use proptest::prelude::*;

    use super::{
        Boot, Cause, Checkpoint, Error, FRAME, Identities, Identity, Journal, NAME, Outcome, Owner,
        RECORD, Record, TooLarge, read,
    };
    use crate::work::{Conflict, Copy, Kind, Words, Work};

    fn work(sources: &[&str]) -> Work {
        Work {
            kind: Kind::Copy(Copy {
                sources: sources.iter().map(PathBuf::from).collect(),
                destination: PathBuf::from("/home/ada/Pictures"),
                conflict: Conflict::Replace,
            }),
            words: Words {
                title: "Kopieren".to_owned(),
                interrupted: "Unterbrochen".to_owned(),
                resume: "Fortsetzen".to_owned(),
                discard: "Verwerfen".to_owned(),
            },
        }
    }

    fn begun() -> Record {
        Record::Begun {
            boot: Boot([7; 16]),
            token: 0x0123_4567_89ab_cdef,
            owner: Owner::App("de.ts13.atomos.Files".to_owned()),
            work: work(&["/home/ada/a", "/home/ada/b"]),
        }
    }

    fn identified() -> Record {
        Record::Identified(Identities {
            sources: vec![
                Identity {
                    filesystem: 1,
                    inode: 2,
                    size: 3,
                    seconds: -4,
                    nanoseconds: 5,
                },
                Identity {
                    filesystem: 6,
                    inode: 7,
                    size: 8,
                    seconds: 9,
                    nanoseconds: 999_999_999,
                },
            ],
            destination: Identity {
                filesystem: 6,
                inode: 10,
                size: 4096,
                seconds: 11,
                nanoseconds: 0,
            },
        })
    }

    /// Every kind of record, in an order a journal is written in.
    fn every() -> Vec<Record> {
        vec![
            begun(),
            identified(),
            Record::Checkpoint(Checkpoint {
                items: 3,
                offset: 4096,
                bytes: 1 << 40,
            }),
            Record::Interrupted(Cause::SessionEnd),
            Record::Resumed {
                automatic: false,
                boot: Boot([9; 16]),
            },
            Record::Resumed {
                automatic: true,
                boot: Boot([9; 16]),
            },
            Record::Staged(vec![11, 12]),
            Record::Published,
            Record::Ended(Outcome::Failed("the disk is full".to_owned())),
        ]
    }

    /// A journal of `records`: its first line, then each framed.
    fn written(records: &[Record]) -> Vec<u8> {
        let mut bytes = format!("{NAME}\n").into_bytes();
        bytes.extend(
            records
                .iter()
                .flat_map(|record| record.framed().expect("framed")),
        );
        bytes
    }

    /// Verifies: REQ-OPS-2. Technique: partition. Oracle: relation.
    #[test]
    fn every_record_reads_back_as_it_was_written() {
        let records = every();
        let bytes = written(&records);
        assert_eq!(
            read(&bytes),
            Ok(Journal {
                records,
                length: bytes.len()
            })
        );
        for outcome in [Outcome::Finished, Outcome::Cancelled] {
            let records = vec![begun(), Record::Ended(outcome)];
            assert_eq!(
                read(&written(&records)).map(|read| read.records),
                Ok(records)
            );
        }
    }

    /// Verifies: REQ-OPS-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_torn_tail_is_cut_off_at_the_last_whole_record() {
        let records = every();
        let bytes = written(&records);
        let whole = written(&records[..records.len() - 1]).len();
        // Every cut inside the last record leaves the records before it.
        for cut in whole..bytes.len() {
            assert_eq!(
                read(&bytes[..cut]),
                Ok(Journal {
                    records: records[..records.len() - 1].to_vec(),
                    length: whole
                }),
                "{cut}"
            );
        }
        // A flipped bit in the last record's payload fails its CRC.
        let mut flipped = bytes.clone();
        *flipped.last_mut().expect("a byte") ^= 1;
        assert_eq!(read(&flipped).map(|read| read.length), Ok(whole));
    }

    /// Verifies: REQ-OPS-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_journal_that_does_not_begin_with_its_work_is_refused() {
        assert_eq!(read(&written(&[])), Err(Error::Unbegun));
        assert_eq!(read(&written(&[Record::Published])), Err(Error::Unbegun));
        let begun = written(&[begun()]);
        assert_eq!(read(&begun[..begun.len() - 1]), Err(Error::Unbegun));
    }

    /// Verifies: REQ-OPS-2. Technique: syntax, boundary. Oracle:
    /// specification.
    #[test]
    fn a_file_of_another_first_line_is_refused_whole() {
        let records = written(&[begun(), Record::Published])[NAME.len() + 1..].to_vec();
        for first in [
            &b""[..],
            b"atomos-operations-journal",
            b"atomos-operations-journal\r\n",
            b"atomos-operations-journal 1\n",
            b"atomos-operations-journals\n",
            b"atomos-operations-journa\n",
            b"\n",
        ] {
            let mut bytes = first.to_vec();
            bytes.extend_from_slice(&records);
            assert_eq!(
                read(&bytes),
                Err(Error::Foreign),
                "{}",
                bytes.escape_ascii()
            );
        }
        assert_eq!(read(&[]), Err(Error::Foreign));
        assert_eq!(
            Error::Foreign.to_string(),
            "it does not begin with \"atomos-operations-journal\", a journal's first line"
        );
        // The first line is what a journal begun is made with.
        let beginning = begun().beginning().expect("a beginning");
        assert_eq!(beginning, written(&[begun()]));
        assert_eq!(read(&beginning).map(|read| read.records), Ok(vec![begun()]));
    }

    /// Verifies: REQ-OPS-2. Technique: state-transition. Oracle:
    /// specification.
    #[test]
    fn a_record_out_of_the_order_a_journal_is_written_in_ends_what_is_read() {
        let ended = vec![begun(), Record::Ended(Outcome::Finished)];
        for after in [Record::Published, begun()] {
            let mut records = ended.clone();
            records.push(after);
            assert_eq!(
                read(&written(&records)).map(|read| read.records),
                Ok(ended.clone())
            );
        }
        let twice = written(&[begun(), begun()]);
        assert_eq!(read(&twice).map(|read| read.records), Ok(vec![begun()]));
    }

    /// The bytes of a record whose payload is `payload`, framed.
    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut bytes = u32::try_from(payload.len())
            .expect("small")
            .to_le_bytes()
            .to_vec();
        bytes.extend_from_slice(&atomos_crc::CASTAGNOLI.checksum(payload).to_le_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    /// Verifies: REQ-OPS-2. Technique: syntax. Oracle: specification.
    #[test]
    fn a_payload_that_does_not_decode_whole_ends_what_is_read() {
        let begun = written(&[begun()]);
        let mut checkpoint = Vec::new();
        Record::Checkpoint(Checkpoint::default()).write(&mut checkpoint);
        let mut trailing = checkpoint.clone();
        trailing.push(0);
        for payload in [
            vec![0],
            vec![8],
            vec![5, 2],
            vec![6, 2],
            vec![7, 4],
            vec![7, 2, 2, 0, 0, 0, 0xff, 0xfe],
            checkpoint[..checkpoint.len() - 1].to_vec(),
            trailing,
            vec![],
        ] {
            let mut bytes = begun.clone();
            bytes.extend(frame(&payload));
            assert_eq!(
                read(&bytes).map(|read| read.length),
                Ok(begun.len()),
                "{payload:?}"
            );
        }
        // A length beyond the bound is not trusted to be read.
        let mut long = begun.clone();
        long.extend_from_slice(&u32::try_from(RECORD + 1).expect("small").to_le_bytes());
        long.extend_from_slice(&[0; 4]);
        assert_eq!(read(&long).map(|read| read.length), Ok(begun.len()));
        assert_eq!(FRAME, 8);
    }

    /// A journal whose one record's payload is `payload`: its first line,
    /// then the payload framed.
    fn journal_of(payload: &[u8]) -> Vec<u8> {
        let mut bytes = format!("{NAME}\n").into_bytes();
        bytes.extend(frame(payload));
        bytes
    }

    /// The payload of a beginning whose work's bytes are `work`.
    fn beginning(work: &[u8]) -> Vec<u8> {
        owned(&[0], work)
    }

    /// The payload of a beginning whose owner is written as `owner`.
    fn owned(owner: &[u8], work: &[u8]) -> Vec<u8> {
        let mut payload = vec![1];
        payload.extend_from_slice(&[0; 16]);
        payload.extend_from_slice(&[0; 8]);
        payload.extend_from_slice(owner);
        payload.extend_from_slice(work);
        payload
    }

    /// A copy's bytes: its kind, its sources, its destination, its
    /// conflict and its words.
    fn copy(kind: u8, sources: &[&[u8]], conflict: u8, title: &[u8]) -> Vec<u8> {
        let mut bytes = vec![kind];
        bytes.extend_from_slice(&u32::try_from(sources.len()).expect("few").to_le_bytes());
        let text = |bytes: &mut Vec<u8>, said: &[u8]| {
            bytes.extend_from_slice(&u32::try_from(said.len()).expect("few").to_le_bytes());
            bytes.extend_from_slice(said);
        };
        for source in sources {
            text(&mut bytes, source);
        }
        text(&mut bytes, b"/d");
        bytes.push(conflict);
        for word in [title, b"i", b"r", b"d"] {
            text(&mut bytes, word);
        }
        bytes
    }

    /// Verifies: REQ-OPS-2. Technique: syntax. Oracle: specification.
    #[test]
    fn a_beginning_whose_work_is_not_one_that_may_start_is_refused() {
        let work = copy(1, &[b"/s"], 1, b"t");
        assert!(read(&journal_of(&beginning(&work))).is_ok());
        let mut app = vec![1, 4, 0, 0, 0];
        app.extend_from_slice(b"a.bc");
        assert!(read(&journal_of(&owned(&app, &work))).is_ok());
        // An owner of no kind, and an app's identifier too long.
        let mut long = vec![1];
        long.extend_from_slice(&256_u32.to_le_bytes());
        long.extend_from_slice(&[b'a'; 256]);
        for owner in [vec![2], long] {
            assert_eq!(
                read(&journal_of(&owned(&owner, &work))),
                Err(Error::Unbegun)
            );
        }
        for work in [
            copy(2, &[b"/s"], 1, b"t"),
            copy(1, &[b"/s"], 3, b"t"),
            copy(1, &[b"s"], 1, b"t"),
            copy(1, &[b"/s"], 1, b""),
            copy(1, &[b"/s"], 1, &[0xff]),
            copy(1, &[], 1, b"t"),
        ] {
            assert_eq!(
                read(&journal_of(&beginning(&work))),
                Err(Error::Unbegun),
                "{work:?}"
            );
        }
    }

    /// Verifies: REQ-OPS-3. Technique: syntax. Oracle: specification.
    #[test]
    fn the_kernel_s_boot_id_is_read_as_its_sixteen_bytes() {
        let mut bytes = [0; 16];
        bytes[0] = 0x0f;
        bytes[15] = 0xa9;
        assert_eq!(
            Boot::read("0f000000-0000-0000-0000-0000000000a9\n"),
            Some(Boot(bytes))
        );
        // Too short, a letter no digit, and a letter of two bytes split
        // between two digits' pairs.
        let split = format!("{}\u{e9}0", "0".repeat(29));
        for text in ["", "0f00", "0f000000-0000-0000-0000-0000000000ag", &split] {
            assert_eq!(Boot::read(text), None, "{text}");
        }
        assert_eq!(Boot::KERNEL, "/proc/sys/kernel/random/boot_id");
        assert!(Boot::of(Path::new(Boot::KERNEL)).is_ok());
        assert_eq!(
            Boot::of(Path::new("/proc/self/nothing")).map_err(|error| error.to_string()),
            Err("/proc/self/nothing does not say which boot this is".to_owned())
        );
    }

    /// Verifies: REQ-OPS-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_record_larger_than_its_bound_is_refused_before_it_is_written() {
        let large = Record::Ended(Outcome::Failed("x".repeat(RECORD)));
        assert_eq!(large.framed(), Err(TooLarge(RECORD + 6)));
        assert_eq!(
            TooLarge(RECORD + 6).to_string(),
            format!(
                "a journal's record of {} bytes is larger than {RECORD}",
                RECORD + 6
            )
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-OPS-2. Technique: property. Oracle: invariant.
        #[test]
        fn any_bytes_read_as_a_journal_end_in_records_or_a_refusal(
            named in any::<bool>(),
            rest in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            // Half of them after a journal's first line, so that the records
            // are read too.
            let mut bytes = if named { format!("{NAME}\n").into_bytes() } else { Vec::new() };
            bytes.extend(rest);
            if let Ok(journal) = read(&bytes) {
                prop_assert!(journal.length <= bytes.len());
                prop_assert_eq!(read(&bytes[..journal.length]), Ok(journal));
            }
        }

        /// Verifies: REQ-OPS-2. Technique: property. Oracle: relation.
        #[test]
        fn checkpoints_read_back_as_written_whatever_their_numbers(
            numbers in proptest::collection::vec(any::<(u64, u64, u64)>(), 0..16),
        ) {
            let mut records = vec![begun()];
            records.extend(numbers.into_iter().map(|(items, offset, bytes)| {
                Record::Checkpoint(Checkpoint { items, offset, bytes })
            }));
            prop_assert_eq!(read(&written(&records)).map(|read| read.records), Ok(records));
        }
    }
}
