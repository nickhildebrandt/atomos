// SPDX-License-Identifier: Apache-2.0

//! A recorded disk's log ([`crate::machine::Written::Recorded`]): every
//! write, flush and discard its device handed QEMU's block layer, in that
//! order, as QEMU's block driver `blklogwrites` writes them -- in the
//! format of the kernel's `dm-log-writes` target
//! (`Documentation/admin-guide/device-mapper/log-writes.rst`), which
//! xfstests' `replay-log` and generic/482 read -- and the points a power cut
//! may leave the disk at ([`Log::points`]), to which a [`replay::Replay`]
//! rebuilds it (roadmap M0.136, D-20261230-0810).
//!
//! ## The format
//!
//! Little-endian throughout, in sectors of the log's own size, the disk's
//! logical block as the recorder was told it (`log-sector-size`). Sector 0
//! holds the superblock: its magic ([`MAGIC`]), its version ([`VERSION`]),
//! the entries it counts, each written after it, and the sector size, 32
//! bits. Each entry follows in a sector of its own from sector 1: the
//! disk's first sector it concerns, how many, its flags ([`FLUSH`],
//! [`FUA`], [`DISCARD`], [`MARK`], [`METADATA`]) and the length of a mark's
//! name, four 64-bit numbers, the name after them in the same sector; and,
//! for a write, the sectors written straight after it.
//!
//! ## What is read, and how much is believed
//!
//! The log is read to its end, entry by entry. Whether `blklogwrites`
//! writes the superblock's count before an entry's own write or after it
//! is not read here from QEMU's source, which was not at hand, and no
//! reading leans on it. A recorder that ended cleanly leaves a log of at
//! least the entries its superblock counts, each whole, and [`Log::read`]
//! refuses any other. A recorder that did not -- a QEMU killed, as a
//! pulled disk's test kills it -- may leave a count that names entries not
//! on the log, or fewer than are, an entry cut by the log's end, or zeros
//! where an entry still in flight was to be: [`Log::read_to_last_whole`]
//! reads such a log to the last entry that reads whole, whatever its
//! superblock counts, and says what it counted and why the reading
//! stopped ([`LastWhole`]). A log
//! with nothing in it is a disk nothing was handed, where QEMU writes the
//! superblock after every entry (`log-super-update-interval=1`, as
//! [`crate::machine::Written::Recorded`] tells it); with a longer interval
//! a log cut before its first superblock reads as of another magic. Every
//! number is bounded before it is
//! used -- the sector size a power of two from 512 bytes to 64 KiB, an
//! entry's sectors within 64-bit bytes, a write's data within the log, a
//! mark's name within its sector, each flag one the format has and in a
//! combination the target writes -- so that a log damaged or made up is
//! refused at the entry that is wrong, never read past.
//!
//! ## Where a power cut may leave the disk
//!
//! At a flush, every write the device finished before it is on the
//! medium; at a write with Force Unit Access, that write is too. Those are
//! the points `CrashMonkey` (Mohan et al., OSDI 2018) and generic/482 rebuild
//! the disk at: each entry up to the point applied in order, none after it
//! ([`Point`]). A flush the target logs on a write of its own (`REQ_PREFLUSH`)
//! is before that write's data; one logged alone, and a write with FUA,
//! are after their entry.
//!
//! QEMU logs a request as the device submits it, not as it completes: a
//! write submitted before a flush and still in flight when the flush was
//! asked is in the prefix the flush's point rebuilds, though the guest
//! never waited for it. The states without such a write are not points of
//! the log; a writer that waits for its writes before it flushes, as a
//! file system's sync does, leaves none.

pub mod replay;

use std::io;

/// The superblock's magic, `log_write_super.magic`.
pub const MAGIC: u64 = 0x006a_7366_7773_6872;

/// The format's version, `log_write_super.version`: the one there is.
pub const VERSION: u64 = 1;

/// An entry's flag: a flush, before the entry's data where it has any.
pub const FLUSH: u64 = 1 << 0;

/// An entry's flag: a write with Force Unit Access, durable once done.
pub const FUA: u64 = 1 << 1;

/// An entry's flag: a discard of its sectors, which carries no data.
pub const DISCARD: u64 = 1 << 2;

/// An entry's flag: a mark, a name the target was given, which carries
/// no sectors.
pub const MARK: u64 = 1 << 3;

/// An entry's flag: a write of the file system's own metadata, as the
/// kernel's target tells it from `REQ_META`.
pub const METADATA: u64 = 1 << 4;

/// Every flag the format has.
const FLAGS: u64 = FLUSH | FUA | DISCARD | MARK | METADATA;

/// The superblock's bytes: three 64-bit numbers and the sector size.
const SUPERBLOCK: usize = 28;

/// An entry's bytes before a mark's name: four 64-bit numbers.
const ENTRY: usize = 32;

/// The least sector size a log is laid out in: the least logical block.
pub const LEAST_SECTOR: u32 = 512;

/// The largest sector size a log is laid out in: the largest page a
/// kernel has, and above QEMU's largest block.
pub const LARGEST_SECTOR: u32 = 64 << 10;

/// What one entry asks of the disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Nothing but its flags: a flush.
    Nothing,
    /// `length` bytes written at `offset`, their data at `data` in the log.
    Write {
        /// The disk's byte it begins at.
        offset: u64,
        /// How many bytes, whole sectors.
        length: u64,
        /// The log's byte the data begins at.
        data: u64,
    },
    /// `length` bytes discarded at `offset`.
    Discard {
        /// The disk's byte it begins at.
        offset: u64,
        /// How many bytes, whole sectors.
        length: u64,
    },
    /// A mark: its name, as the target was given it.
    Mark(Vec<u8>),
}

/// One entry of a log: what it asks, and whether it flushes first or
/// writes with Force Unit Access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// What it asks of the disk.
    pub request: Request,
    /// It flushes: before its data, where it has any.
    pub flush: bool,
    /// Its write is durable once done.
    pub fua: bool,
    /// Its write is the file system's metadata.
    pub metadata: bool,
}

/// What makes a [`Point`] one a power cut may leave the disk at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// A flush.
    Flush,
    /// A write with Force Unit Access.
    Fua,
    /// The log's end: everything the device was handed, as the disk was
    /// left once the machine ended.
    End,
}

/// A point the disk may be left at: the first `entries` entries applied,
/// none after them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Point {
    /// How many entries are applied, from the first.
    pub entries: usize,
    /// What makes it one.
    pub cause: Cause,
}

/// A log read whole: its entries, in order, and the sector size they are
/// laid out in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    /// The sector size, in bytes: none where the log is empty.
    pub sector: Option<u32>,
    /// Its entries, in the order the device handed them.
    pub entries: Vec<Entry>,
}

/// A log read to its last entry that reads whole, as a recorder that may
/// not have ended cleanly left it ([`Log::read_to_last_whole`]).
#[derive(Debug)]
pub struct LastWhole {
    /// Its entries up to the last that reads whole, and its sector size.
    pub log: Log,
    /// The entries its superblock counts: as many as `log` holds, more, or
    /// fewer.
    pub counted: u64,
    /// Why the reading stopped before the log's end: the first entry that
    /// does not read whole. None where every entry to the end does.
    pub stopped: Option<Error>,
}

/// Bytes a log is read from: a file, or bytes in memory.
pub trait Bytes {
    /// How many bytes there are.
    ///
    /// # Errors
    ///
    /// They cannot be asked.
    fn length(&self) -> Result<u64, io::Error>;

    /// `buffer` filled from `offset`.
    ///
    /// # Errors
    ///
    /// They cannot be read, or end before `buffer` is full.
    fn read_at(&self, buffer: &mut [u8], offset: u64) -> Result<(), io::Error>;
}

impl Bytes for [u8] {
    fn length(&self) -> Result<u64, io::Error> {
        Ok(self.len() as u64)
    }

    fn read_at(&self, buffer: &mut [u8], offset: u64) -> Result<(), io::Error> {
        let slice = usize::try_from(offset)
            .ok()
            .and_then(|start| self.get(start..start.checked_add(buffer.len())?))
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        buffer.copy_from_slice(slice);
        Ok(())
    }
}

/// A file's or a block device's bytes: its end, as a seek finds it -- a
/// block device's metadata says it holds none.
impl Bytes for std::fs::File {
    fn length(&self) -> Result<u64, io::Error> {
        io::Seek::seek(&mut &*self, io::SeekFrom::End(0))
    }

    fn read_at(&self, buffer: &mut [u8], offset: u64) -> Result<(), io::Error> {
        std::os::unix::fs::FileExt::read_exact_at(self, buffer, offset)
    }
}

atomos_error::error! {
    /// A log that is not one the target writes.
    #[derive(Debug)]
    pub enum Error {
        /// It could not be read.
        #[error("the log could not be read")]
        Unread(#[source] io::Error),
        /// It is too short for its superblock.
        #[error("the log has {length} bytes, fewer than a superblock's {SUPERBLOCK}")]
        Short {
            /// Its bytes.
            length: u64,
        },
        /// Its superblock's magic is another.
        #[error("the log's magic is {magic:#x}, not dm-log-writes' {MAGIC:#x}")]
        Magic {
            /// The magic it has.
            magic: u64,
        },
        /// Its version is another.
        #[error("the log is of version {version}, and the format has version {VERSION} alone")]
        Version {
            /// The version it has.
            version: u64,
        },
        /// Its sector size is none the format lays a log out in.
        #[error(
            "the log's sectors are of {sector} bytes, not a power of two from {LEAST_SECTOR} to \
             {LARGEST_SECTOR}"
        )]
        Sector {
            /// The sector size it has.
            sector: u32,
        },
        /// An entry with a flag the format does not have.
        #[error("entry {entry} has the flags {flags:#x}, beyond the format's {FLAGS:#x}")]
        Flags {
            /// The entry, from 0.
            entry: usize,
            /// Its flags.
            flags: u64,
        },
        /// An entry whose numbers make no request the target writes: a mark
        /// or a discard with something else, a mark with sectors, a write or
        /// a discard of none, an entry asking nothing and not flushing, a name
        /// where there is no mark, or none past its sector.
        #[error(
            "entry {entry} (sector {sector}, {sectors} sectors, flags {flags:#x}, a name of {named} \
             bytes) is no request dm-log-writes writes"
        )]
        Unformed {
            /// The entry, from 0.
            entry: usize,
            /// The disk's sector it names.
            sector: u64,
            /// How many sectors.
            sectors: u64,
            /// Its flags.
            flags: u64,
            /// The length of its name.
            named: u64,
        },
        /// An entry whose sectors lie past what 64-bit bytes count.
        #[error("entry {entry} names sectors past what 64-bit bytes count")]
        Overflow {
            /// The entry, from 0.
            entry: usize,
        },
        /// An entry, or its data, ends past the log's end: the log was cut.
        #[error("entry {entry} ends past the log's {length} bytes")]
        Cut {
            /// The entry, from 0.
            entry: usize,
            /// The log's bytes.
            length: u64,
        },
        /// Fewer entries than the superblock counts.
        #[error("the log holds {held} entries, and its superblock counts {counted}")]
        Fewer {
            /// The entries it holds.
            held: usize,
            /// The entries its superblock counts.
            counted: u64,
        },
    }
}

/// The 64-bit little-endian number at `at` in `bytes`, which holds it.
fn number(bytes: &[u8], at: usize) -> u64 {
    bytes
        .get(at..at + 8)
        .and_then(|word| <[u8; 8]>::try_from(word).ok())
        .map_or(0, u64::from_le_bytes)
}

impl Log {
    /// The log in `bytes`, read to its end.
    ///
    /// # Errors
    ///
    /// [`Error`]: it cannot be read; its superblock is short or of another
    /// magic, version or sector size; an entry has another flag, makes no
    /// request the target writes, counts past 64-bit bytes or ends past
    /// the log; or it holds fewer entries than its superblock counts.
    pub fn read(bytes: &(impl Bytes + ?Sized)) -> Result<Self, Error> {
        let read = Self::read_to_last_whole(bytes)?;
        if let Some(why) = read.stopped {
            return Err(why);
        }
        if (read.log.entries.len() as u64) < read.counted {
            return Err(Error::Fewer {
                held: read.log.entries.len(),
                counted: read.counted,
            });
        }
        Ok(read.log)
    }

    /// The log in `bytes` as a recorder that may not have ended cleanly
    /// left it: read entry by entry to the last that reads whole -- its
    /// header one of a request the target writes, its data within the
    /// bytes -- whatever its superblock counts, more or fewer. What the
    /// superblock counted, and the first entry that did not read whole,
    /// are said beside it.
    ///
    /// # Errors
    ///
    /// [`Error`]: it cannot be read, or its superblock is short or of
    /// another magic, version or sector size -- no entry of it is then
    /// known to be whole.
    pub fn read_to_last_whole(bytes: &(impl Bytes + ?Sized)) -> Result<LastWhole, Error> {
        let length = bytes.length().map_err(Error::Unread)?;
        if length == 0 {
            return Ok(LastWhole {
                log: Self {
                    sector: None,
                    entries: Vec::new(),
                },
                counted: 0,
                stopped: None,
            });
        }
        let (sector, counted) = superblock(bytes, length)?;
        let size = u64::from(sector);
        let mut entries = Vec::new();
        let mut header = vec![0; sector as usize];
        // Sector 0 is the superblock's; the entries begin after it.
        let mut at = size;
        let mut stopped = None;
        while at < length {
            match entry_at(bytes, (at, length), entries.len(), &mut header) {
                Ok((entry, next)) => {
                    entries.push(entry);
                    at = next;
                }
                Err(Error::Unread(why)) => return Err(Error::Unread(why)),
                Err(why) => {
                    stopped = Some(why);
                    break;
                }
            }
        }
        Ok(LastWhole {
            log: Self {
                sector: Some(sector),
                entries,
            },
            counted,
            stopped,
        })
    }

    /// Every point a power cut may leave the disk at, in order, each once:
    /// each flush and each write with Force Unit Access, and the log's end.
    #[must_use]
    pub fn points(&self) -> Vec<Point> {
        let mut points: Vec<Point> = Vec::new();
        let mut add = |point: Point| {
            if points
                .last()
                .is_none_or(|last| last.entries != point.entries)
            {
                points.push(point);
            }
        };
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.flush {
                let entries = match entry.request {
                    Request::Write { .. } | Request::Discard { .. } => index,
                    Request::Nothing | Request::Mark(_) => index + 1,
                };
                add(Point {
                    entries,
                    cause: Cause::Flush,
                });
            }
            if entry.fua {
                add(Point {
                    entries: index + 1,
                    cause: Cause::Fua,
                });
            }
        }
        add(Point {
            entries: self.entries.len(),
            cause: Cause::End,
        });
        points
    }
}

/// The superblock of the log in `bytes`, `length` of them and at least
/// one: its sector size, and the entries it counts.
///
/// # Errors
///
/// It cannot be read, or is short or of another magic, version or sector
/// size.
fn superblock(bytes: &(impl Bytes + ?Sized), length: u64) -> Result<(u32, u64), Error> {
    let mut superblock = [0; SUPERBLOCK];
    if length < SUPERBLOCK as u64 {
        return Err(Error::Short { length });
    }
    bytes.read_at(&mut superblock, 0).map_err(Error::Unread)?;
    let magic = number(&superblock, 0);
    if magic != MAGIC {
        return Err(Error::Magic { magic });
    }
    let version = number(&superblock, 8);
    if version != VERSION {
        return Err(Error::Version { version });
    }
    let counted = number(&superblock, 16);
    let sector = superblock
        .get(24..SUPERBLOCK)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map_or(0, u32::from_le_bytes);
    if !sector.is_power_of_two() || !(LEAST_SECTOR..=LARGEST_SECTOR).contains(&sector) {
        return Err(Error::Sector { sector });
    }
    Ok((sector, counted))
}

/// The entry `entry` of the log in `bytes`, its header at `at` of the
/// log's `length` bytes, read into `header`, a sector long: the entry, a
/// write's data placed, and the byte the next begins at.
///
/// # Errors
///
/// It ends past the log, cannot be read, or is none the target writes
/// ([`request`]).
fn entry_at(
    bytes: &(impl Bytes + ?Sized),
    (at, length): (u64, u64),
    entry: usize,
    header: &mut [u8],
) -> Result<(Entry, u64), Error> {
    let size = header.len() as u64;
    let cut = Error::Cut { entry, length };
    if length - at < size {
        return Err(cut);
    }
    bytes.read_at(header, at).map_err(Error::Unread)?;
    let mut at = at + size;
    let (request, data) = request(entry, header, size)?;
    if data > 0 {
        if length - at < data {
            return Err(cut);
        }
        at += data;
    }
    let flags = number(header, 16);
    Ok((
        Entry {
            request: match request {
                Request::Write { offset, length, .. } => Request::Write {
                    offset,
                    length,
                    data: at - data,
                },
                other => other,
            },
            flush: flags & FLUSH != 0,
            fua: flags & FUA != 0,
            metadata: flags & METADATA != 0,
        },
        at,
    ))
}

/// What the entry `entry`, its sector `header` of a log of `size`-byte
/// sectors, asks -- a write's data not yet placed -- and how many bytes of
/// data follow it.
///
/// # Errors
///
/// A flag the format does not have, a request the target does not write,
/// or sectors past 64-bit bytes.
fn request(entry: usize, header: &[u8], size: u64) -> Result<(Request, u64), Error> {
    let sector = number(header, 0);
    let sectors = number(header, 8);
    let flags = number(header, 16);
    let named = number(header, 24);
    if flags & !FLAGS != 0 {
        return Err(Error::Flags { entry, flags });
    }
    let unformed = Error::Unformed {
        entry,
        sector,
        sectors,
        flags,
        named,
    };
    let bytes = |count: u64| count.checked_mul(size).ok_or(Error::Overflow { entry });
    let offset = bytes(sector)?;
    let length = bytes(sectors)?;
    if offset.checked_add(length).is_none() {
        return Err(Error::Overflow { entry });
    }
    let marked = flags & MARK != 0;
    let discarded = flags & DISCARD != 0;
    if named != 0 && !marked {
        return Err(unformed);
    }
    if marked {
        let room = size - ENTRY as u64;
        if discarded || sectors != 0 || flags & (FUA | METADATA) != 0 || named > room {
            return Err(unformed);
        }
        let end = ENTRY + usize::try_from(named).map_err(|_| Error::Overflow { entry })?;
        let name = header.get(ENTRY..end).unwrap_or_default().to_vec();
        return Ok((Request::Mark(name), 0));
    }
    if discarded {
        if sectors == 0 || flags & (FUA | METADATA) != 0 {
            return Err(unformed);
        }
        return Ok((Request::Discard { offset, length }, 0));
    }
    if sectors == 0 {
        if flags & FLUSH == 0 || flags & (FUA | METADATA) != 0 {
            return Err(unformed);
        }
        return Ok((Request::Nothing, 0));
    }
    Ok((
        Request::Write {
            offset,
            length,
            data: 0,
        },
        length,
    ))
}

#[cfg(test)]
mod tests;
