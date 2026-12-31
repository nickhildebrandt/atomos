// SPDX-License-Identifier: Apache-2.0

//! The tests of a recorded disk's log ([`super`]) and of its replay
//! ([`super::replay`]).

use proptest::prelude::*;

use super::replay::{Error as Unreplayed, Image as _, Replay};
use super::{
    Cause, DISCARD, Entry, Error, FLUSH, FUA, LARGEST_SECTOR, LEAST_SECTOR, Log, MAGIC, MARK,
    METADATA, Point, Request, VERSION,
};

/// One entry as a test writes it: its first sector, its sectors, its
/// flags, a mark's name and a write's data -- the fields of
/// `log_write_entry` and what follows it, written as the target writes
/// them, so that a test can write what the target would not.
#[derive(Debug, Clone)]
struct Written {
    sector: u64,
    sectors: u64,
    flags: u64,
    named: Option<u64>,
    name: Vec<u8>,
    data: Vec<u8>,
}

impl Written {
    fn write(sector: u64, data: Vec<u8>, size: u64) -> Self {
        Self {
            sector,
            sectors: data.len() as u64 / size,
            flags: 0,
            named: None,
            name: Vec::new(),
            data,
        }
    }

    fn flush() -> Self {
        Self {
            flags: FLUSH,
            ..Self::write(0, Vec::new(), 512)
        }
    }

    fn discard(sector: u64, sectors: u64) -> Self {
        Self {
            sectors,
            flags: DISCARD,
            ..Self::write(sector, Vec::new(), 512)
        }
    }

    fn mark(name: &[u8]) -> Self {
        Self {
            flags: MARK,
            name: name.to_vec(),
            ..Self::write(0, Vec::new(), 512)
        }
    }

    const fn flagged(mut self, flags: u64) -> Self {
        self.flags |= flags;
        self
    }
}

/// A log of `size`-byte sectors holding `entries`, its superblock
/// counting `counted` of them, as `blklogwrites` and the kernel's target
/// lay one out.
fn log(size: u32, entries: &[Written], counted: u64) -> Vec<u8> {
    let sector = size as usize;
    let mut bytes = vec![0; sector];
    bytes[..8].copy_from_slice(&MAGIC.to_le_bytes());
    bytes[8..16].copy_from_slice(&VERSION.to_le_bytes());
    bytes[16..24].copy_from_slice(&counted.to_le_bytes());
    bytes[24..28].copy_from_slice(&size.to_le_bytes());
    for entry in entries {
        let mut header = vec![0; sector];
        header[..8].copy_from_slice(&entry.sector.to_le_bytes());
        header[8..16].copy_from_slice(&entry.sectors.to_le_bytes());
        header[16..24].copy_from_slice(&entry.flags.to_le_bytes());
        let named = entry.named.unwrap_or(entry.name.len() as u64);
        header[24..32].copy_from_slice(&named.to_le_bytes());
        header[32..32 + entry.name.len()].copy_from_slice(&entry.name);
        bytes.extend(header);
        bytes.extend(&entry.data);
    }
    bytes
}

/// A log of 512-byte sectors holding `entries`, counting each.
fn counted(entries: &[Written]) -> Vec<u8> {
    log(512, entries, entries.len() as u64)
}

/// Bytes that cannot be read: their length refused where it is none,
/// every read where it is one.
struct Refusing(Option<u64>);

impl super::Bytes for Refusing {
    fn length(&self) -> Result<u64, std::io::Error> {
        self.0
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }

    fn read_at(&self, _: &mut [u8], _: u64) -> Result<(), std::io::Error> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }
}

/// `count` bytes of `byte`.
fn of(byte: u8, count: usize) -> Vec<u8> {
    vec![byte; count]
}

/// `bytes`, a test's own offset or length, as an index.
fn index(bytes: u64) -> usize {
    usize::try_from(bytes).expect("a test's offset fits an index")
}

/// Verifies: REQ-TEST-90. Technique: differential. Oracle: what QEMU 10.0.13's
/// `blklogwrites` wrote beneath a virtio disk for a guest's known
/// sequence (roadmap M0.136's measurement: two writes, a flush, a write
/// with `O_DSYNC` the guest flushed after, a discard, a write, a write of
/// zeroes and a flush) -- each entry read as it asked, its data where it
/// lies in the log, and the points at each flush and the end.
#[test]
fn a_log_blklogwrites_wrote_is_read_entry_by_entry_with_its_points() {
    let entries = [
        Written::write(2048, of(b'A', 4096), 512),
        Written::write(4096, of(b'B', 8192), 512),
        Written::flush(),
        Written::write(6144, of(b'C', 4096), 512),
        Written::flush(),
        Written::discard(8192, 128),
        Written::write(10240, of(b'D', 4096), 512),
        Written::write(12288, of(0, 65536), 512),
        Written::flush(),
    ];
    let bytes = counted(&entries);
    // The size QEMU's log had: the superblock, nine entries, the data.
    assert_eq!(bytes.len(), 91136);
    let read = Log::read(bytes.as_slice()).expect("a log");
    assert_eq!(read.sector, Some(512));
    let write = |offset: u64, length: u64, data: u64| Entry {
        request: Request::Write {
            offset,
            length,
            data,
        },
        flush: false,
        fua: false,
        metadata: false,
    };
    let flush = Entry {
        request: Request::Nothing,
        flush: true,
        fua: false,
        metadata: false,
    };
    assert_eq!(
        read.entries,
        [
            write(1 << 20, 4096, 1024),
            write(2 << 20, 8192, 5632),
            flush.clone(),
            write(3 << 20, 4096, 14848),
            flush.clone(),
            Entry {
                request: Request::Discard {
                    offset: 4 << 20,
                    length: 65536
                },
                ..flush.clone()
            }
            .unflushed(),
            write(5 << 20, 4096, 20480),
            write(6 << 20, 65536, 25088),
            flush,
        ]
    );
    let at = |entries, cause| Point { entries, cause };
    assert_eq!(
        read.points(),
        [
            at(3, Cause::Flush),
            at(5, Cause::Flush),
            at(9, Cause::Flush)
        ]
    );
    // Each write's data where the entry says.
    for (entry, byte) in read.entries.iter().zip([b'A', b'B', 0, b'C']) {
        if let Request::Write { data, length, .. } = entry.request {
            assert!(
                bytes[index(data)..index(data + length)]
                    .iter()
                    .all(|&found| found == byte)
            );
        }
    }
}

impl Entry {
    fn unflushed(mut self) -> Self {
        self.flush = false;
        self
    }
}

/// Verifies: REQ-TEST-90. Technique: partition (a flush alone, a flush
/// before a write's data, a write with FUA, a flush with FUA after its
/// data, a mark, a log ending on a flush). Oracle: the kernel's
/// log-writes.rst and `CrashMonkey`'s persistence points: a flush makes
/// durable what was done before it, `REQ_PREFLUSH` before the write it is
/// on, FUA the write it is on; one point for each count of entries.
#[test]
fn each_flush_and_each_write_with_fua_is_a_point_once_and_the_end_is_one() {
    let entries = [
        Written::write(0, of(1, 512), 512),
        // A flush before its write's data: the point before it.
        Written::write(1, of(2, 512), 512).flagged(FLUSH),
        // FUA: after it.
        Written::write(2, of(3, 512), 512).flagged(FUA | METADATA),
        // Both: before and after it.
        Written::write(3, of(4, 512), 512).flagged(FLUSH | FUA),
        Written::mark(b"update-written"),
        Written::flush().flagged(MARK),
        Written::discard(8, 8).flagged(FLUSH),
        Written::flush(),
    ];
    let read = Log::read(counted(&entries).as_slice()).expect("a log");
    assert_eq!(
        read.entries[4].request,
        Request::Mark(b"update-written".to_vec())
    );
    assert!(read.entries[2].metadata && read.entries[2].fua && !read.entries[2].flush);
    let at = |entries, cause| Point { entries, cause };
    assert_eq!(
        read.points(),
        [
            at(1, Cause::Flush),
            at(3, Cause::Fua),
            at(4, Cause::Fua),
            at(6, Cause::Flush),
            at(8, Cause::Flush),
        ]
    );
    // A log not ending on a flush ends at its end.
    let unflushed = Log::read(counted(&entries[..2]).as_slice()).expect("a log");
    assert_eq!(unflushed.points(), [at(1, Cause::Flush), at(2, Cause::End)]);
    // Nothing handed: the end alone, of nothing.
    let empty = Log::read(&[0_u8; 0][..]).expect("an empty log");
    assert_eq!(
        empty,
        Log {
            sector: None,
            entries: Vec::new()
        }
    );
    assert_eq!(empty.points(), [at(0, Cause::End)]);
}

/// Verifies: REQ-TEST-90. Technique: boundary (the sector size each side
/// of its least and largest, a mark's name filling its sector and one
/// byte past it, the superblock one byte short, an entry and its data
/// cut by one byte, the superblock counting fewer, as many and one more
/// than are held). Oracle: the format's bounds (log-writes.rst; module
/// documentation).
#[test]
fn a_log_is_read_to_each_bound_of_its_format_and_refused_one_past_it() {
    for size in [LEAST_SECTOR, 4096, LARGEST_SECTOR] {
        let entries = [Written::write(1, of(7, size as usize), u64::from(size))];
        let read = Log::read(log(size, &entries, 1).as_slice()).expect("a log");
        assert_eq!(read.sector, Some(size));
        assert_eq!(
            read.entries[0].request,
            Request::Write {
                offset: u64::from(size),
                length: u64::from(size),
                data: 2 * u64::from(size)
            }
        );
    }
    for size in [256, 1000, LARGEST_SECTOR * 2, 0] {
        let mut bytes = log(512, &[], 0);
        bytes[24..28].copy_from_slice(&size.to_le_bytes());
        let refused = Log::read(bytes.as_slice()).expect_err("no sector size of the format");
        assert!(matches!(refused, Error::Sector { sector } if sector == size));
        assert_eq!(
            atomos_error::said(&refused),
            format!("the log's sectors are of {size} bytes, not a power of two from 512 to 65536")
        );
    }
    let filled = of(b'n', 512 - 32);
    let read = Log::read(counted(&[Written::mark(&filled)]).as_slice()).expect("a log");
    assert_eq!(read.entries[0].request, Request::Mark(filled.clone()));
    let past = Written {
        named: Some(512 - 32 + 1),
        ..Written::mark(&filled)
    };
    assert!(matches!(
        Log::read(counted(&[past]).as_slice()),
        Err(Error::Unformed {
            entry: 0,
            named: 481,
            ..
        })
    ));
    let bytes = counted(&[]);
    let short = Log::read(&bytes[..27]).expect_err("short");
    assert!(matches!(short, Error::Short { length: 27 }));
    assert_eq!(
        atomos_error::said(&short),
        "the log has 27 bytes, fewer than a superblock's 28"
    );
    // A superblock alone, no entries: its sector whole or no more than
    // the superblock itself.
    assert_eq!(Log::read(&bytes[..28]).expect("a log").entries, []);
    let whole = counted(&[Written::write(5, of(9, 1024), 512), Written::flush()]);
    assert_eq!(Log::read(whole.as_slice()).expect("a log").entries.len(), 2);
    for cut in [whole.len() - 1, whole.len() - 512 - 1, 512 + 511, 512 + 1] {
        let refused = Log::read(&whole[..cut]).expect_err("cut");
        let entry = usize::from(cut >= 512 + 512 + 1024);
        assert!(
            matches!(refused, Error::Cut { entry: found, length } if found == entry && length == cut as u64),
            "{cut}: {}",
            atomos_error::said(&refused)
        );
    }
    assert_eq!(
        atomos_error::said(&Log::read(&whole[..whole.len() - 1]).expect_err("cut")),
        format!("entry 1 ends past the log's {} bytes", whole.len() - 1)
    );
    let entries = [Written::flush(), Written::flush()];
    for counted in [0, 1, 2] {
        assert_eq!(
            Log::read(log(512, &entries, counted).as_slice())
                .expect("as many or more than counted")
                .entries
                .len(),
            2
        );
    }
    let fewer = Log::read(log(512, &entries, 3).as_slice()).expect_err("fewer");
    assert!(matches!(
        fewer,
        Error::Fewer {
            held: 2,
            counted: 3
        }
    ));
    assert_eq!(
        atomos_error::said(&fewer),
        "the log holds 2 entries, and its superblock counts 3"
    );
}

/// Verifies: REQ-TEST-90. Technique: partition (each way a superblock and
/// an entry can be other than the target writes). Oracle: the format
/// (log-writes.rst; `log_write_super`, `log_write_entry` and the flags of
/// QEMU's block/blklogwrites.c and the kernel's dm-log-writes.c).
#[test]
fn a_log_of_another_magic_version_flag_or_request_is_refused_at_its_entry() {
    let mut bytes = counted(&[]);
    bytes[0] ^= 1;
    let magic = Log::read(bytes.as_slice()).expect_err("magic");
    assert!(matches!(magic, Error::Magic { magic } if magic == MAGIC ^ 1));
    assert_eq!(
        atomos_error::said(&magic),
        format!(
            "the log's magic is {:#x}, not dm-log-writes' 0x6a736677736872",
            MAGIC ^ 1
        )
    );
    let mut bytes = counted(&[]);
    bytes[8] = 2;
    let version = Log::read(bytes.as_slice()).expect_err("version");
    assert!(matches!(version, Error::Version { version: 2 }));
    assert_eq!(
        atomos_error::said(&version),
        "the log is of version 2, and the format has version 1 alone"
    );
    let flagged =
        Log::read(counted(&[Written::flush().flagged(1 << 5)]).as_slice()).expect_err("flag");
    assert!(matches!(
        flagged,
        Error::Flags {
            entry: 0,
            flags: 0x21
        }
    ));
    assert_eq!(
        atomos_error::said(&flagged),
        "entry 0 has the flags 0x21, beyond the format's 0x1f"
    );
    let named_write = Written {
        named: Some(3),
        ..Written::write(0, of(1, 512), 512)
    };
    let unformed = [
        // A mark with a discard, with sectors, with FUA, with metadata.
        Written::mark(b"m").flagged(DISCARD),
        Written {
            sectors: 1,
            ..Written::mark(b"m")
        },
        Written::mark(b"m").flagged(FUA),
        Written::mark(b"m").flagged(METADATA),
        // A discard of nothing, with FUA, with metadata.
        Written::discard(0, 0),
        Written::discard(0, 1).flagged(FUA),
        Written::discard(0, 1).flagged(METADATA),
        // Nothing asked and nothing flushed; FUA or metadata on nothing.
        Written::write(0, Vec::new(), 512),
        Written::flush().flagged(FUA),
        Written::flush().flagged(METADATA),
        // A name where there is no mark.
        named_write,
    ];
    for (case, entry) in unformed.into_iter().enumerate() {
        let bytes = counted(&[Written::flush(), entry]);
        let refused = Log::read(bytes.as_slice()).expect_err("unformed");
        assert!(
            matches!(refused, Error::Unformed { entry: 1, .. }),
            "{case}: {}",
            atomos_error::said(&refused)
        );
    }
    let refused = Log::read(counted(&[Written::discard(0, 0)]).as_slice()).expect_err("unformed");
    assert_eq!(
        atomos_error::said(&refused),
        "entry 0 (sector 0, 0 sectors, flags 0x4, a name of 0 bytes) is no request \
         dm-log-writes writes"
    );
    for (sector, sectors) in [
        (u64::MAX / 512 + 1, 1),
        (0, u64::MAX / 512 + 1),
        (u64::MAX / 512, u64::MAX / 512),
    ] {
        let overflow = Log::read(counted(&[Written::discard(sector, sectors)]).as_slice())
            .expect_err("overflow");
        assert!(
            matches!(overflow, Error::Overflow { entry: 0 }),
            "{sector} {sectors}"
        );
        assert_eq!(
            atomos_error::said(&overflow),
            "entry 0 names sectors past what 64-bit bytes count"
        );
    }
}

/// Verifies: REQ-TEST-90. Technique: partition (a log read from a file
/// and from memory; a file that cannot be read). Oracle: the bytes
/// written.
#[test]
fn a_log_is_read_from_a_file_as_from_memory_and_a_disk_rebuilt_in_one() {
    let directory = tempfile::tempdir().expect("a directory");
    let bytes = counted(&[Written::write(1, of(5, 1024), 512), Written::flush()]);
    let path = directory.path().join("disk.log");
    std::fs::write(&path, &bytes).expect("written");
    let file = std::fs::File::open(&path).expect("opened");
    let read = Log::read(&file).expect("a log");
    assert_eq!(read, Log::read(bytes.as_slice()).expect("a log"));
    let image = directory.path().join("disk.raw");
    std::fs::write(&image, of(0xee, 4096)).expect("written");
    let mut disk = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&image)
        .expect("opened");
    assert_eq!(disk.length().expect("its length"), 4096);
    Replay::of(&read)
        .to(read.points()[0], &file, &mut disk)
        .expect("replayed");
    let rebuilt = std::fs::read(&image).expect("read");
    assert_eq!(&rebuilt[..512], &of(0xee, 512)[..]);
    assert_eq!(&rebuilt[512..1536], &of(5, 1024)[..]);
    assert_eq!(&rebuilt[1536..], &of(0xee, 4096 - 1536)[..]);
    // Bytes that cannot be read: their length, or what they hold.
    for refusing in [Refusing(None), Refusing(Some(4096))] {
        let unread = Log::read(&refusing).expect_err("unread");
        assert!(
            matches!(unread, Error::Unread(_)),
            "{}",
            atomos_error::said(&unread)
        );
        assert_eq!(
            atomos_error::said(&unread),
            "the log could not be read: permission denied"
        );
    }
}

/// Verifies: REQ-TEST-90. Technique: partition (a point behind the
/// replay, past the log; an entry ending past the disk; a log whose data
/// cannot be read; an image that cannot be written). Oracle: the
/// replay's contract (module documentation): forward alone, within the
/// disk, the entries before the one named applied.
#[test]
fn a_replay_goes_forward_within_its_disk_and_says_where_it_stopped() {
    let bytes = counted(&[
        Written::write(0, of(1, 512), 512),
        Written::flush(),
        Written::write(6, of(2, 1024), 512),
        Written::discard(9, 1),
    ]);
    let read = Log::read(bytes.as_slice()).expect("a log");
    let mut image = of(0xee, 4096);
    let mut replay = Replay::of(&read);
    let at = |entries| Point {
        entries,
        cause: Cause::Flush,
    };
    replay
        .to(at(2), bytes.as_slice(), &mut image)
        .expect("replayed");
    assert_eq!(replay.applied(), 2);
    let behind = replay
        .to(at(1), bytes.as_slice(), &mut image)
        .expect_err("behind");
    assert!(matches!(
        behind,
        Unreplayed::Behind {
            applied: 2,
            asked: 1
        }
    ));
    assert_eq!(
        atomos_error::said(&behind),
        "the replay has applied 2 entries, and the point asked is at 1"
    );
    let past = replay
        .to(at(5), bytes.as_slice(), &mut image)
        .expect_err("past");
    assert!(matches!(past, Unreplayed::Past { asked: 5, held: 4 }));
    assert_eq!(
        atomos_error::said(&past),
        "the point asked is at 5 entries, and the log holds 4"
    );
    // Sectors 6 and 7 end the disk of 4096 bytes; the discard of 9 is past.
    replay
        .to(at(3), bytes.as_slice(), &mut image)
        .expect("replayed");
    let beyond = replay
        .to(at(4), bytes.as_slice(), &mut image)
        .expect_err("beyond");
    assert!(matches!(
        beyond,
        Unreplayed::Beyond {
            entry: 3,
            end: 5120,
            length: 4096
        }
    ));
    assert_eq!(
        atomos_error::said(&beyond),
        "entry 3 ends at byte 5120, past the disk's 4096"
    );
    assert_eq!(replay.applied(), 3);
    assert_eq!(&image[3072..], &of(2, 1024)[..]);
    // A write past the disk, refused before a byte of it is written.
    let mut small = of(0xee, 3584);
    let mut replay = Replay::of(&read);
    let beyond = replay
        .to(at(3), bytes.as_slice(), &mut small)
        .expect_err("beyond");
    assert!(matches!(
        beyond,
        Unreplayed::Beyond {
            entry: 2,
            end: 4096,
            length: 3584
        }
    ));
    assert_eq!(&small[512..], &of(0xee, 3072)[..]);
    // The log's data gone from under it.
    let mut replay = Replay::of(&read);
    let unread = replay
        .to(at(1), &bytes[..600], &mut image)
        .expect_err("unread");
    assert!(matches!(unread, Unreplayed::Unread { entry: 0, .. }));
    assert_eq!(
        atomos_error::said(&unread),
        "the data of entry 0 could not be read from the log: unexpected end of file"
    );
    // An image that refuses a write: a file opened to be read alone.
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("disk.raw");
    std::fs::write(&path, of(0, 4096)).expect("written");
    let mut read_only = std::fs::File::open(&path).expect("opened");
    let unwritten = Replay::of(&read)
        .to(at(1), bytes.as_slice(), &mut read_only)
        .expect_err("unwritten");
    assert!(matches!(unwritten, Unreplayed::Unwritten { entry: 0, .. }));
    assert_eq!(
        atomos_error::said(&unwritten),
        "entry 0 could not be applied to the image: Bad file descriptor (os error 9)"
    );
    // A write into memory past its end, refused by the image itself.
    assert!(of(0, 8).write_at(&[1; 4], 6).is_err());
}

/// Bytes whose first `readable` read, every read that reaches past them
/// refused: a log on a disk that fails beneath its reader.
struct FailingFrom {
    bytes: Vec<u8>,
    readable: u64,
}

impl super::Bytes for FailingFrom {
    fn length(&self) -> Result<u64, std::io::Error> {
        Ok(self.bytes.len() as u64)
    }

    fn read_at(&self, buffer: &mut [u8], offset: u64) -> Result<(), std::io::Error> {
        if offset + buffer.len() as u64 > self.readable {
            return Err(std::io::Error::other("the disk beneath the log failed"));
        }
        super::Bytes::read_at(self.bytes.as_slice(), buffer, offset)
    }
}

/// An image whose length is `.0`, or cannot be asked where it is none,
/// and which refuses every write.
struct Unwritable(Option<u64>);

impl super::replay::Image for Unwritable {
    fn length(&self) -> Result<u64, std::io::Error> {
        self.0
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }

    fn write_at(&mut self, _: &[u8], _: u64) -> Result<(), std::io::Error> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }
}

/// Verifies: REQ-TEST-90. Technique: fault injection (a log whose reads
/// fail past its superblock; an image whose length cannot be asked; an
/// image that refuses the zeros of a discard). Oracle: the readers'
/// contract -- what failed beneath them is said as the failure it is,
/// never taken for the log's end, a cut entry, or a disk rebuilt.
#[test]
fn a_log_unread_past_its_superblock_or_an_image_unasked_or_unwritten_is_refused() {
    let bytes = counted(&[Written::write(0, of(1, 512), 512), Written::flush()]);
    let failing = FailingFrom {
        bytes: bytes.clone(),
        readable: 512,
    };
    let unread = Log::read_to_last_whole(&failing).expect_err("unread");
    assert!(matches!(unread, Error::Unread(_)), "{unread:?}");
    let read = Log::read(bytes.as_slice()).expect("a log");
    let end = Point {
        entries: read.entries.len(),
        cause: Cause::End,
    };
    let unasked = Replay::of(&read)
        .to(end, bytes.as_slice(), &mut Unwritable(None))
        .expect_err("unasked");
    assert!(
        matches!(unasked, Unreplayed::Unwritten { entry: 0, .. }),
        "{unasked:?}"
    );
    let discarded = counted(&[Written::discard(0, 2)]);
    let read = Log::read(discarded.as_slice()).expect("a log");
    let end = Point {
        entries: read.entries.len(),
        cause: Cause::End,
    };
    let unwritten = Replay::of(&read)
        .to(end, discarded.as_slice(), &mut Unwritable(Some(4096)))
        .expect_err("unwritten");
    assert!(
        matches!(unwritten, Unreplayed::Unwritten { entry: 0, .. }),
        "{unwritten:?}"
    );
}

/// Verifies: REQ-TEST-90. Technique: boundary (a superblock counting one
/// entry more than the log holds, and fewer; a log cut one byte into an
/// entry's data and half into a header; a sector of zeros where an entry
/// was to be, before one that is whole; a log of no entries counting
/// some; no bytes at all) and partition (a superblock that does not read).
/// Oracle: the format (log-writes.rst) as a recorder that did not end
/// cleanly may leave it: the strict reading refuses each such log at what
/// is wrong, and the reading to the last whole entry gives every entry
/// before it, whatever the count says, the count beside them and why it
/// stopped -- never an entry past a hole.
#[test]
fn a_log_cut_is_read_to_its_last_whole_entry_whatever_its_superblock_counts() {
    let entries = [
        Written::write(8, of(b'A', 1024), 512),
        Written::flush(),
        Written::write(16, of(b'B', 512), 512),
    ];
    let lenient = |bytes: &[u8]| Log::read_to_last_whole(bytes).expect("a superblock");
    let whole = Log::read(counted(&entries).as_slice()).expect("a log");

    // Counting one more than there are: refused whole, read to its end.
    let more = log(512, &entries, 4);
    assert!(matches!(
        Log::read(more.as_slice()),
        Err(Error::Fewer {
            held: 3,
            counted: 4
        })
    ));
    let read = lenient(&more);
    assert_eq!((&read.log, read.counted), (&whole, 4));
    assert!(read.stopped.is_none());

    // Counting fewer: both read past the count to the log's end.
    let fewer = log(512, &entries, 1);
    assert_eq!(Log::read(fewer.as_slice()).expect("a log"), whole);
    let read = lenient(&fewer);
    assert_eq!((&read.log, read.counted), (&whole, 1));
    assert!(read.stopped.is_none());

    // Cut a byte into the last entry's data: the two before it.
    let mut cut = counted(&entries);
    cut.pop();
    assert!(matches!(
        Log::read(cut.as_slice()),
        Err(Error::Cut { entry: 2, .. })
    ));
    let read = lenient(&cut);
    assert_eq!(read.log.entries, whole.entries[..2]);
    assert!(matches!(read.stopped, Some(Error::Cut { entry: 2, .. })));

    // Half a header after the last whole entry: all three.
    let mut half = counted(&entries);
    half.extend(of(0, 256));
    let read = lenient(&half);
    assert_eq!(read.log, whole);
    assert!(matches!(read.stopped, Some(Error::Cut { entry: 3, .. })));

    // A sector of zeros, then a flush whole: nothing past the hole.
    let mut hole = counted(&entries);
    hole.extend(of(0, 512));
    hole.extend(&log(512, &[Written::flush()], 1)[512..]);
    assert!(matches!(
        Log::read(hole.as_slice()),
        Err(Error::Unformed { entry: 3, .. })
    ));
    let read = lenient(&hole);
    assert_eq!(read.log, whole);
    assert!(matches!(
        read.stopped,
        Some(Error::Unformed { entry: 3, .. })
    ));

    // No entries, two counted; and no bytes at all.
    let none = log(512, &[], 2);
    assert!(matches!(
        Log::read(none.as_slice()),
        Err(Error::Fewer {
            held: 0,
            counted: 2
        })
    ));
    let read = lenient(&none);
    assert_eq!(
        (read.log.sector, read.log.entries.len(), read.counted),
        (Some(512), 0, 2)
    );
    assert!(read.stopped.is_none());
    let read = lenient(&[]);
    assert_eq!(
        (read.log.sector, read.log.entries.len(), read.counted),
        (None, 0, 0)
    );
    assert!(read.stopped.is_none());

    // A superblock that does not read: no entry is known whole.
    let mut magic = counted(&entries);
    magic[0] ^= 1;
    assert!(matches!(
        Log::read_to_last_whole(magic.as_slice()),
        Err(Error::Magic { .. })
    ));
    assert!(matches!(
        Log::read_to_last_whole(&counted(&entries)[..20]),
        Err(Error::Short { length: 20 })
    ));
    assert!(matches!(
        Log::read_to_last_whole(&Refusing(Some(2048))),
        Err(Error::Unread(_))
    ));
}

/// One request a disk is handed in a property's sequence.
#[derive(Debug, Clone)]
enum Handed {
    Write { sector: u64, data: Vec<u8> },
    Discard { sector: u64, sectors: u64 },
    Flush,
    Fua { sector: u64, data: Vec<u8> },
}

/// Sectors of a property's disk.
const SECTORS: u64 = 64;

fn handed() -> impl Strategy<Value = Handed> {
    prop_oneof![
        (0..SECTORS, 1..4_u64, any::<u8>()).prop_map(|(sector, sectors, byte)| {
            let sectors = sectors.min(SECTORS - sector);
            Handed::Write {
                sector,
                data: of(byte, index(sectors * 512)),
            }
        }),
        (0..SECTORS, 1..8_u64).prop_map(|(sector, sectors)| Handed::Discard {
            sector,
            sectors: sectors.min(SECTORS - sector)
        }),
        Just(Handed::Flush),
        (0..SECTORS, any::<u8>()).prop_map(|(sector, byte)| Handed::Fua {
            sector,
            data: of(byte, 512)
        }),
    ]
}

/// The disk, from `initial`, once `handed` were done in order.
fn done(initial: &[u8], handed: &[Handed]) -> Vec<u8> {
    let mut disk = initial.to_vec();
    for request in handed {
        match request {
            Handed::Write { sector, data } | Handed::Fua { sector, data } => {
                let at = index(sector * 512);
                disk[at..at + data.len()].copy_from_slice(data);
            }
            Handed::Discard { sector, sectors } => {
                let at = index(sector * 512);
                disk[at..at + index(sectors * 512)].fill(0);
            }
            Handed::Flush => {}
        }
    }
    disk
}

/// `handed` as the target logs them.
fn logged(handed: &[Handed]) -> Vec<u8> {
    let entries: Vec<Written> = handed
        .iter()
        .map(|request| match request {
            Handed::Write { sector, data } => Written::write(*sector, data.clone(), 512),
            Handed::Fua { sector, data } => Written::write(*sector, data.clone(), 512).flagged(FUA),
            Handed::Discard { sector, sectors } => Written::discard(*sector, *sectors),
            Handed::Flush => Written::flush(),
        })
        .collect();
    counted(&entries)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TEST-90. Technique: property, metamorphic. Oracle:
    /// the disk as the requests left it, done in order on a copy (the
    /// device's final bytes): replayed to the end the image is that disk;
    /// replayed through every point in turn it is, at each, the disk as
    /// the requests up to the point left it -- the same image as a replay
    /// straight to that point; and the log reads back the requests
    /// written into it, each once.
    #[test]
    fn a_disk_replayed_to_each_point_is_the_disk_its_requests_left_there(
        handed in proptest::collection::vec(handed(), 0..40),
        initial in any::<u8>(),
    ) {
        let bytes = logged(&handed);
        let read = Log::read(bytes.as_slice()).expect("a log");
        prop_assert_eq!(read.entries.len(), handed.len());
        let initial = of(initial, index(SECTORS * 512));
        let points = read.points();
        prop_assert_eq!(points.last().map(|point| point.entries), Some(handed.len()));
        let mut image = initial.clone();
        let mut replay = Replay::of(&read);
        for point in &points {
            replay.to(*point, bytes.as_slice(), &mut image).expect("replayed");
            let expected = done(&initial, &handed[..point.entries]);
            prop_assert!(image == expected, "at {:?}", point);
            let mut straight = initial.clone();
            Replay::of(&read).to(*point, bytes.as_slice(), &mut straight).expect("replayed");
            prop_assert!(straight == image);
            let made = match point.cause {
                Cause::Flush => matches!(handed[point.entries - 1], Handed::Flush),
                Cause::Fua => matches!(handed[point.entries - 1], Handed::Fua { .. }),
                Cause::End => point.entries == handed.len(),
            };
            prop_assert!(made, "{:?} is made by what is at it", point);
        }
        prop_assert!(image == done(&initial, &handed));
        // Each flush and each write with FUA is a point.
        let durable = handed
            .iter()
            .filter(|request| matches!(request, Handed::Flush | Handed::Fua { .. }))
            .count();
        let ends_durable = matches!(handed.last(), Some(Handed::Flush | Handed::Fua { .. }));
        prop_assert_eq!(points.len(), durable + usize::from(!ends_durable));
    }

    /// Verifies: REQ-TEST-90. Technique: property, metamorphic (a log cut
    /// at any byte). Oracle: the log uncut, read strictly: read to its
    /// last whole entry it is that log, its count and nothing stopped;
    /// cut anywhere past its superblock, it is the entries that end
    /// within the cut, each as the uncut log has it -- stopped where the
    /// cut falls inside an entry, not where it falls between two.
    #[test]
    fn a_log_cut_at_any_byte_reads_to_the_entries_that_end_before_the_cut(
        handed in proptest::collection::vec(handed(), 0..24),
        at in any::<prop::sample::Index>(),
    ) {
        let bytes = logged(&handed);
        let whole = Log::read(bytes.as_slice()).expect("a log");
        let read = Log::read_to_last_whole(bytes.as_slice()).expect("a log");
        prop_assert_eq!(&read.log, &whole);
        prop_assert_eq!(read.counted, handed.len() as u64);
        prop_assert!(read.stopped.is_none());

        // Where each entry ends: its header's sector, and a write's data.
        let mut end = 512_u64;
        let ends: Vec<u64> = whole
            .entries
            .iter()
            .map(|entry| {
                end += 512;
                if let Request::Write { length, .. } = entry.request {
                    end += length;
                }
                end
            })
            .collect();
        let cut = 512 + at.index(bytes.len() - 511);
        let read = Log::read_to_last_whole(&bytes[..cut]).expect("a superblock");
        let within = ends.iter().filter(|end| **end <= cut as u64).count();
        prop_assert_eq!(&read.log.entries[..], &whole.entries[..within]);
        let between = cut == 512 || ends.contains(&(cut as u64));
        prop_assert_eq!(read.stopped.is_none(), between);
    }

    /// Verifies: REQ-TEST-90. Technique: property (robustness). Oracle:
    /// the reader's contract: any bytes are read as a log or refused, and
    /// a log read has its data within the bytes.
    #[test]
    fn any_bytes_after_a_superblock_are_read_as_a_log_or_refused(
        tail in proptest::collection::vec(any::<u8>(), 0..2048),
    ) {
        let mut bytes = counted(&[]);
        bytes.extend(tail);
        if let Ok(read) = Log::read(bytes.as_slice()) {
            for entry in &read.entries {
                if let Request::Write { data, length, .. } = entry.request {
                    prop_assert!(data + length <= bytes.len() as u64);
                }
            }
        }
    }
}
