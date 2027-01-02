// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/linux_raw/fs/dir.rs`; the entries are taken
//! apart from the bytes by safe code.
//!
//! A directory's entries, read with getdents64(2) and taken apart here.
//!
//! The kernel writes the entries as records, `struct linux_dirent64`: an
//! inode number and an offset of eight bytes each, the record's length in
//! two, the entry's type in one, and its name ending with a NUL, the record
//! padded to eight bytes. The type is the file system's word, `DT_*`, which
//! a file system that keeps none says as `DT_UNKNOWN`. They are read from the bytes by safe code
//! ([`DirEntry::read`]), which takes no record further than the bytes the
//! kernel said it wrote, rather than through a C structure, and refuses
//! bytes that are no record ([`Malformed`]) rather than end early.

use std::ffi::{CStr, CString};
use std::iter::FusedIterator;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{FileType, Mode, OFlags};
use crate::malformed::{Malformed, Unreadable, field, offset};
use crate::raw;

/// Where a record's offset is, where its length is, where its type is, and
/// how long the fixed part before the name is: `d_ino` and `d_off` of eight
/// bytes each, `d_reclen` of two, `d_type` of one.
const OFFSET_AT: usize = 8;
const LENGTH_AT: usize = 16;
const TYPE_AT: usize = 18;
const NAME_AT: usize = 19;

/// The shortest record: the fixed part and a name of its NUL alone.
const SHORTEST: usize = NAME_AT + 1;

/// The length of the buffer the kernel writes a batch of records into.
const BATCH: usize = 32 * 1024;

/// A directory being read, entry by entry.
///
/// Every batch the kernel writes is read into one buffer, allocated with
/// the reading and never again: a walk over many entries costs one
/// allocation a directory, not one a batch, and no batch is cleared before
/// the kernel writes it.
///
/// The reading ends for good -- [`None`] from then on -- at the first of
/// three: the kernel says there are no more entries; it refuses a read,
/// which is handed on once as [`Unreadable::Kernel`]; or it wrote bytes
/// that are no record, handed on once as [`Unreadable::Malformed`] after
/// the entries before them.
///
/// A directory removed before or while it is read answers `ENOENT` at the
/// next read -- getdents64(2) of a directory that is gone -- and the
/// reading hands it on and ends. rustix's `Dir`, which this one follows,
/// takes that answer for the end and says nothing; this one says it, as
/// CONTRIBUTING §6a asks of an input nobody expected: a listing that ends
/// because its directory went is not a listing of an empty directory.
///
/// The descriptor it reads through is lent ([`AsFd`]) for calls relative
/// to the directory -- an entry opened, asked about or removed -- before,
/// between and after the entries it reads.
pub struct Dir {
    /// The descriptor the entries are read through.
    directory: OwnedFd,
    /// Whether the reading has ended.
    ended: bool,
    /// What every batch is read into.
    buffer: Box<[u8]>,
    /// How many bytes of `buffer` the kernel wrote at its last read.
    filled: usize,
    /// Where the next record in the batch starts.
    at: usize,
}

impl std::fmt::Debug for Dir {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Dir")
            .field("directory", &self.directory)
            .field("ended", &self.ended)
            .field("filled", &self.filled)
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

/// One entry of a directory: its name, its type where the file system
/// keeps it, and where the directory's reading goes on after it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DirEntry {
    name: CString,
    kind: u8,
    after: DirPosition,
}

/// Where a directory's reading goes on after an entry: the record's
/// `d_off`, a mark of the file system's own -- a hash, a cursor or an
/// index, never a count of entries -- which only a reading of the same
/// directory understands ([`Dir::from_position`]), through any descriptor
/// of it, for as long as the directory is not changed: telldir(3) and
/// seekdir(3) without the C library's stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirPosition(i64);

impl DirEntry {
    /// The entry's name, `.` and `..` among them.
    #[must_use]
    pub fn file_name(&self) -> &CStr {
        &self.name
    }

    /// The entry's type, as the file system wrote it beside the name:
    /// none where it keeps none (`DT_UNKNOWN`), and the entry has to be
    /// asked about ([`statx`](super::statx)). A type no file has is
    /// [`FileType::Unknown`].
    #[must_use]
    pub const fn file_type(&self) -> Option<FileType> {
        match self.kind {
            libc::DT_UNKNOWN => None,
            libc::DT_REG => Some(FileType::RegularFile),
            libc::DT_DIR => Some(FileType::Directory),
            libc::DT_LNK => Some(FileType::Symlink),
            libc::DT_FIFO => Some(FileType::Fifo),
            libc::DT_SOCK => Some(FileType::Socket),
            libc::DT_CHR => Some(FileType::CharacterDevice),
            libc::DT_BLK => Some(FileType::BlockDevice),
            _ => Some(FileType::Unknown),
        }
    }

    /// Where the reading of its directory goes on after it: a reading made
    /// at this position ([`Dir::from_position`]) begins with the entry
    /// after this one.
    #[must_use]
    pub const fn position_after(&self) -> DirPosition {
        self.after
    }

    /// The entries of the records in `bytes`, one batch as getdents64(2)
    /// writes it, in their order. Called outside this crate by the fuzz
    /// target `read_directory_entries`.
    ///
    /// # Errors
    ///
    /// [`Malformed`] at the first record that is no record: cut off in its
    /// fixed part ([`Malformed::Header`]), saying a length past the bytes
    /// ([`Malformed::Cut`]), or a length shorter than the fixed part and a
    /// NUL, or a name without its NUL ([`Malformed::Record`]).
    pub fn read(bytes: &[u8]) -> Result<Vec<Self>, Malformed> {
        let mut entries = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let (entry, next) = record(bytes, at)?;
            entries.push(entry);
            at = next;
        }
        Ok(entries)
    }
}

/// The entry of the record at `at` of `batch`, and where the record after
/// it starts.
fn record(batch: &[u8], at: usize) -> Result<(DirEntry, usize), Malformed> {
    let rest = batch.get(at..).unwrap_or_default();
    let left = rest.len();
    let Some(fixed) = rest.first_chunk::<NAME_AT>() else {
        return Err(Malformed::Header {
            at,
            header: NAME_AT,
            left,
        });
    };
    let length = usize::from(u16::from_ne_bytes(field::<LENGTH_AT, 2, NAME_AT>(fixed)));
    let Some((whole, after)) = rest.split_at_checked(length) else {
        return Err(Malformed::Cut {
            at,
            said: length,
            left,
        });
    };
    let name = whole
        .get(NAME_AT..)
        .filter(|_| length >= SHORTEST)
        .ok_or(Malformed::Record { at, length })?;
    let name = CStr::from_bytes_until_nul(name).map_err(|_| Malformed::Record { at, length })?;
    let [kind] = field::<TYPE_AT, 1, NAME_AT>(fixed);
    let position = field::<OFFSET_AT, 8, NAME_AT>(fixed);
    let entry = DirEntry {
        name: name.to_owned(),
        kind,
        after: DirPosition(i64::from_ne_bytes(position)),
    };
    Ok((entry, offset(batch, after)))
}

impl Dir {
    /// The entries of the directory `directory` is open on, from its start,
    /// read through a descriptor of its own: the caller's offset is not
    /// moved, and the caller keeps its descriptor.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::NOTDIR`] for a file that is no
    /// directory.
    pub fn read_from(directory: impl AsFd) -> Result<Self, Errno> {
        super::openat(
            &directory,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .map(Self::from_owned)
    }

    /// The entries of the directory `directory` is open on, read through
    /// that descriptor itself, from its offset -- the start, for one just
    /// opened --, which the reading moves: no second descriptor is opened,
    /// as a walk that opened a directory to go into it needs none. A
    /// descriptor that is no directory's is refused at the first entry
    /// ([`Errno::NOTDIR`]), one opened for no reading ([`OFlags::PATH`]) too
    /// ([`Errno::BADF`]).
    #[must_use]
    pub fn from_owned(directory: OwnedFd) -> Self {
        Self {
            directory,
            ended: false,
            buffer: vec![0; BATCH].into_boxed_slice(),
            filled: 0,
            at: 0,
        }
    }

    /// The entries of the directory `directory` is open on from
    /// `position`, which a reading of the same directory gave
    /// ([`DirEntry::position_after`]), through that descriptor itself, as
    /// [`Dir::from_owned`] reads: its offset moved there first -- lseek(2)
    /// of a directory takes a position its reading gave. A walk that went
    /// into a directory and back out of it so goes on where it was without
    /// keeping the names it had not read yet, nor a descriptor.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::BADF`] for a descriptor opened
    /// for no reading ([`OFlags::PATH`]), [`Errno::INVAL`] for a position
    /// the file system refuses.
    pub fn from_position(directory: OwnedFd, position: DirPosition) -> Result<Self, Errno> {
        raw::fs::lseek(directory.as_fd(), position.0, libc::SEEK_SET)?;
        Ok(Self::from_owned(directory))
    }
}

impl AsFd for Dir {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.directory.as_fd()
    }
}

impl Iterator for Dir {
    type Item = Result<DirEntry, Unreadable>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.at == self.filled {
            if self.ended {
                return None;
            }
            self.at = 0;
            match raw::fs::getdents64(self.directory.as_fd(), &mut self.buffer) {
                Ok(written) => self.filled = written,
                Err(error) => {
                    self.filled = 0;
                    self.ended = true;
                    return Some(Err(Unreadable::Kernel(error)));
                }
            }
            if self.filled == 0 {
                self.ended = true;
                return None;
            }
        }
        // The kernel writes no more than the buffer holds (SC-3).
        let batch = self.buffer.get(..self.filled).unwrap_or_default();
        match record(batch, self.at) {
            Ok((entry, next)) => {
                self.at = next;
                Some(Ok(entry))
            }
            Err(malformed) => {
                self.at = self.filled;
                self.ended = true;
                Some(Err(Unreadable::Malformed(malformed)))
            }
        }
    }
}

impl FusedIterator for Dir {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::CString;
    use std::mem::offset_of;
    use std::os::fd::AsFd as _;

    use atomos_syscall_process::Errno;
    use proptest::prelude::{any, prop, proptest};

    use super::{
        BATCH, Dir, DirEntry, DirPosition, LENGTH_AT, NAME_AT, OFFSET_AT, SHORTEST, TYPE_AT,
    };
    use crate::fs::{FileType, Mode, OFlags};
    use crate::malformed::{Malformed, Unreadable};

    /// The names of the entries read from `bytes`.
    fn entries(bytes: &[u8]) -> Result<Vec<CString>, Malformed> {
        Ok(DirEntry::read(bytes)?
            .into_iter()
            .map(|entry| entry.file_name().to_owned())
            .collect())
    }

    /// A record as the kernel writes one: padded to eight bytes.
    fn record(name: &[u8]) -> Vec<u8> {
        let length = (NAME_AT + name.len() + 1).next_multiple_of(8);
        let mut record = vec![0_u8; length];
        record[LENGTH_AT..LENGTH_AT + 2]
            .copy_from_slice(&u16::try_from(length).expect("short").to_ne_bytes());
        record[NAME_AT..NAME_AT + name.len()].copy_from_slice(name);
        record
    }

    /// The reading of `batch` as the kernel's last: a directory read to its
    /// end, the batch left to take apart.
    fn last(batch: Vec<u8>) -> Dir {
        Dir {
            directory: crate::fs::open("/", OFlags::PATH, Mode::empty()).expect("opened"),
            ended: true,
            filled: batch.len(),
            buffer: batch.into_boxed_slice(),
            at: 0,
        }
    }

    /// The directory at `path`, opened as a reading takes it.
    fn opened(path: &std::path::Path) -> std::os::fd::OwnedFd {
        crate::fs::open(path, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).expect("opened")
    }

    /// Technique: boundary (more names than one batch). Oracle:
    /// observation -- the names made in the directory, and getdents64(2)'s
    /// `.` and `..`.
    #[test]
    fn a_directory_s_entries_are_its_names_with_the_dots() {
        let directory = tempfile::tempdir().expect("a directory");
        // More names than one batch holds.
        let made: BTreeSet<String> = (0..2000)
            .map(|number| format!("entry-{number:05}"))
            .collect();
        for name in &made {
            std::fs::write(directory.path().join(name), b"").expect("made");
        }
        let opened = opened(directory.path());
        let read: BTreeSet<String> = Dir::read_from(&opened)
            .expect("read")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        let mut expected = made;
        expected.insert(".".to_owned());
        expected.insert("..".to_owned());
        assert_eq!(read, expected);
        const {
            assert!(
                2000 * (NAME_AT + 12) > BATCH,
                "the names fill more than one batch"
            );
        };
        // Read again from its start, the caller's descriptor untouched.
        assert_eq!(Dir::read_from(&opened).expect("read").count(), 2002);
    }

    /// Verifies: REQ-SYSCALL-113. Technique: boundary (a position inside
    /// the second of several batches) and state-transition (a reading
    /// left, the directory opened anew, read on from where the first
    /// stood). Oracle: specification -- getdents64(2)'s `d_off` is where
    /// the reading goes on after its entry, which lseek(2) of the
    /// directory takes: the two readings together list every name once.
    #[test]
    fn a_reading_made_at_a_position_goes_on_with_the_entry_after_it() {
        let directory = tempfile::tempdir().expect("a directory");
        for number in 0..2000 {
            std::fs::write(directory.path().join(format!("entry-{number:05}")), b"").expect("made");
        }
        let name = |entry: &DirEntry| entry.file_name().to_string_lossy().into_owned();
        let mut first = Dir::from_owned(opened(directory.path()));
        let before: Vec<DirEntry> = first
            .by_ref()
            .take(1500)
            .map(|entry| entry.expect("an entry"))
            .collect();
        drop(first);
        let position = before.last().expect("read").position_after();
        let after: Vec<String> = Dir::from_position(opened(directory.path()), position)
            .expect("moved")
            .map(|entry| name(&entry.expect("an entry")))
            .collect();
        assert_eq!(after.len(), 2002 - 1500);
        let mut every: Vec<String> = before.iter().map(name).chain(after).collect();
        every.sort();
        let mut expected: Vec<String> = (0..2000)
            .map(|number| format!("entry-{number:05}"))
            .chain([".".to_owned(), "..".to_owned()])
            .collect();
        expected.sort();
        assert_eq!(every, expected);
    }

    /// Verifies: REQ-SYSCALL-113. Technique: partition (a descriptor
    /// opened for no reading). Oracle: specification -- lseek(2) answers
    /// `EBADF` for an `O_PATH` descriptor, and the reading is not made.
    #[test]
    fn a_reading_at_a_position_of_a_descriptor_opened_for_no_reading_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let handle =
            crate::fs::open(directory.path(), OFlags::PATH, Mode::empty()).expect("opened");
        assert_eq!(
            Dir::from_position(handle, DirPosition(0)).map(drop),
            Err(Errno::BADF)
        );
    }

    /// Verifies: REQ-SYSCALL-113. Technique: partition (an offset of
    /// either sign, as the kernel's `s64 d_off` holds one). Oracle:
    /// specification -- `struct linux_dirent64`: the eight bytes after the
    /// inode number are the position after the entry, in the machine's
    /// order.
    #[test]
    fn an_entry_s_position_after_it_is_the_record_s_offset() {
        for offset in [0_i64, 1, 0x7fff_ffff_ffff_fffe, -2] {
            let mut bytes = record(b"entry");
            bytes[OFFSET_AT..LENGTH_AT].copy_from_slice(&offset.to_ne_bytes());
            let read = DirEntry::read(&bytes).expect("a record");
            assert_eq!(read[0].position_after(), DirPosition(offset));
        }
    }

    /// Technique: state-transition (a name made between two readings of
    /// one descriptor), ported from rustix 1.1.7's `tests/fs/readdir.rs`
    /// `dir_entries`. Oracle: specification -- [`Dir::read_from`] reads
    /// from the directory's start through a descriptor of its own, so each
    /// reading lists what the directory holds when it is read.
    #[test]
    fn a_name_made_after_a_reading_is_in_the_next_reading_of_the_same_descriptor() {
        let directory = tempfile::tempdir().expect("a directory");
        let opened = opened(directory.path());
        let listed = || -> Vec<(CString, Option<FileType>)> {
            let mut listed: Vec<_> = Dir::read_from(&opened)
                .expect("read")
                .map(|entry| entry.expect("an entry"))
                .filter(|entry| entry.file_name() != c"." && entry.file_name() != c"..")
                .map(|entry| (entry.file_name().to_owned(), entry.file_type()))
                .collect();
            listed.sort_by(|one, other| one.0.cmp(&other.0));
            listed
        };
        assert_eq!(listed(), []);
        std::fs::write(directory.path().join("first"), b"").expect("made");
        assert_eq!(
            listed(),
            [(c"first".to_owned(), Some(FileType::RegularFile))]
        );
        std::fs::create_dir(directory.path().join("second")).expect("made");
        assert_eq!(
            listed(),
            [
                (c"first".to_owned(), Some(FileType::RegularFile)),
                (c"second".to_owned(), Some(FileType::Directory)),
            ]
        );
    }

    /// Technique: boundary (more names than one batch holds). Oracle:
    /// invariant -- every batch the kernel writes lands in the one buffer
    /// the reading was made with: the buffer is at one address through
    /// every batch, of which there are several, and the reading lists
    /// every name.
    #[test]
    fn every_batch_is_read_into_the_one_buffer_the_reading_was_made_with() {
        let directory = tempfile::tempdir().expect("a directory");
        for number in 0..3000 {
            std::fs::write(directory.path().join(format!("entry-{number:05}")), b"").expect("made");
        }
        let mut reading = Dir::read_from(opened(directory.path())).expect("read");
        let buffer = reading.buffer.as_ptr();
        let (mut batches, mut entries, mut previous) = (0, 0, usize::MAX);
        let mut buffers = BTreeSet::new();
        while let Some(entry) = reading.next() {
            entry.expect("an entry");
            entries += 1;
            // A batch starts where the reading went back to its buffer's
            // start.
            if reading.at <= previous {
                batches += 1;
            }
            previous = reading.at;
            buffers.insert(reading.buffer.as_ptr());
        }
        assert_eq!(entries, 3002);
        assert!(batches > 1, "{batches} batches");
        assert_eq!(buffers, BTreeSet::from([buffer]));
        assert_eq!(reading.buffer.len(), BATCH);
    }

    /// Technique: partition (a reading made, and read to its end). Oracle:
    /// specification -- [`Dir`]'s debug form names its descriptor and where
    /// its reading stands, never the bytes of its buffer.
    #[test]
    fn a_reading_s_debug_form_says_where_it_stands_not_its_buffer() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut reading = Dir::read_from(opened(directory.path())).expect("read");
        let made = format!("{reading:?}");
        assert!(made.starts_with("Dir { directory: "), "{made}");
        assert!(
            made.ends_with("ended: false, filled: 0, at: 0, .. }"),
            "{made}"
        );
        assert_eq!(reading.by_ref().count(), 2);
        let read = format!("{reading:?}");
        assert!(read.contains("ended: true, filled: 0, at: 0"), "{read}");
        assert!(read.len() < 200, "{read}");
    }

    /// Verifies: REQ-SYSCALL-113. Technique: scenario (a directory read
    /// from the descriptor it was opened with, each entry asked about
    /// through the reading's own descriptor). Oracle: specification -- the
    /// reading holds the descriptor it was given, the same number, and
    /// lends it: an entry's status asked relative to it is that entry's,
    /// as the standard library reads it by its path.
    #[test]
    fn a_reading_from_an_owned_descriptor_reads_through_it_and_lends_it() {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::MetadataExt as _;

        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("file"), b"seven b").expect("made");
        std::fs::create_dir(directory.path().join("inner")).expect("made");
        let owned = opened(directory.path());
        let number = owned.as_raw_fd();
        let mut reading = Dir::from_owned(owned);
        assert_eq!(reading.as_fd().as_raw_fd(), number);
        let mut asked = Vec::new();
        while let Some(entry) = reading.next() {
            let entry = entry.expect("an entry");
            let name = entry.file_name().to_owned();
            if name.as_bytes().starts_with(b".") {
                continue;
            }
            let status = crate::fs::statat(&reading, name.as_c_str(), crate::fs::AtFlags::empty())
                .expect("asked through the reading");
            asked.push((name, status.st_ino));
        }
        asked.sort();
        let by_path = |name: &str| {
            std::fs::metadata(directory.path().join(name))
                .expect("there")
                .ino()
        };
        assert_eq!(
            asked,
            [
                (c"file".to_owned(), by_path("file")),
                (c"inner".to_owned(), by_path("inner")),
            ]
        );
        assert_eq!(reading.as_fd().as_raw_fd(), number);
    }

    /// Verifies: REQ-SYSCALL-113. Technique: partition (a regular file's
    /// descriptor; an `O_PATH` one of a directory). Oracle: specification
    /// -- getdents64(2): `ENOTDIR` for a descriptor of no directory,
    /// `EBADF` for one not open for reading; the reading hands it on once,
    /// then ends.
    #[test]
    fn a_reading_of_a_descriptor_that_cannot_be_listed_says_why_once_then_ends() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("file");
        std::fs::write(&path, b"").expect("made");
        let file = crate::fs::open(&path, OFlags::RDONLY, Mode::empty()).expect("opened");
        let handle =
            crate::fs::open(directory.path(), OFlags::PATH, Mode::empty()).expect("opened");
        for (descriptor, said) in [(file, Errno::NOTDIR), (handle, Errno::BADF)] {
            let mut reading = Dir::from_owned(descriptor);
            assert_eq!(reading.next(), Some(Err(Unreadable::Kernel(said))));
            assert_eq!(reading.next(), None);
            assert_eq!(reading.next(), None);
        }
    }

    /// Verifies: R18.2. Technique: partition. Oracle: observation.
    ///
    /// A directory that may be read and not searched (`r--`) is read
    /// through the descriptor it was opened by, where reading it through a
    /// descriptor of its own -- `.` opened beneath it -- is refused to all
    /// but root.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_directory_that_may_be_read_and_not_searched_is_read_through_its_own_descriptor() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("a directory");
        let shut = directory.path().join("shut");
        std::fs::create_dir(&shut).expect("made");
        std::fs::write(shut.join("file"), b"").expect("made");
        let opened = crate::fs::open(&shut, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())
            .expect("opened");
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o444)).expect("shut");
        // Root searches any directory; another user may not.
        let searchable = std::fs::symlink_metadata(shut.join("file")).is_ok();
        let reopened = Dir::read_from(&opened).map(drop);
        let read: BTreeSet<String> = Dir::from_owned(opened)
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o755)).expect("opened");
        assert_eq!(
            read,
            BTreeSet::from([".".to_owned(), "..".to_owned(), "file".to_owned()])
        );
        assert!(searchable || reopened == Err(Errno::ACCESS), "{reopened:?}");
    }

    /// Technique: partition (a file that is no directory). Oracle:
    /// specification -- open(2) with `O_DIRECTORY` answers `ENOTDIR`.
    #[test]
    fn a_file_is_no_directory_to_read() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("file");
        std::fs::write(&path, b"").expect("made");
        let file = crate::fs::open(&path, OFlags::RDONLY, Mode::empty()).expect("opened");
        assert_eq!(Dir::read_from(&file).map(drop), Err(Errno::NOTDIR));
    }

    /// Technique: differential, against rustix 1.1.7's
    /// `tests/fs/dir.rs` `dir_iterator_handles_dir_removal` (the
    /// directory removed before the reading starts), and state-transition.
    /// Oracle: specification -- getdents64(2) of a directory that is gone
    /// answers `ENOENT` (the kernel's `iterate_dir`, `IS_DEADDIR`).
    /// Upstream takes that answer for the end and yields nothing; this
    /// reader hands it on once, then ends: the difference is decided
    /// (CONTRIBUTING §6a, [`Dir`]'s documentation).
    #[test]
    fn a_directory_removed_before_its_reading_answers_that_it_is_gone_once_then_ends() {
        let directory = tempfile::tempdir().expect("a directory");
        let opened = opened(directory.path());
        drop(directory);
        let mut reading = Dir::read_from(&opened).expect("its own descriptor, opened at `.`");
        assert_eq!(reading.next(), Some(Err(Unreadable::Kernel(Errno::NOENT))));
        assert_eq!(reading.next(), None);
        assert_eq!(reading.next(), None);
    }

    /// Technique: differential, against rustix 1.1.7's
    /// `tests/fs/dir.rs` `dir_iterator_handles_dir_removal_after_open`
    /// (the directory removed after the reading was made, before its first
    /// entry), and state-transition. Oracle: specification -- as above,
    /// getdents64(2) answers `ENOENT`; upstream yields nothing, this
    /// reader hands it on once, then ends, as decided.
    #[test]
    fn a_directory_removed_after_its_reading_is_made_answers_that_it_is_gone_once_then_ends() {
        let directory = tempfile::tempdir().expect("a directory");
        let opened = opened(directory.path());
        let mut reading = Dir::read_from(&opened).expect("read");
        drop(directory);
        assert_eq!(reading.next(), Some(Err(Unreadable::Kernel(Errno::NOENT))));
        assert_eq!(reading.next(), None);
        assert_eq!(reading.next(), None);
    }

    /// Technique: partition (each `DT_*` word, and one no file has).
    /// Oracle: specification -- getdents64(2)'s `d_type` and the C
    /// library's `DT_*` names, and the types the file system wrote.
    #[test]
    fn an_entry_s_type_is_the_one_the_file_system_wrote_beside_its_name() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("file"), b"").expect("made");
        std::fs::create_dir(directory.path().join("inner")).expect("made");
        std::os::unix::fs::symlink("file", directory.path().join("link")).expect("made");
        let opened = opened(directory.path());
        let mut kinds: Vec<(String, Option<FileType>)> = Dir::read_from(&opened)
            .expect("read")
            .map(|entry| {
                let entry = entry.expect("an entry");
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    entry.file_type(),
                )
            })
            .filter(|(name, _)| !name.starts_with('.'))
            .collect();
        kinds.sort_by(|one, other| one.0.cmp(&other.0));
        assert_eq!(
            kinds,
            [
                ("file".to_owned(), Some(FileType::RegularFile)),
                ("inner".to_owned(), Some(FileType::Directory)),
                ("link".to_owned(), Some(FileType::Symlink)),
            ]
        );
        // Each of the kernel's words, as a record carries it, and one no
        // file has.
        for (word, kind) in [
            (libc::DT_UNKNOWN, None),
            (libc::DT_REG, Some(FileType::RegularFile)),
            (libc::DT_DIR, Some(FileType::Directory)),
            (libc::DT_LNK, Some(FileType::Symlink)),
            (libc::DT_FIFO, Some(FileType::Fifo)),
            (libc::DT_SOCK, Some(FileType::Socket)),
            (libc::DT_CHR, Some(FileType::CharacterDevice)),
            (libc::DT_BLK, Some(FileType::BlockDevice)),
            (13, Some(FileType::Unknown)),
        ] {
            let mut bytes = record(b"entry");
            bytes[TYPE_AT] = word;
            let read = DirEntry::read(&bytes).expect("a record");
            assert_eq!(read.len(), 1);
            assert_eq!(read[0].file_type(), kind, "{word}");
        }
    }

    /// Technique: partition (every way bytes stop being a record) and
    /// boundary (the shortest record, and one byte under it). Oracle:
    /// specification -- getdents64(2), `struct linux_dirent64`: `d_reclen`
    /// is the length of the whole record, its fixed part and a name ending
    /// with a NUL at the least, and the kernel writes whole records.
    #[test]
    fn bytes_that_are_no_record_are_refused_where_they_stop_being_one() {
        let first = record(b"first");
        let mut bytes = first.clone();
        bytes.extend(record(b"second"));
        assert_eq!(
            entries(&bytes),
            Ok(vec![c"first".to_owned(), c"second".to_owned()])
        );
        assert_eq!(entries(&[]), Ok(Vec::new()));
        // Cut inside the second record's name, and inside its fixed part.
        let whole = bytes.len();
        assert_eq!(
            entries(&bytes[..whole - 1]),
            Err(Malformed::Cut {
                at: first.len(),
                said: whole - first.len(),
                left: whole - first.len() - 1,
            })
        );
        assert_eq!(
            entries(&bytes[..first.len() + NAME_AT - 1]),
            Err(Malformed::Header {
                at: first.len(),
                header: NAME_AT,
                left: NAME_AT - 1,
            })
        );
        // The shortest record, a name of its NUL alone, and one byte
        // shorter than it.
        let mut shortest = vec![0_u8; SHORTEST];
        shortest[LENGTH_AT..LENGTH_AT + 2]
            .copy_from_slice(&u16::try_from(SHORTEST).expect("short").to_ne_bytes());
        assert_eq!(entries(&shortest), Ok(vec![CString::default()]));
        let mut shorter = shortest.clone();
        shorter[LENGTH_AT..LENGTH_AT + 2]
            .copy_from_slice(&u16::try_from(SHORTEST - 1).expect("short").to_ne_bytes());
        assert_eq!(
            entries(&shorter),
            Err(Malformed::Record {
                at: 0,
                length: SHORTEST - 1
            })
        );
        // A length of zero, which would never move on.
        let mut nought = record(b"x");
        nought[LENGTH_AT..LENGTH_AT + 2].fill(0);
        assert_eq!(
            entries(&nought),
            Err(Malformed::Record { at: 0, length: 0 })
        );
        // A name with no NUL in its record.
        let mut unended = record(b"abcde");
        let end = unended.len();
        unended[NAME_AT..end].fill(b'a');
        assert_eq!(
            entries(&unended),
            Err(Malformed::Record { at: 0, length: end })
        );
    }

    /// Technique: state-transition (an entry, a malformed record, the
    /// end). Oracle: specification -- getdents64(2), `struct
    /// linux_dirent64`: `d_reclen` is the length of the whole record, its
    /// fixed part and a NUL at the least, so a record that says 4 is none;
    /// the reading hands the entry before it on, then the malformed record
    /// once, then ends.
    #[test]
    fn a_record_of_length_four_after_an_entry_is_refused_once_and_ends_the_reading() {
        let first = record(b"first");
        let mut short = record(b"second");
        short[LENGTH_AT..LENGTH_AT + 2].copy_from_slice(&4_u16.to_ne_bytes());
        let mut reading = last([first.clone(), short, record(b"third")].concat());
        assert_eq!(
            reading
                .next()
                .map(|item| item.map(|entry| entry.file_name().to_owned())),
            Some(Ok(c"first".to_owned()))
        );
        assert_eq!(
            reading.next(),
            Some(Err(Unreadable::Malformed(Malformed::Record {
                at: first.len(),
                length: 4
            })))
        );
        assert_eq!(reading.next(), None);
        assert_eq!(reading.next(), None);
    }

    /// Technique: partition (each field the reader reads). Oracle:
    /// reference -- the kernel's `struct linux_dirent64` as linux-raw-sys
    /// generates it from the UAPI headers, and the C library's `struct
    /// dirent64`.
    #[test]
    fn the_offsets_read_are_the_kernel_s_linux_dirent64() {
        use linux_raw_sys::general::linux_dirent64 as kernel;

        assert_eq!(offset_of!(kernel, d_ino), 0);
        assert_eq!(offset_of!(kernel, d_off), 8);
        assert_eq!(offset_of!(kernel, d_reclen), LENGTH_AT);
        assert_eq!(offset_of!(kernel, d_type), TYPE_AT);
        assert_eq!(offset_of!(kernel, d_name), NAME_AT);
        assert_eq!(offset_of!(libc::dirent64, d_ino), 0);
        assert_eq!(offset_of!(libc::dirent64, d_off), 8);
        assert_eq!(offset_of!(libc::dirent64, d_reclen), LENGTH_AT);
        assert_eq!(offset_of!(libc::dirent64, d_type), TYPE_AT);
        assert_eq!(offset_of!(libc::dirent64, d_name), NAME_AT);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property (records as the kernel writes them, then
        /// any bytes). Oracle: invariant -- no panic; the records read
        /// first; then either the end, or exactly one malformed record,
        /// the one [`DirEntry::read`] refuses, and the end for good; no
        /// name longer than the bytes.
        #[test]
        fn any_bytes_are_entries_then_at_most_one_malformed_record_then_the_end(
            names in prop::collection::vec(prop::collection::vec(1_u8..=255, 1..32), 0..4),
            tail in prop::collection::vec(any::<u8>(), 0..256)
        ) {
            let mut bytes: Vec<u8> = names.iter().flat_map(|name| record(name)).collect();
            bytes.extend(&tail);
            let mut reading = last(bytes.clone());
            // Each item takes one record of SHORTEST bytes at the least.
            let mut items: Vec<_> = reading.by_ref().take(bytes.len() / SHORTEST + 2).collect();
            assert_eq!(reading.next(), None);
            let refused = items.pop_if(|item| item.is_err());
            let read: Vec<Vec<u8>> = items
                .into_iter()
                .map(|item| {
                    let entry = item.expect("a refusal is the last item");
                    entry.file_name().to_bytes().to_vec()
                })
                .collect();
            assert!(read.starts_with(&names));
            for name in &read {
                assert!(name.len() < bytes.len());
            }
            match DirEntry::read(&bytes) {
                Ok(entries) => {
                    assert_eq!(refused, None);
                    let entries: Vec<Vec<u8>> = entries
                        .iter()
                        .map(|entry| entry.file_name().to_bytes().to_vec())
                        .collect();
                    assert_eq!(entries, read);
                }
                Err(malformed) => {
                    assert_eq!(refused, Some(Err(Unreadable::Malformed(malformed))));
                }
            }
        }

        /// Technique: property (any names). Oracle: relation -- records
        /// written as the kernel writes them are read back as the names
        /// written.
        #[test]
        fn records_as_the_kernel_writes_them_are_read_back(
            names in prop::collection::vec(prop::collection::vec(1_u8..=255, 1..64), 0..16)
        ) {
            let bytes: Vec<u8> = names.iter().flat_map(|name| record(name)).collect();
            let read: Vec<Vec<u8>> = entries(&bytes)
                .expect("records")
                .into_iter()
                .map(CString::into_bytes)
                .collect();
            assert_eq!(read, names);
        }
    }
}
