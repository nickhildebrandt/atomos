// SPDX-License-Identifier: Apache-2.0
//
// The reader follows rustix 1.1.6's `fs::Dir` of its linux_raw backend by Dan
// Gohman and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md).

//! A directory's entries, read with getdents64(2) and taken apart here.
//!
//! The kernel writes the entries as records, `struct linux_dirent64`: an
//! inode number and an offset of eight bytes each, the record's length in
//! two, the entry's type in one, and its name ending with a NUL, the record
//! padded to eight bytes. The type is the file system's word, `DT_*`, which
//! a file system that keeps none says as `DT_UNKNOWN`. They are read from the bytes by safe code
//! ([`DirEntry::read`]), which takes no record further than the bytes the
//! kernel said it wrote, rather than through a C structure.

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{FileType, Mode, OFlags};
use crate::raw;

/// Where a record's length is, where its type is, and how long the fixed
/// part before the name is: `d_ino` and `d_off` of eight bytes each,
/// `d_reclen` of two, `d_type` of one.
const LENGTH_AT: usize = 16;
const TYPE_AT: usize = 18;
const NAME_AT: usize = 19;

/// The buffer the kernel writes a batch of records into.
const BATCH: usize = 32 * 1024;

/// A directory being read, entry by entry.
#[derive(Debug)]
pub struct Dir {
    directory: OwnedFd,
    batch: Vec<DirEntry>,
    finished: bool,
}

/// One entry of a directory: its name, and its type where the file
/// system keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DirEntry {
    name: CString,
    kind: u8,
}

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

    /// The entries of the records in `bytes`, as getdents64(2) writes them,
    /// in their order; reading stops at the first record that is cut short
    /// or says a length that is no record's.
    #[must_use]
    pub fn read(bytes: &[u8]) -> Vec<Self> {
        let mut read = Vec::new();
        let mut rest = bytes;
        while let Some(length) = rest
            .get(LENGTH_AT..LENGTH_AT + 2)
            .map(|length| usize::from(u16::from_ne_bytes([length[0], length[1]])))
        {
            let Some(record) = rest.get(..length).filter(|_| length > NAME_AT) else {
                break;
            };
            let Ok(name) = CStr::from_bytes_until_nul(&record[NAME_AT..]) else {
                break;
            };
            read.push(Self {
                name: name.to_owned(),
                kind: record[TYPE_AT],
            });
            rest = &rest[length..];
        }
        read
    }
}

impl Dir {
    /// The entries of the directory `directory` is open on, read through
    /// that descriptor itself from its offset on, which the reading moves:
    /// a descriptor opened for the reading reads them all. Unlike
    /// [`Dir::read_from`] it opens nothing beneath the directory, so it
    /// reads one that may be read and not searched (`r--`), whose `.` no
    /// `openat(2)` may open.
    #[must_use]
    pub const fn new(directory: OwnedFd) -> Self {
        Self {
            directory,
            batch: Vec::new(),
            finished: false,
        }
    }

    /// The entries of the directory `directory` is open on, from its start,
    /// read through a descriptor of its own: the caller's offset is not
    /// moved.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::NOTDIR`] for a file that is no
    /// directory.
    pub fn read_from(directory: impl AsFd) -> Result<Self, Errno> {
        let directory = super::openat(
            &directory,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self {
            directory,
            batch: Vec::new(),
            finished: false,
        })
    }
}

impl Iterator for Dir {
    type Item = Result<DirEntry, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.batch.is_empty() && !self.finished {
            let mut buffer = vec![0_u8; BATCH];
            match raw::fs::getdents64(self.directory.as_fd(), &mut buffer) {
                Ok(0) => self.finished = true,
                Ok(written) => {
                    self.batch = DirEntry::read(&buffer[..written]);
                    self.batch.reverse();
                }
                Err(error) => {
                    self.finished = true;
                    return Some(Err(error));
                }
            }
        }
        self.batch.pop().map(Ok)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::CString;

    use atomos_syscall_process::Errno;
    use proptest::prelude::{any, prop, proptest};

    use super::{BATCH, Dir, DirEntry, LENGTH_AT, NAME_AT, TYPE_AT};
    use crate::fs::{FileType, Mode, OFlags};

    /// The names of the entries read from `bytes`.
    fn entries(bytes: &[u8]) -> Vec<CString> {
        DirEntry::read(bytes)
            .into_iter()
            .map(|entry| entry.file_name().to_owned())
            .collect()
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
        let opened = crate::fs::open(
            directory.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("opened");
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

    /// Verifies: R18.2. Technique: partition. Oracle: observation.
    ///
    /// A directory that may be read and not searched (`r--`) is read
    /// through the descriptor it was opened by, where reading it through a
    /// descriptor of its own -- `.` opened beneath it -- is refused to all
    /// but root.
    #[test]
    fn a_directory_that_may_be_read_and_not_searched_is_read_through_its_own_descriptor() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("a directory");
        let shut = directory.path().join("shut");
        std::fs::create_dir(&shut).expect("made");
        std::fs::write(shut.join("file"), b"").expect("made");
        let opened = crate::fs::open(
            &shut,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("opened");
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o444)).expect("shut");
        // Root searches any directory; another user may not.
        let searchable = std::fs::symlink_metadata(shut.join("file")).is_ok();
        let reopened = Dir::read_from(&opened).map(drop);
        let read: BTreeSet<String> = Dir::new(opened)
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

    #[test]
    fn a_file_is_no_directory_to_read() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("file");
        std::fs::write(&path, b"").expect("made");
        let file = crate::fs::open(&path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
            .expect("opened");
        assert_eq!(Dir::read_from(&file).map(drop), Err(Errno::NOTDIR));
    }

    #[test]
    fn a_directory_removed_while_it_is_read_ends_the_reading() {
        // The kernel answers ENOENT for a directory that is gone; the
        // reader hands it on once and ends.
        let directory = tempfile::tempdir().expect("a directory");
        let inner = directory.path().join("inner");
        std::fs::create_dir(&inner).expect("made");
        let opened = crate::fs::open(
            &inner,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("opened");
        let mut reading = Dir::read_from(&opened).expect("read");
        std::fs::remove_dir(&inner).expect("removed");
        assert_eq!(reading.next(), Some(Err(Errno::NOENT)));
        assert_eq!(reading.next(), None);
    }

    #[test]
    fn an_entry_s_type_is_the_one_the_file_system_wrote_beside_its_name() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("file"), b"").expect("made");
        std::fs::create_dir(directory.path().join("inner")).expect("made");
        std::os::unix::fs::symlink("file", directory.path().join("link")).expect("made");
        let opened = crate::fs::open(
            directory.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("opened");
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
            let read = DirEntry::read(&bytes);
            assert_eq!(read.len(), 1);
            assert_eq!(read[0].file_type(), kind, "{word}");
        }
    }

    #[test]
    fn records_are_read_up_to_the_first_that_is_not_one() {
        let mut bytes = record(b"first");
        bytes.extend(record(b"second"));
        assert_eq!(entries(&bytes), [c"first".to_owned(), c"second".to_owned()]);
        // Cut inside the second record: the first alone.
        assert_eq!(entries(&bytes[..bytes.len() - 1]), [c"first".to_owned()]);
        // A length no record has, and a name with no NUL in its record.
        let mut short = record(b"x");
        short[LENGTH_AT] = 4;
        short[LENGTH_AT + 1] = 0;
        assert_eq!(entries(&short), Vec::<CString>::new());
        let mut unended = record(b"abcde");
        let end = unended.len();
        unended[NAME_AT..end].fill(b'a');
        assert_eq!(entries(&unended), Vec::<CString>::new());
        assert_eq!(entries(&[]), Vec::<CString>::new());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_are_read_without_a_panic_and_never_past_their_end(
            bytes in prop::collection::vec(any::<u8>(), 0..512)
        ) {
            for name in entries(&bytes) {
                assert!(name.as_bytes().len() < bytes.len());
            }
        }

        #[test]
        fn records_as_the_kernel_writes_them_are_read_back(
            names in prop::collection::vec(prop::collection::vec(1_u8..=255, 1..64), 0..16)
        ) {
            let bytes: Vec<u8> = names.iter().flat_map(|name| record(name)).collect();
            let read: Vec<Vec<u8>> = entries(&bytes).into_iter().map(CString::into_bytes).collect();
            assert_eq!(read, names);
        }
    }
}
