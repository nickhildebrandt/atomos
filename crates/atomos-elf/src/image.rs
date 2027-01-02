// SPDX-License-Identifier: Apache-2.0

//! The bytes of an ELF file as every reader of this crate asks for them: a
//! place and a length at a time ([`Image::slice`]), out of the whole file
//! in memory or out of the file on its disk, read in part where it lies
//! ([`crate::OnDisk`]). Every reader reads through this, so that both are
//! judged by one code path, and a question asked of a file on disk is
//! answered exactly as of the same bytes in memory.
//!
//! A file on disk is read only where a reader asks -- its file header, the
//! tables that place the rest, and what is asked of it --, each place once
//! and kept, so that a program of hundreds of megabytes, its code and its
//! debugging information among them, answers for its build ID and a
//! section by a few of them. What a reader asks beyond the file's end is
//! outside it, as it is of the bytes in memory.

use std::cell::{Cell, OnceCell, RefCell};
use std::fs::File;
use std::os::unix::fs::FileExt as _;

use super::Error;

/// The places of a file on disk kept at most: enough for every place a
/// program's file header, program headers, notes and section headers name
/// many times over; past them, the file is read whole into the last one
/// ([`Disk::fetched`]).
const PLACES: usize = 256;

/// The bytes of an ELF file, in memory or on disk.
#[derive(Clone, Copy)]
pub(super) enum Image<'a> {
    /// The whole file, in memory.
    Whole(&'a [u8]),
    /// The file on its disk, read in part.
    Disk(&'a Disk<'a>),
}

impl<'a> Image<'a> {
    /// The `size` bytes at `offset`: none where they reach past the file's
    /// end, or past any number a place holds -- and none where the file on
    /// disk could not be read there, which [`Disk::failure`] then says.
    pub(super) fn slice(self, offset: u64, size: u64) -> Option<&'a [u8]> {
        match self {
            Self::Whole(bytes) => {
                let start = usize::try_from(offset).ok()?;
                let end = start.checked_add(usize::try_from(size).ok()?)?;
                bytes.get(start..end)
            }
            Self::Disk(disk) => disk.slice(offset, size),
        }
    }
}

/// An ELF file on its disk, read in part: each place a reader asked for,
/// kept, and why it could not be read where that happened.
#[derive(Debug)]
pub(super) struct Disk<'a> {
    /// The file.
    file: &'a File,
    /// Its length, as it was when it was opened.
    length: u64,
    /// The places read, each where it begins and its bytes; the first
    /// [`Disk::filled`] of them are set.
    places: Vec<OnceCell<(u64, Vec<u8>)>>,
    /// How many places are set.
    filled: Cell<usize>,
    /// The bytes read so far, over every place.
    read: Cell<u64>,
    /// Why the file could not be read, where it could not.
    failure: RefCell<Option<std::io::Error>>,
}

impl<'a> Disk<'a> {
    /// `file`, `length` bytes long, of which nothing is read yet; at most
    /// `places` places are kept.
    fn new(file: &'a File, length: u64, places: usize) -> Self {
        Self {
            file,
            length,
            places: (0..places.max(1)).map(|_| OnceCell::new()).collect(),
            filled: Cell::new(0),
            read: Cell::new(0),
            failure: RefCell::new(None),
        }
    }

    /// Why the file could not be read, where a reader asked for a place
    /// of it that could not be since this was last asked; none where every
    /// place asked for was read.
    fn failure(&self) -> Option<std::io::Error> {
        self.failure.borrow_mut().take()
    }

    /// The `size` bytes at `offset` ([`Image::slice`]): out of a place
    /// already read that holds them, or read now.
    fn slice(&self, offset: u64, size: u64) -> Option<&[u8]> {
        let end = offset.checked_add(size)?;
        if end > self.length {
            return None;
        }
        let filled = self.filled.get();
        if let Some(found) = self.places[..filled]
            .iter()
            .filter_map(OnceCell::get)
            .find_map(|place| held(place, offset, size))
        {
            return Some(found);
        }
        held(self.fetched(offset, size)?, offset, size)
    }

    /// A place newly read that holds the `size` bytes at `offset`, all
    /// within the file: those bytes alone, or the whole file where the last
    /// place is left, or where what was read would pass the file's length
    /// -- so that a file is never read more than twice over, nor more
    /// places kept than there are.
    fn fetched(&self, offset: u64, size: u64) -> Option<&(u64, Vec<u8>)> {
        let filled = self.filled.get();
        let place = self.places.get(filled)?;
        let last = filled + 1 == self.places.len();
        let read = self.read.get().saturating_add(size);
        let (at, length) = if last || read > self.length {
            (0, self.length)
        } else {
            (offset, size)
        };
        let mut bytes = vec![0; usize::try_from(length).ok()?];
        if let Err(error) = self.file.read_exact_at(&mut bytes, at) {
            self.failure.borrow_mut().get_or_insert(error);
            return None;
        }
        self.read.set(self.read.get().saturating_add(length));
        self.filled.set(filled + 1);
        Some(place.get_or_init(|| (at, bytes)))
    }
}

/// The `size` bytes at `offset` of the file, where `place` -- where it
/// begins, and its bytes -- holds them all.
fn held(place: &(u64, Vec<u8>), offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset.checked_sub(place.0)?).ok()?;
    let stop = start.checked_add(usize::try_from(size).ok()?)?;
    place.1.get(start..stop)
}

/// An ELF file on its disk, asked where it lies: each question reads only the
/// places of it that the same question of its bytes in memory reads, through
/// the one code path every reader of this crate reads by, so that it answers as
/// they would -- and of a program of hundreds of megabytes, its code and its
/// debugging information among them, reads a few. Each place read is kept for
/// the next question asked of it; past 256 places, or where the bytes read
/// would pass the file's length, the whole file is read once more, so that
/// never more than twice its length is read. On a build VM, 97 test programs
/// built for measuring coverage (6.4 GB) asked for their build ID and their
/// `__llvm_covfun` section took 131 to 141 ms and 21 MB at most this way, and
/// 1.0 to 1.2 s and 222 MB read whole (elfonereader, 2026-12-30).
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // This example's own program, which its linker gave a build ID.
/// let path = std::env::current_exe()?;
/// let file = std::fs::File::open(&path)?;
/// let on_disk = atomos_elf::OnDisk::new(&file)?;
/// let whole = std::fs::read(&path)?;
/// assert_eq!(on_disk.build_id()?, atomos_elf::build_id(&whole)?);
/// assert_eq!(on_disk.section(b".comment")?, atomos_elf::section(&whole, b".comment")?);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct OnDisk<'a> {
    /// The file, and what of it is read.
    disk: Disk<'a>,
}

atomos_error::error! {
    /// Why a question of an ELF file on its disk has no answer.
    #[derive(Debug)]
    pub enum Unanswered {
        /// A place of the file a question asked for could not be read.
        #[error("it could not be read")]
        Unread(#[source] std::io::Error),
        /// What the file holds is not what the question reads, as of its bytes
        /// in memory.
        #[error(transparent)]
        Elf(Error),
    }
}

impl<'a> OnDisk<'a> {
    /// `file`, a regular file as long as it is now, of which nothing is
    /// read yet. What is no regular file has no length its bytes are read
    /// by -- a directory's is what its file system makes it, a device's or
    /// a pipe's none -- and is refused before anything is read of it.
    ///
    /// # Errors
    ///
    /// Its metadata could not be read; or it is a directory
    /// ([`std::io::ErrorKind::IsADirectory`]) or another file that is no
    /// regular one ([`std::io::ErrorKind::InvalidInput`]).
    pub fn new(file: &'a File) -> Result<Self, std::io::Error> {
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            let kind = if metadata.is_dir() {
                std::io::ErrorKind::IsADirectory
            } else {
                std::io::ErrorKind::InvalidInput
            };
            return Err(std::io::Error::new(kind, "it is no regular file"));
        }
        Ok(Self {
            disk: Disk::new(file, metadata.len(), PLACES),
        })
    }

    /// Its build ID, as [`crate::build_id`] reads it of its bytes.
    ///
    /// # Errors
    ///
    /// [`Unanswered::Unread`] where a place of it could not be read, and
    /// [`Unanswered::Elf`] with what [`crate::build_id`] refuses.
    pub fn build_id(&self) -> Result<Option<&[u8]>, Unanswered> {
        self.asked(super::build_id_of(Image::Disk(&self.disk)))
    }

    /// The bytes of its section named `name`, as [`crate::section()`]
    /// reads them of its bytes.
    ///
    /// # Errors
    ///
    /// [`Unanswered::Unread`] where a place of it could not be read, and
    /// [`Unanswered::Elf`] with what [`crate::section()`] refuses.
    pub fn section(&self, name: &[u8]) -> Result<Option<&[u8]>, Unanswered> {
        self.asked(super::section_of(Image::Disk(&self.disk), name))
    }

    /// `answer`, what a question of it answered, unless a place of it the
    /// question asked for could not be read: the answer then stands for
    /// none, since its reader met a place it was not given.
    fn asked<T>(&self, answer: Result<T, Error>) -> Result<T, Unanswered> {
        match self.disk.failure() {
            Some(error) => Err(Unanswered::Unread(error)),
            None => answer.map_err(Unanswered::Elf),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;

    use atomos_testkit::elf::Builder;

    use super::{Disk, Image, OnDisk, Unanswered};
    use crate::Error;

    /// A program with a build ID, written into a directory of its own, and
    /// the directory, which holds it while it is read.
    fn written() -> (tempfile::TempDir, std::path::PathBuf, Vec<u8>) {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("program");
        let mut program = Builder::new();
        program.note(b"GNU", 3, &[0x5a; 20]).section(
            ".comment",
            atomos_testkit::elf::SHT_PROGBITS,
            b"\0rustc\0",
        );
        let bytes = program.bytes();
        std::fs::write(&path, &bytes).expect("written");
        (directory, path, bytes)
    }

    /// Verifies: REQ-IMAGE-382. Technique: partition. Oracle: relation.
    /// Held to the bytes in memory, which every reader reads alike: a place of
    /// the file on disk is its bytes in memory at that place, read once and
    /// kept: one asked again, or within one read, reads nothing more; one past
    /// the file's end is none, and nothing is read for it.
    #[test]
    fn a_place_is_the_file_s_bytes_read_once_and_none_past_its_end() {
        let (_directory, path, bytes) = written();
        let file = File::open(&path).expect("opened");
        let length = bytes.len() as u64;
        let disk = Disk::new(&file, length, 8);
        let image = Image::Disk(&disk);
        assert_eq!(image.slice(0x10, 8), Some(&bytes[0x10..0x18]));
        assert_eq!(disk.read.get(), 8);
        // Within the place read, and the same again: nothing more read.
        assert_eq!(image.slice(0x12, 2), Some(&bytes[0x12..0x14]));
        assert_eq!(image.slice(0x10, 8), Some(&bytes[0x10..0x18]));
        assert_eq!((disk.read.get(), disk.filled.get()), (8, 1));
        // Past the end, by a byte, and past any number: none, unread.
        assert_eq!(image.slice(length - 4, 5), None);
        assert_eq!(image.slice(u64::MAX, 2), None);
        assert_eq!(image.slice(length, 0), Some(&[][..]));
        assert_eq!(Image::Whole(&bytes).slice(length, 0), Some(&[][..]));
        assert_eq!(disk.read.get(), 8);
        assert!(disk.failure().is_none());
    }

    /// Verifies: REQ-IMAGE-382. Technique: boundary. Oracle: specification.
    /// The boundaries of the places kept and of the bytes read -- a file is
    /// read at most twice over, and no more places kept than there are: where
    /// the last place is left, or what was read would pass the file's length,
    /// the file is read whole into one place, which holds every place asked for
    /// after it.
    #[test]
    fn past_its_places_or_its_length_the_file_is_read_whole_once() {
        let (_directory, path, bytes) = written();
        let file = File::open(&path).expect("opened");
        let length = bytes.len() as u64;
        // Two places: the second is the whole file.
        let disk = Disk::new(&file, length, 2);
        let image = Image::Disk(&disk);
        assert_eq!(image.slice(0, 4), Some(&bytes[..4]));
        assert_eq!(image.slice(0x40, 4), Some(&bytes[0x40..0x44]));
        assert_eq!(disk.read.get(), 4 + length);
        assert_eq!(image.slice(0x100, 16), Some(&bytes[0x100..0x110]));
        assert_eq!((disk.read.get(), disk.filled.get()), (4 + length, 2));
        // Places enough, but a place that would pass the file's length
        // read: the whole file instead.
        let disk = Disk::new(&file, length, 8);
        let image = Image::Disk(&disk);
        assert_eq!(image.slice(1, length - 2), Some(&bytes[1..bytes.len() - 1]));
        assert_eq!(image.slice(0, 3), Some(&bytes[..3]));
        assert_eq!(disk.read.get(), (length - 2) + length);
        assert_eq!(image.slice(length - 1, 1), Some(&bytes[bytes.len() - 1..]));
        assert_eq!(disk.filled.get(), 2);
    }

    /// Verifies: REQ-IMAGE-382. Technique: partition. Oracle: relation.
    /// Held to [`crate::build_id`] and [`crate::section()`] of the same bytes:
    /// the file on disk answers each question as its bytes in memory do, what
    /// it refuses refused as they refuse it.
    #[test]
    fn a_file_on_disk_answers_as_its_bytes_in_memory() {
        let (directory, path, bytes) = written();
        let file = File::open(&path).expect("opened");
        let on_disk = OnDisk::new(&file).expect("its length");
        assert_eq!(on_disk.build_id().ok(), Some(Some(&[0x5a; 20][..])));
        for name in [&b".comment"[..], b".shstrtab", b"__llvm_covfun"] {
            assert_eq!(
                on_disk.section(name).ok(),
                Some(crate::section(&bytes, name).expect("read")),
            );
        }
        let script = directory.path().join("script");
        std::fs::write(&script, b"#!/bin/sh\n").expect("written");
        let file = File::open(&script).expect("opened");
        let on_disk = OnDisk::new(&file).expect("its length");
        let refused = on_disk.build_id().expect_err("a script");
        assert!(matches!(refused, Unanswered::Elf(Error::NotElf)));
        assert_eq!(atomos_error::said(&refused), "it is not an ELF binary");
        assert!(matches!(
            on_disk.section(b".text"),
            Err(Unanswered::Elf(Error::NotElf))
        ));
    }

    /// Verifies: REQ-IMAGE-382. Technique: partition. Oracle: specification.
    /// What is no regular file -- a directory, whatever length its file
    /// system gives it, and a device -- is refused before anything is read
    /// of it, each said as what it is.
    #[test]
    fn what_is_no_regular_file_is_refused_before_it_is_read() {
        let directory = tempfile::tempdir().expect("a directory");
        let opened = File::open(directory.path()).expect("opened");
        let refused = OnDisk::new(&opened).expect_err("a directory");
        assert_eq!(refused.kind(), std::io::ErrorKind::IsADirectory);
        assert_eq!(atomos_error::said(&refused), "it is no regular file");
        let device = File::open("/dev/null").expect("opened");
        let refused = OnDisk::new(&device).expect_err("a device");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
    }

    /// Verifies: REQ-IMAGE-382. Technique: fault-injection. Oracle: specification.
    /// The file cut shorter after it was opened: a place that cannot be read
    /// stands for no answer: the question says the file could not be read,
    /// never what its reader made of a place it was not given.
    #[test]
    fn a_place_that_cannot_be_read_stands_for_no_answer() {
        let (_directory, path, _) = written();
        let file = File::options()
            .read(true)
            .write(true)
            .open(&path)
            .expect("opened");
        let on_disk = OnDisk::new(&file).expect("its length");
        file.set_len(0x30).expect("cut");
        let refused = on_disk.build_id().expect_err("cut");
        assert!(matches!(refused, Unanswered::Unread(_)));
        assert_eq!(
            atomos_error::said(&refused),
            "it could not be read: failed to fill whole buffer"
        );
        // Nothing was kept of the place that could not be read: asked
        // again, it fails again.
        assert!(matches!(on_disk.build_id(), Err(Unanswered::Unread(_))));
    }
}
