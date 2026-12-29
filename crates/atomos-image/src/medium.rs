// SPDX-License-Identifier: Apache-2.0

//! Trials of a disk read and written by position ([`Medium`], the one FAT
//! implementation's, which the shared ESP is written through): what is
//! changed in place on one that holds another system (decision 0061), the
//! partition table, the slots and the shared ESP.
//!
//! Two kinds, over a file or a device itself: one whose writes are kept in
//! memory over what the disk holds ([`Pretend`]), so that a whole
//! installation is tried before a byte of it is written and refused where it
//! would not fit; and one that keeps what every write wrote over
//! ([`Journal`]), so that an installation that fails halfway puts the disk
//! back as it was.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::FileExt as _;

use atomos_fat::medium::{Medium, Source};

/// How much of a disk [`Pretend`] keeps at a time.
const PAGE: u64 = 4096;

/// A disk whose writes are kept in memory, over what `under` holds, and read
/// back as they were written: nothing reaches `under`. Below `end` it reads
/// what `under` holds; from `end` on, noughts -- room a trial may count on
/// that the disk does not have.
pub struct Pretend<'m> {
    under: &'m dyn Medium,
    end: u64,
    pages: RefCell<BTreeMap<u64, Vec<u8>>>,
}

impl std::fmt::Debug for Pretend<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Pretend")
            .field("end", &self.end)
            .field("pages", &self.pages.borrow().len())
            .finish_non_exhaustive()
    }
}

impl<'m> Pretend<'m> {
    /// Over `under`, which holds `end` bytes.
    #[must_use]
    pub fn over(under: &'m dyn Medium, end: u64) -> Self {
        Self {
            under,
            end,
            pages: RefCell::new(BTreeMap::new()),
        }
    }

    /// The page at `number`, as written here or as `under` holds it.
    fn page(&self, number: u64) -> Result<Vec<u8>, std::io::Error> {
        if let Some(page) = self.pages.borrow().get(&number) {
            return Ok(page.clone());
        }
        let from = number * PAGE;
        let mut page = vec![0u8; usize::try_from(PAGE).unwrap_or(usize::MAX)];
        let held = self.end.saturating_sub(from).min(PAGE);
        let held = usize::try_from(held).unwrap_or(usize::MAX);
        self.under.load(&mut page[..held], from)?;
        Ok(page)
    }

    /// Each page `length` bytes at `at` touch, with where in it they begin
    /// and end, and where in those bytes it begins.
    fn spans(at: u64, length: usize) -> impl Iterator<Item = (u64, usize, usize, usize)> {
        let end = at + length as u64;
        (at / PAGE..end.div_ceil(PAGE)).map(move |number| {
            let page_from = number * PAGE;
            let from = at.max(page_from);
            let to = end.min(page_from + PAGE);
            let within = usize::try_from(from - page_from).unwrap_or(0);
            let length = usize::try_from(to - from).unwrap_or(0);
            let offset = usize::try_from(from - at).unwrap_or(0);
            (number, within, length, offset)
        })
    }
}

impl Source for Pretend<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        for (number, within, length, offset) in Self::spans(at, bytes.len()) {
            let page = self.page(number)?;
            bytes[offset..offset + length].copy_from_slice(&page[within..within + length]);
        }
        Ok(())
    }
}

impl Medium for Pretend<'_> {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        for (number, within, length, offset) in Self::spans(at, bytes.len()) {
            let mut page = self.page(number)?;
            page[within..within + length].copy_from_slice(&bytes[offset..offset + length]);
            self.pages.borrow_mut().insert(number, page);
        }
        Ok(())
    }

    /// Nothing to settle: nothing reaches the disk.
    fn settled(&self) -> Result<(), std::io::Error> {
        Ok(())
    }
}

/// One write [`Journal`] made: where, how long, and where in its spool
/// what it wrote over is.
#[derive(Debug, Clone, Copy)]
struct Written {
    at: u64,
    length: u64,
    kept_at: u64,
}

/// A disk every write to which first keeps what it writes over, in `spool`,
/// so that [`Journal::undo`] puts back every byte, the last write first: an
/// installation that fails halfway leaves the disk as it found it.
pub struct Journal<'m> {
    under: &'m dyn Medium,
    spool: File,
    written: RefCell<Vec<Written>>,
}

impl std::fmt::Debug for Journal<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Journal")
            .field("writes", &self.writes())
            .finish_non_exhaustive()
    }
}

/// The most of what a write wrote over that is held in memory at once, on
/// its way to the spool or back.
const STRETCH: u64 = 4 << 20;

impl<'m> Journal<'m> {
    /// Over `under`, keeping what is written over in `spool`, an empty file
    /// of its own.
    #[must_use]
    pub fn over(under: &'m dyn Medium, spool: File) -> Self {
        Self {
            under,
            spool,
            written: RefCell::new(Vec::new()),
        }
    }

    /// How many writes there are to undo.
    #[must_use]
    pub fn writes(&self) -> usize {
        self.written.borrow().len()
    }

    /// Every write undone, the last first: what each wrote over put back.
    ///
    /// # Errors
    ///
    /// What the disk or the spool said; the writes not undone yet stay to
    /// be undone.
    pub fn undo(&self) -> Result<(), std::io::Error> {
        loop {
            let Some(last) = self.written.borrow().last().copied() else {
                return Ok(());
            };
            for (from, length) in stretches(last.length) {
                let mut kept = vec![0u8; usize::try_from(length).unwrap_or(usize::MAX)];
                self.spool.read_exact_at(&mut kept, last.kept_at + from)?;
                self.under.store(&kept, last.at + from)?;
            }
            self.written.borrow_mut().pop();
        }
    }
}

/// `length` bytes in stretches of at most [`STRETCH`]: where each begins,
/// and how long it is.
fn stretches(length: u64) -> impl Iterator<Item = (u64, u64)> {
    (0..length.div_ceil(STRETCH)).map(move |index| {
        let from = index * STRETCH;
        (from, STRETCH.min(length - from))
    })
}

impl Source for Journal<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.under.load(bytes, at)
    }
}

impl Medium for Journal<'_> {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        let length = bytes.len() as u64;
        let kept_at = self
            .written
            .borrow()
            .last()
            .map_or(0, |last| last.kept_at + last.length);
        for (from, stretch) in stretches(length) {
            let mut over = vec![0u8; usize::try_from(stretch).unwrap_or(usize::MAX)];
            self.under.load(&mut over, at + from)?;
            self.spool.write_all_at(&over, kept_at + from)?;
        }
        self.written.borrow_mut().push(Written {
            at,
            length,
            kept_at,
        });
        self.under.store(bytes, at)
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        self.under.settled()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt as _;

    use super::{Journal, Medium as _, Pretend, STRETCH, Source as _};

    /// A file of `length` bytes, each its position's low byte.
    fn a_disk(length: usize) -> std::fs::File {
        let disk = atomos_syscall_process::temporary::unnamed_file().expect("a file");
        let bytes: Vec<u8> = (0..length).map(|at| at.to_le_bytes()[0]).collect();
        disk.write_all_at(&bytes, 0).expect("written");
        disk
    }

    #[test]
    fn a_pretended_write_reads_back_and_never_reaches_the_disk() {
        let disk = a_disk(10_000);
        let pretend = Pretend::over(&disk, 10_000);
        // Across a page's end, and past the disk's: noughts there.
        pretend.store(&[0xAA; 100], 4050).expect("written");
        let mut read = [0u8; 120];
        pretend.load(&mut read, 4040).expect("read");
        assert_eq!(
            &read[..10],
            &[200, 201, 202, 203, 204, 205, 206, 207, 208, 209]
        );
        assert_eq!(&read[10..110], &[0xAA; 100][..]);
        assert_eq!(read[110], 54);
        let mut beyond = [7u8; 8];
        pretend.load(&mut beyond, 20_000).expect("room");
        assert_eq!(beyond, [0; 8]);
        pretend.store(b"far", 1 << 30).expect("written");
        let mut far = [0u8; 3];
        pretend.load(&mut far, 1 << 30).expect("read");
        assert_eq!(&far, b"far");
        // Settled, and still nothing on the disk.
        pretend.settled().expect("nothing to settle");
        let mut untouched = [0u8; 100];
        disk.read_exact_at(&mut untouched, 4050).expect("read");
        assert_ne!(untouched, [0xAA; 100]);
        assert!(format!("{pretend:?}").contains("pages: 3"), "{pretend:?}");
        // A disk that cannot be read is said.
        let cut = Pretend::over(&disk, 20_000);
        assert!(cut.load(&mut [0u8; 8], 12_288).is_err());
    }

    #[test]
    fn a_journal_undoes_every_write_the_last_first_and_the_disk_is_as_it_was() {
        let length = usize::try_from(STRETCH).expect("small") + 5000;
        let disk = a_disk(length + 100);
        let mut before = vec![0u8; length + 100];
        disk.read_exact_at(&mut before, 0).expect("read");
        let journal = Journal::over(
            &disk,
            atomos_syscall_process::temporary::unnamed_file().expect("a spool"),
        );
        // Two writes over each other, and one longer than a stretch.
        journal.store(&[1; 300], 100).expect("written");
        journal.store(&[2; 300], 250).expect("written");
        journal.store(&vec![3; length], 50).expect("written");
        assert_eq!(journal.writes(), 3);
        let mut read = [0u8; 4];
        journal.load(&mut read, 60).expect("read");
        assert_eq!(read, [3; 4]);
        journal.undo().expect("undone");
        assert_eq!(journal.writes(), 0);
        let mut after = vec![0u8; length + 100];
        disk.read_exact_at(&mut after, 0).expect("read");
        assert!(after == before, "the disk is as it was");
        // A spool that cannot be written keeps the disk from being written.
        let read_only_directory = atomos_testkit::directory!();
        let read_only = read_only_directory.path().join("read_only");
        std::fs::write(&read_only, b"").expect("an empty file of the test's own");
        let spool = std::fs::File::open(&read_only).expect("opened to read");
        let refused = Journal::over(&disk, spool);
        assert!(refused.store(&[9; 10], 0).is_err());
        assert_eq!(refused.writes(), 0);
        let mut first = [0u8; 10];
        disk.read_exact_at(&mut first, 0).expect("read");
        assert_eq!(first, before[..10]);
        assert!(format!("{refused:?}").starts_with("Journal"));
    }
}
