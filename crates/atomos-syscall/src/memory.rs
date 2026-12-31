// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! What a process may do with its memory, and a file's pages held in it.
//!
//! **The words** the kernel is asked in: the protection of a mapping's
//! pages (`PROT_*`) and the flags of an attachment of System V shared
//! memory (`SHM_*`) -- the words a confined program's seccomp filter reads
//! to let no call make memory the program can run (decision 0139 as amended
//! 2026-12-30). Words alone: they call nothing.
//!
//! **A file's pages held in memory, and asked whether they are** (decision
//! 0400): a [`Mapping`] of a file, readable and shared with every other
//! mapping of it, [locked](Mapping::lock) -- `mlock(2)`, every page read in
//! and kept, whoever else maps the file -- and [asked](Mapping::resident)
//! which of its pages are in memory, `mincore(2)`. Nothing reads the mapped
//! bytes: a mapping is the kernel's handle on a file's pages, never a
//! buffer. The mapping is the one `mmap(2)` of atomos,
//! atomos-syscall-process's `mapping`, as its read-only shared kind
//! (SC-19).
//!
//! ```no_run
//! use atomos_syscall::{fs, memory::Mapping};
//!
//! let file = std::fs::File::open("/usr/lib/systemd/systemd-sleep")?;
//! let length = usize::try_from(fs::fstat(&file)?.st_size)?;
//! let mapping = Mapping::of(&file, length)?;
//! mapping.lock()?;
//! assert_eq!(mapping.resident()?, mapping.pages()?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;
use atomos_syscall_process::mapping::{Kind, SMALLEST_PAGE};
use bitflags::bitflags;

bitflags! {
    /// `PROT_*`: what a mapping's pages may be used for -- none of these,
    /// `PROT_NONE`, is a page nothing may touch.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Protection: u32 {
        /// `PROT_READ`: read.
        const READ = libc::PROT_READ as u32;
        /// `PROT_WRITE`: written.
        const WRITE = libc::PROT_WRITE as u32;
        /// `PROT_EXEC`: run as the processor's instructions.
        const EXEC = libc::PROT_EXEC as u32;
    }
}

/// `SHM_RDONLY`: `shmat(2)`'s flag that attaches the segment to be read
/// alone.
pub const SHM_RDONLY: i32 = libc::SHM_RDONLY;

/// `SHM_EXEC`: `shmat(2)`'s flag that attaches the segment so that the
/// process may run it.
pub const SHM_EXEC: i32 = libc::SHM_EXEC;

/// The first bytes of a file, mapped readable and shared: its pages are the
/// page cache's own, the same every other mapping and every read of the
/// file meets. Unmapped when the value ends, which unlocks what
/// [`Mapping::lock`] locked.
#[derive(Debug)]
pub struct Mapping {
    /// The one call's mapping, of the read-only shared kind.
    mapped: atomos_syscall_process::mapping::Mapping,
}

impl Mapping {
    /// The first `length` bytes of `file` mapped; the file needs only to be
    /// open for reading, and may be closed after.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::INVAL`] for a length of nought,
    /// [`Errno::ACCESS`] for a file not open for reading,
    /// [`Errno::NODEV`] for one that cannot be mapped.
    pub fn of(file: impl AsFd, length: usize) -> Result<Self, Errno> {
        let kind = Kind::Shared {
            file: file.as_fd(),
            offset: 0,
            writable: false,
        };
        atomos_syscall_process::mapping::map(length, kind).map(|mapped| Self { mapped })
    }

    /// Its length in bytes.
    #[must_use]
    pub fn length(&self) -> usize {
        self.mapped.mapped()
    }

    /// How many pages of memory it spans.
    ///
    /// # Errors
    ///
    /// As [`atomos_syscall_process::memory::page_size`].
    pub fn pages(&self) -> Result<usize, Errno> {
        Ok(self
            .length()
            .div_ceil(atomos_syscall_process::memory::page_size()?))
    }

    /// Every page of it read into memory where it was not, and kept there
    /// until the mapping ends -- the page cache's page itself, so that a
    /// read or a mapping of the file by any process finds it.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::NOMEM`] or [`Errno::PERM`] beyond
    /// the process's `RLIMIT_MEMLOCK`, [`Errno::AGAIN`] where some page
    /// could not be locked.
    pub fn lock(&self) -> Result<(), Errno> {
        self.mapped.lock()
    }

    /// How many of its pages are in memory now, whoever brought them in;
    /// asking brings none in.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn resident(&self) -> Result<usize, Errno> {
        // A byte for each of the smallest pages, which the kernel's own
        // pages never outnumber; its answer is in the first of them.
        let mut pages = vec![0; self.length().div_ceil(SMALLEST_PAGE)];
        self.mapped.resident(&mut pages)?;
        let asked = pages.get(..self.pages()?).ok_or(Errno::INVAL)?;
        Ok(asked.iter().filter(|&&page| page & 1 == 1).count())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use atomos_syscall_process::Errno;

    use super::{Mapping, Protection, SHM_EXEC, SHM_RDONLY};

    /// A file of `pages` pages and one byte more, written and closed.
    fn written(pages: usize) -> (tempfile::TempDir, std::path::PathBuf) {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("file");
        let page = atomos_syscall_process::memory::page_size().expect("a page size");
        let mut file = std::fs::File::create(&path).expect("a file");
        file.write_all(&vec![7; pages * page + 1]).expect("written");
        file.sync_all().expect("synced");
        (directory, path)
    }

    /// Whether `/proc/self/maps` has a mapping that begins at `address`.
    fn mapped_at(address: usize) -> bool {
        let maps = std::fs::read_to_string("/proc/self/maps").expect("the maps");
        let start = format!("{address:x}-");
        maps.lines().any(|line| line.starts_with(&start))
    }

    /// A file's mapping locked is in memory whole, its last page counted
    /// though one byte of it is the file's, and the process's own count of
    /// locked memory grew by its pages.
    #[test]
    fn a_file_s_mapping_locked_is_in_memory_whole() {
        let (_directory, path) = written(3);
        let file = std::fs::File::open(&path).expect("opened");
        let page = atomos_syscall_process::memory::page_size().expect("a page size");
        let mapping = Mapping::of(&file, 3 * page + 1).expect("mapped");
        drop(file);
        assert_eq!(mapping.pages(), Ok(4));
        assert_eq!(mapping.length(), 3 * page + 1);
        let locked = || {
            std::fs::read_to_string("/proc/self/status")
                .expect("the status")
                .lines()
                .find_map(|line| line.strip_prefix("VmLck:"))
                .and_then(|kib| kib.trim().trim_end_matches(" kB").parse::<usize>().ok())
                .expect("VmLck")
        };
        let before = locked();
        mapping.lock().expect("locked");
        assert_eq!(locked() - before, 4 * page / 1024);
        assert_eq!(mapping.resident(), Ok(4));
    }

    /// A mapping lies where the kernel placed it until its value ends, and
    /// is gone with it: unmapped once, by its owner.
    #[test]
    fn a_mapping_ends_with_its_value() {
        let (_directory, path) = written(1);
        let file = std::fs::File::open(&path).expect("opened");
        let mapping = Mapping::of(&file, 10).expect("mapped");
        let address = mapping.mapped.address();
        assert!(mapped_at(address), "mapped at {address:x}");
        drop(mapping);
        assert!(!mapped_at(address), "still mapped at {address:x}");
    }

    /// Nought bytes are no mapping, and a file opened only for writing
    /// cannot be mapped for reading: the kernel's answers, as they are.
    #[test]
    fn what_cannot_be_mapped_is_refused() {
        let (_directory, path) = written(1);
        let file = std::fs::File::open(&path).expect("opened");
        assert_eq!(Mapping::of(&file, 0).map(drop), Err(Errno::INVAL));
        let written = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("opened for writing");
        assert_eq!(Mapping::of(&written, 10).map(drop), Err(Errno::ACCESS));
    }

    /// Verifies: REQ-PERM-293. Technique: example. Oracle: the kernel's
    /// UAPI header `asm-generic/mman-common.h`, as linux-raw-sys holds it;
    /// shmop(2) for `SHM_RDONLY` and `SHM_EXEC`, which linux-raw-sys does
    /// not carry.
    #[test]
    fn the_words_are_the_kernel_s() {
        use linux_raw_sys::general::{PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE};
        assert_eq!(Protection::READ.bits(), PROT_READ);
        assert_eq!(Protection::WRITE.bits(), PROT_WRITE);
        assert_eq!(Protection::EXEC.bits(), PROT_EXEC);
        assert_eq!(Protection::empty().bits(), PROT_NONE);
        assert_eq!((SHM_RDONLY, SHM_EXEC), (0o10_000, 0o100_000));
    }
}
