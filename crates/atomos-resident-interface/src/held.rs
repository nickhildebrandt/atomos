// SPDX-License-Identifier: Apache-2.0

//! Each file of the list held: opened, which keeps its name, the names of
//! the directories above it and its inode in the kernel's caches as long as
//! it is open, so that a path walked to it reads no directory from the
//! disk; and, where it has a byte, mapped whole and locked, which reads
//! every page of it in and keeps it in memory -- the page cache's own page,
//! which every other process that reads or maps the file finds there.
//! Nothing is read through the mapping, and nothing is written.

use std::os::fd::OwnedFd;

use atomos_syscall::fs::{self, FileType, Mode, OFlags};
use atomos_syscall::memory::Mapping;
use atomos_syscall_process::Errno;

/// A file held.
#[derive(Debug)]
struct Kept {
    /// Open while it is held: its name and inode stay in the caches.
    _open: OwnedFd,
    /// Its pages, locked; none for an empty file, which has no page.
    _locked: Option<Mapping>,
}

atomos_error::error! {
    /// Why one file of the list is not held.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Unheld {
        /// It could not be opened, or its kind and size were not read from
        /// the descriptor opened -- one step, as nothing of the file is held
        /// before both.
        #[error("{path} was not opened")]
        Opened {
            /// The file.
            path: String,
            /// The kernel's answer.
            #[source]
            errno: Errno,
        },
        /// It is no regular file.
        #[error("{path} is no regular file")]
        Irregular {
            /// The file.
            path: String,
        },
        /// It is larger than memory can be addressed by.
        #[error("{path} is larger than this machine maps")]
        Unaddressable {
            /// The file.
            path: String,
        },
        /// The files the process maps could not be read from `/proc/self/maps`.
        #[error("the files this process maps were not read from {MAPS}")]
        Unlisted {
            /// The kernel's answer.
            #[source]
            errno: Errno,
        },
        /// Its pages could not be mapped and locked -- one step, as a mapping
        /// unlocked holds nothing: past the bound the kernel holds the program
        /// to, where memory was short, or on a file system that maps no file.
        #[error("{path}'s {bytes} bytes were not locked into memory")]
        Locked {
            /// The file.
            path: String,
            /// Its size.
            bytes: u64,
            /// The kernel's answer.
            #[source]
            errno: Errno,
        },
    }
}

/// Where a process's own mappings are named, one file each (`proc(5)`).
const MAPS: &str = "/proc/self/maps";

/// The files held, until the value ends.
#[derive(Debug, Default)]
pub struct Held {
    kept: Vec<Kept>,
    bytes: u64,
}

impl Held {
    /// Each of `paths` held, and each one that could not be, with why: the
    /// rest are held all the same.
    #[must_use]
    pub fn of(paths: &[String]) -> (Self, Vec<Unheld>) {
        let mut held = Self::default();
        let mut unheld = Vec::new();
        for path in paths {
            match kept(path) {
                Ok((kept, bytes)) => {
                    held.kept.push(kept);
                    held.bytes += bytes;
                }
                Err(why) => unheld.push(why),
            }
        }
        (held, unheld)
    }

    /// The files this process maps held as [`Held::of`] holds them: its
    /// program and every library it loads, each regular file
    /// `/proc/self/maps` names once -- what a program of atomos's own that
    /// takes logind's `delay` lock holds of itself, so that logind waits
    /// for no page of it read from the disk on the way to sleep (decision
    /// 0400, rule (b)).
    ///
    /// Where the process's mappings cannot be read, nothing is held and
    /// that is the one [`Unheld::Unlisted`].
    #[must_use]
    pub fn of_the_process() -> (Self, Vec<Unheld>) {
        Self::of_maps(std::fs::read_to_string(MAPS))
    }

    /// As [`Held::of_the_process`], of what reading [`MAPS`] gave.
    fn of_maps(maps: Result<String, std::io::Error>) -> (Self, Vec<Unheld>) {
        match maps {
            Ok(maps) => Self::of(&mapped(&maps)),
            Err(error) => {
                let errno = Errno::from_io_error(&error).unwrap_or(Errno::IO);
                (Self::default(), vec![Unheld::Unlisted { errno }])
            }
        }
    }

    /// How many files it holds.
    #[must_use]
    pub fn files(&self) -> usize {
        self.kept.len()
    }

    /// The bytes of the files it holds, together.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

/// The regular files `maps`, a process's `/proc/<pid>/maps`, names, each
/// once and in byte order: a line's path begins at its first slash, which
/// no field before it holds; a file deleted since it was mapped, and a
/// device's or the kernel's mapping, is none.
fn mapped(maps: &str) -> Vec<String> {
    maps.lines()
        .filter_map(|line| line.find('/').map(|at| &line[at..]))
        .filter(|path| !path.ends_with(" (deleted)"))
        .filter(|path| std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file()))
        .map(str::to_owned)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The file at `path` held, and its size.
fn kept(path: &str) -> Result<(Kept, u64), Unheld> {
    let owned = || path.to_owned();
    let (open, stat) = fs::open(path, OFlags::RDONLY, Mode::empty())
        .and_then(|open| fs::fstat(&open).map(|stat| (open, stat)))
        .map_err(|errno| Unheld::Opened {
            path: owned(),
            errno,
        })?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(Unheld::Irregular { path: owned() });
    }
    let bytes = u64::try_from(stat.st_size).map_err(|_| Unheld::Unaddressable { path: owned() })?;
    if bytes == 0 {
        return Ok((
            Kept {
                _open: open,
                _locked: None,
            },
            0,
        ));
    }
    let length = usize::try_from(bytes).map_err(|_| Unheld::Unaddressable { path: owned() })?;
    let mapping = Mapping::of(&open, length)
        .and_then(|mapping| mapping.lock().map(|()| mapping))
        .map_err(|errno| Unheld::Locked {
            path: owned(),
            bytes,
            errno,
        })?;
    Ok((
        Kept {
            _open: open,
            _locked: Some(mapping),
        },
        bytes,
    ))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use atomos_syscall_process::Errno;

    use super::{Held, Unheld, mapped};

    /// Taken by each test that locks memory: the kernel counts what the
    /// process has locked (`VmLck`), and libtest runs tests on threads of
    /// one process, so a test that reads the count runs with no other that
    /// locks.
    static LOCKING: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The memory the process has locked, in KiB, as the kernel counts it.
    fn locked_kib() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .expect("the status")
            .lines()
            .find_map(|line| line.strip_prefix("VmLck:"))
            .and_then(|kib| kib.trim().trim_end_matches(" kB").parse().ok())
            .expect("VmLck")
    }

    #[test]
    fn every_file_is_held_and_one_that_cannot_be_is_said_while_the_rest_are() {
        let _alone = LOCKING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let directory = tempfile::tempdir().expect("a directory");
        let page = atomos_syscall_process::memory::page_size().expect("a page size");
        let path = |name: &str| directory.path().join(name).display().to_string();
        let mut file = std::fs::File::create(path("program")).expect("a file");
        file.write_all(&vec![1; 2 * page + 3]).expect("written");
        std::fs::File::create(path("empty")).expect("an empty file");
        // A file the list named that was there and is gone, as a package's
        // file removed since the image was built: no longer there to open.
        std::fs::File::create(path("removed")).expect("a file");
        std::fs::remove_file(path("removed")).expect("removed");
        let before = locked_kib();
        let (held, unheld) = Held::of(&[
            path("empty"),
            path("missing"),
            path("program"),
            path("removed"),
        ]);
        assert_eq!(held.files(), 2);
        assert_eq!(held.bytes(), u64::try_from(2 * page + 3).expect("a size"));
        assert_eq!(
            locked_kib() - before,
            u64::try_from(3 * page / 1024).expect("KiB")
        );
        assert_eq!(
            unheld,
            [
                Unheld::Opened {
                    path: path("missing"),
                    errno: Errno::NOENT
                },
                Unheld::Opened {
                    path: path("removed"),
                    errno: Errno::NOENT
                },
            ]
        );
        drop(held);
        assert_eq!(locked_kib(), before);
    }

    #[test]
    fn a_directory_or_a_device_is_refused_as_no_regular_file() {
        let directory = tempfile::tempdir().expect("a directory");
        let name = directory.path().display().to_string();
        let (held, unheld) = Held::of(&[name.clone(), "/dev/null".to_owned()]);
        assert_eq!(held.files(), 0);
        assert_eq!(
            unheld,
            [
                Unheld::Irregular {
                    path: "/dev/null".to_owned()
                },
                Unheld::Irregular { path: name },
            ]
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_process_s_own_files_are_its_program_and_libraries_each_once() {
        let _alone = LOCKING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // As the kernel writes the lines: a path padded after the inode, a
        // name with a space, a file deleted since, a device, the heap.
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("a library.so");
        std::fs::write(&file, b"\x7fELF").expect("written");
        let path = file.display().to_string();
        let maps = format!(
            "55d0-55d1 r--p 00000000 fe:01 12 {path}\n\
             55d1-55d2 r-xp 00001000 fe:01 12 {path}\n\
             7f00-7f01 r--p 00000000 fe:01 13     {path}.gone (deleted)\n\
             7f01-7f02 rw-s 00000000 00:06 5     /dev/zero\n\
             7f02-7f03 rw-p 00000000 00:00 0     [heap]\n"
        );
        assert_eq!(mapped(&maps), [path]);
        // The test's own: its program among them, held where its bound
        // allows and said where not. Other tests of the process map files
        // meanwhile, so the two readings are not compared one by one.
        let maps = std::fs::read_to_string("/proc/self/maps").expect("the maps");
        let own = mapped(&maps);
        let program = std::env::current_exe().expect("the program");
        assert!(own.contains(&program.display().to_string()), "{own:?}");
        let (held, unheld) = Held::of_the_process();
        assert!(held.files() + unheld.len() > 0, "{unheld:?}");
        // Mappings that cannot be read hold nothing, and say why.
        let (held, unheld) = Held::of_maps(Err(std::io::Error::from_raw_os_error(2)));
        assert_eq!(held.files(), 0);
        assert_eq!(
            unheld,
            [Unheld::Unlisted {
                errno: Errno::NOENT
            }]
        );
    }
}
