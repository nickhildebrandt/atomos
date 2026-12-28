// SPDX-License-Identifier: Apache-2.0

//! What the handler reads of the crashed process as root, under
//! `/proc/<pid>` (`crate`, "What it reads"): only what the kernel writes,
//! and the files to be parsed opened. [`observed`] reads the crashing
//! thread's `stat` past its name ([`crate::stat`]) and, of `maps`, each
//! line's range and permissions ([`crate::maps::ranged`]); it keeps, unread,
//! the bytes the crashed process's user may have shaped -- the `exe` link's
//! path, the crash site's line of `maps` with the path in it, and `cgroup`,
//! whose names below a person's own manager she makes -- and opens the
//! program's file and the crash site's file by the process's own links to
//! them. The handler then gives up root's user and hands what it kept and
//! the two files to the confined reading helper, which parses them
//! ([`crate::reading`]).
//!
//! Every read is of the process the pidfd names: the pidfd's own
//! information says its ID ([`atomos_peer::fdinfo`]), the stat read first
//! says its thread is dumping its core, and the pidfd says after the last
//! read that the process has not ended, so that no read can have been of
//! another process that took its number.

use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsFd, AsRawFd as _};
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

use atomos_syscall::fs::{FileType, Mode, OFlags};

use crate::arguments::Crash;
use crate::exchange::{Kept, LONGEST};
use crate::maps;
use crate::stat;

/// Where the handler reads processes and its own descriptors: `/proc` and
/// `/proc/self/fdinfo` on a machine, a test's directory in a test.
#[derive(Debug, Clone)]
pub struct Roots {
    /// The processes' directories, by their IDs.
    pub processes: PathBuf,
    /// The handler's own descriptors' information, by their numbers.
    pub descriptors: PathBuf,
}

impl Roots {
    /// A machine's.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            processes: PathBuf::from("/proc"),
            descriptors: PathBuf::from("/proc/self/fdinfo"),
        }
    }
}

/// Why nothing of the process is said beyond what the kernel said.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The pidfd names no process, or another.
    #[error("the descriptor the kernel handed over names no process of the crash's ID")]
    Unnamed,
    /// A file could not be read.
    #[error("{0} could not be read")]
    Unreadable(&'static str),
    /// The thread's stat does not read.
    #[error(transparent)]
    Stat(#[from] stat::Error),
    /// The thread is not dumping its core: not the crash's.
    #[error("the thread is not dumping its core")]
    NotDumping,
    /// The process ended while it was read.
    #[error("the process ended while it was read")]
    Ended,
}

/// What was read as root: the kernel's words of the process, the bytes
/// its user may have shaped, kept unread, and the two files to be parsed,
/// opened -- all to be handed to the reading helper.
#[derive(Debug)]
pub struct Observed {
    /// The address of the instruction the thread was at.
    instruction: u64,
    /// The `exe` link's path, unread: empty where it could not be read or
    /// is longer than [`LONGEST`].
    program: Vec<u8>,
    /// The program's file.
    program_file: Option<File>,
    /// The crash site's line of `maps`, unread, and the file it maps;
    /// none where no mapping that may run holds the instruction.
    site: Option<(Vec<u8>, Option<File>)>,
    /// `cgroup`, unread.
    group: Vec<u8>,
}

impl Observed {
    /// What is handed to the reading helper, for the crashed process's
    /// real `user`.
    #[must_use]
    pub fn kept(&self, user: u32) -> Kept {
        Kept {
            instruction: self.instruction,
            user,
            program: self.program.clone(),
            mapping: self
                .site
                .as_ref()
                .map_or_else(Vec::new, |(line, _)| line.clone()),
            group: self.group.clone(),
        }
    }

    /// The program's file, where it was opened.
    #[must_use]
    pub fn program_file(&self) -> Option<&File> {
        self.program_file.as_ref()
    }

    /// The crash site's file, where it was opened.
    #[must_use]
    pub fn module_file(&self) -> Option<&File> {
        self.site.as_ref().and_then(|(_, file)| file.as_ref())
    }
}

/// What the handler says of the process beyond the kernel's words.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Described {
    /// The program's file name.
    pub program: Option<String>,
    /// The program's build identifier.
    pub build_id: Option<String>,
    /// The unit of the system's manager that holds it.
    pub unit: Option<String>,
    /// The unit of its user's own manager it ran in.
    pub user_unit: Option<String>,
    /// The crash site's module's file name, where its file reads as a
    /// program's or a library's (ELF): one that does not is not named, and
    /// the address is the process's own.
    pub module: Option<String>,
    /// That module's build identifier.
    pub module_build_id: Option<String>,
    /// The crash site's address: within that module, as its ELF headers
    /// number it, where the instruction was in a file's mapping; the
    /// process's own where it was in none -- memory of the process's own
    /// or the kernel's, as a jump to a wrong address leaves it.
    pub address: Option<u64>,
}

/// What the process `crash` names is, read as root under `roots` by the
/// `pidfd` the kernel handed over: only the kernel's words parsed, the
/// rest kept unread ([`Observed`]).
///
/// # Errors
///
/// [`Unread`] where nothing beyond the kernel's words may be said: the
/// pidfd names another process or none, the thread's stat cannot be read
/// or is not of a thread dumping its core, or the process ended before
/// the last read.
pub fn observed(crash: &Crash, pidfd: &impl AsFd, roots: &Roots) -> Result<Observed, Unread> {
    let information = std::fs::read_to_string(
        roots
            .descriptors
            .join(pidfd.as_fd().as_raw_fd().to_string()),
    )
    .map_err(|_| Unread::Unnamed)?;
    if atomos_peer::fdinfo::read(&information).ok() != Some(crash.process) {
        return Err(Unread::Unnamed);
    }
    let directory = roots.processes.join(crash.process.to_string());
    let thread = std::fs::read_to_string(
        directory
            .join("task")
            .join(crash.thread.to_string())
            .join("stat"),
    )
    .map_err(|_| Unread::Unreadable("the thread's stat"))?;
    let thread = stat::read(&thread)?;
    if !thread.dumping {
        return Err(Unread::NotDumping);
    }
    let program = std::fs::read_link(directory.join("exe"))
        .map(|link| link.into_os_string().into_vec())
        .ok()
        .filter(|link| link.len() <= LONGEST)
        .unwrap_or_default();
    let program_file = opened(&directory.join("exe"));
    let site = std::fs::read(directory.join("maps"))
        .ok()
        .and_then(|text| site(&directory, &text, thread.instruction));
    let group = bounded(&directory.join("cgroup"));
    match atomos_syscall::process::pidfd_ended(pidfd) {
        Ok(false) => Ok(Observed {
            instruction: thread.instruction,
            program,
            program_file,
            site,
            group,
        }),
        _ => Err(Unread::Ended),
    }
}

/// The crash site's mapping of the process at `directory`, from its `maps`
/// file's `text`, as root reads it ([`maps::ranged`]): the line of the
/// mapping that holds `instruction`, unread, where that mapping may run,
/// with its file opened through `map_files`. A mapping that may not run is
/// no crash site -- a jump into a document mapped to be read faults there
/// -- and nothing of it is kept; a line longer than [`LONGEST`] is no
/// kernel's.
fn site(directory: &Path, text: &[u8], instruction: u64) -> Option<(Vec<u8>, Option<File>)> {
    let mapping = maps::ranged(text, instruction)?;
    if !mapping.executable || mapping.line.len() > LONGEST {
        return None;
    }
    Some((
        mapping.line.to_vec(),
        opened(&directory.join("map_files").join(mapping.map_file())),
    ))
}

/// The bytes of the process's file at `path`, unread, where there are at
/// most [`LONGEST`]; none where it cannot be read or is longer -- a part
/// of it could say what the whole does not.
fn bounded(path: &Path) -> Vec<u8> {
    let mut bytes = Vec::new();
    let beyond = u64::try_from(LONGEST).unwrap_or(u64::MAX).saturating_add(1);
    let read = File::open(path).and_then(|file| file.take(beyond).read_to_end(&mut bytes));
    match read {
        Ok(length) if length <= LONGEST => bytes,
        _ => Vec::new(),
    }
}

/// The file the process's link at `link` names, opened to be read by the
/// reading helper: only a regular file -- a device the process mapped, a
/// pipe, is never opened, which for a device could do what its driver does
/// at an open -- and only one on a file system of the machine's own
/// ([`on_a_local_file_system`]). Told first by a descriptor that opens
/// nothing (`O_PATH`), then opened, and the file opened must be the one
/// told.
fn opened(link: &Path) -> Option<File> {
    let place =
        atomos_syscall::fs::open(link, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).ok()?;
    let told = atomos_syscall::fs::fstat(&place).ok()?;
    if FileType::from_raw_mode(told.st_mode) != FileType::RegularFile
        || !on_a_local_file_system(&place)
    {
        return None;
    }
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK;
    let file = File::from(atomos_syscall::fs::open(link, flags, Mode::empty()).ok()?);
    let opened = atomos_syscall::fs::fstat(&file).ok()?;
    ((opened.st_dev, opened.st_ino) == (told.st_dev, told.st_ino)).then_some(file)
}

/// The file systems a file is served on by another machine or by a
/// process, by the magic numbers `statfs(2)` names them with: NFS, FUSE,
/// SMB, CIFS, SMB2, 9P, Ceph and AFS. A read of one waits on a server or a
/// daemon -- a hung NFS home, a FUSE file system its owner serves to root
/// with `allow_other` -- for as long as it likes, and the crashed process
/// and a slot of `kernel.core_pipe_limit` with it; so a program or a
/// module on one is not opened to be read. It is told by a descriptor that
/// opens nothing, and its `fstatfs(2)` -- which a server answers or not --
/// is bounded by the deadline of the handler's run
/// ([`crate::program::DEADLINE`]).
const SERVED: [i64; 8] = [
    0x6969,
    0x6573_5546,
    0x517b,
    0xff53_4d42,
    0xfe53_4d42,
    0x0102_1997,
    0x00c3_6400,
    0x6b41_4653,
];

/// Whether `file` lies on a file system of the machine's own, not one
/// [`SERVED`] names; a file whose file system cannot be told is not read.
fn on_a_local_file_system(file: &impl AsFd) -> bool {
    atomos_syscall::fs::fstatfs(file).is_ok_and(|status| local(status.f_type))
}

/// Whether the file system of magic number `magic` is not one [`SERVED`]
/// names.
fn local(magic: i64) -> bool {
    !SERVED.contains(&magic)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd as _;
    use std::path::Path;

    use super::{LONGEST, SERVED, bounded, local, opened};

    #[test]
    fn root_opens_a_regular_file_alone_and_never_a_device_a_pipe_or_a_folder() {
        // Requirement (crashsecrets2, coretech-r35): root opens the files
        // the reading helper parses, and opens nothing whose open could do
        // anything but open: no device, which its driver answers, and no
        // pipe, which may never answer. Technique: one link of each kind.
        // Oracle: a file opened or none, at once.
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("program");
        std::fs::write(&file, b"\x7fELF").expect("a file");
        let link = directory.path().join("exe");
        std::os::unix::fs::symlink(&file, &link).expect("a link");
        assert!(opened(&link).is_some());
        let (never, _open) = std::io::pipe().expect("a pipe");
        let pipe = format!("/proc/self/fd/{}", never.as_raw_fd());
        for nothing in [
            Path::new("/dev/null"),
            Path::new("/dev/zero"),
            Path::new(&pipe),
            directory.path(),
            &directory.path().join("none"),
        ] {
            assert!(opened(nothing).is_none(), "{nothing:?}");
        }
    }

    #[test]
    fn a_file_of_the_process_longer_than_a_field_is_kept_as_nothing() {
        // Requirement (crashsecrets2, coretech-r35): what root keeps unread
        // is bounded, and never a part that could say what the whole does
        // not. Technique: boundary, the bound and one byte past it. Oracle:
        // the bytes, or none.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("cgroup");
        std::fs::write(&path, vec![b'a'; LONGEST]).expect("written");
        assert_eq!(bounded(&path).len(), LONGEST);
        std::fs::write(&path, vec![b'a'; LONGEST + 1]).expect("written");
        assert_eq!(bounded(&path), Vec::<u8>::new());
        assert_eq!(bounded(&directory.path().join("none")), Vec::<u8>::new());
    }

    #[test]
    fn a_file_served_by_another_machine_or_a_process_is_not_local() {
        // Requirement (crashsecrets, review finding 2): the root helper
        // reads no program or module a server or a FUSE daemon serves.
        // Technique: each magic number of statfs(2)'s. Oracle: the list.
        for (magic, name) in [
            (0x6969, "NFS"),
            (0x6573_5546, "FUSE"),
            (0x517b, "SMB"),
            (0xff53_4d42, "CIFS"),
            (0xfe53_4d42, "SMB2"),
            (0x0102_1997, "9P"),
            (0x00c3_6400, "Ceph"),
            (0x6b41_4653, "AFS"),
        ] {
            assert!(!local(magic), "{name}");
        }
        assert_eq!(SERVED.len(), 8);
        for (magic, name) in [
            (0xef53, "ext4"),
            (0x2fc1_2fc1, "ZFS"),
            (0x0102_1994, "tmpfs"),
            (0x794c_7630, "overlayfs"),
            (0xe0f5_e1e2, "EROFS"),
        ] {
            assert!(local(magic), "{name}");
        }
    }
}
