// SPDX-License-Identifier: Apache-2.0

//! What the handler reads of the crashed process, under `/proc/<pid>`
//! (`crate`, "What it reads"), in two steps: [`observed`] reads, as root,
//! what only the kernel's view of the process gives -- the crashing
//! thread's `stat`, the program's link, the one mapping of the crash site
//! and the control group -- and opens the two files to be parsed, the
//! program's and the crash site's module, by the process's own links to
//! them; then, after the handler has given up every capability,
//! [`Observed::described`] parses what was read.
//!
//! Every read is of the process the pidfd names: the pidfd's own
//! information says its ID ([`atomos_peer::fdinfo`]), the stat read first
//! says its thread is dumping its core, and the pidfd says after the last
//! read that the process has not ended, so that no read can have been of
//! another process that took its number.

use std::fs::File;
use std::os::fd::{AsFd, AsRawFd as _};
use std::path::{Path, PathBuf};

use crate::arguments::Crash;
use crate::elf;
use crate::maps;
use crate::stat;

/// Where the handler reads processes, its own descriptors and its own
/// account: `/proc`, `/proc/self/fdinfo` and `/etc` on a machine, a test's
/// directory in a test.
#[derive(Debug, Clone)]
pub struct Roots {
    /// The processes' directories, by their IDs.
    pub processes: PathBuf,
    /// The handler's own descriptors' information, by their numbers.
    pub descriptors: PathBuf,
    /// The account databases' directory, `passwd` and `group` in it.
    pub accounts: PathBuf,
}

impl Roots {
    /// A machine's.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            processes: PathBuf::from("/proc"),
            descriptors: PathBuf::from("/proc/self/fdinfo"),
            accounts: PathBuf::from("/etc"),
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

/// What was read as root, to be parsed once the handler holds no
/// capability.
#[derive(Debug)]
pub struct Observed {
    /// The program's file name.
    program: Option<String>,
    /// The program's file.
    program_file: Option<File>,
    /// The address of the instruction the thread was at.
    instruction: u64,
    /// The crash site's mapping, its path and its file, where it maps one.
    site: Option<Site>,
    /// The control group's file.
    group: Option<String>,
}

/// The mapping a crash site is in.
#[derive(Debug)]
struct Site {
    /// Its file name.
    module: String,
    /// Where in that file the instruction lies.
    offset: u64,
    /// The file.
    file: Option<File>,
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

/// What the process `crash` names is, read under `roots` by the `pidfd`
/// the kernel handed over.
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
        .ok()
        .filter(|link| link.to_str().is_some_and(maps::a_file_s))
        .and_then(|link| file_name(&link));
    let program_file = File::open(directory.join("exe"))
        .ok()
        .filter(on_a_local_file_system);
    let site = std::fs::read(directory.join("maps"))
        .ok()
        .and_then(|text| site(&directory, &text, thread.instruction));
    let group = std::fs::read_to_string(directory.join("cgroup")).ok();
    match atomos_syscall::process::pidfd_ended(pidfd) {
        Ok(false) => Ok(Observed {
            program,
            program_file,
            instruction: thread.instruction,
            site,
            group,
        }),
        _ => Err(Unread::Ended),
    }
}

/// The crash site's mapping of the process at `directory`, from its `maps`
/// file's `text`: the mapping that holds `instruction`, where it maps a
/// file's instructions, with that file opened through `map_files`. A
/// mapping that may not run is no crash site -- a jump into a document
/// mapped to be read faults there -- and its file's name, a person's
/// document's, is not said.
fn site(directory: &Path, text: &[u8], instruction: u64) -> Option<Site> {
    let mapping = maps::holding(text, instruction)?;
    if !(mapping.executable && mapping.of_a_file()) {
        return None;
    }
    let module = mapping.path.and_then(|path| file_name(Path::new(path)))?;
    Some(Site {
        module,
        offset: mapping.file_offset(instruction),
        file: File::open(directory.join("map_files").join(mapping.map_file()))
            .ok()
            .filter(on_a_local_file_system),
    })
}

/// The file systems a file is served on by another machine or by a
/// process, by the magic numbers `statfs(2)` names them with: NFS, FUSE,
/// SMB, CIFS, SMB2, 9P, Ceph and AFS. A read of one waits on a server or a
/// daemon -- a hung NFS home, a FUSE file system its owner serves to root
/// with `allow_other` -- for as long as it likes, and the crashed process
/// and a slot of `kernel.core_pipe_limit` with it; so a program or a
/// module on one is not read, and the deadline of the handler's run
/// ([`crate::program::DEADLINE`]) bounds the `fstatfs(2)` that tells it.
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
fn on_a_local_file_system(file: &File) -> bool {
    atomos_syscall::fs::fstatfs(file).is_ok_and(|status| local(status.f_type))
}

/// Whether the file system of magic number `magic` is not one [`SERVED`]
/// names.
fn local(magic: i64) -> bool {
    !SERVED.contains(&magic)
}

/// The file name of `path`, a link's target or a mapped file's path, as
/// the kernel writes one: without the ` (deleted)` it adds to a file
/// removed since.
fn file_name(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy();
    let name = name.strip_suffix(" (deleted)").unwrap_or(&name);
    (!name.is_empty()).then(|| name.to_owned())
}

impl Observed {
    /// What was read, parsed: the program's and the module's ELF headers,
    /// and the control group by the one reader of it, for the process's
    /// `user`.
    #[must_use]
    pub fn described(&self, user: u32) -> Described {
        let image = |file: Option<&File>| file.and_then(|file| elf::read(file).ok());
        let group = self
            .group
            .as_deref()
            .and_then(|text| atomos_peer::unit::group(text).ok());
        let module = self
            .site
            .as_ref()
            .and_then(|site| Some((site, image(site.file.as_ref())?)));
        Described {
            program: self.program.clone(),
            build_id: image(self.program_file.as_ref()).and_then(|image| image.build_id),
            unit: group
                .as_ref()
                .and_then(atomos_peer::unit::Group::holder)
                .map(|placement| placement.unit),
            user_unit: group
                .as_ref()
                .and_then(|group| group.manager(user).ok().flatten())
                .map(|placement| placement.unit),
            module: module.as_ref().map(|(site, _)| site.module.clone()),
            module_build_id: module
                .as_ref()
                .and_then(|(_, image)| image.build_id.clone()),
            address: match &module {
                Some((site, image)) => image.address(site.offset),
                None => Some(self.instruction),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SERVED, local};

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
