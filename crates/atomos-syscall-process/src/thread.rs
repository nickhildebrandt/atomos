// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/thread/setns.rs`; `unshare` safe by its flags,
//! and a user namespace's maps written, are atomos's own (decision 0125).
//!
//! The calling thread: the namespaces it leaves, and the maps of a user
//! namespace's IDs -- its own, or another process's it may write --
//! written ([`map_user_namespace`], [`deny_setgroups`]).

use std::ffi::CStr;
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::fd::BorrowedFd;

use bitflags::bitflags;

use crate::file::{At, openat};
use crate::{Errno, raw};

bitflags! {
    /// `CLONE_NEW*`: the namespaces [`unshare`] gives the thread its own of.
    ///
    /// It has no constant for `CLONE_FILES`, and [`unshare`] passes only
    /// these: unsharing the descriptor table is the one thing `unshare`
    /// does that can leave another thread holding a descriptor that is no
    /// longer this one's -- rustix made its `unshare` unsafe for it -- and
    /// atomos never asks it, so the call is safe by what it can be told.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct UnshareFlags: u32 {
        /// `CLONE_NEWUSER`: a user namespace.
        const NEWUSER = libc::CLONE_NEWUSER as u32;
        /// `CLONE_NEWNS`: a mount namespace.
        const NEWNS = libc::CLONE_NEWNS as u32;
        /// `CLONE_NEWUTS`: a host name of its own.
        const NEWUTS = libc::CLONE_NEWUTS as u32;
        /// `CLONE_NEWPID`: a PID namespace, for its children.
        const NEWPID = libc::CLONE_NEWPID as u32;
        /// `CLONE_NEWIPC`: System V IPC and POSIX message queues of its own.
        const NEWIPC = libc::CLONE_NEWIPC as u32;
        /// `CLONE_NEWNET`: a network of its own.
        const NEWNET = libc::CLONE_NEWNET as u32;
        /// `CLONE_NEWCGROUP`: a control group namespace, rooted at the
        /// calling process's group: the paths of groups it reads are
        /// relative to that group (`cgroup_namespaces(7)`).
        const NEWCGROUP = libc::CLONE_NEWCGROUP as u32;
    }
}

/// `unshare(2)`: the thread given namespaces of its own. A user namespace
/// is refused to a process with more than one thread.
///
/// # Errors
///
/// [`Errno::INVAL`] for flags this crate does not name -- bits retained by
/// `from_bits_retain`, `CLONE_FILES` among them (SC-8) -- before the
/// kernel is asked; what the kernel answered: [`Errno::INVAL`] for a user
/// namespace asked with threads, [`Errno::PERM`] without the right to.
pub fn unshare(flags: UnshareFlags) -> Result<(), Errno> {
    if !flags.difference(UnshareFlags::all()).is_empty() {
        return Err(Errno::INVAL);
    }
    raw::thread::unshare(flags.bits().cast_signed())
}

/// The IDs a user namespace maps, each kind in a file of its own beneath
/// its process's `/proc/<pid>` (`user_namespaces(7)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ids {
    /// The user IDs: `uid_map`.
    Users,
    /// The group IDs: `gid_map`.
    Groups,
}

impl Ids {
    /// Both kinds, users first.
    pub const ALL: [Self; 2] = [Self::Users, Self::Groups];

    /// The file beneath `/proc/<pid>` that maps them.
    #[must_use]
    pub const fn file(self) -> &'static CStr {
        match self {
            Self::Users => c"uid_map",
            Self::Groups => c"gid_map",
        }
    }
}

/// One line of a map: `count` IDs from `inside`, as the namespace sees
/// them, are the IDs from `outside` in the namespace of the process that
/// opened the map (`user_namespaces(7)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Extent {
    /// The first ID inside the namespace.
    pub inside: u32,
    /// The first ID it stands for outside.
    pub outside: u32,
    /// How many.
    pub count: u32,
}

/// The most lines one map holds: the kernel's `UID_GID_MAP_MAX_EXTENTS`
/// (`include/linux/user_namespace.h`, since Linux 4.15).
pub const MOST_EXTENTS: usize = 340;

/// The map of `ids` of the user namespace of the process whose
/// `/proc/<pid>` directory `process` is -- opened by the caller, so that
/// the directory is the process it judged -- written as `extents` say: the
/// file opened beneath it (`O_WRONLY | O_NOFOLLOW | O_CLOEXEC`) and the
/// whole map written in one `write(2)`, a line `<inside> <outside>
/// <count>` each, as `user_namespaces(7)` asks: the kernel takes one write
/// of a map and refuses every later one. A map of a process's own
/// namespace and a privileged service's of another's are the same call;
/// what the caller may write is the kernel's to judge.
///
/// # Errors
///
/// [`Errno::INVAL`] before any file is opened for no extent, more than
/// [`MOST_EXTENTS`], or a map of a page's bytes or more, which the kernel
/// refuses (`map_write`'s `count >= PAGE_SIZE`); [`Errno::IO`] where the
/// kernel took fewer bytes than the map, which it never does for a map it
/// writes -- its answer is the whole count or an error --, so that a map
/// cut short is never taken for one written; what the kernel answered:
/// [`Errno::PERM`] for a map the caller may not write, or one written
/// already, [`Errno::INVAL`] for extents it refuses -- overlapping, an ID
/// past the end of the range, or one the caller's namespace does not map.
pub fn map_user_namespace(
    process: BorrowedFd<'_>,
    ids: Ids,
    extents: &[Extent],
) -> Result<(), Errno> {
    let map = map_text(extents);
    if extents.is_empty()
        || extents.len() > MOST_EXTENTS
        || map.len() >= crate::memory::page_size()?
    {
        return Err(Errno::INVAL);
    }
    written(process, ids.file(), map.as_bytes())
}

/// The text of a map of `extents`, as [`map_user_namespace`] writes it: a
/// line `<inside> <outside> <count>` each, in decimal (`user_namespaces(7)`)
/// -- what a judge of a map measures against the bytes the kernel reads.
#[must_use]
pub fn map_text(extents: &[Extent]) -> String {
    extents.iter().fold(String::new(), |mut text, extent| {
        let _ = writeln!(
            text,
            "{} {} {}",
            extent.inside, extent.outside, extent.count
        );
        text
    })
}

/// `deny` written to the `setgroups` file beneath `process`, a
/// `/proc/<pid>` directory, as `user_namespaces(7)` asks before a map of
/// groups is written by a process without `CAP_SETGID` in the parent
/// namespace -- and as a privileged writer asks where the map holds no
/// range of the caller's (shadow's `newgidmap`): no process of the
/// namespace may drop a supplementary group, which a permission denied to
/// that group would otherwise not hold against.
///
/// # Errors
///
/// [`Errno::IO`] where the kernel took fewer bytes; what the kernel
/// answered: [`Errno::PERM`] once the namespace's map of groups is written.
pub fn deny_setgroups(process: BorrowedFd<'_>) -> Result<(), Errno> {
    written(process, c"setgroups", b"deny")
}

/// `content` written in one `write(2)` to the file `name` beneath the
/// directory `process`, opened for writing alone, through no link at its
/// name.
fn written(process: BorrowedFd<'_>, name: &CStr, content: &[u8]) -> Result<(), Errno> {
    let flags = libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let file = openat(At::Directory(process), name, flags.cast_unsigned(), 0)?;
    let taken = std::fs::File::from(file)
        .write(content)
        .map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::IO))?;
    all_taken(taken, content.len())
}

/// [`Errno::IO`] where the kernel took `taken` bytes of `length`, fewer
/// than all: a map the kernel took in part is no map.
const fn all_taken(taken: usize, length: usize) -> Result<(), Errno> {
    if taken == length {
        Ok(())
    } else {
        Err(Errno::IO)
    }
}

#[cfg(test)]
mod tests {
    use super::UnshareFlags;
    use crate::Errno;

    #[test]
    fn a_user_namespace_is_refused_to_a_process_with_threads() {
        // This test's own process has the harness's threads.
        assert_eq!(super::unshare(UnshareFlags::NEWUSER), Err(Errno::INVAL));
    }

    /// `CLONE_FILES`, retained into the flags past their constants, is refused
    /// before `unshare` is made, alone or beside a flag it names.
    ///
    /// Verifies: SC-8
    #[test]
    fn a_flag_this_crate_does_not_name_never_reaches_the_kernel() {
        // CLONE_FILES, retained into the flags past their constants: the
        // descriptor table it would unshare is the one SC-8 keeps whole.
        // Asked of a thread of its own, which ends after it, so that
        // nothing of the test's own changes were it to reach the kernel,
        // which grants it a thread without privilege -- and the answer
        // would be no error at all.
        let files = UnshareFlags::from_bits_retain(libc::CLONE_FILES.cast_unsigned());
        let mixed = UnshareFlags::NEWUTS | files;
        let answers = std::thread::spawn(move || [super::unshare(files), super::unshare(mixed)])
            .join()
            .expect("the thread ended");
        assert_eq!(answers, [Err(Errno::INVAL), Err(Errno::INVAL)]);
    }

    /// A child in a user namespace of its own, made by util-linux's
    /// `unshare` (`orphanless`: ended with the test's process), and once it
    /// says the namespace is made: its `/proc/<pid>` directory, opened.
    fn namespaced() -> (atomos_testkit::run::Kept, std::os::fd::OwnedFd) {
        use std::io::BufRead as _;
        let mut child = atomos_testkit::run::Kept::started(
            "unshare",
            ["--user", "--", "sh", "-c", "echo made; exec sleep 60"],
        )
        .expect("unshare started");
        let mut said = String::new();
        std::io::BufReader::new(child.said().expect("its output"))
            .read_line(&mut said)
            .expect("read");
        assert_eq!(said, "made\n", "the namespace was not made");
        let directory = std::ffi::CString::new(format!("/proc/{}", child.id())).expect("a path");
        let opened = crate::file::openat(
            crate::file::At::WorkingDirectory,
            &directory,
            (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC).cast_unsigned(),
            0,
        )
        .expect("its directory");
        (child, opened)
    }

    /// The lines of a map as the kernel reads it back, each its three
    /// numbers.
    fn read_back(pid: u32, file: &str) -> Vec<Vec<u32>> {
        std::fs::read_to_string(format!("/proc/{pid}/{file}"))
            .expect(file)
            .lines()
            .map(|line| {
                line.split_whitespace()
                    .map(|number| number.parse().expect("a number"))
                    .collect()
            })
            .collect()
    }

    /// Verifies: REQ-ENV-30. Technique: state-transition. Oracle:
    /// observation.
    ///
    /// A user namespace's maps are written whole, once, as asked, and
    /// `setgroups` denied before the groups' map: a child's fresh namespace
    /// mapped by this process, users then `setgroups` then groups, each
    /// written a second time. `user_namespaces(7)`: a process may write a
    /// map of its own effective ID alone into a namespace it owns, one line
    /// of count 1, the groups' only once `setgroups` is `deny`; the kernel
    /// reads a map back as it was written, and refuses a second write of it
    /// (`EPERM`).
    #[test]
    fn a_namespace_s_maps_are_written_once_as_asked() {
        use std::os::fd::AsFd as _;
        use std::os::unix::fs::MetadataExt as _;

        use super::{Extent, Ids, deny_setgroups, map_user_namespace};
        let ours = std::fs::metadata("/proc/self").expect("our own");
        let (child, directory) = namespaced();
        let users = [Extent {
            inside: 0,
            outside: ours.uid(),
            count: 1,
        }];
        let groups = [Extent {
            inside: 0,
            outside: ours.gid(),
            count: 1,
        }];
        assert_eq!(
            map_user_namespace(directory.as_fd(), Ids::Users, &users),
            Ok(())
        );
        assert_eq!(deny_setgroups(directory.as_fd()), Ok(()));
        assert_eq!(
            map_user_namespace(directory.as_fd(), Ids::Groups, &groups),
            Ok(())
        );
        assert_eq!(read_back(child.id(), "uid_map"), [vec![0, ours.uid(), 1]]);
        assert_eq!(read_back(child.id(), "gid_map"), [vec![0, ours.gid(), 1]]);
        assert_eq!(
            std::fs::read_to_string(format!("/proc/{}/setgroups", child.id())).expect("setgroups"),
            "deny\n"
        );
        assert_eq!(
            map_user_namespace(directory.as_fd(), Ids::Users, &users),
            Err(Errno::PERM)
        );
        assert_eq!(
            map_user_namespace(directory.as_fd(), Ids::Groups, &groups),
            Err(Errno::PERM)
        );
        assert_eq!(deny_setgroups(directory.as_fd()), Err(Errno::PERM));
    }

    /// Verifies: REQ-ENV-30. Technique: boundary. Oracle: specification.
    ///
    /// A map the kernel would refuse for its form is refused before any
    /// file is opened: no extent, 340 and 341 extents, a map of 4095 and of
    /// 4096 bytes and more -- handed the directory of an empty temporary
    /// directory, where an open would fail `ENOENT`, so that `EINVAL`
    /// proves none was made. The kernel's `map_write`
    /// (`kernel/user_namespace.c`): a write of a page or more is refused,
    /// and so is a map of more than `UID_GID_MAP_MAX_EXTENTS`, 340, lines;
    /// `user_namespaces(7)`.
    #[test]
    fn a_map_the_kernel_refuses_for_its_form_is_refused_before_any_file_is_opened() {
        use std::os::fd::AsFd as _;

        use super::{Extent, Ids, MOST_EXTENTS, map_user_namespace};
        let empty = tempfile::tempdir().expect("a directory");
        let directory = std::fs::File::open(empty.path()).expect("opened");
        let one = Extent {
            inside: 0,
            outside: 0,
            count: 1,
        };
        // "0 0 1\n" is a line of six bytes; ten-digit numbers make one of
        // 33.
        let long = Extent {
            inside: 4_000_000_000,
            outside: 4_000_000_000,
            count: 4_000_000_000,
        };
        let page = crate::memory::page_size().expect("a page");
        assert_eq!(page, 4096, "x86-64's page, as map_write reads it");
        // 123 lines of 33 bytes are 4059; a short line, 6 more, and one
        // whose count has `digits` digits, `digits + 24` more.
        let ending = |digits: u32| -> Vec<Extent> {
            std::iter::repeat_n(long, 123)
                .chain([
                    one,
                    Extent {
                        count: 4 * 10_u32.pow(digits - 1),
                        ..long
                    },
                ])
                .collect()
        };
        let text = |extents: &[Extent]| -> usize {
            extents
                .iter()
                .map(|extent| {
                    format!("{} {} {}\n", extent.inside, extent.outside, extent.count).len()
                })
                .sum()
        };
        let (a_page, under_a_page) = (ending(8), ending(7));
        assert_eq!((text(&a_page), text(&under_a_page)), (4096, 4095));
        for (extents, answer) in [
            (Vec::new(), Errno::INVAL),
            (vec![one; MOST_EXTENTS + 1], Errno::INVAL),
            (a_page, Errno::INVAL),
            (vec![one; MOST_EXTENTS], Errno::NOENT),
            (under_a_page, Errno::NOENT),
            (vec![one], Errno::NOENT),
        ] {
            for ids in Ids::ALL {
                assert_eq!(
                    map_user_namespace(directory.as_fd(), ids, &extents),
                    Err(answer),
                    "{} lines of {ids:?}",
                    extents.len()
                );
            }
        }
    }

    #[test]
    fn the_files_are_the_kernel_s() {
        use super::Ids;
        assert_eq!(Ids::Users.file(), c"uid_map");
        assert_eq!(Ids::Groups.file(), c"gid_map");
        assert_eq!(Ids::ALL, [Ids::Users, Ids::Groups]);
    }

    #[test]
    fn the_flags_are_the_kernel_s() {
        use linux_raw_sys::general as kernel;
        for (ours, theirs) in [
            (UnshareFlags::NEWUSER.bits(), kernel::CLONE_NEWUSER),
            (UnshareFlags::NEWNS.bits(), kernel::CLONE_NEWNS),
            (UnshareFlags::NEWUTS.bits(), kernel::CLONE_NEWUTS),
            (UnshareFlags::NEWPID.bits(), kernel::CLONE_NEWPID),
            (UnshareFlags::NEWIPC.bits(), kernel::CLONE_NEWIPC),
            (UnshareFlags::NEWNET.bits(), kernel::CLONE_NEWNET),
            (UnshareFlags::NEWCGROUP.bits(), kernel::CLONE_NEWCGROUP),
        ] {
            assert_eq!(ours, theirs);
        }
        assert_eq!(UnshareFlags::all().bits() & kernel::CLONE_FILES, 0);
    }

    /// A write the kernel took in part is refused, one it took whole is
    /// written.
    #[test]
    fn a_write_taken_in_part_is_no_write() {
        assert_eq!(super::all_taken(4, 4), Ok(()));
        assert_eq!(super::all_taken(3, 4), Err(Errno::IO));
    }
}
