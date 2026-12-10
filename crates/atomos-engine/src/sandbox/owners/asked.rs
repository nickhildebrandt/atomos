// SPDX-License-Identifier: Apache-2.0

//! One request: the asker's memory, read and written as the kernel's own copies
//! do, and a path it named looked up as it would look it up.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

use libseccomp::notify_id_valid;
use rustix::fs::{AtFlags, CWD, Mode, OFlags, ResolveFlags, StatxFlags};
use rustix::io::Errno;
use rustix::process::PidfdGetfdFlags;

use super::creating::split_leaf;
use super::processes::{own_ids, pidfd_of};
use super::{
    AT_FDCWD, Asked, MAX_LINKS, O_EXCL, O_NOFOLLOW, PATH_MAX, S_IFDIR, S_IFLNK, S_IFMT, identity,
};

impl Asked<'_> {
    /// The asker as `process_vm_readv` and `process_vm_writev` name it.
    fn process(&self) -> Result<nix::unistd::Pid, Errno> {
        i32::try_from(self.request.pid)
            .map(nix::unistd::Pid::from_raw)
            .map_err(|_| Errno::SRCH)
    }

    /// Reads the asker's memory at `address` into `buffer`, as the kernel's
    /// `copy_from_user` would: through `process_vm_readv`, which keeps to
    /// the pages' protection where `/proc/<pid>/mem` reads past it (Q-304).
    /// It stops at the first page the program cannot read, with everything
    /// before it read: how many bytes that is comes back. Each page is asked
    /// as a piece of its own, which makes that stop a page's edge on every
    /// kernel, whether it splits a piece or not.
    ///
    /// The process id could have been another process's by the time it was
    /// read: asked afterwards, the request is still the asker's, and so was
    /// what was read (`seccomp_unotify(2)`).
    fn read_pages(&self, address: u64, buffer: &mut [u8]) -> Result<usize, Errno> {
        const PAGE: u64 = 4096;
        let end = address
            .checked_add(buffer.len() as u64)
            .ok_or(Errno::FAULT)?;
        let mut pieces = Vec::new();
        let mut at = address;
        while at < end {
            let next = (at / PAGE + 1).saturating_mul(PAGE).min(end);
            pieces.push(nix::sys::uio::RemoteIoVec {
                base: usize::try_from(at).map_err(|_| Errno::FAULT)?,
                len: usize::try_from(next - at).map_err(|_| Errno::FAULT)?,
            });
            at = next;
        }
        let read = match nix::sys::uio::process_vm_readv(
            self.process()?,
            &mut [std::io::IoSliceMut::new(buffer)],
            &pieces,
        ) {
            Ok(read) => read,
            Err(nix::errno::Errno::EFAULT) => 0,
            Err(nix::errno::Errno::ESRCH) => return Err(Errno::SRCH),
            Err(other) => return Err(Errno::from_raw_os_error(other as i32)),
        };
        self.still_asking()?;
        Ok(read)
    }

    /// A path the asker gave, as `getname` reads it: up to its terminating
    /// zero, `ENAMETOOLONG` without one within `PATH_MAX`, `EFAULT` where it
    /// runs into a page the program cannot read. Read to the end of its
    /// first page first, which holds nearly every path whole.
    pub(super) fn string(&self, address: u64) -> Result<OsString, Errno> {
        let mut bytes = vec![0u8; PATH_MAX];
        let first = usize::try_from(4096 - address % 4096)
            .unwrap_or(PATH_MAX)
            .min(PATH_MAX);
        let mut read = self.read_pages(address, &mut bytes[..first])?;
        if read == first && !bytes[..read].contains(&0) && first < PATH_MAX {
            read += self.read_pages(address + first as u64, &mut bytes[first..])?;
        }
        match bytes[..read].iter().position(|byte| *byte == 0) {
            Some(end) => {
                bytes.truncate(end);
                Ok(OsString::from_vec(bytes))
            }
            // PATH_MAX counts the terminating zero.
            None if read == PATH_MAX => Err(Errno::NAMETOOLONG),
            None => Err(Errno::FAULT),
        }
    }

    /// What `struct __user_cap_header_struct` at `header` says: how many
    /// 32-bit words each set has in that version (capget(2): one for
    /// version 1, two for versions 2 and 3), and whether the thread it names
    /// is the asker -- 0, or the asker's own id in its namespace. `None`
    /// for a version the kernel does not take, which it answers itself.
    pub(super) fn capability_header(
        &self,
        header: u64,
        tid: u32,
    ) -> Result<Option<(usize, bool)>, Errno> {
        let read = self.bytes(header, 8)?;
        let version = u32::from_ne_bytes([read[0], read[1], read[2], read[3]]);
        let pid = i32::from_ne_bytes([read[4], read[5], read[6], read[7]]);
        let words = match version {
            0x1998_0330 => 1,
            0x2007_1026 | 0x2008_0522 => 2,
            _ => return Ok(None),
        };
        let own = pid == 0 || own_ids(tid).is_some_and(|(_, me)| i64::from(me) == i64::from(pid));
        Ok(Some((words, own)))
    }

    /// `count` bytes of the asker's memory, all of them or `EFAULT`.
    pub(super) fn bytes(&self, address: u64, count: usize) -> Result<Vec<u8>, Errno> {
        let mut bytes = vec![0u8; count];
        if self.read_pages(address, &mut bytes)? < count {
            return Err(Errno::FAULT);
        }
        Ok(bytes)
    }

    /// Writes an answer into the asker's memory, as the kernel's
    /// `copy_to_user` would: through `process_vm_writev`, which keeps to the
    /// pages' protection and answers `EFAULT` for a buffer the program
    /// cannot write. A write cut short at such a page is `EFAULT` too, as
    /// `copy_to_user`'s is, whatever it wrote before the page.
    ///
    /// The request is asked first whether it is still the asker's, since a
    /// write cannot be taken back. The asker waits in its call until it is
    /// answered, so it can vanish only by `SIGKILL`; and its id goes to no
    /// other process until the PID namespace's allocator, which hands ids
    /// out in turn, has gone round all of them -- not in the instant between
    /// the question and the write.
    pub(super) fn put(&self, address: u64, bytes: &[u8]) -> Result<(), Errno> {
        self.still_asking()?;
        let piece = nix::sys::uio::RemoteIoVec {
            base: usize::try_from(address).map_err(|_| Errno::FAULT)?,
            len: bytes.len(),
        };
        match nix::sys::uio::process_vm_writev(
            self.process()?,
            &[std::io::IoSlice::new(bytes)],
            &[piece],
        ) {
            Ok(written) if written == bytes.len() => Ok(()),
            Ok(_) | Err(nix::errno::Errno::EFAULT) => Err(Errno::FAULT),
            Err(nix::errno::Errno::ESRCH) => Err(Errno::SRCH),
            Err(other) => Err(Errno::from_raw_os_error(other as i32)),
        }
    }

    /// The directory a request's path is relative to: the asker's working
    /// directory, or one of its descriptors.
    pub(super) fn base(&self, dirfd: i32) -> Result<OwnedFd, Errno> {
        if dirfd == AT_FDCWD {
            let found = rustix::fs::openat(
                CWD,
                format!("/proc/{}/cwd", self.request.pid),
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| Errno::SRCH)?;
            self.still_asking()?;
            Ok(found)
        } else {
            let pidfd = pidfd_of(self.request.pid)?;
            // The pidfd holds on to the process it was opened for: if that is
            // still the asker, every descriptor taken through it is its.
            self.still_asking()?;
            rustix::process::pidfd_getfd(&pidfd, dirfd, PidfdGetfdFlags::empty())
        }
    }

    /// What the request names, as a descriptor that only points: `follow`
    /// a link it ends in or not, and with `empty` an empty path -- or none at
    /// all, which Linux 6.11 takes too -- names the descriptor itself.
    pub(super) fn object(
        &self,
        dirfd: i32,
        path: Option<u64>,
        follow: bool,
        empty: bool,
    ) -> Result<OwnedFd, Errno> {
        let path = match path {
            Some(0) if empty => OsString::new(),
            Some(address) => self.string(address)?,
            None => OsString::new(),
        };
        self.object_at(dirfd, &path, follow, empty)
    }

    /// The same, for a path read already.
    pub(super) fn object_at(
        &self,
        dirfd: i32,
        path: &OsStr,
        follow: bool,
        empty: bool,
    ) -> Result<OwnedFd, Errno> {
        if path.is_empty() {
            if !empty {
                return Err(Errno::NOENT);
            }
            return self.base(dirfd);
        }
        self.resolve(dirfd, path, follow)
    }

    /// Look a path up as the asking thread would.
    ///
    /// Left to the kernel, from this thread, where that means the same: the
    /// asker stands in this root and these mounts, and the path passes no
    /// link of the asker's own -- `/proc/self`, or a descriptor's link under
    /// `/proc`, which from here would be this process's. Otherwise walked a
    /// name at a time ([`Self::walk`]).
    fn resolve(&self, dirfd: i32, path: &OsStr, follow: bool) -> Result<OwnedFd, Errno> {
        let bytes = path.as_bytes();
        if !bytes.windows(4).any(|part| part == b"self") && !self.elsewhere() {
            let mut flags = OFlags::PATH | OFlags::CLOEXEC;
            if !follow {
                flags |= OFlags::NOFOLLOW;
            }
            let found = if bytes.first() == Some(&b'/') {
                rustix::fs::openat2(CWD, path, flags, Mode::empty(), ResolveFlags::NO_MAGICLINKS)
            } else {
                let base = self.base(dirfd)?;
                rustix::fs::openat2(
                    &base,
                    path,
                    flags,
                    Mode::empty(),
                    ResolveFlags::NO_MAGICLINKS,
                )
            };
            match found {
                // A descriptor's link on the way, or a loop: the walk tells
                // the two apart.
                Err(Errno::LOOP) => {}
                found => return found,
            }
        }
        self.walked.set(self.walked.get() + 1);
        self.walk(dirfd, path, follow)
    }

    /// Whether the asker stands in another root than this thread: it changed
    /// its root ([`Home`]: its mounts it cannot change).
    pub(super) fn elsewhere(&self) -> bool {
        if !self.home.rooted {
            return false;
        }
        let pid = self.request.pid;
        rustix::fs::statx(
            CWD,
            format!("/proc/{pid}/root"),
            AtFlags::empty(),
            StatxFlags::INO,
        )
        .map_or(true, |root| identity(&root) != self.home.root)
    }

    /// Look a path up a name at a time, as the kernel would for the asker:
    /// from its root and through its mounts, `..` stopping at its root, an
    /// absolute link starting again there, `/proc/self` the asker's, and a
    /// link of `/proc`'s own followed by the kernel from where it stands --
    /// where the asker's descriptors and working directory are.
    fn walk(&self, dirfd: i32, path: &OsStr, follow: bool) -> Result<OwnedFd, Errno> {
        let thread = self.request.pid;
        // The asker's ids as its own PID namespace numbers them, which is the
        // one its /proc shows.
        let (process, task) = own_ids(thread).ok_or(Errno::SRCH)?;
        let root = rustix::fs::openat(
            CWD,
            format!("/proc/{thread}/root"),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Errno::SRCH)?;
        self.still_asking()?;
        let root_is = identity(&rustix::fs::statx(
            &root,
            "",
            AtFlags::EMPTY_PATH,
            StatxFlags::INO,
        )?);
        let bytes = path.as_bytes();
        let mut at = if bytes.first() == Some(&b'/') {
            rustix::io::fcntl_dupfd_cloexec(&root, 0)?
        } else {
            self.base(dirfd)?
        };
        let mut rest = names(bytes);
        // A path that ends in a slash, or in `.` or `..`, names a directory,
        // and follows a link to one.
        let mut directory = names_a_directory(bytes);
        let mut follow_last = follow || directory;
        let mut links = 0;
        while let Some(mut name) = rest.pop_front() {
            if name.as_bytes() == b".." {
                let here = identity(&rustix::fs::statx(
                    &at,
                    "",
                    AtFlags::EMPTY_PATH,
                    StatxFlags::INO,
                )?);
                if here != root_is {
                    at = rustix::fs::openat(
                        &at,
                        "..",
                        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                        Mode::empty(),
                    )?;
                }
                continue;
            }
            let proc = procfs(&at)?;
            if proc == Some(true) && (name == "self" || name == "thread-self") {
                if name == "thread-self" {
                    rest.push_front(task.to_string().into());
                    rest.push_front("task".into());
                }
                name = process.to_string().into();
            }
            let last = rest.is_empty();
            let next = rustix::fs::openat(
                &at,
                name.as_os_str(),
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let kind = rustix::fs::statx(&next, "", AtFlags::EMPTY_PATH, StatxFlags::TYPE)?;
            if u32::from(kind.stx_mode) & S_IFMT != S_IFLNK || (last && !follow_last) {
                at = next;
                continue;
            }
            links += 1;
            if links > MAX_LINKS {
                return Err(Errno::LOOP);
            }
            if proc == Some(false) {
                // A descriptor's, the working directory's, the root's: the
                // kernel follows it from the asker's own directory under
                // /proc, to where it really leads.
                at = rustix::fs::openat(
                    &at,
                    name.as_os_str(),
                    OFlags::PATH | OFlags::CLOEXEC,
                    Mode::empty(),
                )?;
                continue;
            }
            let target = rustix::fs::readlinkat(&next, "", Vec::new())?.into_bytes();
            if target.first() == Some(&b'/') {
                at = rustix::io::fcntl_dupfd_cloexec(&root, 0)?;
            }
            for part in names(&target).into_iter().rev() {
                rest.push_front(part);
            }
            // A link's target that ends in a slash or a `.` asks for a
            // directory as much as the path did, and follows a link there.
            if last && names_a_directory(&target) {
                directory = true;
                follow_last = true;
            }
        }
        if directory {
            let kind = rustix::fs::statx(&at, "", AtFlags::EMPTY_PATH, StatxFlags::TYPE)?;
            if u32::from(kind.stx_mode) & S_IFMT != S_IFDIR {
                return Err(Errno::NOTDIR);
            }
        }
        Ok(at)
    }

    /// Whether the asker numbers processes as this thread does: in the PID
    /// namespace whose /proc this is.
    pub(super) fn in_home_pids(&self) -> bool {
        let of = |path: String| {
            rustix::fs::statx(CWD, path, AtFlags::empty(), StatxFlags::INO)
                .ok()
                .map(|found| identity(&found))
        };
        let theirs = of(format!("/proc/{}/ns/pid", self.request.pid));
        theirs.is_some() && theirs == of("/proc/thread-self/ns/pid".to_owned())
    }

    /// Whether the asker is still the one that asked: a thread id can be
    /// somebody else's by the time something of `/proc/<tid>` was opened.
    fn still_asking(&self) -> Result<(), Errno> {
        notify_id_valid(self.listener, self.request.id).map_err(|_| Errno::SRCH)
    }
}

/// Whether an open with these flags follows a link it ends in, to make
/// what it leads to (open(2): not with `O_EXCL`, nor `O_NOFOLLOW`).
pub(super) fn follows(flags: u64) -> bool {
    flags & (O_EXCL | O_NOFOLLOW) == 0
}

/// Where a name in a directory leads, through the links it is: the directory
/// and name of what an open that creates makes there -- the name itself
/// unless it is a link. Nothing for a loop, or a link that leads into no
/// directory: the kernel says why.
///
/// Looked up from this thread's root, which is the asker's
/// ([`Asked::elsewhere`] says when it is not).
pub(super) fn led_to(parent: OwnedFd, leaf: &OsStr) -> Option<(OwnedFd, OsString)> {
    let (mut parent, mut leaf) = (parent, leaf.to_owned());
    for _ in 0..=MAX_LINKS {
        let Ok(target) = rustix::fs::readlinkat(&parent, leaf.as_os_str(), Vec::new()) else {
            return Some((parent, leaf));
        };
        let target = OsStr::from_bytes(target.as_bytes());
        let (directory, name) = split_leaf(target)?;
        let start = if target.as_bytes().first() == Some(&b'/') {
            rustix::fs::openat(
                CWD,
                "/",
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?
        } else {
            parent
        };
        parent = rustix::fs::openat2(
            &start,
            directory,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_MAGICLINKS,
        )
        .ok()?;
        name.clone_into(&mut leaf);
    }
    None
}

/// Whether a directory is in a `/proc`, and if so whether it is its top.
fn procfs(directory: &impl AsFd) -> Result<Option<bool>, Errno> {
    let system = rustix::fs::fstatfs(directory)?;
    if system.f_type != rustix::fs::PROC_SUPER_MAGIC {
        return Ok(None);
    }
    let found = rustix::fs::statx(directory, "", AtFlags::EMPTY_PATH, StatxFlags::empty())?;
    // The top of a /proc is where it is mounted (statx(2),
    // STATX_ATTR_MOUNT_ROOT, Linux 5.8) -- and not a part of one mounted on
    // its own, as `/proc/sys` may be: the top has `self` in it (proc(5)).
    let top = found
        .stx_attributes
        .contains(rustix::fs::StatxAttributes::MOUNT_ROOT)
        && rustix::fs::statx(
            directory,
            "self",
            AtFlags::SYMLINK_NOFOLLOW,
            StatxFlags::TYPE,
        )
        .is_ok_and(|link| u32::from(link.stx_mode) & S_IFMT == S_IFLNK);
    Ok(Some(top))
}

/// Whether a path names a directory by how it ends: in a slash, or in `.`
/// or `..` (`path_resolution(7)`).
fn names_a_directory(path: &[u8]) -> bool {
    path.ends_with(b"/")
        || path == b"."
        || path == b".."
        || path.ends_with(b"/.")
        || path.ends_with(b"/..")
}

/// A path's names, in order, without the empty ones and the `.`s.
pub(super) fn names(path: &[u8]) -> VecDeque<OsString> {
    path.split(|byte| *byte == b'/')
        .filter(|name| !name.is_empty() && *name != b".")
        .map(|name| OsStr::from_bytes(name).to_owned())
        .collect()
}
