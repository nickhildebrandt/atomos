// SPDX-License-Identifier: Apache-2.0

//! The files a job was handed: [`Storage`] by the descriptors the app
//! opened, each under the path the app named it by, and nothing else
//! (decision 0335).
//!
//! The job's helper reaches no path of its own: every path the work names
//! is the path of a descriptor it holds -- a source, the destination, its
//! journal -- or one beneath it, and is reached from that descriptor alone.
//! A path beneath one is opened by atomos's opener beneath a folder
//! ([`open_beneath`](atomos_syscall::fs::open_beneath)): name by name from
//! the descriptor, `O_NOFOLLOW` on every name and `..` refused, so that no
//! name in it, swapped for a link between two calls, leads outside; its
//! last name is then acted on from the folder above it, never followed.
//! The helper's Landlock domain grants nothing beyond the same descriptors,
//! so that a path that escaped would still reach nothing.
//!
//! A file's data is copied by `copy_file_range(2)`, which shares the
//! blocks where the file system can -- a reflink on btrfs and XFS, block
//! cloning on ZFS -- and copies in the kernel otherwise, the whole of each
//! [`CHUNK`] at a call, so that a clone is never cut into small pieces
//! (KDE's KIO, cutting at 512 KiB, kept ZFS from cloning: KDE bug 458001);
//! where the kernel cannot copy between the two, by reading and writing.
//! On FUSE, whose `syncfs(2)` may do nothing unless its server says it
//! can, one sync does not put every file on the disk
//! ([`Storage::syncs_whole`]), and the copy syncs each file as it is
//! complete.

use std::ffi::{OsStr, OsString};
use std::fs::{File, Permissions};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};

use atomos_syscall::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat, Timestamps, open_beneath};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{self, Existing, Name};

use super::{Copied, Entry, Kind, Rename, Storage};
use crate::journal::Identity;

/// How many bytes one `copy_file_range(2)` copies at the most, between two
/// looks at whether to stop: about a second of a USB stick's writing.
const CHUNK: usize = 64 << 20;

/// How many bytes a copy by reading and writing moves at once.
const BUFFER: usize = 1 << 20;

/// The magic number of a FUSE file system (statfs(2)).
const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;

/// The permission bits a copy keeps.
const PERMISSIONS: u32 = 0o777;

/// The files a job was handed, each descriptor under the path it is
/// named by.
#[derive(Debug)]
pub struct Anchored {
    /// The descriptors, the longest path first, so that the first whose
    /// path holds a path is the nearest.
    anchors: Vec<(PathBuf, OwnedFd)>,
}

/// A folder an item is in: a descriptor handed, or one opened beneath it.
#[derive(Debug)]
enum Folder<'a> {
    Handed(BorrowedFd<'a>),
    Opened(OwnedFd),
}

impl AsFd for Folder<'_> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Handed(handed) => *handed,
            Self::Opened(opened) => opened.as_fd(),
        }
    }
}

impl Anchored {
    /// The files handed as `anchors`: each descriptor and the path it is
    /// named by.
    #[must_use]
    pub fn new(mut anchors: Vec<(PathBuf, OwnedFd)>) -> Self {
        anchors.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
        Self { anchors }
    }

    /// The descriptor `path` is named by or beneath, and the rest of the
    /// path below it.
    fn anchor<'a>(&'a self, path: &'a Path) -> Result<(BorrowedFd<'a>, &'a Path), io::Error> {
        self.anchors
            .iter()
            .find_map(|(anchor, fd)| {
                path.strip_prefix(anchor)
                    .ok()
                    .map(|rest| (fd.as_fd(), rest))
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} is nothing the job was handed", path.display()),
                )
            })
    }

    /// The folder the item at `path` is in, and its last name: never a
    /// descriptor handed itself, which the job does not name, remove or
    /// replace.
    fn parent<'a>(&'a self, path: &'a Path) -> Result<(Folder<'a>, &'a OsStr), io::Error> {
        let (anchor, rest) = self.anchor(path)?;
        let Some(Component::Normal(name)) = rest.components().next_back() else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is what the job was handed itself", path.display()),
            ));
        };
        let above = rest.parent().unwrap_or(Path::new(""));
        let folder = if above.as_os_str().is_empty() {
            Folder::Handed(anchor)
        } else {
            Folder::Opened(beneath(anchor, above, OFlags::PATH | OFlags::DIRECTORY)?)
        };
        Ok((folder, name))
    }

    /// The item at `path` opened as `flags` say, its last name never
    /// followed: a descriptor handed is reopened -- a folder -- or copied.
    fn open(&self, path: &Path, flags: OFlags) -> Result<OwnedFd, io::Error> {
        let (anchor, rest) = self.anchor(path)?;
        if !rest.as_os_str().is_empty() {
            return beneath(anchor, rest, flags | OFlags::NOFOLLOW);
        }
        if is_folder(&atomos_syscall::fs::fstat(anchor)?) {
            Ok(atomos_syscall::fs::openat(
                anchor,
                ".",
                flags,
                Mode::empty(),
            )?)
        } else {
            anchor.try_clone_to_owned()
        }
    }

    /// What `lstat(2)` says of the item at `path`.
    fn status(&self, path: &Path) -> Result<Stat, io::Error> {
        let (anchor, rest) = self.anchor(path)?;
        if rest.as_os_str().is_empty() {
            return Ok(atomos_syscall::fs::fstat(anchor)?);
        }
        let (folder, name) = self.parent(path)?;
        Ok(atomos_syscall::fs::statat(
            &folder,
            name,
            AtFlags::SYMLINK_NOFOLLOW,
        )?)
    }
}

/// `path`, beneath the folder `anchor`, opened as `flags` say, through no
/// link: its names, `.` passed over, parted by one `/` each, as the opener
/// takes them; a path that climbs (`..`) or starts at the root is refused
/// with `EXDEV`, as it would leave the folder.
fn beneath(anchor: BorrowedFd<'_>, path: &Path, flags: OFlags) -> Result<OwnedFd, io::Error> {
    let mut names = Vec::with_capacity(path.as_os_str().len());
    for component in path.components() {
        match component {
            Component::Normal(name) => {
                if !names.is_empty() {
                    names.push(b'/');
                }
                names.extend_from_slice(name.as_bytes());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(Errno::XDEV.into());
            }
        }
    }
    Ok(open_beneath(anchor, &names, flags, Mode::empty())?)
}

/// The entry `status` says.
fn entry_of(status: &Stat) -> Entry {
    Entry {
        kind: match FileType::from_raw_mode(status.st_mode) {
            FileType::RegularFile => Kind::File,
            FileType::Directory => Kind::Folder,
            FileType::Symlink => Kind::Link,
            _ => Kind::Other,
        },
        permissions: status.st_mode & PERMISSIONS,
        size: status.st_size.cast_unsigned(),
        device: status.st_dev,
        inode: status.st_ino,
        accessed: (status.st_atime, nanoseconds(status.st_atime_nsec)),
        modified: (status.st_mtime, nanoseconds(status.st_mtime_nsec)),
    }
}

/// Whether `status` is a folder's.
const fn is_folder(status: &Stat) -> bool {
    matches!(FileType::from_raw_mode(status.st_mode), FileType::Directory)
}

impl Storage for Anchored {
    fn entry(&self, path: &Path) -> Result<Entry, io::Error> {
        Ok(entry_of(&self.status(path)?))
    }

    fn identity(&self, path: &Path) -> Result<Identity, io::Error> {
        let entry = self.entry(path)?;
        let opened = self.open(path, OFlags::PATH)?;
        let [low, high] = atomos_syscall::fs::fstatfs(&opened)?.f_fsid;
        let filesystem = u64::from(low.cast_unsigned()) | (u64::from(high.cast_unsigned()) << 32);
        Ok(Identity {
            filesystem,
            inode: entry.inode,
            size: entry.size,
            seconds: entry.modified.0,
            nanoseconds: entry.modified.1,
        })
    }

    fn names(&self, path: &Path) -> Result<Vec<OsString>, io::Error> {
        listed(&self.open(path, OFlags::RDONLY | OFlags::DIRECTORY)?)
    }

    fn link_target(&self, path: &Path) -> Result<PathBuf, io::Error> {
        // Only folders are handed: a link is always beneath one.
        let (folder, name) = self.parent(path)?;
        Ok(atomos_syscall::fs::readlinkat(&folder, name)?)
    }

    fn make_folder(&self, path: &Path) -> Result<(), io::Error> {
        let (folder, name) = self.parent(path)?;
        Ok(atomos_syscall::fs::mkdirat(
            &folder,
            name,
            Mode::from_bits_truncate(0o700),
        )?)
    }

    fn make_link(&self, target: &Path, path: &Path) -> Result<(), io::Error> {
        let (folder, name) = self.parent(path)?;
        Ok(atomos_syscall::fs::symlinkat(target, &folder, name)?)
    }

    fn make_file(&self, path: &Path) -> Result<Entry, io::Error> {
        let (folder, name) = self.parent(path)?;
        let made = atomos_syscall::fs::openat(
            &folder,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
            Mode::from_bits_truncate(0o600),
        )?;
        // The very file made, by its descriptor: whatever takes the name
        // meanwhile is not taken for it.
        Ok(entry_of(&atomos_syscall::fs::fstat(&made)?))
    }

    fn copy_file(
        &self,
        from: &Path,
        to: &Path,
        offset: u64,
        copied: &mut dyn FnMut(u64) -> bool,
    ) -> Result<Copied, io::Error> {
        let source = File::from(self.open(from, OFlags::RDONLY | OFlags::NONBLOCK)?);
        if !source.metadata()?.is_file() {
            // Swapped for something else since it was looked at.
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let target = if offset == 0 {
            let (folder, name) = self.parent(to)?;
            let made = || {
                atomos_syscall::fs::openat(
                    &folder,
                    name,
                    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
                    Mode::from_bits_truncate(0o600),
                )
            };
            // Something left by an interrupted run is removed first.
            File::from(match made() {
                Err(Errno::EXIST) => {
                    removed(folder.as_fd(), name)?;
                    made()?
                }
                made => made?,
            })
        } else {
            // Written up to `offset` before an interruption, never kept:
            // its permissions are still the owner's own.
            let target = File::from(self.open(to, OFlags::WRONLY)?);
            target.set_len(offset)?;
            target
        };
        let (mut read_at, mut written_at) = (offset, offset);
        let mut buffer = Vec::new();
        loop {
            let step = if buffer.is_empty() {
                match atomos_syscall::fs::copy_file_range(
                    &source,
                    &mut read_at,
                    &target,
                    &mut written_at,
                    CHUNK,
                ) {
                    Err(Errno::XDEV | Errno::INVAL | Errno::OPNOTSUPP | Errno::NOSYS)
                        if written_at == offset =>
                    {
                        buffer = vec![0; BUFFER];
                        continue;
                    }
                    step => step.map_err(io::Error::from),
                }
            } else {
                by_reading(&source, &target, &mut buffer, &mut written_at)
            };
            match step? {
                0 => break,
                _ if copied(written_at) => {}
                _ => return Ok(Copied::Stopped),
            }
        }
        Ok(Copied::Whole)
    }

    fn keep(&self, path: &Path, entry: &Entry) -> Result<(), io::Error> {
        let times = Timestamps {
            last_access: timespec(entry.accessed),
            last_modification: timespec(entry.modified),
        };
        if entry.kind == Kind::Link {
            let (folder, name) = self.parent(path)?;
            return Ok(atomos_syscall::fs::utimensat(
                &folder,
                name,
                &times,
                AtFlags::SYMLINK_NOFOLLOW,
            )?);
        }
        let flags = if entry.kind == Kind::Folder {
            OFlags::RDONLY | OFlags::DIRECTORY
        } else {
            OFlags::RDONLY | OFlags::NONBLOCK
        };
        // Opened once, both set on the descriptor: the permissions
        // first, which change no time kept.
        let item = File::from(self.open(path, flags)?);
        #[expect(
            clippy::disallowed_methods,
            reason = "a person's command: the item the person's operation lays gets the \
                      permissions its entry keeps"
        )]
        item.set_permissions(Permissions::from_mode(entry.permissions))?;
        Ok(atomos_syscall::fs::utimensat(
            &item,
            "",
            &times,
            AtFlags::EMPTY_PATH,
        )?)
    }

    fn rename(&self, from: &Path, to: &Path, how: Rename) -> Result<(), io::Error> {
        // A name moved the one way (§5d rule 52): onto a free name only,
        // or exchanged with what holds it in one step.
        let is_folder = self.entry(from)?.kind == Kind::Folder;
        let (from_folder, from_name) = self.parent(from)?;
        let (to_folder, to_name) = self.parent(to)?;
        let (moving, named) = (
            Name::in_directory(from_folder.as_fd(), from_name),
            Name::in_directory(to_folder.as_fd(), to_name),
        );
        match how {
            Rename::Exchange => replacement::exchanged(moving, named),
            Rename::Over => replacement::moved(moving, named, Existing::Replaced),
            // A folder by the one move: where the file system refuses
            // `RENAME_NOREPLACE` (NFS, 9p, FUSE), its fallback makes the
            // folder under its name and renames onto it while it is empty
            // -- `mkdirat(2)` and `renameat2(2)`, both on the helper's
            // list.
            Rename::Free if is_folder => replacement::moved(moving, named, Existing::Refused),
            // A file is never moved by the flag: its fallback there would
            // link it (`linkat(2)`), which the helper's filter does not hold
            // and would end it for (the coordinator's ruling of
            // 2026-12-29). It takes its name by `make_file` and
            // `Rename::Over` (`copying`), which every file system holds to.
            Rename::Free => Err(io::Error::from(io::ErrorKind::InvalidInput)),
        }
    }

    fn remove(&self, path: &Path) -> Result<(), io::Error> {
        let (folder, name) = self.parent(path)?;
        match removed(folder.as_fd(), name) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            removed => removed,
        }
    }

    fn sync(&self, path: &Path) -> Result<(), io::Error> {
        let folder = self.open(path, OFlags::RDONLY | OFlags::DIRECTORY)?;
        Ok(atomos_syscall::fs::syncfs(&folder)?)
    }

    fn syncs_whole(&self, path: &Path) -> Result<bool, io::Error> {
        let opened = self.open(path, OFlags::PATH)?;
        Ok(atomos_syscall::fs::fstatfs(&opened)?.f_type != FUSE_SUPER_MAGIC)
    }

    fn sync_file(&self, path: &Path) -> Result<(), io::Error> {
        // Read-only: a file kept read-only is synced as well.
        File::from(self.open(path, OFlags::RDONLY | OFlags::NONBLOCK)?).sync_all()
    }

    fn append(&self, path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
        // A journal handed, opened for appending, or a file beneath one
        // opened so.
        let file = File::from(self.open(path, OFlags::WRONLY | OFlags::APPEND)?);
        atomos_append::Log::from(file).append(bytes)
    }
}

/// The item `name` in `folder` removed with everything in it, from the
/// deepest up, through no link.
fn removed(folder: BorrowedFd<'_>, name: &OsStr) -> Result<(), io::Error> {
    let status = atomos_syscall::fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if !is_folder(&status) {
        return Ok(atomos_syscall::fs::unlinkat(
            folder,
            name,
            AtFlags::empty(),
        )?);
    }
    let inner = beneath(folder, Path::new(name), OFlags::RDONLY | OFlags::DIRECTORY)?;
    // A folder kept read-only is emptied as well: it goes, whatever its
    // permissions said.
    #[expect(
        clippy::disallowed_methods,
        reason = "a person's command: a folder the person's operation removes is opened to be \
                  emptied"
    )]
    File::from(inner.try_clone()?).set_permissions(Permissions::from_mode(0o700))?;
    for item in listed(&inner)? {
        removed(inner.as_fd(), &item)?;
    }
    Ok(atomos_syscall::fs::unlinkat(
        folder,
        name,
        AtFlags::REMOVEDIR,
    )?)
}

/// The names in the folder `folder`, without `.` and `..`.
fn listed(folder: &OwnedFd) -> Result<Vec<OsString>, io::Error> {
    let mut names = Vec::new();
    for entry in Dir::read_from(folder)? {
        let name = entry?.file_name().to_bytes().to_owned();
        if name != b"." && name != b".." {
            names.push(OsString::from_vec(name));
        }
    }
    Ok(names)
}

/// One part of `source` read into `buffer` and written to `target`, both
/// at `at`, which moves on: how many bytes.
fn by_reading(
    source: &File,
    target: &File,
    buffer: &mut [u8],
    at: &mut u64,
) -> Result<usize, io::Error> {
    let read = source.read_at(buffer, *at)?;
    target.write_all_at(&buffer[..read], *at)?;
    *at += u64::try_from(read).unwrap_or(u64::MAX);
    Ok(read)
}

/// The nanoseconds of a time, as the system says them: always below a
/// second.
fn nanoseconds(said: i64) -> u32 {
    u32::try_from(said).unwrap_or(0)
}

/// A time as the system takes it.
const fn timespec((seconds, nanoseconds): (i64, u32)) -> Timespec {
    Timespec {
        tv_sec: seconds,
        tv_nsec: nanoseconds as i64,
    }
}
