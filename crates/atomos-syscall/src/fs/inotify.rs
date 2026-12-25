// SPDX-License-Identifier: Apache-2.0
//
// The calls follow rustix 1.1.6's `fs::inotify` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! inotify(7): what happens in a directory, told through a descriptor; and
//! a directory watched for it, or for its making ([`Directory`]).

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use crate::path::Argument;
use crate::raw;

bitflags! {
    /// `IN_*` of `inotify_init1(2)`: how the descriptor is made.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct CreateFlags: u32 {
        /// `IN_NONBLOCK`: a read waits for nothing.
        const NONBLOCK = libc::IN_NONBLOCK as u32;
    }
}

bitflags! {
    /// `IN_*` of `inotify_add_watch(2)`: what is told.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct WatchFlags: u32 {
        /// `IN_MODIFY`: a file written.
        const MODIFY = libc::IN_MODIFY;
        /// `IN_ATTRIB`: a file's metadata changed.
        const ATTRIB = libc::IN_ATTRIB;
        /// `IN_CLOSE_WRITE`: a file open for writing closed.
        const CLOSE_WRITE = libc::IN_CLOSE_WRITE;
        /// `IN_CLOSE_NOWRITE`: a file open for reading alone closed.
        const CLOSE_NOWRITE = libc::IN_CLOSE_NOWRITE;
        /// `IN_OPEN`: a file opened.
        const OPEN = libc::IN_OPEN;
        /// `IN_MOVED_FROM`: a name moved out.
        const MOVED_FROM = libc::IN_MOVED_FROM;
        /// `IN_MOVED_TO`: a name moved in.
        const MOVED_TO = libc::IN_MOVED_TO;
        /// `IN_CREATE`: a name made.
        const CREATE = libc::IN_CREATE;
        /// `IN_DELETE`: a name removed.
        const DELETE = libc::IN_DELETE;
        /// `IN_DELETE_SELF`: the watched file or directory itself removed.
        const DELETE_SELF = libc::IN_DELETE_SELF;
        /// `IN_MOVE_SELF`: the watched file or directory itself moved.
        const MOVE_SELF = libc::IN_MOVE_SELF;
        /// `IN_DONT_FOLLOW`: a symbolic link the path ends in watched
        /// itself, not what it points to.
        const DONT_FOLLOW = libc::IN_DONT_FOLLOW;
    }
}

/// `inotify_init1(2)`: a descriptor events are read from, closed when the process executes a program, whatever `flags` say
/// (`IN_CLOEXEC`).
///
/// # Errors
///
/// What the kernel answered: [`Errno::MFILE`]
/// where the user has too many.
pub fn init(flags: CreateFlags) -> Result<OwnedFd, Errno> {
    raw::fs::inotify_init1(flags.bits() | libc::IN_CLOEXEC.cast_unsigned())
}

/// `inotify_add_watch(2)`: `path` watched for `flags`; the watch's number.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOENT`] where `path` is not there,
/// [`Errno::ACCESS`] where it may not be read.
pub fn add_watch(inotify: impl AsFd, path: impl Argument, flags: WatchFlags) -> Result<i32, Errno> {
    path.with_c_str(|path| raw::fs::inotify_add_watch(inotify.as_fd(), path, flags.bits()))
}

/// A directory watched for what is written, made, moved and removed in
/// it -- and, until it is there and the watcher may read it, the directory
/// above it, for its making and for its owner and mode: systemd makes a
/// service's state directory as root's, then hands it to the service's
/// account (the router's boot, 2026-12-16, read it in between). What
/// happened is not told: a watcher reads the directory again whenever the
/// descriptor ([`AsFd`]) is readable, then drains it
/// ([`Directory::drained`]). The one watch of Kea's state directory, the
/// ingress program's and the lease names' program's (decision 0086).
#[derive(Debug)]
pub struct Directory {
    descriptor: OwnedFd,
    path: PathBuf,
    watching: bool,
}

impl Directory {
    /// What is written in `directory` watched, or its making where it is
    /// not there yet.
    ///
    /// # Errors
    ///
    /// What the kernel answered where it watches neither it nor the
    /// directory above it.
    pub fn on(directory: &Path) -> Result<Self, Errno> {
        let descriptor = init(CreateFlags::NONBLOCK)?;
        let mut watch = Self {
            descriptor,
            path: directory.to_path_buf(),
            watching: false,
        };
        if !watch.watched()? {
            let above = directory.parent().unwrap_or(Path::new("/"));
            add_watch(
                &watch.descriptor,
                above,
                WatchFlags::CREATE | WatchFlags::MOVED_TO | WatchFlags::ATTRIB,
            )?;
        }
        Ok(watch)
    }

    /// The directory watched, where it is there now and the watcher may
    /// read it: whether it is.
    fn watched(&mut self) -> Result<bool, Errno> {
        if self.watching {
            return Ok(true);
        }
        match add_watch(
            &self.descriptor,
            &self.path,
            WatchFlags::MODIFY
                | WatchFlags::CLOSE_WRITE
                | WatchFlags::CREATE
                | WatchFlags::DELETE
                | WatchFlags::MOVED_FROM
                | WatchFlags::MOVED_TO,
        ) {
            Ok(_) => {
                self.watching = true;
                Ok(true)
            }
            Err(Errno::NOENT | Errno::ACCESS) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// What happened drained, whatever it was -- the watcher reads the
    /// directory again: the events are drained, not read, until none is
    /// left -- and the directory watched from now on where it was made
    /// meanwhile. Called once the descriptor ([`AsFd`]) is readable.
    ///
    /// # Errors
    ///
    /// What the kernel answered where it does not watch the directory made
    /// meanwhile.
    pub fn drained(&mut self) -> Result<(), Errno> {
        let mut drained = [0_u8; 4096];
        while crate::io::read(self.descriptor.as_fd(), &mut drained).is_ok_and(|read| read > 0) {}
        self.watched().map(drop)
    }
}

/// The descriptor readable once something happened: what a watcher polls,
/// alone or beside its own.
impl AsFd for Directory {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.descriptor.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{CreateFlags, WatchFlags};

    #[test]
    fn a_name_made_in_a_watched_directory_is_told() {
        let directory = tempfile::tempdir().expect("a directory");
        let inotify = super::init(CreateFlags::NONBLOCK).expect("made");
        let mut events = [0_u8; 4096];
        // Nothing yet, and the descriptor does not wait.
        assert_eq!(crate::io::read(&inotify, &mut events), Err(Errno::AGAIN));
        let watch = super::add_watch(
            &inotify,
            directory.path(),
            WatchFlags::CREATE
                | WatchFlags::MOVED_TO
                | WatchFlags::MOVED_FROM
                | WatchFlags::MODIFY
                | WatchFlags::CLOSE_WRITE
                | WatchFlags::DELETE
                | WatchFlags::ATTRIB,
        )
        .expect("watched");
        std::fs::write(directory.path().join("made"), b"").expect("made");
        let read = crate::io::read(&inotify, &mut events).expect("told");
        // `struct inotify_event`: the watch, the mask, then a cookie and
        // the name's length; the first event is the name made.
        assert!(read >= 16, "{read}");
        assert_eq!(
            i32::from_ne_bytes(events[..4].try_into().expect("four")),
            watch
        );
        let mask = u32::from_ne_bytes(events[4..8].try_into().expect("four"));
        assert_eq!(mask, WatchFlags::CREATE.bits());
        assert_eq!(
            super::add_watch(
                &inotify,
                directory.path().join("nothing"),
                WatchFlags::CREATE
            ),
            Err(Errno::NOENT)
        );
    }

    /// Whether `watch` was readable within `longest` -- none: until it is
    /// -- drained where it was.
    fn told(watch: &mut super::Directory, longest: Option<std::time::Duration>) -> bool {
        use crate::event::{PollFd, PollFlags, poll};
        let timeout = longest.map(crate::time::Timespec::from);
        let mut watched = [PollFd::new(&*watch, PollFlags::IN)];
        let ready = poll(&mut watched, timeout.as_ref()).expect("polled");
        watch.drained().expect("drained");
        ready > 0
    }

    #[test]
    fn a_watched_directory_is_told_once_written_and_drained() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut watch = super::Directory::on(directory.path()).expect("watched");
        // Nothing written: nothing told.
        assert!(!told(&mut watch, Some(std::time::Duration::ZERO)));
        std::fs::write(directory.path().join("kea-leases4-lan.csv"), "written").expect("written");
        // Written: told at once, then drained.
        assert!(told(&mut watch, None));
        assert!(!told(&mut watch, Some(std::time::Duration::ZERO)));
        // Neither it nor the directory above it is there.
        assert_eq!(
            super::Directory::on(&directory.path().join("none").join("kea")).err(),
            Some(Errno::NOENT)
        );
    }

    #[test]
    fn a_directory_not_there_yet_is_watched_for_from_above_until_it_is_made() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("a directory");
        let kea = directory.path().join("kea");
        let mut watch = super::Directory::on(&kea).expect("watched from above");
        assert!(!watch.watching);
        assert!(!told(&mut watch, Some(std::time::Duration::ZERO)));
        std::fs::create_dir(&kea).expect("made by the first Kea");
        // Its making is told, and the directory is watched from then on.
        assert!(told(&mut watch, None));
        assert!(watch.watching);
        std::fs::write(kea.join("kea-leases4-lan.csv"), "written").expect("written");
        assert!(told(&mut watch, None));
        // Made as somebody else's first, then handed over: watched once it
        // is the watcher's to read.
        let handed = directory.path().join("handed");
        std::fs::create_dir(&handed).expect("made");
        std::fs::set_permissions(&handed, std::fs::Permissions::from_mode(0o000))
            .expect("nobody's yet");
        let mut watch = super::Directory::on(&handed).expect("watched from above");
        assert!(!watch.watching);
        std::fs::set_permissions(&handed, std::fs::Permissions::from_mode(0o750))
            .expect("handed over");
        assert!(told(&mut watch, None));
        assert!(watch.watching);
        // A directory beneath a file: neither is watched.
        let file = directory.path().join("file");
        std::fs::write(&file, "").expect("a file");
        assert!(super::Directory::on(&file.join("kea")).is_err());
    }

    #[test]
    fn every_flag_is_the_kernel_s_bit_for_it() {
        use linux_raw_sys::general as kernel;
        for (ours, theirs) in [
            (libc::IN_CLOEXEC.cast_unsigned(), kernel::IN_CLOEXEC),
            (CreateFlags::NONBLOCK.bits(), kernel::IN_NONBLOCK),
            (WatchFlags::MODIFY.bits(), kernel::IN_MODIFY),
            (WatchFlags::ATTRIB.bits(), kernel::IN_ATTRIB),
            (WatchFlags::CLOSE_WRITE.bits(), kernel::IN_CLOSE_WRITE),
            (WatchFlags::CLOSE_NOWRITE.bits(), kernel::IN_CLOSE_NOWRITE),
            (WatchFlags::OPEN.bits(), kernel::IN_OPEN),
            (WatchFlags::MOVED_FROM.bits(), kernel::IN_MOVED_FROM),
            (WatchFlags::MOVED_TO.bits(), kernel::IN_MOVED_TO),
            (WatchFlags::CREATE.bits(), kernel::IN_CREATE),
            (WatchFlags::DELETE.bits(), kernel::IN_DELETE),
            (WatchFlags::DELETE_SELF.bits(), kernel::IN_DELETE_SELF),
            (WatchFlags::MOVE_SELF.bits(), kernel::IN_MOVE_SELF),
            (WatchFlags::DONT_FOLLOW.bits(), kernel::IN_DONT_FOLLOW),
        ] {
            assert_eq!(ours, theirs);
        }
    }
}
