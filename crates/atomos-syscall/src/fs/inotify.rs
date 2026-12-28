// SPDX-License-Identifier: Apache-2.0
//
// The calls follow rustix 1.1.6's `fs::inotify` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! inotify(7): what happens in a directory, told through a descriptor.

use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use crate::path::Argument;
use crate::raw;

bitflags! {
    /// `IN_*` of `inotify_init1(2)`: how the descriptor is made.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct CreateFlags: u32 {
        /// `IN_CLOEXEC`: closed when the process executes a program.
        const CLOEXEC = libc::IN_CLOEXEC as u32;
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
    }
}

/// `inotify_init1(2)`: a descriptor events are read from.
///
/// # Errors
///
/// What the kernel answered: [`Errno::from_raw_os_error`] of `EMFILE`
/// where the user has too many.
pub fn init(flags: CreateFlags) -> Result<OwnedFd, Errno> {
    raw::fs::inotify_init1(flags.bits())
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

/// `inotify_rm_watch(2)`: the watch numbered `watch` removed. A watch of a
/// file the kernel removed is gone already where the file was its last
/// link, and stays until it is removed where it was not (a directory of
/// `cgroup2`'s).
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] where no such watch is
/// there.
pub fn remove_watch(inotify: impl AsFd, watch: i32) -> Result<(), Errno> {
    raw::fs::inotify_rm_watch(inotify.as_fd(), watch)
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{CreateFlags, WatchFlags};

    #[test]
    fn a_name_made_in_a_watched_directory_is_told() {
        let directory = tempfile::tempdir().expect("a directory");
        let inotify = super::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).expect("made");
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
        // Removed, the watch tells nothing more, and is there no more.
        super::remove_watch(&inotify, watch).expect("removed");
        while crate::io::read(&inotify, &mut events).is_ok() {}
        std::fs::write(directory.path().join("after"), b"").expect("made");
        assert_eq!(crate::io::read(&inotify, &mut events), Err(Errno::AGAIN));
        assert_eq!(super::remove_watch(&inotify, watch), Err(Errno::INVAL));
    }

    #[test]
    fn every_flag_is_the_kernel_s_bit_for_it() {
        use linux_raw_sys::general as kernel;
        for (ours, theirs) in [
            (CreateFlags::CLOEXEC.bits(), kernel::IN_CLOEXEC),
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
        ] {
            assert_eq!(ours, theirs);
        }
    }
}
