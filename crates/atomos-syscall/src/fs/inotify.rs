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

/// One event an inotify descriptor told (`struct inotify_event`): the
/// watch it came by, and what happened. The name it tells of a file in a
/// watched directory is not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event {
    /// The watch's number, as [`add_watch`] answered it.
    pub watch: i32,
    /// What happened: a bit of [`WatchFlags`] the watch asked for, and
    /// those the kernel tells unasked -- `IN_IGNORED` as a watch ends,
    /// `IN_ISDIR`, `IN_Q_OVERFLOW` -- each kept as told.
    pub mask: WatchFlags,
}

/// `read(2)` of an inotify descriptor into `buffer`: each event it told,
/// in the order it told them.
///
/// # Errors
///
/// What the kernel answered: [`Errno::AGAIN`] where a descriptor made
/// [`CreateFlags::NONBLOCK`] has nothing more to tell, [`Errno::INVAL`]
/// where `buffer` is too small for the next event.
pub fn read(inotify: impl AsFd, buffer: &mut [u8]) -> Result<Vec<Event>, Errno> {
    use std::mem::{offset_of, size_of};
    const HEADER: usize = size_of::<libc::inotify_event>();
    let read = crate::io::read(inotify, buffer)?;
    let word = |at: usize| {
        let mut bytes = [0_u8; 4];
        bytes.copy_from_slice(&buffer[at..at + 4]);
        bytes
    };
    let mut events = Vec::new();
    let mut at = 0;
    while at + HEADER <= read {
        events.push(Event {
            watch: i32::from_ne_bytes(word(at + offset_of!(libc::inotify_event, wd))),
            mask: WatchFlags::from_bits_retain(u32::from_ne_bytes(word(
                at + offset_of!(libc::inotify_event, mask),
            ))),
        });
        // The name's length: none for a watched file itself, and a length no
        // read holds ends the events there.
        let name = u32::from_ne_bytes(word(at + offset_of!(libc::inotify_event, len)));
        at = at
            .saturating_add(HEADER)
            .saturating_add(usize::try_from(name).unwrap_or(read));
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{CreateFlags, Event, WatchFlags};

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

    #[test]
    fn each_event_told_is_read_with_its_watch_and_mask_in_order() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("watched");
        std::fs::write(&file, b"").expect("made");
        let inotify = super::init(CreateFlags::NONBLOCK).expect("made");
        let mut buffer = [0_u8; 4096];
        assert_eq!(super::read(&inotify, &mut buffer), Err(Errno::AGAIN));
        let on_file = super::add_watch(&inotify, &file, WatchFlags::OPEN).expect("watched");
        let in_directory =
            super::add_watch(&inotify, directory.path(), WatchFlags::CREATE).expect("watched");
        drop(std::fs::File::open(&file).expect("opened"));
        std::fs::write(directory.path().join("named"), b"").expect("made");
        // A buffer too small for the first event is refused, the event kept.
        assert_eq!(super::read(&inotify, &mut buffer[..8]), Err(Errno::INVAL));
        // The opening, its file's own: no name. Then the name made in the
        // directory, its name skipped.
        assert_eq!(
            super::read(&inotify, &mut buffer).expect("told"),
            [
                Event {
                    watch: on_file,
                    mask: WatchFlags::OPEN,
                },
                Event {
                    watch: in_directory,
                    mask: WatchFlags::CREATE,
                },
            ]
        );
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
