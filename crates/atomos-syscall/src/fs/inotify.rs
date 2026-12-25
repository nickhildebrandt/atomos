// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/fs/inotify.rs`, `src/fs/inotify.rs`;
//! changed by atomos as the crate's `ATTRIBUTION.md` says file by file.
//!
//! inotify(7): what happens in a directory, told through a descriptor; and
//! a directory watched for it, or for its making ([`Directory`]).

use std::ffi::OsString;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt as _;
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
        /// `IN_ONLYDIR`: the path watched only where it is a directory, the
        /// kernel's own check at the watch's making.
        const ONLYDIR = libc::IN_ONLYDIR;
        /// `IN_EXCL_UNLINK`: nothing told of a name once it is removed,
        /// though a process still has its file open.
        const EXCL_UNLINK = libc::IN_EXCL_UNLINK;
    }
}

bitflags! {
    /// `IN_*` of a `struct inotify_event`'s mask: what happened. Every bit
    /// the kernel set is kept, those named here and any other.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct EventFlags: u32 {
        /// `IN_ACCESS`: a file read.
        const ACCESS = libc::IN_ACCESS;
        /// `IN_MODIFY`: a file written.
        const MODIFY = libc::IN_MODIFY;
        /// `IN_ATTRIB`: a file's metadata changed.
        const ATTRIB = libc::IN_ATTRIB;
        /// `IN_CLOSE_WRITE`: a file open for writing closed.
        const CLOSE_WRITE = libc::IN_CLOSE_WRITE;
        /// `IN_CLOSE_NOWRITE`: a file open not for writing closed.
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
        /// `IN_UNMOUNT`: the file system it is on unmounted.
        const UNMOUNT = libc::IN_UNMOUNT;
        /// `IN_Q_OVERFLOW`: the queue of events overflowed, and events were
        /// lost; its watch is -1.
        const Q_OVERFLOW = libc::IN_Q_OVERFLOW;
        /// `IN_IGNORED`: the watch was removed, by the program or because
        /// what it watched is gone.
        const IGNORED = libc::IN_IGNORED;
        /// `IN_ISDIR`: what the event is of is a directory.
        const ISDIR = libc::IN_ISDIR;

        // What the kernel says keeps every bit it set.
        const _ = !0;
    }
}

/// One event the kernel told, `struct inotify_event` (inotify(7)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The watch it is of, as [`add_watch`] numbered it; -1 for
    /// [`EventFlags::Q_OVERFLOW`].
    pub watch: i32,
    /// What happened.
    pub mask: EventFlags,
    /// What ties an [`EventFlags::MOVED_FROM`] to its
    /// [`EventFlags::MOVED_TO`]: the same number in both; nought for any
    /// other event.
    pub cookie: u32,
    /// The name in the watched directory it is of, without the padding
    /// the kernel writes after it; `None` for an event of the watched file
    /// or directory itself.
    pub name: Option<OsString>,
}

/// The length of a `struct inotify_event` before its name.
const HEADER: usize = 16;

/// The events of one `read(2)` of `inotify` into `buffer`, in the order
/// the kernel told them. The kernel writes whole events only: a buffer of
/// `size_of::<inotify_event>() + NAME_MAX + 1` bytes -- 272 -- holds at
/// least one, and a larger one as many as fit.
///
/// # Errors
///
/// What the kernel answered to the read: [`Errno::AGAIN`] where the
/// descriptor does not wait ([`CreateFlags::NONBLOCK`]) and nothing is
/// there to read, [`Errno::INVAL`] where `buffer` cannot hold the next
/// event; and [`Errno::INVAL`] for bytes that are not whole events, which
/// the kernel never writes.
pub fn read_events(inotify: impl AsFd, buffer: &mut [u8]) -> Result<Vec<Event>, Errno> {
    let length = crate::io::read(inotify, buffer)?;
    read(buffer.get(..length).ok_or(Errno::INVAL)?)
}

/// The events `bytes` hold, one `struct inotify_event` after another, each
/// its name's length (padding included) after its header of 16 bytes: what
/// [`read_events`] makes of the bytes of its read, and the fuzz target
/// `read_inotify_events`'s way to them without a descriptor.
///
/// # Errors
///
/// [`Errno::INVAL`] for a header or a name cut short.
pub fn read(mut bytes: &[u8]) -> Result<Vec<Event>, Errno> {
    let word = |bytes: &[u8], at: usize| {
        bytes
            .get(at..at + 4)
            .and_then(|word| <[u8; 4]>::try_from(word).ok())
            .ok_or(Errno::INVAL)
    };
    let mut told = Vec::new();
    while !bytes.is_empty() {
        let watch = i32::from_ne_bytes(word(bytes, 0)?);
        let mask = EventFlags::from_bits_retain(u32::from_ne_bytes(word(bytes, 4)?));
        let cookie = u32::from_ne_bytes(word(bytes, 8)?);
        let length =
            usize::try_from(u32::from_ne_bytes(word(bytes, 12)?)).map_err(|_| Errno::INVAL)?;
        let padded = bytes
            .get(HEADER..HEADER.checked_add(length).ok_or(Errno::INVAL)?)
            .ok_or(Errno::INVAL)?;
        let name: Vec<u8> = padded
            .iter()
            .copied()
            .take_while(|byte| *byte != 0)
            .collect();
        told.push(Event {
            watch,
            mask,
            cookie,
            name: (!name.is_empty()).then(|| OsString::from_vec(name)),
        });
        bytes = bytes.get(HEADER + length..).ok_or(Errno::INVAL)?;
    }
    Ok(told)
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

/// `inotify_rm_watch(2)`: the watch numbered `watch` taken away; the kernel
/// tells its end as an [`EventFlags::IGNORED`] event of it.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] where no watch of the
/// descriptor has that number -- one taken away already, or ended by the
/// kernel as its file went.
pub fn remove_watch(inotify: impl AsFd, watch: i32) -> Result<(), Errno> {
    raw::fs::inotify_rm_watch(inotify.as_fd(), watch)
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
    use std::ffi::OsString;
    use std::io::Write as _;
    use std::os::fd::OwnedFd;

    use atomos_syscall_process::Errno;

    use super::{CreateFlags, Event, EventFlags, WatchFlags};

    /// A descriptor that does not wait.
    fn made() -> OwnedFd {
        super::init(CreateFlags::NONBLOCK).expect("made")
    }

    /// The event of `watch` with `mask`, no cookie, and `name`.
    fn event(watch: i32, mask: EventFlags, name: Option<&str>) -> Event {
        Event {
            watch,
            mask,
            cookie: 0,
            name: name.map(OsString::from),
        }
    }

    /// The bytes of a `struct inotify_event` the kernel would write: its
    /// header, then `name` padded with noughts to `length`.
    fn written(watch: i32, mask: u32, name: &[u8], length: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(watch.to_ne_bytes());
        bytes.extend(mask.to_ne_bytes());
        bytes.extend(7_u32.to_ne_bytes());
        bytes.extend(length.to_ne_bytes());
        bytes.extend(name);
        bytes.resize(
            bytes.len() + usize::try_from(length).expect("small") - name.len(),
            0,
        );
        bytes
    }

    #[test]
    fn an_event_of_a_watched_file_itself_has_no_name() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("file");
        std::fs::write(&path, b"").expect("made");
        let inotify = made();
        let watch = super::add_watch(&inotify, &path, WatchFlags::MODIFY).expect("watched");
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|mut file| file.write_all(b"x"))
            .expect("written");
        let mut buffer = [0_u8; 4096];
        assert_eq!(
            super::read_events(&inotify, &mut buffer),
            Ok(vec![event(watch, EventFlags::MODIFY, None)])
        );
    }

    #[test]
    fn a_name_made_in_a_watched_directory_is_told_with_its_name() {
        let directory = tempfile::tempdir().expect("a directory");
        let inotify = made();
        let mut buffer = [0_u8; 4096];
        // Nothing yet, and the descriptor does not wait.
        assert_eq!(super::read_events(&inotify, &mut buffer), Err(Errno::AGAIN));
        let watch =
            super::add_watch(&inotify, directory.path(), WatchFlags::CREATE).expect("watched");
        std::fs::write(directory.path().join("made"), b"").expect("made");
        assert_eq!(
            super::read_events(&inotify, &mut buffer),
            Ok(vec![event(watch, EventFlags::CREATE, Some("made"))])
        );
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
    fn a_watch_taken_away_tells_its_end_and_is_taken_away_once() {
        let directory = tempfile::tempdir().expect("a directory");
        let inotify = made();
        let watch =
            super::add_watch(&inotify, directory.path(), WatchFlags::CREATE).expect("watched");
        assert_eq!(super::remove_watch(&inotify, watch), Ok(()));
        let mut buffer = [0_u8; 4096];
        assert_eq!(
            super::read_events(&inotify, &mut buffer),
            Ok(vec![event(watch, EventFlags::IGNORED, None)])
        );
        // Nothing is told of the directory any more, and the number is
        // no watch's.
        std::fs::write(directory.path().join("unheard"), b"").expect("made");
        assert_eq!(super::read_events(&inotify, &mut buffer), Err(Errno::AGAIN));
        assert_eq!(super::remove_watch(&inotify, watch), Err(Errno::INVAL));
    }

    #[test]
    fn several_events_are_read_at_once_in_their_order() {
        let directory = tempfile::tempdir().expect("a directory");
        let inotify = made();
        let watch =
            super::add_watch(&inotify, directory.path(), WatchFlags::CREATE).expect("watched");
        std::fs::write(directory.path().join("first"), b"").expect("made");
        std::fs::create_dir(directory.path().join("second")).expect("made");
        let mut buffer = [0_u8; 4096];
        assert_eq!(
            super::read_events(&inotify, &mut buffer),
            Ok(vec![
                event(watch, EventFlags::CREATE, Some("first")),
                event(
                    watch,
                    EventFlags::CREATE | EventFlags::ISDIR,
                    Some("second")
                ),
            ])
        );
        // A buffer too small for the next event: the kernel's refusal.
        std::fs::write(directory.path().join("third"), b"").expect("made");
        assert_eq!(
            super::read_events(&inotify, &mut [0_u8; 8]),
            Err(Errno::INVAL)
        );
    }

    /// Syntax testing of `struct inotify_event`, oracle inotify(7): the
    /// name ends at its first nought, a length of nought is no name, a
    /// bit no flag names is kept, and bytes cut short are refused.
    #[test]
    fn events_are_read_whole_with_every_bit_and_cut_ones_refused() {
        let unnamed = EventFlags::from_bits_retain(EventFlags::Q_OVERFLOW.bits() | (1 << 12));
        let bytes = [
            written(3, EventFlags::CREATE.bits(), b"a", 16),
            written(-1, unnamed.bits(), b"", 0),
        ]
        .concat();
        assert_eq!(
            super::read(&bytes),
            Ok(vec![
                Event {
                    cookie: 7,
                    ..event(3, EventFlags::CREATE, Some("a"))
                },
                Event {
                    cookie: 7,
                    ..event(-1, unnamed, None)
                },
            ])
        );
        assert_eq!(super::read(&[]), Ok(Vec::new()));
        assert_eq!(super::read(&bytes[..10]), Err(Errno::INVAL));
        assert_eq!(super::read(&bytes[..20]), Err(Errno::INVAL));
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
            (WatchFlags::ONLYDIR.bits(), kernel::IN_ONLYDIR),
            (WatchFlags::EXCL_UNLINK.bits(), kernel::IN_EXCL_UNLINK),
            (EventFlags::ACCESS.bits(), kernel::IN_ACCESS),
            (EventFlags::MODIFY.bits(), kernel::IN_MODIFY),
            (EventFlags::ATTRIB.bits(), kernel::IN_ATTRIB),
            (EventFlags::CLOSE_WRITE.bits(), kernel::IN_CLOSE_WRITE),
            (EventFlags::CLOSE_NOWRITE.bits(), kernel::IN_CLOSE_NOWRITE),
            (EventFlags::OPEN.bits(), kernel::IN_OPEN),
            (EventFlags::MOVED_FROM.bits(), kernel::IN_MOVED_FROM),
            (EventFlags::MOVED_TO.bits(), kernel::IN_MOVED_TO),
            (EventFlags::CREATE.bits(), kernel::IN_CREATE),
            (EventFlags::DELETE.bits(), kernel::IN_DELETE),
            (EventFlags::DELETE_SELF.bits(), kernel::IN_DELETE_SELF),
            (EventFlags::MOVE_SELF.bits(), kernel::IN_MOVE_SELF),
            (EventFlags::UNMOUNT.bits(), kernel::IN_UNMOUNT),
            (EventFlags::Q_OVERFLOW.bits(), kernel::IN_Q_OVERFLOW),
            (EventFlags::IGNORED.bits(), kernel::IN_IGNORED),
            (EventFlags::ISDIR.bits(), kernel::IN_ISDIR),
        ] {
            assert_eq!(ours, theirs);
        }
        // The header the kernel writes before a name.
        assert_eq!(
            super::HEADER,
            std::mem::size_of::<linux_raw_sys::general::inotify_event>()
        );
    }
}
