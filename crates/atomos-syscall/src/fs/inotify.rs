// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/fs/inotify.rs`, `src/fs/inotify.rs`;
//! changed by atomos as the crate's `ATTRIBUTION.md` says file by file.
//!
//! inotify(7): what happens in a directory, told through a descriptor; and
//! a directory watched for it, or for its making ([`Directory`]).
//!
//! The kernel writes the events as records, `struct inotify_event`: the
//! watch, the mask, the cookie and the name's length, four bytes each,
//! then the name, ending with a NUL and padded. They are read from the
//! bytes by safe code ([`read`]), which takes no event further than the
//! bytes the kernel wrote or the length it says, and refuses bytes that
//! are no whole event ([`Malformed`]) rather than end early. A watcher
//! reads them through [`read_events`] -- one read --, [`drained`] --
//! every event there, a bounded number of reads at most -- or, where it
//! makes the read itself (a read retried after a signal), through [`read`]
//! over the bytes that read gave; never by its own walk of the bytes: what
//! woke it is in hand as events, each its mask and its name, to act on or
//! to say.

#![expect(
    clippy::disallowed_types,
    reason = "the mask's own module and the watch of Kea's state directory's: their types, the call that adds a watch with the mask, and their tests (ci/owners.tsv)"
)]

use std::ffi::{CStr, OsString};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use crate::malformed::{Malformed, Unreadable, field, offset};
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
        /// `IN_MASK_ADD`: the events asked added to those the kernel's watch
        /// of the file tells already, never put in their place.
        const MASK_ADD = libc::IN_MASK_ADD;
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

/// `struct inotify_event`: its length before its name, and where its
/// fields are -- `wd`, `mask`, `cookie` and `len`, four bytes each.
const HEADER: usize = 16;
const WATCH_AT: usize = 0;
const MASK_AT: usize = 4;
const COOKIE_AT: usize = 8;
const LENGTH_AT: usize = 12;

/// What [`drained`] reads at a time: a page, which holds fifteen events of
/// the longest name (`NAME_MAX`, 255 bytes, its NUL and padding: 272
/// bytes each) and 256 of none.
const PAGE: usize = 4096;

/// The most reads one [`drained`] makes: 64 pages hold the kernel's
/// default queue (`max_queued_events`, 16384) of events without a name. A
/// queue that grows as fast as it is read ends a drain all the same; what
/// is left keeps the descriptor readable for the next.
const READS: usize = 64;

/// The events of one `read(2)` of `inotify` into `buffer`, in the order
/// the kernel told them. The kernel writes whole events only: a buffer of
/// `size_of::<inotify_event>() + NAME_MAX + 1` bytes -- 272 -- holds at
/// least one, and a larger one as many as fit.
///
/// # Errors
///
/// What the kernel answered to the read ([`Unreadable::Kernel`]):
/// [`Errno::AGAIN`] where the descriptor does not wait
/// ([`CreateFlags::NONBLOCK`]) and nothing is there to read,
/// [`Errno::INVAL`] where `buffer` cannot hold the next event; and
/// [`read`]'s refusal of bytes that are no whole events, which the kernel
/// never writes ([`Unreadable::Malformed`]).
pub fn read_events(inotify: impl AsFd, buffer: &mut [u8]) -> Result<Vec<Event>, Unreadable> {
    let length = crate::io::read(inotify, buffer)?;
    // The read answers no more than the buffer's length (SC-3).
    Ok(read(buffer.get(..length).unwrap_or_default())?)
}

/// Every event `inotify` holds, read until it holds no more, each handed to
/// `each` in the order the kernel told them; how many there were. What a
/// watcher reads away once the descriptor is readable, before it waits
/// again: what was told is all in hand, and the next wait waits for what
/// comes after. The descriptor is one that does not wait
/// ([`CreateFlags::NONBLOCK`]), whose `EAGAIN` ends the reading -- one
/// that waits would wait in the read after the last event; and 64 reads
/// at most, so that a queue filled as fast as it is read ends the drain
/// too, the rest left to the next.
///
/// # Errors
///
/// [`read_events`]': the kernel's answer to a read other than `EAGAIN`,
/// and bytes that are no whole events. The events of the reads before it
/// were handed to `each`.
pub fn drained(inotify: impl AsFd, mut each: impl FnMut(Event)) -> Result<usize, Unreadable> {
    let mut buffer = [0_u8; PAGE];
    let mut read = 0_usize;
    for _ in 0..READS {
        match read_events(&inotify, &mut buffer) {
            Ok(events) => {
                // At most 256 events a page, 64 pages: far within a usize.
                read = read.saturating_add(events.len());
                events.into_iter().for_each(&mut each);
            }
            Err(Unreadable::Kernel(Errno::AGAIN)) => break,
            Err(unreadable) => return Err(unreadable),
        }
    }
    Ok(read)
}

/// The events `bytes` hold, one `struct inotify_event` after another, each
/// its name's length (padding included) after its header of 16 bytes, the
/// name ending with a NUL: what [`read_events`] makes of the bytes of its
/// read, and the fuzz target `read_inotify_events`'s way to them without a
/// descriptor. No event is read past the bytes, and none past the length
/// it says.
///
/// # Errors
///
/// [`Malformed`] at the first event that is not whole, the events before
/// it dropped: the bytes end inside its header ([`Malformed::Header`]), its
/// name's length runs past them ([`Malformed::Cut`]), or its name holds no
/// NUL, which the kernel always writes ([`Malformed::Record`]).
pub fn read(bytes: &[u8]) -> Result<Vec<Event>, Malformed> {
    let mut told = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let at = offset(bytes, rest);
        let left = rest.len();
        let Some((header, after_header)) = rest.split_first_chunk::<HEADER>() else {
            return Err(Malformed::Header {
                at,
                header: HEADER,
                left,
            });
        };
        let length = usize::try_from(u32::from_ne_bytes(field::<LENGTH_AT, 4, HEADER>(header)))
            .unwrap_or(usize::MAX);
        let said = length.saturating_add(HEADER);
        let Some((padded, after)) = after_header.split_at_checked(length) else {
            return Err(Malformed::Cut { at, said, left });
        };
        let name = match CStr::from_bytes_until_nul(padded) {
            Ok(name) => name.to_bytes(),
            Err(_) if padded.is_empty() => padded,
            Err(_) => return Err(Malformed::Record { at, length: said }),
        };
        told.push(Event {
            watch: i32::from_ne_bytes(field::<WATCH_AT, 4, HEADER>(header)),
            mask: EventFlags::from_bits_retain(u32::from_ne_bytes(field::<MASK_AT, 4, HEADER>(
                header,
            ))),
            cookie: u32::from_ne_bytes(field::<COOKIE_AT, 4, HEADER>(header)),
            name: (!name.is_empty()).then(|| OsString::from_vec(name.to_vec())),
        });
        rest = after;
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
        #[expect(
            clippy::disallowed_methods,
            reason = "the one watch of Kea's state directory, the ingress program's and the lease names' program's (decision 0086), granted until 04-servingusers4 takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
        )]
        let descriptor = crate::fs::inotify::init(CreateFlags::NONBLOCK)?;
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
    use proptest::prelude::{Just, any, prop, prop_oneof, proptest};

    use super::{CreateFlags, Event, EventFlags, Malformed, Unreadable, WatchFlags};

    /// A descriptor that does not wait.
    #[expect(
        clippy::disallowed_methods,
        reason = "the call's own tests make its instance (ci/owners.tsv)"
    )]
    fn made() -> OwnedFd {
        crate::fs::inotify::init(CreateFlags::NONBLOCK).expect("made")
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

    /// Verifies: REQ-SYSCALL-116. Technique: scenario (a watched file
    /// written). Oracle: observation -- the kernel's event of a real watch,
    /// which inotify(7) says names nothing of the watched file itself.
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

    /// Verifies: REQ-SYSCALL-116. Technique: state transition (nothing
    /// told, a name made). Oracle: observation -- the kernel's event of a
    /// real watch, its `EAGAIN` where it holds none (inotify(7)).
    #[test]
    fn a_name_made_in_a_watched_directory_is_told_with_its_name() {
        let directory = tempfile::tempdir().expect("a directory");
        let inotify = made();
        let mut buffer = [0_u8; 4096];
        // Nothing yet, and the descriptor does not wait.
        assert_eq!(
            super::read_events(&inotify, &mut buffer),
            Err(Unreadable::Kernel(Errno::AGAIN))
        );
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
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
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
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
        assert_eq!(
            super::read_events(&inotify, &mut buffer),
            Err(Unreadable::Kernel(Errno::AGAIN))
        );
        assert_eq!(super::remove_watch(&inotify, watch), Err(Errno::INVAL));
    }

    /// Verifies: REQ-SYSCALL-116. Technique: scenario (a file and a
    /// directory made) and boundary (a buffer smaller than one event).
    /// Oracle: observation -- the kernel's events in their order, and its
    /// `EINVAL` for a buffer that holds none (inotify(7)).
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
            Err(Unreadable::Kernel(Errno::INVAL))
        );
    }

    /// Verifies: REQ-SYSCALL-116. Technique: syntax. Oracle: specification
    /// -- inotify(7): the name ends at its first nought, a length of
    /// nought is no name, a bit no flag names is kept, and bytes cut short
    /// are refused.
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
        assert_eq!(
            super::read(&bytes[..10]),
            Err(Malformed::Header {
                at: 0,
                header: 16,
                left: 10
            })
        );
        assert_eq!(
            super::read(&bytes[..20]),
            Err(Malformed::Cut {
                at: 0,
                said: 32,
                left: 20
            })
        );
    }

    /// Verifies: REQ-SYSCALL-116. Technique: boundary (every length a
    /// record is cut to: in its header, in its name) and partition (a name without its NUL, a
    /// length that runs past every byte). Oracle: specification --
    /// inotify(7): `len` counts the name's bytes with its NUL and padding,
    /// and the kernel writes whole events only.
    #[test]
    fn a_cut_record_is_refused_where_it_stops_being_one() {
        let first = written(1, EventFlags::CREATE.bits(), b"made", 16);
        let whole = [
            first.clone(),
            written(2, EventFlags::DELETE.bits(), b"gone", 16),
        ]
        .concat();
        assert_eq!(super::read(&whole).map(|events| events.len()), Ok(2));
        for cut in 1..whole.len() {
            let (at, left) = if cut < first.len() {
                (0, cut)
            } else {
                (first.len(), cut - first.len())
            };
            let expected = if left == 0 {
                Ok(1)
            } else if left < 16 {
                Err(Malformed::Header {
                    at,
                    header: 16,
                    left,
                })
            } else {
                Err(Malformed::Cut { at, said: 32, left })
            };
            assert_eq!(
                super::read(&whole[..cut]).map(|events| events.len()),
                expected,
                "{cut}"
            );
        }
        // A name whose bytes hold no NUL, which the kernel always writes.
        let unterminated = written(1, EventFlags::CREATE.bits(), b"sixteen-letters!", 16);
        assert_eq!(
            super::read(&[first.clone(), unterminated].concat()),
            Err(Malformed::Record { at: 32, length: 32 })
        );
        // The longest length a header can say.
        let mut endless = first;
        endless[12..16].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(
            super::read(&endless),
            Err(Malformed::Cut {
                at: 0,
                said: usize::try_from(u32::MAX).expect("a usize") + 16,
                left: 32
            })
        );
    }

    /// `count` files made in `directory`, each named by its number written
    /// `length` digits long: their names, in the order they were made.
    fn names_made(directory: &std::path::Path, length: usize, count: usize) -> Vec<OsString> {
        (0..count)
            .map(|number| {
                let name = format!("{number:0length$}");
                std::fs::write(directory.join(&name), b"").expect("made");
                OsString::from(name)
            })
            .collect()
    }

    /// Verifies: REQ-SYSCALL-116. Technique: scenario (names made,
    /// drained, made again) and boundary
    /// (a queue larger than the reads of one drain take: 64 reads of 15
    /// events of the longest name). Oracle: specification -- inotify(7):
    /// the events come in the order they happened, a read returns as many
    /// whole events as fit, and one that does not wait answers `EAGAIN`
    /// once none is left.
    #[test]
    fn a_drain_reads_every_event_in_order_and_at_most_its_reads() {
        let directory = tempfile::tempdir().expect("a directory");
        let inotify = made();
        let watch =
            super::add_watch(&inotify, directory.path(), WatchFlags::CREATE).expect("watched");
        let mut told = Vec::new();
        assert_eq!(super::drained(&inotify, |event| told.push(event)), Ok(0));
        let made = names_made(directory.path(), 3, 3);
        assert_eq!(super::drained(&inotify, |event| told.push(event)), Ok(3));
        let expected: Vec<Event> = made
            .iter()
            .map(|name| Event {
                name: Some(name.clone()),
                ..event(watch, EventFlags::CREATE, None)
            })
            .collect();
        assert_eq!(told, expected);
        // Drained: nothing more until more is made.
        assert_eq!(super::drained(&inotify, drop), Ok(0));
        // More than one drain reads, by the longest names: the rest is
        // left to the next.
        let longest = usize::try_from(libc::NAME_MAX).expect("a usize");
        let made = names_made(directory.path(), longest, 1000);
        let mut names = Vec::new();
        let gather = |event: Event| names.extend(event.name);
        assert_eq!(super::drained(&inotify, gather), Ok(64 * 15));
        assert_eq!(names, made[..64 * 15]);
        let mut rest = Vec::new();
        assert_eq!(
            super::drained(&inotify, |event| rest.extend(event.name)),
            Ok(1000 - 64 * 15)
        );
        assert_eq!(rest, made[64 * 15..]);
    }

    /// Verifies: REQ-SYSCALL-116. Technique: error guessing (a descriptor
    /// that is no inotify instance: a directory's, whose read the kernel refuses with
    /// `EISDIR`). Oracle: the kernel itself -- read(2) of a directory.
    #[test]
    fn a_drain_whose_read_fails_says_the_kernel_s_answer() {
        let directory = std::fs::File::open(env!("CARGO_MANIFEST_DIR")).expect("a directory");
        assert_eq!(
            super::drained(&directory, drop),
            Err(Unreadable::Kernel(Errno::ISDIR))
        );
    }

    /// `events` written as the kernel writes them: each header, then its
    /// name with one NUL and padded to `padding` bytes, or no name at all.
    fn as_the_kernel_writes(events: &[Event], padding: usize) -> Vec<u8> {
        use std::os::unix::ffi::OsStrExt;
        let mut bytes = Vec::new();
        for event in events {
            let name = event
                .name
                .as_deref()
                .map_or(&[][..], |name| name.as_bytes());
            let length = if name.is_empty() {
                0
            } else {
                (name.len() + 1).next_multiple_of(padding)
            };
            bytes.extend(written(
                event.watch,
                event.mask.bits(),
                name,
                u32::try_from(length).expect("short"),
            ));
            let cookie = bytes.len() - length - 8;
            bytes[cookie..cookie + 4].copy_from_slice(&event.cookie.to_ne_bytes());
        }
        bytes
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SYSCALL-116. Technique: property (any records:
        /// any header's words with a length that says its name's, any name
        /// of NULs and other bytes, and any bytes after them or none).
        /// Oracle: invariant -- no panic; records alone are read exactly
        /// where each name is empty or holds its NUL; where read, no event
        /// shorter than its header, no name empty or holding a NUL, and the
        /// events written again as the kernel writes them read as the same
        /// events.
        #[test]
        fn any_bytes_are_read_as_events_or_refused_without_a_panic(
            records in prop::collection::vec(
                (
                    any::<[u8; 12]>(),
                    prop::collection::vec(prop_oneof![Just(0_u8), any::<u8>()], 0..64),
                ),
                0..8,
            ),
            after in prop::option::of(prop::collection::vec(any::<u8>(), 1..32)),
        ) {
            use std::os::unix::ffi::OsStrExt;
            let mut bytes = Vec::new();
            for (header, name) in &records {
                bytes.extend_from_slice(header);
                bytes.extend_from_slice(&u32::try_from(name.len()).expect("short").to_ne_bytes());
                bytes.extend_from_slice(name);
            }
            let whole = records
                .iter()
                .all(|(_, name)| name.is_empty() || name.contains(&0));
            bytes.extend(after.iter().flatten());
            let read = super::read(&bytes);
            if after.is_none() {
                assert_eq!(read.is_ok(), whole, "{read:?}");
            }
            if let Ok(events) = read {
                assert!(events.len() * 16 <= bytes.len());
                for event in &events {
                    let name = event.name.as_deref().map(OsStrExt::as_bytes);
                    assert!(name.is_none_or(|name| !name.is_empty() && !name.contains(&0)));
                }
                assert_eq!(super::read(&as_the_kernel_writes(&events, 1)), Ok(events));
            }
        }

        /// Verifies: REQ-SYSCALL-116. Technique: property (any events:
        /// watch, mask, cookie and name,
        /// padded as the kernel pads them or to any length). Oracle:
        /// relation -- events written as the kernel writes them are read
        /// back as the same events, every bit of each mask kept; and every
        /// cut of their bytes but at an event's end is refused.
        #[test]
        fn events_written_as_the_kernel_writes_them_are_read_back_and_every_cut_refused(
            told in prop::collection::vec(
                (
                    any::<i32>(),
                    any::<u32>(),
                    any::<u32>(),
                    prop::option::of(prop::collection::vec(1_u8..=255, 1..64)),
                ),
                0..8,
            ),
            padding in 1_usize..64,
        ) {
            use std::os::unix::ffi::OsStringExt as _;
            let events: Vec<Event> = told
                .into_iter()
                .map(|(watch, mask, cookie, name)| Event {
                    watch,
                    mask: EventFlags::from_bits_retain(mask),
                    cookie,
                    name: name.map(OsString::from_vec),
                })
                .collect();
            let bytes = as_the_kernel_writes(&events, padding);
            assert_eq!(super::read(&bytes), Ok(events.clone()));
            let ends: Vec<usize> = (1..=events.len())
                .map(|count| as_the_kernel_writes(&events[..count], padding).len())
                .collect();
            for cut in 1..bytes.len() {
                let read = super::read(&bytes[..cut]);
                assert_eq!(read.is_ok(), ends.contains(&cut), "{cut}");
            }
        }
    }

    /// Verifies: REQ-SYSCALL-116. Technique: partition (each flag, each
    /// field of the header). Oracle: reference -- linux-raw-sys's numbers
    /// and `struct inotify_event` of the kernel's UAPI header.
    #[test]
    fn every_flag_is_the_kernel_s_bit_for_it() {
        use std::mem::{offset_of, size_of};

        use linux_raw_sys::general::{self as kernel, inotify_event};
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
            (WatchFlags::MASK_ADD.bits(), kernel::IN_MASK_ADD),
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
        // The header the kernel writes before a name, and its fields.
        for (ours, theirs) in [
            (super::HEADER, size_of::<inotify_event>()),
            (super::WATCH_AT, offset_of!(inotify_event, wd)),
            (super::MASK_AT, offset_of!(inotify_event, mask)),
            (super::COOKIE_AT, offset_of!(inotify_event, cookie)),
            (super::LENGTH_AT, offset_of!(inotify_event, len)),
        ] {
            assert_eq!(ours, theirs);
        }
    }
}
