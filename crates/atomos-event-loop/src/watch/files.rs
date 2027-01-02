// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A directory's names, or one file through its directory, watched by
//! inotify(7) and told as changes.
//!
//! **A rename told as one move.** The kernel tells a rename within the
//! directory as two events, `IN_MOVED_FROM` with the old name and
//! `IN_MOVED_TO` with the new, which carry the same cookie; they are
//! paired by it and told as one [`FileChange::Moved`]. A half without its
//! other is a name moved out of the directory, told as
//! [`FileChange::Deleted`], or into it, told as [`FileChange::Created`].
//! The two halves are queued one after the other, but a read can come
//! between them, and nothing in the first says whether a second follows.
//! The kernel queues both while the rename holds the lock of each
//! directory it renames in (`lock_rename`, then `vfs_rename`'s
//! `fsnotify_move`), and reading a directory's entries takes that lock
//! (`iterate_dir`): so where the kernel's queue is read empty with a first
//! half unpaired, the watched directory's first entries are read, which
//! waits the rename out, and its second half, where it has one, is then in
//! the queue to be read (measurement 0448). No while is waited for a half
//! that might come, as GLib's monitor waits.
//!
//! **One dispatch, a bounded share.** A dispatch reads at most a few
//! buffers of events and waits at most once; what it cannot settle yet --
//! from a first half whose second may still come -- it holds back, and
//! wakes itself (a [`Ping`]) to settle it at a later dispatch, so that a
//! stream of renames never keeps the loop's other sources waiting.
//!
//! **A burst told once.** Within what a dispatch tells, a file's contents
//! written again with nothing else told of its name in between are told
//! as one [`FileChange::Changed`] -- its metadata likewise. The kernel
//! itself merges an event equal to the one queued last; this merges a
//! file's writes between which other files were written.
//!
//! **A file watched through its directory.** A file is watched by its
//! directory's watch and its own name, so that a file renamed over it --
//! a replacement's way of writing (`atomos_syscall_process::replacement`)
//! -- is still the one watched. The events that make, remove or move its
//! name are the cue to look it up: what its name holds is known by the
//! file's device and inode numbers and the time it was made, and the
//! change told is what it came to hold, where that is another file than
//! the one told -- a file where there was none ([`FileChange::Created`]),
//! another file ([`FileChange::Replaced`]), none ([`FileChange::Deleted`],
//! or [`FileChange::Moved`] where a rename took it) -- told once, where
//! the first event of it was. A look may see what events not read yet
//! will say; they tell it no second time, since the file they leave is
//! the one told. The file moved away and back between two dispatches is
//! the one told, and nothing is told of it. Two names exchanged
//! (`RENAME_EXCHANGE`), which the kernel tells as two moves, are one
//! replacement of the watched file.
//!
//! **A directory not there yet.** A directory a program waits to be made
//! is watched as a file of its parent ([`FileWatch::file`]): its
//! [`FileChange::Created`] says it is there, and its own watch is made
//! then -- the program then reads what it holds already, as at any start.
//!
//! **Reads, where asked.** A directory watched with its reads
//! ([`FileWatch::directory_with_reads`]) is told besides each file in it
//! opened for reading alone and closed ([`FileChange::Read`]), and each
//! listing of the directory itself ended ([`FileChange::Listed`]):
//! `IN_CLOSE_NOWRITE`, of a name or of the directory. That is how a test
//! knows a program has read what it waits on, with nothing to wait for a
//! while. It is asked of the kernel only by a watch that wants it -- every
//! read in the directory wakes the loop -- and a watch that did not ask
//! tells none, though it shares the kernel's watch of the directory with
//! one that did. A listing the watch itself makes, to wait a rename out,
//! is one of them.
//!
//! **Names alone, where asked.** A directory watched for its names alone
//! ([`FileWatch::directory_names`]) is told a name made, removed or moved
//! and its own end, and never a file in it written, its metadata changed
//! or closed: the kernel is not asked for those, so that a directory whose
//! files change all the time -- a control group's, whose counts the kernel
//! writes at every refusal below it -- does not wake the loop for them;
//! and where another watch of the directory asked for them, this one tells
//! none.
//!
//! **Changes lost.** The kernel's queue holds
//! `/proc/sys/fs/inotify/max_queued_events` events; where it overflows,
//! what came after is lost, and [`FileChange::Lost`] says so, in its place
//! among the changes told: the watcher reads the directory, or the file,
//! again. It says so too where the watch could not do what it does above
//! -- the directory's entries could not be read to wait a rename out, or
//! the watched file could not be looked up -- since a change it then tells
//! may not be so; a passing state of the file system never ends the loop.
//!
//! **What it cannot see.** inotify tells what this machine's kernel does
//! through its own file systems' calls: a change another client of a
//! network file system made, or one made behind a FUSE server's back or in
//! an overlay's layers directly, is not told; and the wait for a rename,
//! like any call on such a file system, waits as long as its server does.
//! The directory is held by its path, which each look checks still names
//! it ([`FileChange::Ended`] otherwise); a directory's watch, which looks
//! only to wait a rename out, goes on watching a directory that one above
//! it moved, and tells [`FileChange::Lost`] where it cannot wait.

#![expect(
    clippy::disallowed_types,
    reason = "the one watch of the file system chooses what every watch is told (decision 0149, ci/owners.tsv)"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use atomos_syscall::fs::inotify::{Event, EventFlags, WatchFlags};
use atomos_syscall::fs::{AtFlags, CWD, Dir, Mode, OFlags, StatxFlags};
use atomos_syscall::malformed::Unreadable;
use atomos_syscall::path::Argument;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use super::instance::Subscription;
use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, Generic, Ping, PingSource, Poll, PostAction, Readiness};

/// What the directory's watch is told: every change of a name in it, and
/// of the directory itself its end.
const WATCHED: WatchFlags = WatchFlags::CREATE
    .union(WatchFlags::DELETE)
    .union(WatchFlags::MOVED_FROM)
    .union(WatchFlags::MOVED_TO)
    .union(WatchFlags::MODIFY)
    .union(WatchFlags::ATTRIB)
    .union(WatchFlags::CLOSE_WRITE)
    .union(WatchFlags::DELETE_SELF)
    .union(WatchFlags::MOVE_SELF)
    .union(WatchFlags::ONLYDIR)
    .union(WatchFlags::EXCL_UNLINK);

/// What a directory's watch with its reads is told besides
/// ([`FileWatch::directory_with_reads`]).
const READS: WatchFlags = WATCHED.union(WatchFlags::CLOSE_NOWRITE);

/// What a directory's watch of its names alone is told
/// ([`FileWatch::directory_names`]): a name made, removed or moved, and of
/// the directory itself its end -- no file's writes, metadata or closes.
const NAMES: WatchFlags = WatchFlags::CREATE
    .union(WatchFlags::DELETE)
    .union(WatchFlags::MOVED_FROM)
    .union(WatchFlags::MOVED_TO)
    .union(WatchFlags::DELETE_SELF)
    .union(WatchFlags::MOVE_SELF)
    .union(WatchFlags::ONLYDIR)
    .union(WatchFlags::EXCL_UNLINK);

/// What a watch asked to hear of its directory: its names alone, every
/// change of them ([`WATCHED`]), or those and the reads in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Heard {
    /// A name made, removed or moved ([`FileWatch::directory_names`]).
    Names,
    /// Every change of a name ([`FileWatch::directory`], a file's watch).
    Changes,
    /// Every change, and the reads ([`FileWatch::directory_with_reads`]).
    Reads,
}

impl Heard {
    /// What the kernel's watch is asked to tell for it.
    const fn mask(self) -> WatchFlags {
        match self {
            Self::Names => NAMES,
            Self::Changes => WATCHED,
            Self::Reads => READS,
        }
    }
}

/// What the directory itself telling it says: the watch has ended.
const ENDED: EventFlags = EventFlags::DELETE_SELF
    .union(EventFlags::MOVE_SELF)
    .union(EventFlags::UNMOUNT)
    .union(EventFlags::IGNORED);

/// The events held back at most, waiting for a rename's second half while
/// the queue is never read empty: the kernel's own default bound of its
/// queue. Past it what is held is told, and [`FileChange::Lost`] after it.
const HELD: usize = 16 * 1024;

/// A change in a watched directory, or to a watched file, each name the
/// directory's own, never a path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FileChange {
    /// A name made: a file or a directory created, or moved in from a
    /// directory not watched -- for a file's watch, a file where there was
    /// none.
    Created(OsString),
    /// A file's contents written: told once for a burst of writes (the
    /// module's "A burst told once").
    Changed(OsString),
    /// A file's metadata changed: its permissions, its owner, its times or
    /// its links -- told once for a burst, as [`Self::Changed`] is.
    MetadataChanged(OsString),
    /// A file open for writing closed: the writes told before are done.
    ChangesDone(OsString),
    /// A file, or a directory in it, open for reading alone closed: told
    /// only by a watch with its reads ([`FileWatch::directory_with_reads`]).
    Read(OsString),
    /// The watched directory itself, open for reading alone -- to list its
    /// names -- closed: told only by a watch with its reads, as
    /// [`Self::Read`] is.
    Listed,
    /// A name moved to another in the directory, a rename's two halves
    /// told as one. Where `to` named a file before, it was replaced: a
    /// directory's watch keeps no listing, and the kernel does not say so.
    /// Two names exchanged (`RENAME_EXCHANGE`) are told as two moves, each
    /// to the other's name, which the kernel tells as it tells two renames
    /// that undo each other: a watcher that keeps a listing looks at both
    /// names again. For a file's watch, its file renamed away.
    Moved {
        /// The name it had.
        from: OsString,
        /// The name it has.
        to: OsString,
    },
    /// A name removed, or moved out to a directory not watched -- for a
    /// file's watch, no file there any more.
    Deleted(OsString),
    /// The watched file's name given another file -- renamed over it,
    /// exchanged with it, or removed and made again: told by a file's
    /// watch alone (the module's "A file watched through its directory").
    Replaced(OsString),
    /// Changes may be missing among those told, or not be so: the kernel's
    /// queue overflowed, or the watch could not wait a rename out or look
    /// its file up (the module's "Changes lost"). The watcher reads the
    /// directory, or the file, again.
    Lost,
    /// The watched directory itself is gone -- removed, moved, its file
    /// system unmounted, or no longer at its path where a look went
    /// through it -- and nothing more is told: the source leaves the loop.
    Ended,
}

/// A directory watched for what happens to its names, or one file for
/// what happens to its name, as a source of the loop: its callback is
/// handed each [`FileChange`], in the order they came (the module's text
/// says how they are made of what the kernel tells).
///
/// ```
/// use std::time::Duration;
///
/// use atomos_event_loop::{EventLoop, FileChange, FileWatch};
///
/// let directory = tempfile::tempdir()?;
/// let mut event_loop = EventLoop::<Vec<FileChange>>::new()?;
/// event_loop.handle().insert_source(
///     FileWatch::directory(directory.path())?,
///     |change, told: &mut Vec<FileChange>| told.push(change),
/// )?;
/// std::fs::create_dir(directory.path().join("made"))?;
/// let mut told = Vec::new();
/// event_loop.dispatch(Some(Duration::ZERO), &mut told)?;
/// assert_eq!(told, [FileChange::Created("made".into())]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct FileWatch {
    /// The watch of the directory through the thread's inotify instance,
    /// read from.
    subscription: Subscription,
    /// The watch's own descriptor of the instance, in the loop's epoll
    /// set.
    inotify: Generic<OwnedFd, Infallible>,
    /// The wakeup the watch sends itself, to settle what it held back.
    again: PingSource,
    /// What sends it.
    wake: Ping,
    /// The watched directory.
    directory: Directory,
    /// The watched file, for a file's watch.
    file: Option<Watched>,
    /// The events read and not yet told: from a rename's first half whose
    /// second may still come.
    held: Vec<Event>,
    /// What it asked to hear, and tells.
    heard: Heard,
}

/// The watched directory: its path, through which it is looked at, and
/// which file it is, by which each look checks the path still names it.
/// Never a descriptor of it: one held open keeps the kernel from telling
/// its removal (`IN_DELETE_SELF` comes as its last reference goes).
#[derive(Debug)]
struct Directory {
    path: PathBuf,
    identity: Identity,
}

/// Which file a name holds: its device's and its inode's numbers, and when
/// it was made, which tells apart two files given one inode number in
/// turn -- where the file system keeps the time (zero where it does not).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity {
    device: u64,
    inode: u64,
    birth: Timespec,
}

/// What a look at a name found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// A file, of any type: a symbolic link is not followed.
    File(Identity),
    /// No file.
    Nothing,
    /// The directory is no longer at its path.
    Moved,
    /// The kernel refused the look.
    Unknown,
}

/// A watched file: its name in the watched directory, and what it holds
/// as far as what was told says.
#[derive(Debug)]
struct Watched {
    name: OsString,
    holds: Option<Identity>,
}

/// The events one dispatch settled, in the kernel's order, and whether
/// changes may be lost among them: a rename could not be waited out, or
/// more was held back than [`HELD`], so a move may be told as a name
/// removed and another made.
#[derive(Debug, PartialEq, Eq, Default)]
struct Settled {
    events: Vec<Event>,
    lost: bool,
}

impl std::fmt::Debug for FileWatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileWatch")
            .field("inotify", &self.inotify)
            .field("directory", &self.directory)
            .field("file", &self.file)
            .field("held", &self.held.len())
            .finish_non_exhaustive()
    }
}

impl FileWatch {
    /// The directory at `path` watched for what happens to its names.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`]: of `inotify_init1`, for the thread's first watch,
    /// where the user has as many inotify descriptors as
    /// `/proc/sys/fs/inotify/max_user_instances` allows (the thread's
    /// watches share one); of `inotify_add_watch` where `path` names no
    /// directory that can be read ([`Errno::NOENT`], [`Errno::NOTDIR`],
    /// [`Errno::ACCESS`]) or the user has as many watches as
    /// `max_user_watches` allows; of `statx` where it is gone again at
    /// once; of `eventfd`, for the wakeup the watch sends itself; and of
    /// `fcntl`, for its own descriptor of the instance, where the process
    /// holds as many descriptors as it may.
    pub fn directory(path: &Path) -> Result<Self, Error> {
        Self::watching(path, None, Heard::Changes)
    }

    /// The directory at `path` watched for its names alone: a name made,
    /// removed or moved, and its own end -- never a file in it written, its
    /// metadata changed or closed, which wake the loop for nothing where a
    /// directory's files change all the time and only its names matter
    /// (the module's "Names alone, where asked").
    ///
    /// # Errors
    ///
    /// Those of [`Self::directory`].
    pub fn directory_names(path: &Path) -> Result<Self, Error> {
        Self::watching(path, None, Heard::Names)
    }

    /// The directory at `path` watched for what happens to its names, as
    /// [`Self::directory`] watches it, and for what is read in it: each
    /// file in it read and closed ([`FileChange::Read`]), and each listing
    /// of it ended ([`FileChange::Listed`]) -- the module's "Reads, where
    /// asked".
    ///
    /// # Errors
    ///
    /// Those of [`Self::directory`].
    pub fn directory_with_reads(path: &Path) -> Result<Self, Error> {
        Self::watching(path, None, Heard::Reads)
    }

    /// The file at `path` watched for what happens to its name, through
    /// its directory's watch: told what its name comes to hold -- a file,
    /// another, none -- and what is written to it.
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`] where `path` names no file in a directory -- the
    /// root, `.`, an empty path, or one that ends in `..`; those of
    /// [`Self::directory`] for its directory; and of `statx` where its
    /// name cannot be looked up there ([`Errno::NAMETOOLONG`]).
    pub fn file(path: &Path) -> Result<Self, Error> {
        let name = path.file_name().ok_or_else(|| Error::Unnamed {
            path: path.to_path_buf(),
        })?;
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        Self::watching(directory, Some(name.to_os_string()), Heard::Changes)
    }

    /// The directory at `path` watched, and in it the file `name` where it
    /// is given, for what it asks to have `heard`. A relative path is looked
    /// up from the working directory at each look.
    fn watching(path: &Path, name: Option<OsString>, heard: Heard) -> Result<Self, Error> {
        let (wake, again) = crate::make_ping()?;
        let subscription = Subscription::of(path, heard.mask(), wake.clone())?;
        let inotify = subscription.descriptor()?;
        let directory = Directory {
            path: path.to_path_buf(),
            identity: Identity::at(CWD, path, AtFlags::empty()).map_err(Error::kernel("statx"))?,
        };
        let file = match name {
            Some(name) => Some(Watched {
                holds: directory.holding(&name).map_err(Error::kernel("statx"))?,
                name,
            }),
            None => None,
        };
        Ok(Self {
            subscription,
            inotify: Generic::new(inotify),
            again,
            wake,
            directory,
            file,
            held: Vec::new(),
            heard,
        })
    }

    /// What the kernel told since the last dispatch, settled and told as
    /// changes, and whether the watch has ended; a wakeup sent where some
    /// is held back.
    ///
    /// # Errors
    ///
    /// What the kernel answered where it refuses to read the inotify
    /// descriptor, and bytes it read that are no events as the kernel
    /// writes them: neither of which any state of the file system makes
    /// it do.
    fn dispatched(&mut self) -> Result<(Vec<FileChange>, bool), Unreadable> {
        let Self {
            subscription,
            directory,
            held,
            ..
        } = self;
        let settled = settle(
            held,
            |events| subscription.read(events),
            || directory.renames_waited_out(),
        )?;
        if !self.held.is_empty() {
            self.wake.ping();
        }
        let mut changes = directory_changes(&settled.events, self.heard);
        if settled.lost && changes.last() != Some(&FileChange::Ended) {
            changes.push(FileChange::Lost);
        }
        if let Some(watched) = self.file.as_mut() {
            let directory = &self.directory;
            changes = watched.told(changes, |name| directory.held(name));
        }
        let ended = changes.last() == Some(&FileChange::Ended);
        Ok((bursts_told_once(changes), ended))
    }
}

atomos_error::error! {
    /// What a watch of files could not read as it processed its events: a
    /// read the kernel refused or bytes that are no events, which no state of
    /// the file system makes it do. The watch's own error ([`EventSource::Error`]), the cause of the
    /// loop's [`Error::Source`].
    #[derive(Debug)]
    pub enum Unread {
        /// The read of the thread's inotify instance.
        #[error("the file watch's inotify instance could not be read")]
        Events(#[source] Unreadable),
        /// The read of the wakeup the watch sends itself.
        #[error("the file watch's own wakeup could not be read")]
        Wakeup(#[source] io::Error),
    }
}

impl EventSource for FileWatch {
    type Event = FileChange;
    type Ret = ();
    type Error = Unread;

    fn process_events<C>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: C,
    ) -> Result<PostAction, Unread>
    where
        C: FnMut(FileChange),
    {
        let mut due = false;
        // The descriptor's readiness alone, which cannot fail: the events
        // are read below.
        let Ok(_) = self.inotify.process_events(readiness, token, |_| {
            due = true;
            Ok(PostAction::Continue)
        });
        self.again
            .process_events(readiness, token, |()| due = true)
            .map_err(Unread::Wakeup)?;
        if !due {
            return Ok(PostAction::Continue);
        }
        let (changes, ended) = self.dispatched().map_err(Unread::Events)?;
        changes.into_iter().for_each(&mut callback);
        Ok(if ended {
            PostAction::Remove
        } else {
            PostAction::Continue
        })
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.inotify.register(poll, tokens)?;
        self.again.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.inotify.reregister(poll, tokens)?;
        self.again.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.inotify.unregister(poll)?;
        self.again.unregister(poll)
    }
}

impl Identity {
    /// The file `path` names in `directory` -- with
    /// [`AtFlags::EMPTY_PATH`] and an empty `path`, the one `directory`
    /// is.
    fn at(
        directory: impl atomos_syscall::fs::Directory,
        path: impl Argument,
        flags: AtFlags,
    ) -> Result<Self, Errno> {
        let found =
            atomos_syscall::fs::statx(directory, path, flags, StatxFlags::INO | StatxFlags::BTIME)?;
        Ok(Self {
            device: found.device(),
            inode: found.stx_ino,
            birth: found.stx_btime,
        })
    }
}

impl Directory {
    /// The directory opened with `flags` through its path, where the path
    /// still names it; `None` where it names another, or nothing.
    fn opened(&self, flags: OFlags) -> Result<Option<OwnedFd>, Errno> {
        let opened =
            match atomos_syscall::fs::open(&self.path, flags | OFlags::DIRECTORY, Mode::empty()) {
                Ok(opened) => opened,
                Err(Errno::NOENT | Errno::NOTDIR) => return Ok(None),
                Err(errno) => return Err(errno),
            };
        let found = Identity::at(&opened, "", AtFlags::EMPTY_PATH)?;
        Ok((found == self.identity).then_some(opened))
    }

    /// Which file `name` holds in it, if any; [`Errno::NOENT`] where the
    /// path no longer names the directory.
    fn holding(&self, name: &OsStr) -> Result<Option<Identity>, Errno> {
        let opened = self.opened(OFlags::PATH)?.ok_or(Errno::NOENT)?;
        match Identity::at(&opened, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(found) => Ok(Some(found)),
            Err(Errno::NOENT) => Ok(None),
            Err(errno) => Err(errno),
        }
    }

    /// What a look at `name` in it finds.
    fn held(&self, name: &OsStr) -> Held {
        match self.holding(name) {
            Ok(Some(identity)) => Held::File(identity),
            Ok(None) => Held::Nothing,
            Err(Errno::NOENT) => Held::Moved,
            Err(_) => Held::Unknown,
        }
    }

    /// Every rename under way in it waited out: its first entries read,
    /// which takes the lock each rename holds until it has queued both its
    /// halves, whether it lists any or none. Whether they were: not where
    /// the path no longer names the directory, or the kernel refused to
    /// read it -- a directory removed meanwhile, whose end is in the queue.
    fn renames_waited_out(&self) -> bool {
        let Ok(Some(opened)) = self.opened(OFlags::RDONLY) else {
            return false;
        };
        Dir::read_from(&opened)
            .is_ok_and(|mut entries| entries.next().is_none_or(|first| first.is_ok()))
    }
}

/// What one dispatch settles of the events `held` back and those `read`
/// adds (whether it read the queue empty): where the queue was read empty
/// with a rename's first half unpaired, the renames are waited out once
/// (`wait`, whether they could be) and what came meanwhile read; then
/// every event up to the first half whose second may still come is
/// settled, and the rest held back. A first half read before the wait,
/// the queue read empty after it, has no second to come.
fn settle(
    held: &mut Vec<Event>,
    mut read: impl FnMut(&mut Vec<Event>) -> Result<bool, Unreadable>,
    wait: impl FnOnce() -> bool,
) -> Result<Settled, Unreadable> {
    let mut emptied = read(held)?;
    let mut waited_for = 0;
    if emptied && open_rename(held, 0).is_some() {
        if !wait() {
            return Ok(Settled {
                events: std::mem::take(held),
                lost: true,
            });
        }
        waited_for = held.len();
        emptied = read(held)?;
    }
    let open = open_rename(held, if emptied { waited_for } else { 0 });
    if open.is_some() && held.len() > HELD {
        return Ok(Settled {
            events: std::mem::take(held),
            lost: true,
        });
    }
    let rest = held.split_off(open.unwrap_or(held.len()));
    Ok(Settled {
        events: std::mem::replace(held, rest),
        lost: false,
    })
}

/// Where among `events` the first rename starts whose first half, at
/// `from` or after it, may still have its second to come; nothing before
/// the queue's last overflow waits for a second half the overflow lost.
/// Cutting there parts no pair: a rename queues both its halves while it
/// holds the lock of each directory it renames in, so no event of the
/// watched directory comes between one rename's two halves -- the lock
/// the module's wait for a rename rests on (measurement 0448).
fn open_rename(events: &[Event], from: usize) -> Option<usize> {
    let overflowed = events
        .iter()
        .rposition(|event| event.mask.contains(EventFlags::Q_OVERFLOW))
        .map_or(0, |at| at + 1);
    let seconds: BTreeMap<u32, usize> = events
        .iter()
        .enumerate()
        .filter(|(_, event)| event.mask.contains(EventFlags::MOVED_TO))
        .map(|(at, event)| (event.cookie, at))
        .collect();
    let second = |at: usize| {
        seconds
            .get(&events[at].cookie)
            .copied()
            .filter(|&to| to > at)
    };
    (from.max(overflowed)..events.len())
        .find(|&at| events[at].mask.contains(EventFlags::MOVED_FROM) && second(at).is_none())
}

/// The changes `told` says of the directory's names, in the order the
/// kernel told them: each rename's halves paired by their cookie into one
/// move, told where its first half was; a lone half a name moved out or
/// in; the overflowed queue; a file's writes, metadata and closes but
/// where `heard` is the names alone; the reads, where it asks for them;
/// and the directory's own end, after which nothing is told. What another
/// watch of the directory asked the kernel for is told by none that did
/// not ask.
fn directory_changes(told: &[Event], heard: Heard) -> Vec<FileChange> {
    let reads = heard == Heard::Reads;
    let changes_too = heard != Heard::Names;
    let seconds: BTreeMap<u32, (usize, &OsString)> = told
        .iter()
        .enumerate()
        .filter(|(_, event)| event.mask.contains(EventFlags::MOVED_TO))
        .filter_map(|(at, event)| Some((event.cookie, (at, event.name.as_ref()?))))
        .collect();
    let mut paired = BTreeSet::new();
    let mut changes = Vec::new();
    for (at, event) in told.iter().enumerate() {
        if event.mask.contains(EventFlags::Q_OVERFLOW) {
            changes.push(FileChange::Lost);
            continue;
        }
        let Some(name) = event.name.clone() else {
            // The directory's own: its end, a listing of it, or its own
            // metadata, which is no change of its names.
            if event.mask.intersects(ENDED) {
                changes.push(FileChange::Ended);
                break;
            }
            if reads && event.mask.contains(EventFlags::CLOSE_NOWRITE) {
                changes.push(FileChange::Listed);
            }
            continue;
        };
        let mask = event.mask;
        let change = if mask.contains(EventFlags::MOVED_FROM) {
            match seconds.get(&event.cookie) {
                Some(&(second, to)) if second > at => {
                    paired.insert(second);
                    FileChange::Moved {
                        from: name,
                        to: to.clone(),
                    }
                }
                _ => FileChange::Deleted(name),
            }
        } else if mask.contains(EventFlags::MOVED_TO) {
            if paired.contains(&at) {
                continue;
            }
            FileChange::Created(name)
        } else if mask.contains(EventFlags::CREATE) {
            FileChange::Created(name)
        } else if mask.contains(EventFlags::DELETE) {
            FileChange::Deleted(name)
        } else if changes_too && mask.contains(EventFlags::MODIFY) {
            FileChange::Changed(name)
        } else if changes_too && mask.contains(EventFlags::ATTRIB) {
            FileChange::MetadataChanged(name)
        } else if changes_too && mask.contains(EventFlags::CLOSE_WRITE) {
            FileChange::ChangesDone(name)
        } else if reads && mask.contains(EventFlags::CLOSE_NOWRITE) {
            FileChange::Read(name)
        } else {
            // Nothing else is asked of the kernel.
            continue;
        };
        changes.push(change);
    }
    changes
}

impl FileChange {
    /// The names it tells of: none, one, or a move's two.
    fn names(&self) -> impl Iterator<Item = &OsString> {
        let (one, other) = match self {
            Self::Created(name)
            | Self::Changed(name)
            | Self::MetadataChanged(name)
            | Self::ChangesDone(name)
            | Self::Read(name)
            | Self::Deleted(name)
            | Self::Replaced(name) => (Some(name), None),
            Self::Moved { from, to } => (Some(from), Some(to)),
            Self::Listed | Self::Lost | Self::Ended => (None, None),
        };
        one.into_iter().chain(other)
    }
}

impl Watched {
    /// What the directory's `changes` tell of the watched file: what is
    /// written to it as they say, and -- where a change of its name, or
    /// the overflow, says to look -- what its name came to hold, as `look`
    /// finds it, where that is another file than was told: told where the
    /// first change of its name was, or after the rest where none was
    /// (after the overflow). A look may run ahead of events not read yet;
    /// it is never made but for a change of the name, and a change is told
    /// only where the file differs from the one told, so that those events
    /// tell it no second time. A look that finds the directory no longer at
    /// its path ends the watch; one the kernel refuses is told as changes
    /// lost.
    fn told(
        &mut self,
        changes: Vec<FileChange>,
        look: impl FnOnce(&OsStr) -> Held,
    ) -> Vec<FileChange> {
        let mut told = Vec::new();
        let mut at = None;
        let mut moved_to = None;
        let mut looked = false;
        for change in changes {
            match change {
                FileChange::Ended => {
                    told.push(change);
                    return told;
                }
                FileChange::Lost => {
                    looked = true;
                    told.push(change);
                }
                FileChange::Created(ref name) | FileChange::Moved { to: ref name, .. }
                    if *name == self.name =>
                {
                    looked = true;
                    at.get_or_insert(told.len());
                    moved_to = None;
                }
                FileChange::Deleted(ref name) if *name == self.name => {
                    looked = true;
                    at.get_or_insert(told.len());
                    moved_to = None;
                }
                FileChange::Moved { from, to } if from == self.name => {
                    looked = true;
                    at.get_or_insert(told.len());
                    moved_to = Some(to);
                }
                FileChange::Changed(ref name)
                | FileChange::MetadataChanged(ref name)
                | FileChange::ChangesDone(ref name)
                    if *name == self.name =>
                {
                    told.push(change);
                }
                _ => {}
            }
        }
        if !looked {
            return told;
        }
        let now = match look(&self.name) {
            Held::File(identity) => Some(identity),
            Held::Nothing => None,
            Held::Moved => {
                told.push(FileChange::Ended);
                return told;
            }
            Held::Unknown => {
                if told.last() != Some(&FileChange::Lost) {
                    told.push(FileChange::Lost);
                }
                return told;
            }
        };
        let name = self.name.clone();
        let change = match (std::mem::replace(&mut self.holds, now), now) {
            (None, Some(_)) => Some(FileChange::Created(name)),
            (Some(_), None) => Some(match moved_to {
                Some(to) => FileChange::Moved { from: name, to },
                None => FileChange::Deleted(name),
            }),
            (Some(before), Some(after)) if before != after => Some(FileChange::Replaced(name)),
            _ => None,
        };
        if let Some(change) = change {
            told.insert(at.unwrap_or(told.len()), change);
        }
        told
    }
}

/// `changes` with a burst of one name's writes told once: a file's
/// contents or metadata told changed where the last change told of its
/// name said just that, since the last [`FileChange::Lost`].
fn bursts_told_once(changes: Vec<FileChange>) -> Vec<FileChange> {
    let mut told: Vec<FileChange> = Vec::with_capacity(changes.len());
    let mut last: BTreeMap<OsString, usize> = BTreeMap::new();
    for change in changes {
        if let FileChange::Changed(name) | FileChange::MetadataChanged(name) = &change
            && last.get(name).is_some_and(|&at| told[at] == change)
        {
            continue;
        }
        if change == FileChange::Lost {
            last.clear();
        }
        for name in change.names() {
            last.insert(name.clone(), told.len());
        }
        told.push(change);
    }
    told
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::time::Duration;

    use atomos_syscall::fs::inotify::{Event, EventFlags};
    use atomos_syscall::fs::{AtFlags, CWD};
    use atomos_syscall::malformed::Unreadable;
    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::replacement::{self, Existing, Name};

    use super::{
        Directory, FileChange, FileWatch, HELD, Heard, Held, Identity, Settled, Unread, Watched,
        bursts_told_once, directory_changes, settle,
    };
    use crate::token::Token;
    use crate::{Error, EventSource as _, Poll, PostAction, Readiness, TokenFactory};

    /// Verifies: decision 0149's amendment of 2026-12-23 (a source's error
    /// is its own type). Technique: partition, one of each kind. Oracle:
    /// specification, CONTRIBUTING §6 (a cause is said once, as
    /// `source()`): the watch says which read failed, its cause beneath it,
    /// and the loop's error carries it as its own type.
    #[test]
    fn a_read_the_watch_could_not_make_is_its_own_error_with_its_cause() {
        let events = Unread::Events(Unreadable::Kernel(Errno::BADF));
        let wakeup = Unread::Wakeup(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
        assert_eq!(
            [&events, &wakeup].map(ToString::to_string),
            [
                "the file watch's inotify instance could not be read",
                "the file watch's own wakeup could not be read",
            ]
        );
        let causes: Vec<String> =
            std::iter::successors(std::error::Error::source(&events), |cause| cause.source())
                .map(ToString::to_string)
                .collect();
        assert_eq!(
            causes,
            [
                "the kernel refused the read".to_owned(),
                Errno::BADF.to_string()
            ]
        );
        let error = Error::source(events);
        let carried = std::error::Error::source(&error)
            .and_then(|cause| cause.downcast_ref::<Unread>())
            .map(ToString::to_string);
        assert_eq!(
            carried.as_deref(),
            Some("the file watch's inotify instance could not be read")
        );
    }

    /// An event of the watched directory's `name`, with `mask` and
    /// `cookie`.
    fn event(mask: EventFlags, cookie: u32, name: Option<&str>) -> Event {
        Event {
            watch: 1,
            mask,
            cookie,
            name: name.map(OsString::from),
        }
    }

    /// The queue's overflow, as the kernel tells it.
    fn overflow() -> Event {
        Event {
            watch: -1,
            ..event(EventFlags::Q_OVERFLOW, 0, None)
        }
    }

    /// `name` as a change's.
    fn name(name: &str) -> OsString {
        OsString::from(name)
    }

    /// `change` of the watched file `f`.
    fn at(change: fn(OsString) -> FileChange) -> FileChange {
        change(name("f"))
    }

    /// What `watched` tells of `changes` where a look at `f` finds
    /// `found`.
    fn told(watched: &mut Watched, changes: Vec<FileChange>, found: Held) -> Vec<FileChange> {
        watched.told(changes, |looked| {
            assert_eq!(looked, "f");
            found
        })
    }

    /// A file of inode `inode` on device 1, made at the epoch.
    const fn file(inode: u64) -> Held {
        born(inode, 0)
    }

    /// A file of inode `inode` on device 1, made `second` seconds past
    /// the epoch.
    const fn born(inode: u64, second: i64) -> Held {
        Held::File(Identity {
            device: 1,
            inode,
            birth: Timespec {
                tv_sec: second,
                tv_nsec: 0,
            },
        })
    }

    /// The tokens of the registration of place `slot`.
    fn tokens(slot: u32) -> TokenFactory {
        TokenFactory::new(Token::first(slot, 0).registration())
    }

    /// The tokens one wait of `poll` reports.
    fn ready(poll: &mut Poll) -> Vec<Token> {
        let mut ready = Vec::new();
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        ready.into_iter().map(|(token, _)| token).collect()
    }

    /// What the instance's descriptor is ready for when it has events.
    const READABLE: Readiness = Readiness {
        readable: true,
        writable: false,
        hung_up: false,
    };

    /// The events `held` settles, each read handing the next of `reads`
    /// (its events, and whether the queue was read empty), and the wait
    /// answering `waits` -- a test of `settle` alone, the kernel left out.
    fn settled(
        held: &mut Vec<Event>,
        reads: Vec<(Vec<Event>, bool)>,
        waits: Option<bool>,
    ) -> Result<Settled, Unreadable> {
        let mut reads = reads.into_iter();
        settle(
            held,
            |events| {
                let (read, emptied) = reads.next().expect("a read the test scripted");
                events.extend(read);
                Ok(emptied)
            },
            || waits.expect("no wait the test scripted"),
        )
    }

    /// Verifies: REQ-WATCH-1, REQ-WATCH-2, REQ-WATCH-5, REQ-WATCH-6.
    /// Technique: partition. Oracle: specification. Each event of
    /// inotify(7) is the change it names; a rename's halves are one move
    /// where they are both told, a half alone the name gone or come; a
    /// first half after its second is no pair; the overflow and the
    /// directory's end are told where they came, and nothing after the end.
    #[test]
    fn each_event_is_told_as_its_change_and_a_rename_s_halves_as_one() {
        let told = [
            event(EventFlags::CREATE, 0, Some("a")),
            event(EventFlags::MODIFY, 0, Some("a")),
            event(EventFlags::ATTRIB, 0, Some("a")),
            event(EventFlags::CLOSE_WRITE, 0, Some("a")),
            event(EventFlags::MOVED_FROM, 7, Some("a")),
            event(EventFlags::CREATE, 0, Some("c")),
            event(EventFlags::MOVED_TO, 7, Some("b")),
            event(EventFlags::MOVED_FROM, 8, Some("b")),
            event(EventFlags::MOVED_TO, 9, Some("d")),
            // A second half told before its first pairs with nothing.
            event(EventFlags::MOVED_TO, 10, Some("e")),
            event(EventFlags::MOVED_FROM, 10, Some("e")),
            // The directory's own metadata, and an event not asked for.
            event(EventFlags::ATTRIB | EventFlags::ISDIR, 0, None),
            event(EventFlags::OPEN, 0, Some("c")),
            event(EventFlags::DELETE | EventFlags::ISDIR, 0, Some("c")),
            overflow(),
            event(EventFlags::DELETE_SELF, 0, None),
            event(EventFlags::CREATE, 0, Some("after")),
        ];
        assert_eq!(
            directory_changes(&told, Heard::Changes),
            [
                FileChange::Created(name("a")),
                FileChange::Changed(name("a")),
                FileChange::MetadataChanged(name("a")),
                FileChange::ChangesDone(name("a")),
                FileChange::Moved {
                    from: name("a"),
                    to: name("b"),
                },
                FileChange::Created(name("c")),
                FileChange::Deleted(name("b")),
                FileChange::Created(name("d")),
                FileChange::Created(name("e")),
                FileChange::Deleted(name("e")),
                FileChange::Deleted(name("c")),
                FileChange::Lost,
                FileChange::Ended,
            ]
        );
        for end in [
            EventFlags::MOVE_SELF,
            EventFlags::UNMOUNT,
            EventFlags::IGNORED,
        ] {
            assert_eq!(
                directory_changes(&[event(end, 0, None)], Heard::Changes),
                [FileChange::Ended]
            );
        }
    }

    /// Verifies: REQ-WATCH-11. Technique: partition -- a file read, a
    /// directory in it listed, the directory itself listed, each with and
    /// without the reads asked. Oracle: inotify(7) (`IN_CLOSE_NOWRITE`, of
    /// a name or, without one, of the watched directory itself). The reads
    /// are told in their place where asked, and not at all where not.
    #[test]
    fn a_read_and_a_listing_are_told_in_their_place_only_where_asked() {
        let told = [
            event(EventFlags::CREATE, 0, Some("a")),
            event(EventFlags::CLOSE_NOWRITE, 0, Some("a")),
            event(EventFlags::CLOSE_NOWRITE | EventFlags::ISDIR, 0, Some("d")),
            event(EventFlags::CLOSE_NOWRITE | EventFlags::ISDIR, 0, None),
            event(EventFlags::DELETE, 0, Some("a")),
        ];
        assert_eq!(
            directory_changes(&told, Heard::Reads),
            [
                FileChange::Created(name("a")),
                FileChange::Read(name("a")),
                FileChange::Read(name("d")),
                FileChange::Listed,
                FileChange::Deleted(name("a")),
            ]
        );
        assert_eq!(
            directory_changes(&told, Heard::Changes),
            [
                FileChange::Created(name("a")),
                FileChange::Deleted(name("a"))
            ]
        );
    }

    /// Verifies: REQ-WATCH-11, REQ-WATCH-10. Technique: state-transition.
    /// Oracle: observation, inotify(7) (`IN_MASK_ADD`: what a second watch
    /// of a file asks is added to the first's, never put in its place). A
    /// directory watched with its reads and then once more without them --
    /// the kernel's one watch of it -- is told each file read and each
    /// listing by the first alone, the second telling the rest as before.
    #[test]
    fn a_second_watch_of_a_directory_neither_narrows_nor_shares_the_reads_of_the_first() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut reads = FileWatch::directory_with_reads(directory.path()).expect("watched");
        let mut names = FileWatch::directory(directory.path()).expect("watched");
        std::fs::write(directory.path().join("a"), b"a").expect("written");
        assert_eq!(
            std::fs::read(directory.path().join("a")).expect("read"),
            b"a"
        );
        drop(std::fs::read_dir(directory.path()).expect("listed"));
        std::fs::remove_file(directory.path().join("a")).expect("removed");
        let written = [
            FileChange::Created(name("a")),
            FileChange::Changed(name("a")),
            FileChange::ChangesDone(name("a")),
        ];
        let (told, _) = reads.dispatched().expect("dispatched");
        let mut asked = written.to_vec();
        asked.extend([
            FileChange::Read(name("a")),
            FileChange::Listed,
            FileChange::Deleted(name("a")),
        ]);
        assert_eq!(told, asked);
        let (told, _) = names.dispatched().expect("dispatched");
        let mut plain = written.to_vec();
        plain.push(FileChange::Deleted(name("a")));
        assert_eq!(told, plain);
    }

    /// Verifies: REQ-WATCH-12. Technique: partition -- each kind of event
    /// the kernel tells of a name, with the names alone asked and with
    /// every change. Oracle: inotify(7). A watch of the names alone tells
    /// a name made, removed or moved and nothing written, changed or closed
    /// -- what another watch of the directory may have asked the kernel
    /// for.
    #[test]
    fn a_watch_of_the_names_alone_tells_no_file_written_changed_or_closed() {
        let told = [
            event(EventFlags::CREATE, 0, Some("a")),
            event(EventFlags::MODIFY, 0, Some("a")),
            event(EventFlags::ATTRIB, 0, Some("a")),
            event(EventFlags::CLOSE_WRITE, 0, Some("a")),
            event(EventFlags::CLOSE_NOWRITE, 0, Some("a")),
            event(EventFlags::MOVED_FROM, 7, Some("a")),
            event(EventFlags::MOVED_TO, 7, Some("b")),
            event(EventFlags::DELETE, 0, Some("b")),
        ];
        assert_eq!(
            directory_changes(&told, Heard::Names),
            [
                FileChange::Created(name("a")),
                FileChange::Moved {
                    from: name("a"),
                    to: name("b")
                },
                FileChange::Deleted(name("b")),
            ]
        );
        assert_eq!(
            directory_changes(&told, Heard::Changes),
            [
                FileChange::Created(name("a")),
                FileChange::Changed(name("a")),
                FileChange::MetadataChanged(name("a")),
                FileChange::ChangesDone(name("a")),
                FileChange::Moved {
                    from: name("a"),
                    to: name("b")
                },
                FileChange::Deleted(name("b")),
            ]
        );
    }

    /// Verifies: REQ-WATCH-12, REQ-WATCH-11. Technique: state-transition.
    /// Oracle: observation, inotify(7) (`IN_MASK_ADD`). A directory watched
    /// for its names alone and then for every change -- the kernel's one
    /// watch of it, asked for both -- is told a file written by the second
    /// alone, the first telling its names as before.
    #[test]
    fn a_watch_of_the_names_beside_one_of_every_change_tells_its_names_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut names = FileWatch::directory_names(directory.path()).expect("watched");
        let mut every = FileWatch::directory(directory.path()).expect("watched");
        std::fs::write(directory.path().join("a"), b"a").expect("written");
        std::fs::remove_file(directory.path().join("a")).expect("removed");
        let (told, _) = names.dispatched().expect("dispatched");
        assert_eq!(
            told,
            [
                FileChange::Created(name("a")),
                FileChange::Deleted(name("a"))
            ]
        );
        let (told, _) = every.dispatched().expect("dispatched");
        assert_eq!(
            told,
            [
                FileChange::Created(name("a")),
                FileChange::Changed(name("a")),
                FileChange::ChangesDone(name("a")),
                FileChange::Deleted(name("a")),
            ]
        );
    }

    /// Verifies: REQ-WATCH-12. Technique: state-transition. Oracle:
    /// observation, poll(2) of the loop's descriptor. A file in a directory
    /// written a hundred times, as the kernel writes a control group's
    /// count at each refusal below it, wakes no loop whose watch of the
    /// directory asked for its names alone, and wakes one whose watch asked
    /// for every change.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of the event loop's own, beside the loop it holds to poll(2) (ci/owners.tsv, decision 0149)"
    )]
    fn a_file_written_again_and_again_wakes_no_loop_that_hears_the_names_alone() {
        use atomos_syscall::event::{PollFd, PollFlags};

        use crate::EventLoop;
        let directory = tempfile::tempdir().expect("a directory");
        let events = directory.path().join("pids.events");
        std::fs::write(&events, "max 0\n").expect("written");
        let woken = |watch: FileWatch| {
            let mut event_loop = EventLoop::<Vec<FileChange>>::new().expect("a loop");
            event_loop
                .handle()
                .insert_source(watch, |change, told: &mut Vec<FileChange>| {
                    told.push(change);
                })
                .expect("inserted");
            for refused in 1..=100 {
                std::fs::write(&events, format!("max {refused}\n")).expect("written");
            }
            let mut ready = [PollFd::new(&event_loop, PollFlags::IN)];
            let now = Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let woken = atomos_syscall::event::poll(&mut ready, Some(&now)).expect("polled");
            let mut told = Vec::new();
            event_loop
                .dispatch(Some(Duration::ZERO), &mut told)
                .expect("dispatched");
            (woken, told)
        };
        assert_eq!(
            woken(FileWatch::directory_names(directory.path()).expect("watched")),
            (0, Vec::new())
        );
        let (woken, told) = woken(FileWatch::directory(directory.path()).expect("watched"));
        assert_eq!(woken, 1);
        assert!(
            told.contains(&FileChange::Changed(name("pids.events"))),
            "{told:?}"
        );
    }

    /// Verifies: REQ-WATCH-4, REQ-WATCH-5. Technique: state-transition.
    /// Oracle: specification. A name's writes are told once until another
    /// change of the name, or the overflow, comes between.
    #[test]
    fn a_name_s_writes_are_told_once_until_another_change_of_it_comes_between() {
        let told = [
            event(EventFlags::MODIFY, 0, Some("a")),
            event(EventFlags::MODIFY, 0, Some("b")),
            event(EventFlags::MODIFY, 0, Some("a")),
            event(EventFlags::ATTRIB, 0, Some("a")),
            event(EventFlags::ATTRIB, 0, Some("b")),
            event(EventFlags::ATTRIB, 0, Some("a")),
            event(EventFlags::MODIFY, 0, Some("b")),
            event(EventFlags::CLOSE_WRITE, 0, Some("a")),
            event(EventFlags::MODIFY, 0, Some("a")),
            overflow(),
            event(EventFlags::MODIFY, 0, Some("a")),
        ];
        assert_eq!(
            bursts_told_once(directory_changes(&told, Heard::Changes)),
            [
                FileChange::Changed(name("a")),
                FileChange::Changed(name("b")),
                FileChange::MetadataChanged(name("a")),
                FileChange::MetadataChanged(name("b")),
                FileChange::Changed(name("b")),
                FileChange::ChangesDone(name("a")),
                FileChange::Changed(name("a")),
                FileChange::Lost,
                FileChange::Changed(name("a")),
            ]
        );
    }

    /// Verifies: REQ-WATCH-1, REQ-WATCH-8. Technique: state-transition.
    /// Oracle: specification. A rename's first half read alone is held
    /// until the queue is read empty, the renames are waited out once and
    /// what came meanwhile read: its second half then pairs with it, its
    /// lack makes it a name moved out, and a first half read only after the
    /// wait is held back for the next dispatch.
    #[test]
    fn a_rename_s_first_half_read_alone_is_settled_after_one_wait() {
        let from = |cookie, at: &str| event(EventFlags::MOVED_FROM, cookie, Some(at));
        let to = |cookie, at: &str| event(EventFlags::MOVED_TO, cookie, Some(at));
        let made = |at: &str| event(EventFlags::CREATE, 0, Some(at));
        let mut held = Vec::new();
        // Its second half came meanwhile.
        let paired = settled(
            &mut held,
            vec![(vec![from(1, "a")], true), (vec![to(1, "b")], true)],
            Some(true),
        );
        assert_eq!(
            paired,
            Ok(Settled {
                events: vec![from(1, "a"), to(1, "b")],
                lost: false,
            })
        );
        // None came: a name moved out.
        let moved_out = settled(
            &mut held,
            vec![(vec![from(2, "a")], true), (Vec::new(), true)],
            Some(true),
        );
        assert_eq!(
            moved_out.map(|settled| settled.events),
            Ok(vec![from(2, "a")])
        );
        // A first half read after the wait waits for the next dispatch,
        // with what came after it.
        let later = settled(
            &mut held,
            vec![
                (vec![from(3, "a")], true),
                (vec![made("x"), from(4, "x"), made("y")], true),
            ],
            Some(true),
        );
        assert_eq!(
            later.map(|settled| settled.events),
            Ok(vec![from(3, "a"), made("x")])
        );
        assert_eq!(held, [from(4, "x"), made("y")]);
        // There, read empty, it is waited out: none came.
        let next = settled(
            &mut held,
            vec![(Vec::new(), true), (Vec::new(), true)],
            Some(true),
        );
        assert_eq!(
            next.map(|settled| settled.events),
            Ok(vec![from(4, "x"), made("y")])
        );
        assert_eq!(held, []);
    }

    /// Verifies: REQ-WATCH-1, REQ-WATCH-5, REQ-WATCH-8. Technique:
    /// partition. Oracle: specification. A queue not read empty is left to
    /// the next dispatch from the first rename that may still be open; the
    /// overflow closes every rename before it;
    /// a wait that cannot be made, or more held back than its bound,
    /// settles everything with changes lost; and a read the kernel refuses
    /// is the dispatch's error.
    #[test]
    fn what_cannot_be_settled_is_held_back_or_told_as_changes_lost() {
        let from = |cookie, at: &str| event(EventFlags::MOVED_FROM, cookie, Some(at));
        let made = |at: &str| event(EventFlags::CREATE, 0, Some(at));
        let mut held = Vec::new();
        // Not read empty: no wait, and the rest held back.
        let unread = settled(
            &mut held,
            vec![(vec![made("a"), from(1, "b"), made("c")], false)],
            None,
        );
        assert_eq!(unread.map(|settled| settled.events), Ok(vec![made("a")]));
        assert_eq!(held, [from(1, "b"), made("c")]);
        held.clear();
        // Before the overflow, nothing is open.
        let overflowed = settled(
            &mut held,
            vec![(vec![from(1, "a"), overflow()], true)],
            None,
        );
        assert_eq!(
            overflowed.map(|settled| settled.events),
            Ok(vec![from(1, "a"), overflow()])
        );
        // A wait that cannot be made.
        let unwaited = settled(&mut held, vec![(vec![from(1, "a")], true)], Some(false));
        assert_eq!(
            unwaited,
            Ok(Settled {
                events: vec![from(1, "a")],
                lost: true,
            })
        );
        // More held back than the bound.
        held.extend(std::iter::repeat_n(made("x"), HELD));
        let overheld = settled(&mut held, vec![(vec![from(1, "a")], false)], None);
        assert_eq!(
            overheld.map(|settled| (settled.events.len(), settled.lost)),
            Ok((HELD + 1, true))
        );
        assert_eq!(held, []);
        // The kernel's refusal.
        let refused = settle(
            &mut held,
            |_| Err(Unreadable::Kernel(Errno::INVAL)),
            || true,
        );
        assert_eq!(refused, Err(Unreadable::Kernel(Errno::INVAL)));
    }

    /// Verifies: REQ-WATCH-3, REQ-WATCH-5, REQ-WATCH-6. Technique:
    /// state-transition. Oracle: specification. A file's watch tells what
    /// its name came to hold by the file's identity, once, where the first
    /// event of it was; what is written to it as it was told; nothing of
    /// another name and no look for it; the directory gone from its path
    /// as the end, and a look refused as changes lost.
    #[test]
    fn a_file_s_watch_tells_what_its_name_came_to_hold_by_its_identity() {
        let mut watched = Watched {
            name: name("f"),
            holds: None,
        };
        // Made, written: made first.
        let made = vec![
            at(FileChange::Created),
            at(FileChange::Changed),
            at(FileChange::ChangesDone),
        ];
        assert_eq!(told(&mut watched, made.clone(), file(1)), made);
        // Another renamed over it, then the two exchanged: replaced once.
        let renamed_over = vec![FileChange::Moved {
            from: name(".new"),
            to: name("f"),
        }];
        assert_eq!(
            told(&mut watched, renamed_over, file(2)),
            [at(FileChange::Replaced)]
        );
        let exchanged = vec![
            FileChange::Moved {
                from: name("e"),
                to: name("f"),
            },
            FileChange::Moved {
                from: name("f"),
                to: name("e"),
            },
        ];
        assert_eq!(
            told(&mut watched, exchanged, file(3)),
            [at(FileChange::Replaced)]
        );
        // Removed and made again on the inode number freed: another file
        // by its birth, replaced.
        let again = vec![at(FileChange::Deleted), at(FileChange::Created)];
        assert_eq!(
            told(&mut watched, again, born(3, 1)),
            [at(FileChange::Replaced)]
        );
        // Moved away and back: the file told, nothing.
        let back = vec![
            FileChange::Moved {
                from: name("f"),
                to: name("g"),
            },
            FileChange::Moved {
                from: name("g"),
                to: name("f"),
            },
        ];
        assert_eq!(told(&mut watched, back, born(3, 1)), []);
        // Written, then renamed away: written, then moved where it went.
        let away = vec![
            at(FileChange::Changed),
            FileChange::Moved {
                from: name("f"),
                to: name("g"),
            },
        ];
        assert_eq!(
            told(&mut watched, away, Held::Nothing),
            [
                at(FileChange::Changed),
                FileChange::Moved {
                    from: name("f"),
                    to: name("g"),
                },
            ]
        );
        // Made and removed between two dispatches: nothing it holds.
        let brief = vec![at(FileChange::Created), at(FileChange::Deleted)];
        assert_eq!(told(&mut watched, brief, Held::Nothing), []);
    }

    /// Verifies: REQ-WATCH-3. Technique: state-transition, a look ahead of
    /// the events not read yet. Oracle: specification. What a look saw
    /// ahead is told once: the events that come after it tell nothing
    /// more, and a rename away is told as a move where its events are read,
    /// never as a removal by a look ahead of them.
    #[test]
    fn a_look_ahead_of_the_events_tells_each_change_once() {
        let mut watched = Watched {
            name: name("f"),
            holds: None,
        };
        assert_eq!(
            told(&mut watched, vec![at(FileChange::Created)], file(1)),
            [at(FileChange::Created)]
        );
        // Written, with its removal and a new file queued unread: written,
        // and no look.
        let written = vec![at(FileChange::Changed), at(FileChange::ChangesDone)];
        assert_eq!(
            watched.told(written.clone(), |_| unreachable!("no look for a write")),
            written
        );
        // The removal read alone, the look seeing the new file: replaced;
        // the new file's events then, nothing.
        assert_eq!(
            told(&mut watched, vec![at(FileChange::Deleted)], file(2)),
            [at(FileChange::Replaced)]
        );
        assert_eq!(
            told(&mut watched, vec![at(FileChange::Created)], file(2)),
            []
        );
        // A rename away whose events come after a write: moved, once.
        assert_eq!(
            watched.told(vec![at(FileChange::Changed)], |_| unreachable!(
                "no look for a write"
            )),
            [at(FileChange::Changed)]
        );
        let away = FileChange::Moved {
            from: name("f"),
            to: name("g"),
        };
        assert_eq!(
            told(&mut watched, vec![away.clone()], Held::Nothing),
            std::slice::from_ref(&away)
        );
        // Made and moved away, the look ahead of the move: nothing it
        // holds, and nothing when the move is read.
        assert_eq!(
            told(&mut watched, vec![at(FileChange::Created)], Held::Nothing),
            []
        );
        assert_eq!(told(&mut watched, vec![away], Held::Nothing), []);
    }

    /// Verifies: REQ-WATCH-3, REQ-WATCH-5, REQ-WATCH-6. Technique:
    /// partition. Oracle: specification. A file's watch looks only where a
    /// change of its name or the overflow says to, tells what a look after
    /// the overflow found after it, ends where its directory is gone from
    /// its path, and tells a look refused as changes lost, once.
    #[test]
    fn a_file_s_watch_looks_only_when_told_and_says_what_it_cannot_know() {
        let mut watched = Watched {
            name: name("f"),
            holds: None,
        };
        // Another name's changes: nothing, and no look.
        let others = vec![FileChange::Created(name("other"))];
        assert_eq!(
            watched.told(others, |_| unreachable!("no look for another name")),
            []
        );
        // After the overflow, a file found: made, after it; none found:
        // removed, after it.
        assert_eq!(
            told(&mut watched, vec![FileChange::Lost], file(5)),
            [FileChange::Lost, at(FileChange::Created)]
        );
        assert_eq!(
            told(&mut watched, vec![FileChange::Lost], Held::Nothing),
            [FileChange::Lost, at(FileChange::Deleted)]
        );
        // The end, with no look; the directory gone from its path; a look
        // refused, said once.
        assert_eq!(
            watched.told(vec![FileChange::Ended], |_| unreachable!(
                "no look after the end"
            )),
            [FileChange::Ended]
        );
        assert_eq!(
            told(&mut watched, vec![at(FileChange::Created)], Held::Moved),
            [FileChange::Ended]
        );
        assert_eq!(
            told(
                &mut watched,
                vec![at(FileChange::Changed), at(FileChange::Created)],
                Held::Unknown
            ),
            [at(FileChange::Changed), FileChange::Lost]
        );
        assert_eq!(
            told(&mut watched, vec![FileChange::Lost], Held::Unknown),
            [FileChange::Lost]
        );
    }

    /// Verifies: REQ-WATCH-3, REQ-WATCH-6. Technique: partition. Oracle:
    /// observation. A look at a name through the directory's path finds
    /// its file or none; the path naming another directory, or none, is
    /// the directory gone; a name the kernel cannot look up is unknown.
    /// The wait for renames is made through the path alike.
    #[test]
    fn a_look_goes_through_the_path_only_where_it_still_names_the_directory() {
        let root = tempfile::tempdir().expect("a directory");
        let path = root.path().join("watched");
        std::fs::create_dir(&path).expect("made");
        std::fs::write(path.join("f"), b"").expect("made");
        let found = Identity::at(CWD, &path, AtFlags::empty()).expect("its status");
        let directory = Directory {
            path: path.clone(),
            identity: found,
        };
        let held = Identity::at(CWD, path.join("f"), AtFlags::empty()).expect("its status");
        assert_eq!(directory.held("f".as_ref()), Held::File(held));
        assert_eq!(directory.held("none".as_ref()), Held::Nothing);
        // Empty, its entries are still read, and the renames waited out.
        std::fs::create_dir(path.join("empty")).expect("made");
        let empty = Directory {
            path: path.join("empty"),
            identity: Identity::at(CWD, path.join("empty"), AtFlags::empty()).expect("found"),
        };
        assert!(empty.renames_waited_out());
        std::fs::remove_dir(path.join("empty")).expect("removed");
        assert_eq!(directory.held("n".repeat(300).as_ref()), Held::Unknown);
        assert!(directory.renames_waited_out());
        // Another directory at its path, and none.
        std::fs::remove_file(path.join("f")).expect("removed");
        std::fs::remove_dir(&path).expect("removed");
        assert_eq!(directory.held("f".as_ref()), Held::Moved);
        assert!(!directory.renames_waited_out());
        std::fs::create_dir(&path).expect("made again");
        assert_eq!(directory.held("f".as_ref()), Held::Moved);
        assert!(!directory.renames_waited_out());
        // A path the kernel cannot look up.
        let unreadable = Directory {
            path: root.path().join("n".repeat(300)),
            identity: found,
        };
        assert_eq!(unreadable.held("f".as_ref()), Held::Unknown);
        assert!(!unreadable.renames_waited_out());
    }

    /// Verifies: REQ-WATCH-8. Technique: state-transition. Oracle:
    /// observation. The watch is ready under the tokens it was last
    /// registered with -- its inotify descriptor's, and its wakeup's --,
    /// hands its changes for those alone, wakes itself where it held some
    /// back, and is not ready once unregistered.
    #[test]
    fn a_watch_is_registered_renumbered_and_woken_as_its_two_descriptors() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut poll = Poll::new().expect("a poll");
        let mut watch = FileWatch::directory(directory.path()).expect("watched");
        assert!(format!("{watch:?}").starts_with("FileWatch"));
        watch
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        assert_eq!(ready(&mut poll), []);
        std::fs::write(directory.path().join("made"), b"").expect("made");
        assert_eq!(ready(&mut poll), [Token::first(1, 0)]);
        watch
            .reregister(&mut poll, &mut tokens(2))
            .expect("renumbered");
        let mut renumbered = tokens(2);
        let (inotify, wakeup) = (
            renumbered.token().expect("its first"),
            renumbered.token().expect("its second"),
        );
        assert_eq!(ready(&mut poll), [inotify]);
        let mut told = Vec::new();
        let others = watch.process_events(READABLE, Token::first(1, 0), |change| told.push(change));
        assert_eq!((others.ok(), told.len()), (Some(PostAction::Continue), 0));
        let ours = watch.process_events(READABLE, inotify, |change| told.push(change));
        assert_eq!(ours.ok(), Some(PostAction::Continue));
        assert_eq!(
            told,
            [
                FileChange::Created(name("made")),
                FileChange::ChangesDone(name("made")),
            ]
        );
        // A first half held back wakes the watch, which settles it.
        watch
            .held
            .push(event(EventFlags::MOVED_FROM, 1, Some("away")));
        watch.wake.ping();
        assert_eq!(ready(&mut poll), [wakeup]);
        told.clear();
        let woken = watch.process_events(READABLE, wakeup, |change| told.push(change));
        assert_eq!(woken.ok(), Some(PostAction::Continue));
        assert_eq!(told, [FileChange::Deleted(name("away"))]);
        assert_eq!(ready(&mut poll), []);
        watch.unregister(&mut poll).expect("unregistered");
        std::fs::write(directory.path().join("unheard"), b"").expect("made");
        watch.wake.ping();
        assert_eq!(ready(&mut poll), []);
    }

    /// Verifies: REQ-WATCH-8, REQ-WATCH-2. Technique: boundary, a queue
    /// longer than one dispatch reads. Oracle: observation. A name moved
    /// out of the directory before more changes than a dispatch reads is
    /// held back with them and the watch wakes itself; the dispatches after
    /// tell it moved out, then every change after it, in their order.
    #[test]
    fn a_first_half_left_open_by_a_long_queue_is_held_and_settled_after_a_wakeup() {
        let root = tempfile::tempdir().expect("a directory");
        let (watched, beside) = (root.path().join("watched"), root.path().join("beside"));
        std::fs::create_dir(&watched).expect("made");
        std::fs::create_dir(&beside).expect("made");
        std::fs::write(watched.join("a"), b"").expect("made");
        let mut watch = FileWatch::directory(&watched).expect("watched");
        replacement::moved(
            Name::path(&watched.join("a")),
            Name::path(&beside.join("a")),
            Existing::Refused,
        )
        .expect("moved out");
        // Each event at least 32 bytes: more than one dispatch's reads.
        let many = super::super::instance::READ * super::super::instance::READS / 32 + 1;
        for number in 0..many {
            std::fs::create_dir(watched.join(format!("{number:015}"))).expect("made");
        }
        let (first, ended) = watch.dispatched().expect("dispatched");
        assert_eq!((first, ended), (Vec::new(), false));
        assert_ne!(watch.held.len(), 0);
        let mut poll = Poll::new().expect("a poll");
        watch
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        let mut registered = tokens(1);
        let (_, wakeup) = (
            registered.token().expect("its first"),
            registered.token().expect("its second"),
        );
        assert!(ready(&mut poll).contains(&wakeup));
        let mut told = Vec::new();
        while told.len() < many + 1 {
            let (changes, _) = watch.dispatched().expect("dispatched");
            assert!(!changes.is_empty(), "{} told", told.len());
            told.extend(changes);
        }
        assert_eq!(told[0], FileChange::Deleted(name("a")));
        for (number, change) in told[1..].iter().enumerate() {
            assert_eq!(change, &FileChange::Created(name(&format!("{number:015}"))));
        }
        assert_eq!(watch.held.len(), 0);
    }

    /// Verifies: REQ-WATCH-6, REQ-WATCH-5, REQ-WATCH-1. Technique:
    /// state-transition. Oracle: observation. A rename held back whose
    /// directory is removed before it can be waited out is told with the
    /// directory's end, and no changes lost after the end; one whose
    /// directory goes on, moved with the directory above it so that its
    /// path names nothing, is told with changes lost, and the watch goes
    /// on.
    #[test]
    fn a_rename_that_cannot_be_waited_out_ends_with_the_directory_or_is_told_lost() {
        let root = tempfile::tempdir().expect("a directory");
        let path = root.path().join("watched");
        std::fs::create_dir(&path).expect("made");
        let mut watch = FileWatch::directory(&path).expect("watched");
        watch
            .held
            .push(event(EventFlags::MOVED_FROM, 1, Some("away")));
        std::fs::remove_dir(&path).expect("removed");
        assert_eq!(
            watch.dispatched().ok(),
            Some((
                vec![FileChange::Deleted(name("away")), FileChange::Ended],
                true
            ))
        );
        // A watch that cannot wait, its directory there: changes lost.
        let above = root.path().join("above");
        let inner = above.join("watched");
        std::fs::create_dir_all(&inner).expect("made");
        let mut moved = FileWatch::directory(&inner).expect("watched");
        moved
            .held
            .push(event(EventFlags::MOVED_FROM, 1, Some("away")));
        replacement::moved(
            Name::path(&above),
            Name::path(&root.path().join("elsewhere")),
            Existing::Refused,
        )
        .expect("moved");
        assert_eq!(
            moved.dispatched().ok(),
            Some((
                vec![FileChange::Deleted(name("away")), FileChange::Lost],
                false
            ))
        );
    }
}
