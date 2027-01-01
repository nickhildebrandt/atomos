// SPDX-License-Identifier: Apache-2.0

//! A copy, step by step, each step recorded before it counts (decision
//! 0335):
//!
//! 1. **Before a byte is written**, the destination is a folder, each
//!    source's identity is taken -- and recorded, once -- and, where the
//!    person chose not to replace, no source's name is taken where it
//!    goes. The sources are walked once to count them: a device, a pipe or
//!    a socket fails the copy here, and so does the destination inside a
//!    source.
//! 2. **Each source is written beneath a staging name** in the
//!    destination, `.atomos-partial-<token>-<n>`, hidden, at the names it
//!    will have: the walk's order -- names sorted bytewise in each folder
//!    -- numbers every item, and a checkpoint says how many are complete
//!    and how far the next is. A barrier, every [`BARRIER`] while it
//!    writes, puts all that is written on the disk (`syncfs(2)`, one call
//!    for every file, never an `fsync(2)` each) and then records the
//!    checkpoint. Files are copied by [`Settings::streams`] at once.
//! 3. **Once every item is written**, each folder is given its own
//!    permissions and times, deepest first, a last barrier runs and the
//!    staged roots are recorded with their inodes: this is "writing to the
//!    device", the work's finishing phase (GNOME's Nautilus says 100 %
//!    while the data is still in memory, issue 3470).
//! 4. **Each root is published** by one rename to its own name, which
//!    takes no name that is taken (`RENAME_NOREPLACE`); where the person
//!    chose to replace, the two swap at once (`RENAME_EXCHANGE`) and what
//!    was replaced, now under the staging name, is removed. A staging name
//!    that holds another inode than the root recorded there is such a
//!    replaced item, and a staging name that holds nothing is published:
//!    so publishing again after any interruption finds what is done. A
//!    last barrier, and the work is recorded as published and finished.
//!
//! **What never happens**: an item under its own name that is not whole,
//! the source given up before its copy is (a move's later concern), or a
//! replaced item gone before its replacement has its name.
//!
//! **Going on.** A resumption trusts no item before the checkpoint
//! blindly -- the sources may have changed beneath their roots while the
//! work waited: an item is passed over only where its copy is there and,
//! for a file, has the source's size and modification time, which the
//! copy gives a file only once it is whole (`rsync(1)`'s quick check);
//! anything else is written again. The file the checkpoint was in the
//! middle of goes on from where it was only where its copy holds that
//! much and was written after the source last changed.
//!
//! **Ending.** A failure or a cancel is recorded first, and only then is
//! the staging removed, so that a journal never says less than the disk
//! holds: a removal that fails is said ([`End::Left`]), and the journal
//! stays until one succeeds. A stop in order -- the session ending --
//! records the interruption at once, putting nothing more on the disk
//! first, so that it ends within the service manager's time: the last
//! checkpoint stands, its staging kept for the resumption.

use std::ffi::OsString;
use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, PoisonError, mpsc};
use std::time::Duration;

use atomos_confinement::parent::Wake;

use crate::journal::{Boot, Cause, Checkpoint, Identities, Identity, Outcome, Record};
use crate::recovery::{Phase, State};
use crate::storage::{Copied, Entry, Kind, Rename, Storage};
use crate::work::{self, Conflict, Copy, Work};

/// How long the barrier waits between two checkpoints while a copy
/// writes (operations-robustness §10, measured again on ZFS by roadmap
/// M12.88's measurements).
pub const BARRIER: Duration = Duration::from_secs(5);

/// How many files wait for a stream at the most, each.
const WAITING: usize = 4;

/// How a copy runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// How many files are copied at once.
    pub streams: NonZeroUsize,
    /// How long the barrier waits between two checkpoints; none takes a
    /// checkpoint only at a stop.
    pub barrier: Option<Duration>,
}

/// What the service holds of a running piece of work: how far it is, and
/// the person's cancel and the session's stop -- each of which rings its
/// wake, so that the service's wait for its helper's report ends and hands
/// it on at once (`running`).
#[derive(Debug, Default)]
pub struct Control {
    wake: Wake,
    cancelled: AtomicBool,
    stopping: AtomicBool,
    done: AtomicU64,
    total: AtomicU64,
    finishing: AtomicBool,
}

/// How far a piece of work is, as the app shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Progress {
    /// The bytes written.
    pub done: u64,
    /// The bytes to write, once they are counted.
    pub total: u64,
    /// Whether every byte is written and the work is putting it on the
    /// disk and giving it its names.
    pub finishing: bool,
}

impl Control {
    /// The person cancelled the work: it ends at its next step, and what it
    /// wrote is removed.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.wake.ring();
    }

    /// The session ends: the work stops at its next step, its staging kept.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.wake.ring();
    }

    /// The wake its cancel and its stop ring, after each is set.
    #[must_use]
    pub const fn wake(&self) -> &Wake {
        &self.wake
    }

    /// How far it is.
    #[must_use]
    pub fn progress(&self) -> Progress {
        Progress {
            // Ordering: Relaxed -- progress figures the app shows, each
            // read alone; no other memory is published through them.
            done: self.done.load(Ordering::Relaxed),
            // Ordering: Relaxed -- as `done`.
            total: self.total.load(Ordering::Relaxed),
            // Ordering: Relaxed -- as `done`; the work's end is said by
            // its own record, never by this.
            finishing: self.finishing.load(Ordering::Relaxed),
        }
    }

    /// How far a piece of work found in its journal was: `done` bytes on
    /// the disk.
    pub fn restored(&self, done: u64) {
        // Ordering: Relaxed -- a progress figure the app shows, read alone;
        // no other memory is published through it.
        self.done.store(done, Ordering::Relaxed);
    }

    /// How far a run in another process said it is.
    pub fn report(&self, progress: Progress) {
        // Ordering: Relaxed -- progress figures the app shows, each read
        // alone; no other memory is published through them.
        self.done.store(progress.done, Ordering::Relaxed);
        // Ordering: Relaxed -- as `done`.
        self.total.store(progress.total, Ordering::Relaxed);
        // Ordering: Relaxed -- as `done`.
        self.finishing.store(progress.finishing, Ordering::Relaxed);
    }

    /// Whether the person cancelled the work.
    #[must_use]
    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Whether the session ends.
    #[must_use]
    pub fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }
}

atomos_error::error! {
    /// Why a copy failed: said whole, it is what its journal records.
    #[derive(Debug)]
    pub enum Error {
        /// A call on the disk failed while the copy was `doing` something.
        #[error("{doing}")]
        Disk {
            /// What the copy was doing.
            doing: String,
            /// What the kernel said.
            #[source]
            source: io::Error,
        },
        /// The destination is no folder.
        #[error("{} is no folder", .0.display())]
        NoFolder(PathBuf),
        /// The destination handed is another folder than the copy began in.
        #[error("{} is another folder than the copy began in", .0.display())]
        AnotherFolder(PathBuf),
        /// A source changed since the copy began.
        #[error("{} changed since the copy began", .0.display())]
        Changed(PathBuf),
        /// A source's name is taken where it goes, and the person chose not to
        /// replace.
        #[error("{} exists already", .0.display())]
        Exists(PathBuf),
        /// The destination is inside a source, which is copied into it.
        #[error("{} is inside {}, which is copied into it", destination.display(), copied.display())]
        Inside {
            /// The destination.
            destination: PathBuf,
            /// The folder of a source that holds it.
            copied: PathBuf,
        },
        /// A device, a pipe or a socket, which is not copied.
        #[error("{} is a device, a pipe or a socket, which is not copied", .0.display())]
        Unlike(PathBuf),
        /// A name taken by another while the copy was written, which the
        /// person chose not to replace.
        #[error("{} was taken while the copy was written", .0.display())]
        Taken(PathBuf),
        /// A file's name holding an empty file, which this copy may have made
        /// itself before it was cut off between the making and its record:
        /// kept, as nothing proves it the copy's own, and named, for the
        /// person to remove.
        #[error(
            "{} holds an empty file this copy may have made before it was cut off; it is kept, as \
             nothing proves it the copy's own: remove it and copy again", .0.display()
        )]
        Unproven(PathBuf),
    }
}

/// How a run of a piece of work ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// The work ended.
    Ended(Outcome),
    /// The work stopped in order, to go on later.
    Interrupted,
    /// The work had ended, and what it staged could not be removed: why.
    /// Its journal stays, and the person is shown the work.
    Left(String),
}

/// What a run needs.
#[derive(Debug)]
pub struct Task<'a, S: ?Sized> {
    /// The files.
    pub storage: &'a S,
    /// The work's journal.
    pub journal: &'a Path,
    /// What the journal says of it.
    pub state: &'a State,
    /// The boot it runs in.
    pub boot: Boot,
    /// The service's hold on it.
    pub control: &'a Control,
    /// How it runs.
    pub settings: Settings,
}

/// The work `task` names, run from where its journal says it is: after an
/// interruption where `resumed` says so -- by the service itself or by
/// the person -- which is recorded first, but for an ended work, whose
/// staging alone is removed and whose journal ends with its end.
#[must_use]
pub fn run<S: Storage + ?Sized>(task: &Task<'_, S>, resumed: Option<bool>) -> End {
    let Work {
        kind: work::Kind::Copy(copy),
        ..
    } = &task.state.work;
    let copier = Copier { task, copy };
    // An ended work goes on to nothing: its end is the last record of its
    // journal, which the reader holds the journal to (`journal::read`).
    if let Some(automatic) = resumed
        && !matches!(task.state.phase, Phase::Ended(_))
    {
        let record = Record::Resumed {
            automatic,
            boot: task.boot,
        };
        if let Err(error) = copier.append(&record) {
            // Nothing recorded, nothing done: the journal still says the
            // work waits.
            return End::Ended(failed(&error));
        }
    }
    match &task.state.phase {
        Phase::Ended(outcome) => match copier.clean() {
            Ok(()) => End::Ended(outcome.clone()),
            Err(error) => End::Left(atomos_error::said(&error)),
        },
        Phase::Published => copier.finish(Outcome::Finished),
        Phase::Staged(inodes) => copier.publish(inodes),
        Phase::Writing(checkpoint) => copier.write(*checkpoint),
    }
}

/// A copy being run.
struct Copier<'a, S: ?Sized> {
    task: &'a Task<'a, S>,
    copy: &'a Copy,
}

/// One item of the walk.
#[derive(Debug)]
struct Item {
    /// Its number in the walk's order.
    index: u64,
    /// Where it is.
    from: PathBuf,
    /// Where it is written: beneath its root's staging name.
    to: PathBuf,
    /// What it is.
    entry: Entry,
}

/// What a run shares among its threads.
struct Shared {
    /// Whether each file is synced as it is complete, where one sync of
    /// the destination's file system does not put every file on the disk.
    each: bool,
    tracker: Mutex<Tracker>,
    /// Why it failed, where it did: the first failure alone.
    failure: Mutex<Option<Error>>,
    /// Whether the walk and every stream are done, for the barrier.
    finished: (Mutex<bool>, Condvar),
}

impl<S: Storage + ?Sized> Copier<'_, S> {
    /// The staging name of root `root`.
    fn staging(&self, root: usize) -> PathBuf {
        self.copy.destination.join(format!(
            ".atomos-partial-{:016x}-{root}",
            self.task.state.token
        ))
    }

    /// The name root `root` is published under.
    fn published(&self, root: usize) -> PathBuf {
        let name = self.copy.sources[root]
            .file_name()
            .map_or_else(OsString::new, ToOwned::to_owned);
        self.copy.destination.join(name)
    }

    fn append(&self, record: &Record) -> Result<(), Error> {
        record
            .framed()
            .map_err(io::Error::other)
            .and_then(|framed| self.task.storage.append(self.task.journal, &framed))
            .map_err(|error| disk("recording the work's step in its journal".to_owned(), error))
    }

    /// The work ended as `outcome`, recorded, and its staging removed where
    /// it did not finish.
    fn finish(&self, outcome: Outcome) -> End {
        if let Err(error) = self.append(&Record::Ended(outcome.clone())) {
            // The journal says less: the staging stays for the next start.
            return End::Ended(failed(&error));
        }
        match self.clean() {
            Ok(()) => End::Ended(outcome),
            Err(error) => End::Left(atomos_error::said(&error)),
        }
    }

    /// Every staging name removed, and every empty file a run made under
    /// a root's name and a crash left there: what is left there of an
    /// ended work, in the folder it began in alone -- another one handed
    /// is refused.
    fn clean(&self) -> Result<(), Error> {
        let storage = self.task.storage;
        let destination = &self.copy.destination;
        if let Some(recorded) = &self.task.state.identities {
            let handed = storage
                .identity(destination)
                .map_err(|error| disk(format!("reading {}", destination.display()), error))?;
            if !recorded.destination.same_folder(&handed) {
                return Err(Error::AnotherFolder(destination.clone()));
            }
        }
        for root in 0..self.copy.sources.len() {
            let staging = self.staging(root);
            match storage.remove(&staging) {
                // Nothing is staged beneath what is no folder.
                Err(error) if error.kind() == io::ErrorKind::NotADirectory => {}
                removed => removed
                    .map_err(|error| disk(format!("removing {}", staging.display()), error))?,
            }
            self.unclaimed(root)?;
        }
        Ok(())
    }

    /// The work written from `checkpoint` on, then published.
    fn write(&self, checkpoint: Checkpoint) -> End {
        match self.prepared() {
            Ok(total) => {
                // Ordering: Relaxed -- progress figures the app shows, each
                // read alone; no other memory is published through them.
                self.task.control.total.store(total, Ordering::Relaxed);
                // Ordering: Relaxed -- as `total`.
                self.task
                    .control
                    .done
                    .store(checkpoint.bytes, Ordering::Relaxed);
                self.written(checkpoint)
            }
            Err(error) => self.finish(failed(&error)),
        }
    }

    /// Step 1: the destination, the sources' identities and names, and the
    /// bytes to write, counted.
    fn prepared(&self) -> Result<u64, Error> {
        let storage = self.task.storage;
        let destination = &self.copy.destination;
        let folder = storage
            .entry(destination)
            .map_err(|error| disk(format!("reading {}", destination.display()), error))?;
        if folder.kind != Kind::Folder {
            return Err(Error::NoFolder(destination.clone()));
        }
        let identities = Identities {
            sources: self
                .copy
                .sources
                .iter()
                .map(|source| {
                    storage
                        .identity(source)
                        .map_err(|error| disk(format!("reading {}", source.display()), error))
                })
                .collect::<Result<Vec<Identity>, Error>>()?,
            destination: storage
                .identity(destination)
                .map_err(|error| disk(format!("reading {}", destination.display()), error))?,
        };
        if let Some(recorded) = &self.task.state.identities {
            // Handed again after an interruption: the same folder, and
            // sources as they were.
            if !recorded.destination.same_folder(&identities.destination) {
                return Err(Error::AnotherFolder(destination.clone()));
            }
            if let Some((source, _)) = self
                .copy
                .sources
                .iter()
                .zip(recorded.sources.iter().zip(&identities.sources))
                .find(|(_, (then, now))| then != now)
            {
                return Err(Error::Changed(source.clone()));
            }
        } else {
            if self.copy.conflict == Conflict::Refuse {
                for root in 0..self.copy.sources.len() {
                    let published = self.published(root);
                    if storage.entry(&published).is_ok() {
                        return Err(Error::Exists(published));
                    }
                }
            }
            self.append(&Record::Identified(identities))?;
        }
        let mut total = 0_u64;
        for item in self.walk() {
            if self.task.control.stopping() || self.task.control.cancelled() {
                // Counted no further: the run ends as `written` finds it.
                break;
            }
            let item = item?;
            match item.entry.kind {
                Kind::File => total = total.saturating_add(item.entry.size),
                Kind::Folder
                    if (item.entry.device, item.entry.inode) == (folder.device, folder.inode) =>
                {
                    return Err(Error::Inside {
                        destination: destination.clone(),
                        copied: item.from,
                    });
                }
                Kind::Other => {
                    return Err(Error::Unlike(item.from));
                }
                Kind::Folder | Kind::Link => {}
            }
        }
        Ok(total)
    }

    /// The sources' items, in the walk's order.
    fn walk(&self) -> Walk<'_, S> {
        Walk {
            storage: self.task.storage,
            roots: self
                .copy
                .sources
                .iter()
                .enumerate()
                .map(|(root, source)| (source.clone(), self.staging(root)))
                .collect::<Vec<_>>()
                .into_iter(),
            stack: Vec::new(),
            index: 0,
        }
    }

    /// Steps 2 and 3: every item from `checkpoint` on written, by the walk
    /// and the streams, the barrier beside them.
    fn written(&self, checkpoint: Checkpoint) -> End {
        let destination = &self.copy.destination;
        let each = match self.task.storage.syncs_whole(destination) {
            Ok(whole) => !whole,
            Err(error) => {
                let error = disk(format!("reading {}", destination.display()), error);
                return self.finish(failed(&error));
            }
        };
        let shared = Shared {
            each,
            tracker: Mutex::new(Tracker::from(checkpoint)),
            failure: Mutex::new(None),
            finished: (Mutex::new(false), Condvar::new()),
        };
        let mut folders = Vec::new();
        let streams = self.task.settings.streams.get();
        let (sender, receiver) = mpsc::sync_channel::<(Item, u64)>(streams * WAITING);
        let receiver = Mutex::new(receiver);
        std::thread::scope(|scope| {
            scope.spawn(|| self.barrier(&shared));
            if streams == 1 {
                drop(sender);
                self.walked(&shared, checkpoint, &mut folders, &mut |item, offset| {
                    self.copied(&shared, &item, offset);
                });
            } else {
                let stream = || {
                    while let Ok((item, offset)) = lock(&receiver).recv() {
                        self.copied(&shared, &item, offset);
                    }
                };
                for _ in 0..streams {
                    scope.spawn(stream);
                }
                self.walked(&shared, checkpoint, &mut folders, &mut |item, offset| {
                    // A stream that is gone gave up after a failure.
                    let _ = sender.send((item, offset));
                });
                drop(sender);
            }
            // The scope joins the streams first; the barrier waits for this.
            let (lock_finished, signal) = &shared.finished;
            *lock(lock_finished) = true;
            signal.notify_all();
        });
        let control = self.task.control;
        if control.cancelled() {
            return self.finish(Outcome::Cancelled);
        }
        if let Some(error) = lock(&shared.failure).take() {
            return self.finish(failed(&error));
        }
        if control.stopping() {
            // At once: a sync to a slow stick could outlast the service
            // manager's patience, and the checkpoint before stands.
            let _ = self.append(&Record::Interrupted(Cause::SessionEnd));
            return End::Interrupted;
        }
        // Ordering: Relaxed -- a progress figure the app shows; the work's
        // end is said by its own record, never by this.
        control.finishing.store(true, Ordering::Relaxed);
        match self.staged(&folders) {
            Ok(inodes) if control.cancelled() => {
                drop(inodes);
                self.finish(Outcome::Cancelled)
            }
            Ok(inodes) => match self.append(&Record::Staged(inodes.clone())) {
                Ok(()) => self.publish(&inodes),
                Err(error) => self.finish(failed(&error)),
            },
            Err(error) => self.finish(failed(&error)),
        }
    }

    /// The walk from `checkpoint` on: folders and links made by the walk
    /// itself, files handed to `file` with the offset they go on from;
    /// every folder noted in `folders`, to be kept once all is written.
    fn walked(
        &self,
        shared: &Shared,
        checkpoint: Checkpoint,
        folders: &mut Vec<(PathBuf, Entry)>,
        file: &mut dyn FnMut(Item, u64),
    ) {
        let storage = self.task.storage;
        let resuming = self.task.state.identities.is_some();
        for item in self.walk() {
            if self.halted(shared) {
                return;
            }
            let item = match item {
                Ok(item) => item,
                Err(error) => return fail(shared, error),
            };
            if item.entry.kind == Kind::Folder {
                folders.push((item.to.clone(), item.entry));
            }
            // A resumption passes over what is whole, and writes the rest.
            let whole = resuming && self.whole(&item);
            let made = match item.entry.kind {
                // Its own permissions come once all is written, which an
                // interrupted step 3 may have given it already.
                Kind::Folder if whole => storage.keep(
                    &item.to,
                    &Entry {
                        permissions: 0o700,
                        ..item.entry
                    },
                ),
                _ if whole => Ok(()),
                Kind::Folder if resuming => storage
                    .remove(&item.to)
                    .and_then(|()| storage.make_folder(&item.to)),
                Kind::Folder => storage.make_folder(&item.to),
                Kind::Link => storage
                    .link_target(&item.from)
                    .and_then(|target| {
                        storage.remove(&item.to)?;
                        storage.make_link(&target, &item.to)
                    })
                    .and_then(|()| storage.keep(&item.to, &item.entry)),
                // An item that became a device, a pipe or a socket since
                // it was counted is refused by the copy as it opens it.
                Kind::File | Kind::Other => {
                    let offset = if item.index == checkpoint.items
                        && self.goes_on(&item, checkpoint.offset)
                    {
                        checkpoint.offset
                    } else {
                        0
                    };
                    file(item, offset);
                    continue;
                }
            };
            let written = item.index >= checkpoint.items;
            let bytes = if item.entry.kind == Kind::File {
                item.entry.size
            } else {
                0
            };
            match made {
                Ok(()) if written => {
                    let control = self.task.control;
                    // Ordering: Relaxed -- a progress count the app shows; the
                    // read-modify-write alone keeps every addition.
                    control.done.fetch_add(bytes, Ordering::Relaxed);
                    lock(&shared.tracker).complete(item.index, bytes);
                }
                Ok(()) => {}
                Err(error) => {
                    return fail(
                        shared,
                        disk(format!("copying {}", item.from.display()), error),
                    );
                }
            }
        }
    }

    /// Whether `item`'s copy is there as a whole one is left: a folder, a
    /// link to the same target, or a file of the source's size,
    /// permissions and modification time, which a copy is given only once
    /// it is whole.
    fn whole(&self, item: &Item) -> bool {
        let storage = self.task.storage;
        let Ok(copy) = storage.entry(&item.to) else {
            return false;
        };
        copy.kind == item.entry.kind
            && match item.entry.kind {
                Kind::Folder => true,
                Kind::Link => {
                    matches!(
                        (storage.link_target(&item.to), storage.link_target(&item.from)),
                        (Ok(copy), Ok(source)) if copy == source
                    )
                }
                Kind::File | Kind::Other => {
                    (copy.size, copy.permissions, copy.modified)
                        == (item.entry.size, item.entry.permissions, item.entry.modified)
                }
            }
    }

    /// Whether the file `item`, which the checkpoint was in the middle of,
    /// goes on from `offset`: its copy holds that much, written after the
    /// source last changed.
    fn goes_on(&self, item: &Item, offset: u64) -> bool {
        offset > 0
            && self.task.storage.entry(&item.to).is_ok_and(|copy| {
                copy.kind == Kind::File
                    && copy.size >= offset
                    && copy.modified > item.entry.modified
            })
    }

    /// The file `item` copied from `offset` on, and kept.
    fn copied(&self, shared: &Shared, item: &Item, offset: u64) {
        let storage = self.task.storage;
        let control = self.task.control;
        let mut last = offset;
        let copied = storage.copy_file(&item.from, &item.to, offset, &mut |at| {
            // Ordering: Relaxed -- a progress count the app shows; the
            // read-modify-write alone keeps every addition.
            control
                .done
                .fetch_add(at.saturating_sub(last), Ordering::Relaxed);
            last = at;
            lock(&shared.tracker).flying(item.index, at);
            !self.halted(shared)
        });
        let kept = match copied {
            Ok(Copied::Whole) => storage.keep(&item.to, &item.entry).and_then(|()| {
                if shared.each {
                    storage.sync_file(&item.to)
                } else {
                    Ok(())
                }
            }),
            Ok(Copied::Stopped) => return,
            Err(error) => Err(error),
        };
        match kept {
            Ok(()) => lock(&shared.tracker).complete(item.index, last),
            Err(error) => fail(
                shared,
                disk(format!("copying {}", item.from.display()), error),
            ),
        }
    }

    /// Whether the run stops: cancelled, stopped or failed.
    fn halted(&self, shared: &Shared) -> bool {
        let control = self.task.control;
        control.cancelled() || control.stopping() || lock(&shared.failure).is_some()
    }

    /// The barrier, while the walk and the streams write: a checkpoint each
    /// interval, until they are done.
    fn barrier(&self, shared: &Shared) {
        let Some(interval) = self.task.settings.barrier else {
            return;
        };
        let (finished, signal) = &shared.finished;
        let mut done = lock(finished);
        loop {
            done = signal
                .wait_timeout_while(done, interval, |done| !*done)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            if *done || self.halted(shared) {
                return;
            }
            drop(done);
            if let Err(error) = self.checkpoint(shared) {
                return fail(shared, error);
            }
            done = lock(finished);
        }
    }

    /// What is written put on the disk, and then recorded as a checkpoint.
    fn checkpoint(&self, shared: &Shared) -> Result<(), Error> {
        let mut checkpoint = lock(&shared.tracker).checkpoint();
        if shared.each {
            // Only whole files are synced where a sync of the file system
            // may put nothing on the disk: the next one starts again.
            checkpoint.bytes -= checkpoint.offset;
            checkpoint.offset = 0;
        }
        self.synced()?;
        self.append(&Record::Checkpoint(checkpoint))
    }

    /// Everything written to the destination's file system on its disk.
    fn synced(&self) -> Result<(), Error> {
        let destination = &self.copy.destination;
        self.task.storage.sync(destination).map_err(|error| {
            let doing = format!(
                "putting what was written to {} on its disk",
                destination.display()
            );
            disk(doing, error)
        })
    }

    /// Step 3: every folder kept, deepest first, everything on the disk,
    /// and each root's inode.
    fn staged(&self, folders: &[(PathBuf, Entry)]) -> Result<Vec<u64>, Error> {
        let storage = self.task.storage;
        for (folder, entry) in folders.iter().rev() {
            storage
                .keep(folder, entry)
                .map_err(|error| disk(format!("finishing {}", folder.display()), error))?;
        }
        self.synced()?;
        (0..self.copy.sources.len())
            .map(|root| {
                let staging = self.staging(root);
                storage
                    .entry(&staging)
                    .map(|entry| entry.inode)
                    .map_err(|error| disk(format!("reading {}", staging.display()), error))
            })
            .collect()
    }

    /// Step 4: each root given its name, on the disk, and the work
    /// finished.
    fn publish(&self, inodes: &[u64]) -> End {
        for (root, inode) in inodes.iter().enumerate() {
            if let Err(error) = self.published_root(root, *inode) {
                return self.finish(failed(&error));
            }
        }
        if let Err(error) = self.synced().and_then(|()| self.append(&Record::Published)) {
            return self.finish(failed(&error));
        }
        self.finish(Outcome::Finished)
    }

    /// Root `root`, staged as inode `inode`, given its name.
    fn published_root(&self, root: usize, inode: u64) -> Result<(), Error> {
        let storage = self.task.storage;
        let (staging, published) = (self.staging(root), self.published(root));
        let naming = |error: io::Error| disk(format!("naming {}", published.display()), error);
        let staged = match storage.entry(&staging) {
            // Published already.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(naming(error)),
            // What it replaced, left under the staging name.
            Ok(entry) if entry.inode != inode => {
                return storage.remove(&staging).map_err(naming);
            }
            Ok(entry) => entry,
        };
        let named = if staged.kind == Kind::Folder {
            storage.rename(&staging, &published, Rename::Free)
        } else {
            self.claimed(root, &staging, &published)?
        };
        match named {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                match self.copy.conflict {
                    Conflict::Refuse if self.unproven(root) => {
                        Err(Error::Unproven(published.clone()))
                    }
                    Conflict::Refuse => Err(Error::Taken(published.clone())),
                    Conflict::Replace => storage
                        .rename(&staging, &published, Rename::Exchange)
                        .and_then(|()| storage.remove(&staging))
                        .map_err(naming),
                }
            }
            named => named.map_err(naming),
        }
    }

    /// The empty file an earlier run made under root `root`'s name and
    /// recorded, removed where it is still empty and still that very file
    /// -- its device and inode --: anything else there is another's, and
    /// kept.
    fn unclaimed(&self, root: usize) -> Result<(), Error> {
        let storage = self.task.storage;
        let published = self.published(root);
        let number = u64::try_from(root).unwrap_or(u64::MAX);
        if let Some(Some((device, inode))) = self.task.state.claims.get(&number)
            && let Ok(left) = storage.entry(&published)
            && left.kind == Kind::File
            && left.size == 0
            && (left.device, left.inode) == (*device, *inode)
        {
            storage
                .remove(&published)
                .map_err(|error| disk(format!("removing {}", published.display()), error))?;
        }
        Ok(())
    }

    /// Whether root `root`'s name holds an empty file an earlier run of
    /// the work marked that it would make and never recorded it made: cut
    /// off in between, so that nothing proves the file the copy's own.
    fn unproven(&self, root: usize) -> bool {
        let number = u64::try_from(root).unwrap_or(u64::MAX);
        self.task.state.claims.get(&number) == Some(&None)
            && self
                .task
                .storage
                .entry(&self.published(root))
                .is_ok_and(|left| left.kind == Kind::File && left.size == 0)
    }

    /// A file root given its name on any file system, by the two calls
    /// every one holds to: its name made empty and its own (`O_CREAT |
    /// O_EXCL`, which refuses a taken name), and the root renamed over
    /// what it made (`rename(2)`, no flag). The making is recorded before
    /// it happens and what was made after, so that a run cut short in
    /// between removes the empty file at its next start -- where it is
    /// still empty and still the very file made -- and nothing else: a
    /// file another wrote under the name meanwhile is kept, and the name
    /// is then taken. What it made goes again where the rename fails.
    ///
    /// The outer error is the journal's or a removal's; the inner one the
    /// naming's, [`io::ErrorKind::AlreadyExists`] for a name taken.
    fn claimed(
        &self,
        root: usize,
        staging: &Path,
        published: &Path,
    ) -> Result<Result<(), io::Error>, Error> {
        let storage = self.task.storage;
        let number = u64::try_from(root).unwrap_or(u64::MAX);
        self.unclaimed(root)?;
        self.append(&Record::Claiming(number))?;
        let made = match storage.make_file(published) {
            Ok(made) => made,
            Err(error) => return Ok(Err(error)),
        };
        if let Err(error) = self.append(&Record::Claimed {
            root: number,
            device: made.device,
            inode: made.inode,
        }) {
            let _ = storage.remove(published);
            return Err(error);
        }
        let renamed = storage.rename(staging, published, Rename::Over);
        if renamed.is_err() {
            storage
                .remove(published)
                .map_err(|error| disk(format!("removing {}", published.display()), error))?;
        }
        Ok(renamed)
    }
}

/// `shared`'s first failure noted as `error`.
fn fail(shared: &Shared, error: Error) {
    lock(&shared.failure).get_or_insert(error);
}

/// `mutex` locked: a thread that panicked holding it left what it holds
/// as it was, which the run reads as it is.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `error`, said whole after what was being done.
fn disk(doing: String, source: io::Error) -> Error {
    Error::Disk { doing, source }
}

/// The work failed as `error` says, said whole.
fn failed(error: &Error) -> Outcome {
    Outcome::Failed(atomos_error::said(error))
}

/// Which items are complete, from a checkpoint on: the checkpoint's
/// count of items grows as the items after it complete in order.
#[derive(Debug)]
struct Tracker {
    /// How many items are complete, in the walk's order.
    items: u64,
    /// Their bytes.
    bytes: u64,
    /// The items complete after them, with their bytes.
    complete: std::collections::BTreeMap<u64, u64>,
    /// The files being copied, with the bytes copied of each.
    flying: std::collections::BTreeMap<u64, u64>,
}

impl From<Checkpoint> for Tracker {
    fn from(checkpoint: Checkpoint) -> Self {
        let mut flying = std::collections::BTreeMap::new();
        if checkpoint.offset > 0 {
            flying.insert(checkpoint.items, checkpoint.offset);
        }
        Self {
            items: checkpoint.items,
            bytes: checkpoint.bytes.saturating_sub(checkpoint.offset),
            complete: std::collections::BTreeMap::new(),
            flying,
        }
    }
}

impl Tracker {
    /// Item `index` has `bytes` copied so far.
    fn flying(&mut self, index: u64, bytes: u64) {
        self.flying.insert(index, bytes);
    }

    /// Item `index` is complete, `bytes` long.
    fn complete(&mut self, index: u64, bytes: u64) {
        self.flying.remove(&index);
        self.complete.insert(index, bytes);
        while let Some(bytes) = self.complete.remove(&self.items) {
            self.items += 1;
            self.bytes += bytes;
        }
    }

    /// The checkpoint that holds once what is written now is on the disk.
    fn checkpoint(&self) -> Checkpoint {
        let offset = self.flying.get(&self.items).copied().unwrap_or(0);
        Checkpoint {
            items: self.items,
            offset,
            bytes: self.bytes + offset,
        }
    }
}

/// The items of every source, in the walk's order: each folder before
/// what is in it, the names in a folder sorted bytewise.
struct Walk<'a, S: ?Sized> {
    storage: &'a S,
    /// Each source, and where it is written.
    roots: std::vec::IntoIter<(PathBuf, PathBuf)>,
    /// The folders being walked, and the names in each still to come.
    stack: Vec<(PathBuf, PathBuf, std::vec::IntoIter<OsString>)>,
    /// The next item's number.
    index: u64,
}

impl<S: Storage + ?Sized> Iterator for Walk<'_, S> {
    type Item = Result<Item, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let (from, to) = loop {
            if let Some((from, to, names)) = self.stack.last_mut() {
                if let Some(name) = names.next() {
                    break (from.join(&name), to.join(&name));
                }
                self.stack.pop();
            } else {
                break self.roots.next()?;
            }
        };
        let reading = |error: io::Error| disk(format!("reading {}", from.display()), error);
        let entry = match self.storage.entry(&from) {
            Ok(entry) => entry,
            Err(error) => return Some(Err(reading(error))),
        };
        if entry.kind == Kind::Folder {
            match self.storage.names(&from) {
                Ok(mut names) => {
                    names.sort_unstable();
                    self.stack
                        .push((from.clone(), to.clone(), names.into_iter()));
                }
                Err(error) => return Some(Err(reading(error))),
            }
        }
        let index = self.index;
        self.index += 1;
        Some(Ok(Item {
            index,
            from,
            to,
            entry,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::{Checkpoint, Tracker};

    /// Verifies: REQ-OPS-4. Technique: state-transition. Oracle:
    /// specification.
    #[test]
    fn a_checkpoint_counts_the_items_complete_in_order_and_the_next_one_s_bytes() {
        let mut tracker = Tracker::from(Checkpoint {
            items: 2,
            offset: 10,
            bytes: 110,
        });
        assert_eq!(
            tracker.checkpoint(),
            Checkpoint {
                items: 2,
                offset: 10,
                bytes: 110
            }
        );
        // The fourth completes before the third: the count waits.
        tracker.complete(3, 7);
        tracker.flying(2, 40);
        assert_eq!(
            tracker.checkpoint(),
            Checkpoint {
                items: 2,
                offset: 40,
                bytes: 140
            }
        );
        tracker.complete(2, 50);
        assert_eq!(
            tracker.checkpoint(),
            Checkpoint {
                items: 4,
                offset: 0,
                bytes: 157
            }
        );
        let fresh = Tracker::from(Checkpoint::default());
        assert_eq!(fresh.checkpoint(), Checkpoint::default());
    }
}
