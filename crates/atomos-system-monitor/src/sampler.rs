// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's way to the system: the model's [`Source`] -- the machine's
//! own reader, or a test's -- asked on worker threads, so that reading a
//! few hundred processes never holds a frame up (the rulebook, R12.1).
//!
//! A reading is a sample of the whole system, and with it, where it is
//! asked for, the table of processes against an earlier sample: the
//! processes are read only then, the model computes the table on the same
//! worker, and only against a base at least half a second older, so that
//! a refresh soon after a table does not divide by a few hundredths of a
//! second. The source is shared behind a read-write lock:
//! a sample is taken under the write lock, as the source keeps the
//! accounts it read; a signal needs only the read lock. The file systems
//! are read by a handle of their own ([`Source::mounts`]), outside the
//! lock and in a task of their own: a file system that does not answer --
//! a hard-mounted NFS share whose server is gone, another user's FUSE
//! mount that never answers `statfs` -- holds `statvfs` for as long as it
//! does not, and holds up nothing else. A reading that panicked leaves the
//! lock poisoned, and the next one goes on with what it holds, which a
//! panic cannot have left half-written: the reader keeps no state between
//! readings but its descriptors and the accounts, each replaced whole.
//!
//! A process's own dialogs -- its properties, memory maps and open files --
//! read only that process, through a handle of their own
//! ([`Source::process_files`]) outside the lock, on a worker of their own:
//! a browser's or a virtual machine's memory maps, which the kernel writes
//! by walking every page of the process and may take a second to read,
//! hold up neither the graphs nor the table.

use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use atomos_desktop_kit::journal;
use atomos_journal::Priority;
use atomos_system_monitor_model::file_systems::FileSystem;
use atomos_system_monitor_model::open_files::OpenFile;
use atomos_system_monitor_model::proc::maps::Map;
use atomos_system_monitor_model::processes::{self, Process};
use atomos_system_monitor_model::reader;
use atomos_system_monitor_model::resources;
use atomos_system_monitor_model::sample::{
    Details, Extras, FileSystems, ProcessFiles, Sample, Source, Wanted,
};
use atomos_system_monitor_model::signal::{self, Action, Target};

/// What a reading brought.
#[derive(Debug)]
pub struct Reading {
    /// The sample, or why none was read.
    pub sample: Result<Sample, reader::Error>,
    /// The processes against the earlier sample, where asked for, the
    /// sample was read, and the earlier one is old enough to measure
    /// against.
    pub table: Option<Vec<Process>>,
}

/// What a reading asks for besides the sample.
#[derive(Debug, Clone, Default)]
pub struct Asked {
    /// The table of processes, against this earlier sample where there is
    /// one.
    pub table: Option<Option<Sample>>,
    /// The files of each process the columns shown need beyond those every
    /// table reads.
    pub extras: Extras,
    /// Whether a process's processor share is divided by the processors'
    /// count (upstream's `solaris-mode`).
    pub divided: bool,
}

/// The period, in centiseconds, against which [`resources::is_due`] holds a
/// table's base: a table is measured against a base at least half a second
/// older, whatever the intervals a person chose -- the graphs' may be far
/// longer than the table's, and holds no table back.
const TABLE_PERIOD: u64 = 100;

/// The source, shared with the worker threads.
#[derive(Clone)]
pub struct Sampler {
    source: Arc<RwLock<Box<dyn Source>>>,
    mounts: Arc<dyn FileSystems>,
    process_files: Arc<dyn ProcessFiles>,
    own_uid: u32,
}

impl std::fmt::Debug for Sampler {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Sampler")
            .field("own_uid", &self.own_uid)
            .finish_non_exhaustive()
    }
}

impl Sampler {
    /// The sampler of `source`.
    #[must_use]
    pub fn new(source: Box<dyn Source>) -> Self {
        let own_uid = source.own_uid();
        let mounts = source.mounts();
        let process_files = source.process_files();
        Self {
            source: Arc::new(RwLock::new(source)),
            mounts,
            process_files,
            own_uid,
        }
    }

    /// The person's own user ID, as the source says it.
    #[must_use]
    pub const fn own_uid(&self) -> u32 {
        self.own_uid
    }

    /// A reading of what `asked` asks, on a worker thread; none where the
    /// worker panicked.
    pub async fn read(&self, asked: Asked) -> Option<Reading> {
        let source = Arc::clone(&self.source);
        let read = gio::spawn_blocking(move || reading(&source, asked));
        read.await.ok()
    }

    /// The file systems mounted -- every one where `all` asks -- read on a
    /// worker thread of their own; none where the worker panicked.
    pub async fn file_systems(&self, all: bool) -> Option<Result<Vec<FileSystem>, reader::Error>> {
        let mounts = Arc::clone(&self.mounts);
        gio::spawn_blocking(move || mounts.file_systems(all))
            .await
            .ok()
    }

    /// The properties of `target` beyond its row, read on a worker thread;
    /// none where the worker panicked.
    pub async fn details(&self, target: Target) -> Option<Result<Details, reader::Error>> {
        let files = Arc::clone(&self.process_files);
        gio::spawn_blocking(move || files.details(&target))
            .await
            .ok()
    }

    /// The memory maps of `target`, read on a worker thread; none where the
    /// worker panicked.
    pub async fn memory_maps(&self, target: Target) -> Option<Result<Vec<Map>, reader::Error>> {
        let files = Arc::clone(&self.process_files);
        gio::spawn_blocking(move || files.memory_maps(&target))
            .await
            .ok()
    }

    /// The open files of `target`, read on a worker thread; none where the
    /// worker panicked.
    pub async fn open_files(&self, target: Target) -> Option<Result<Vec<OpenFile>, reader::Error>> {
        let files = Arc::clone(&self.process_files);
        gio::spawn_blocking(move || files.open_files(&target))
            .await
            .ok()
    }

    /// Sends `action` to each of `targets` in turn, on a worker thread, and
    /// returns those it could not be sent to, each with why; none where
    /// the worker panicked, which the next table shows.
    pub async fn send(&self, targets: Vec<Target>, action: Action) -> Vec<(Target, signal::Error)> {
        let source = Arc::clone(&self.source);
        let sent = gio::spawn_blocking(move || {
            let source = shared(&source);
            targets
                .into_iter()
                .filter_map(|target| {
                    source
                        .send(&target, action)
                        .err()
                        .map(|error| (target, error))
                })
                .collect::<Vec<_>>()
        });
        sent.await.unwrap_or_default()
    }
}

/// The source, its write lock taken: a lock a panicking reading poisoned
/// is taken all the same (the module's documentation says why).
fn exclusive(source: &RwLock<Box<dyn Source>>) -> RwLockWriteGuard<'_, Box<dyn Source>> {
    source.write().unwrap_or_else(PoisonError::into_inner)
}

/// The source, its read lock taken, a poisoned one all the same.
fn shared(source: &RwLock<Box<dyn Source>>) -> RwLockReadGuard<'_, Box<dyn Source>> {
    source.read().unwrap_or_else(PoisonError::into_inner)
}

/// What `source` reads of what `asked` asks, under the write lock: the
/// processes only for a table, and the table only against a base old
/// enough to measure against, or none.
fn reading(source: &RwLock<Box<dyn Source>>, asked: Asked) -> Reading {
    let mut source = exclusive(source);
    let sample = source.sample(&Wanted {
        processes: asked.table.is_some(),
        extras: asked.extras,
    });
    let table = match (&sample, asked.table) {
        (Ok(current), Some(base))
            if base
                .as_ref()
                .is_none_or(|base| resources::is_due(base, current, TABLE_PERIOD)) =>
        {
            Some(processes::table(
                base.as_ref(),
                current,
                source.accounts(),
                asked.divided,
            ))
        }
        _ => None,
    };
    if let Some(fault) = source.accounts().fault_begun() {
        journal::failed(
            Priority::Warning,
            "the user database named no account; the processes show numbers",
            fault,
        );
    }
    if let Some(refusal) = source.accounts().refusal_begun() {
        journal::say(Priority::Warning, refusal);
    }
    Reading { sample, table }
}
