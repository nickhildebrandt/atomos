// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the default
// session is `aosh`, its file `aosh_history` (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/history/history.rs`; the default session `aosh`,
//! a clock tests move, a lock left by a panic warned of, times written in
//! `$TZ`'s zone by jiff, and its tests by concern.
//!
//! A history: the items this session added, the file other sessions write
//! to as well, and the operations of `history` and the line editor on
//! both. A module of its own because it holds the history's state and its
//! file's synchronisation; an item, its search and the file's format are
//! the other modules of `history`.

use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufWriter, Write as _};
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use atomos_aosh_common::{UnescapeStringStyle, unescape_string};
use atomos_aosh_wcstringutil::trim_in_place;
use atomos_aosh_widestring::{bytes2wcstring, subslice_position};
use jiff::tz::TimeZone;
use lru::LruCache;
use rand::RngExt as _;

use super::file::{HistoryFile, RawHistoryFile, time_to_seconds};
use super::item::{HistoryItem, PersistenceMode, Timestamps};
use super::search::{HistorySearch, SearchDirection, SearchFlags, SearchType};
use crate::ast::{self, Kind, Node as _};
use crate::common::valid_var_name;
use crate::env::{EnvMode, EnvSetMode, EnvStack, EnvVar, Environment};
use crate::expand::{ExpandFlags, expand_one};
use crate::flog::{flog, flogf};
use crate::fs::{
    LockedFile, LockingMode, PotentialUpdate, WriteMethod, fsync, lock_and_load,
    rewrite_via_temporary_file,
};
use crate::highlight::highlight_and_colourise;
use crate::io::IoStreams;
use crate::local_time::{format_local_time, zone_of};
use crate::operation_context::{EXPANSION_LIMIT_BACKGROUND, OperationContext};
use crate::parse_constants::{ParseTreeFlags, StatementDecoration};
use crate::parse_util::detect_parse_errors;
use crate::parser::Parser;
use crate::path::{ValidatedPath, path_get_data, path_is_valid};
use crate::prelude::*;
use crate::threads::{ThreadPool, assert_is_background_thread};
use crate::wutil::{FileId, file_id_for_file, wrealpath, wstat};

/// The session whose history is kept where `fish_history` is unset: its
/// file is `aosh_history`, the Shell's own name (the coordinator's ruling 7
/// of 2026-12-29; fish's was `fish`).
const DEFAULT_SESSION: &wstr = L!("aosh");

/// How many items are added, on average, between two rewrites of the file.
pub const VACUUM_FREQUENCY: usize = 25;

/// How many distinct commands a rewrite of the file keeps, the newest.
const HISTORY_SAVE_MAX: NonZeroUsize = match NonZeroUsize::new(1024 * 256) {
    Some(count) => count,
    None => NonZeroUsize::MIN,
};

/// The buffer a rewrite of the file writes through.
const HISTORY_OUTPUT_BUFFER_SIZE: usize = 64 * 1024;

/// Logs how long a step of the history took, in the category
/// `profile-history`, when it ends.
struct TimeProfiler {
    /// The history the step is of.
    history: WString,
    /// What the step is.
    what: &'static str,
    /// When it began.
    start: Instant,
}

impl TimeProfiler {
    /// Starts timing `what` of the history `history`.
    fn new(history: &wstr, what: &'static str) -> Self {
        Self {
            history: history.to_owned(),
            what,
            start: Instant::now(),
        }
    }
}

impl Drop for TimeProfiler {
    fn drop(&mut self) {
        let duration = self.start.elapsed();
        flogf!(
            profile_history,
            "history '%s', %s: %d.%06d ms",
            self.history,
            self.what,
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
            duration.subsec_nanos() % 1_000_000
        );
    }
}

/// Adds an item to a cache of the newest distinct commands.
trait LruCacheExt {
    /// Adds `item`: a command already there takes its later last addition
    /// and becomes the newest; an empty command is not added.
    fn add_item(&mut self, item: HistoryItem);
}

impl LruCacheExt for LruCache<WString, HistoryItem> {
    fn add_item(&mut self, item: HistoryItem) {
        if item.is_empty() {
            return;
        }
        if let Some(node) = self.get_mut(item.str()) {
            node.timestamps.update_last_added(&item.timestamps);
        } else {
            self.put(item.str().to_owned(), item);
        }
    }
}

/// Where a history reads the time from.
#[derive(Debug, Clone)]
pub(super) enum Clock {
    /// The system's clock.
    System,
    /// A test's clock: the whole seconds since the epoch it holds, which
    /// the test moves.
    #[cfg(test)]
    Test(Arc<std::sync::atomic::AtomicU64>),
}

impl Clock {
    /// The time now, by this clock.
    fn now(&self) -> SystemTime {
        match self {
            Self::System => SystemTime::now(),
            #[cfg(test)]
            Self::Test(seconds) => {
                std::time::UNIX_EPOCH
                    + Duration::from_secs(seconds.load(std::sync::atomic::Ordering::SeqCst))
            }
        }
    }
}

/// A history kept in memory alone, by what it serves.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemoryHistoryId {
    /// The history of a private session (`aosh --private`, an empty
    /// `fish_history`).
    PrivateMode,
    /// The history of the `read` builtin's prompts.
    BuiltinRead,
}

/// Which history: one kept in memory, or a session's on disk.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum HistoryId {
    /// A history kept in memory alone.
    Memory(MemoryHistoryId),
    /// A session's history, kept in `<session_id>_history`.
    Disk {
        /// The session's name, which names its file.
        session_id: WString,
    },
}

/// Every history this process made by its id, saved together at its end.
static HISTORIES: Mutex<BTreeMap<HistoryId, Arc<History>>> = Mutex::new(BTreeMap::new());

/// The process's histories, locked. A panic while the lock was held may
/// have left a history out of the list, to be made again when next asked
/// for; the first lock after the panic warns and clears the mark.
fn histories() -> MutexGuard<'static, BTreeMap<HistoryId, Arc<History>>> {
    HISTORIES.lock().unwrap_or_else(|poisoned| {
        flog!(
            warning,
            "the list of histories was left part-way through a change by a panic"
        );
        HISTORIES.clear_poison();
        poisoned.into_inner()
    })
}

/// Whether a deleted command is deleted from every session's items or
/// from this session's alone.
#[derive(Debug, Clone, Copy, PartialEq)]
enum DeletionScope {
    /// This session's items alone (`history clear-session`).
    SessionOnly,
    /// Every session's items (`history delete`).
    AllSessions,
}

/// A history's state, behind its lock.
#[derive(Debug)]
struct HistoryImpl {
    /// The session's name, which names the file; empty for a history in
    /// memory alone.
    name: WString,
    /// The directory of the file where it is not the Shell's data
    /// directory (a test's).
    custom_directory: Option<WString>,
    /// Where the time is read from.
    clock: Clock,
    /// The items this session added, oldest first; kept after they are
    /// saved, to tell them from other sessions' newer items.
    new_items: Vec<HistoryItem>,
    /// The index of the first new item not yet written.
    first_unwritten_new_item_index: usize,
    /// Whether the newest new item is pending: not found by `item_at_index`
    /// until it is resolved.
    has_pending_item: bool,
    /// How many holds keep the history from saving by itself.
    disable_automatic_save_counter: u32,
    /// The commands deleted, and from whose items.
    deleted_items: HashMap<WString, DeletionScope>,
    /// The file as loaded, or none before it is.
    file_contents: Option<HistoryFile>,
    /// The identity of the file as last read or written.
    history_file_id: Option<FileId>,
    /// Items of the file added after this moment are other sessions' newer
    /// ones, not shown until `history merge` moves it to the time then.
    boundary_timestamp: SystemTime,
    /// How many items until the next rewrite; chosen at random first.
    countdown_to_vacuum: Option<usize>,
    /// The threads that look for the paths a command named.
    thread_pool: Arc<ThreadPool>,
}

/// The file `<name>_history` in `directory`, made real; an error where the
/// directory was not reachable when the Shell started, or the path is
/// none a file can have.
fn file_path_in(directory: &ValidatedPath<'_>, name: &wstr) -> Result<WString, std::io::Error> {
    if !directory.ok {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Data directory was inaccessible at startup",
        ));
    }
    let mut path = directory.path.to_owned();
    path.push('/');
    path.push_utfstr(name);
    path.push_utfstr(L!("_history"));
    wrealpath(&path)
}

impl HistoryImpl {
    /// A history named `name` (empty: in memory alone), its file in
    /// `custom_directory` or else the Shell's data directory, its time read
    /// from `clock`.
    fn new(name: WString, custom_directory: Option<WString>, clock: Clock) -> Self {
        let boundary_timestamp = clock.now();
        Self {
            name,
            custom_directory,
            clock,
            new_items: vec![],
            first_unwritten_new_item_index: 0,
            has_pending_item: false,
            disable_automatic_save_counter: 0,
            deleted_items: HashMap::new(),
            file_contents: None,
            history_file_id: None,
            boundary_timestamp,
            countdown_to_vacuum: None,
            // Up to 8 threads, no soft minimum.
            thread_pool: ThreadPool::new(0, 8),
        }
    }

    /// The path of the history's file, none for a history in memory alone.
    fn history_file_path(&self) -> Result<Option<WString>, std::io::Error> {
        if self.name.is_empty() {
            return Ok(None);
        }
        let directory = match &self.custom_directory {
            Some(directory) => ValidatedPath {
                path: directory,
                ok: true,
            },
            None => path_get_data(),
        };
        file_path_in(&directory, &self.name).map(Some)
    }

    /// Adds `item` after the others: merged into the newest where it is the
    /// same command, pending where `pending` says, saved where `do_save`
    /// says. An empty command, which ends a history, is not added.
    fn add(&mut self, item: HistoryItem, pending: bool, do_save: bool) {
        if item.is_empty() {
            return;
        }
        let item = match self.new_items.last_mut() {
            Some(last) => match last.merge(item) {
                Ok(()) => {
                    // Merged into an item that was resolved already.
                    self.has_pending_item = false;
                    return;
                }
                Err(item) => item,
            },
            None => item,
        };
        self.new_items.push(item);
        self.has_pending_item = pending;
        if do_save {
            self.save_unless_disabled();
        }
    }

    /// Forgets the loaded file, so that it is read again when next needed.
    fn clear_file_state(&mut self) {
        self.file_contents = None;
    }

    /// The timestamps of an item added now: a second after the boundary
    /// where now falls in its second, since an item of the boundary's own
    /// second is read as an old one.
    fn timestamps_as_of_now(&self) -> Timestamps {
        let mut now = self.clock.now();
        if time_to_seconds(now) == time_to_seconds(self.boundary_timestamp) {
            now += Duration::from_secs(1);
        }
        Timestamps {
            last_added: now,
            first_added: now,
        }
    }

    /// The file, loaded where it is not yet: its items up to the boundary.
    fn load_old_if_needed(&mut self) -> &HistoryFile {
        if self.file_contents.is_none() {
            let loaded = self.load_old();
            self.file_contents = Some(loaded);
        }
        self.file_contents
            .get_or_insert_with(HistoryFile::create_empty)
    }

    /// The file read, its items up to the boundary; no item where it cannot
    /// be read.
    fn load_old(&mut self) -> HistoryFile {
        let Ok(Some(history_path)) = self.history_file_path() else {
            return HistoryFile::create_empty();
        };
        let _profiler = TimeProfiler::new(&self.name, "load_old");
        match lock_and_load(&history_path, |file, file_id| {
            RawHistoryFile::create(file, &file_id)
        }) {
            Ok((file_id, history_file)) => {
                self.history_file_id = Some(file_id);
                let _profiler = TimeProfiler::new(&self.name, "populate_from_file_contents");
                let file_contents = history_file.decode(Some(self.boundary_timestamp));
                flogf!(
                    history,
                    "history '%s': loaded %u old items",
                    self.name,
                    file_contents.offsets().len()
                );
                file_contents
            }
            Err(error) => {
                flog!(history_file, "Error reading from history file:", error);
                HistoryFile::create_empty()
            }
        }
    }

    /// Keeps of the new items written to disk only the newest of each
    /// command.
    fn compact_new_items(&mut self) {
        let mut seen = HashSet::new();
        for index in (0..self.new_items.len()).rev() {
            let item = &self.new_items[index];
            if !item.should_write_to_disk() || seen.insert(item.contents.clone()) {
                continue;
            }
            self.new_items.remove(index);
            if index < self.first_unwritten_new_item_index {
                self.first_unwritten_new_item_index -= 1;
            }
        }
    }

    /// Removes the newest items while they are ephemeral.
    fn remove_ephemeral_items(&mut self) {
        while self
            .new_items
            .last()
            .is_some_and(|item| item.persist_mode == PersistenceMode::Ephemeral)
        {
            self.new_items.pop();
        }
        self.first_unwritten_new_item_index =
            usize::min(self.first_unwritten_new_item_index, self.new_items.len());
    }

    /// Writes to `destination` the file `existing_file` rewritten: its items
    /// and the unwritten new ones, deleted ones left out, each command once
    /// with its newest use, at most [`HISTORY_SAVE_MAX`], ordered by when
    /// each was last added.
    fn rewrite_to_temporary_file(
        &self,
        existing_file: &File,
        destination: &mut File,
    ) -> Result<(), std::io::Error> {
        let mut newest = LruCache::new(HISTORY_SAVE_MAX);
        // The file as it is now, which another session may have changed.
        let file_id = file_id_for_file(existing_file)?;
        if let Ok(local_file) = RawHistoryFile::create(existing_file, &file_id) {
            for offset in local_file.offsets(None) {
                let Some(old_item) = local_file.decode_item(offset) else {
                    continue;
                };
                // A command deleted by this session: from every session's
                // items, or from those added after it started.
                if let Some(&scope) = self.deleted_items.get(old_item.str())
                    && (scope == DeletionScope::AllSessions
                        || old_item.first_added_timestamp() > self.boundary_timestamp)
                {
                    continue;
                }
                newest.add_item(old_item);
            }
        }
        for item in self
            .new_items
            .iter()
            .skip(self.first_unwritten_new_item_index)
            .filter(|item| item.should_write_to_disk())
        {
            newest.add_item(item.clone());
        }
        // Items read from the file may be newer than ours.
        let mut items: Vec<_> = newest.into_iter().map(|(_command, item)| item).collect();
        items.sort_by_key(HistoryItem::last_added_timestamp);

        let mut buffer = BufWriter::with_capacity(HISTORY_OUTPUT_BUFFER_SIZE + 128, destination);
        for item in items {
            item.write_to(&mut buffer)?;
        }
        buffer.flush()
    }

    /// Saves by rewriting the file at `history_path`.
    fn save_internal_via_rewrite(&mut self, history_path: &wstr) -> Result<(), std::io::Error> {
        flogf!(
            history,
            "history '%s': saving %u items via rewrite",
            self.name,
            self.new_items
                .len()
                .saturating_sub(self.first_unwritten_new_item_index)
        );
        let rewrite = |old_file: &File,
                       temporary_file: &mut File|
         -> Result<PotentialUpdate<()>, std::io::Error> {
            self.rewrite_to_temporary_file(old_file, temporary_file)?;
            Ok(PotentialUpdate {
                do_save: true,
                data: (),
            })
        };
        let (file_id, _) = rewrite_via_temporary_file(history_path, rewrite)?;
        self.history_file_id = Some(file_id);
        // Everything is in the file now, the deleted items left out of it.
        self.first_unwritten_new_item_index = self.new_items.len();
        self.deleted_items.clear();
        self.clear_file_state();
        Ok(())
    }

    /// Saves by appending the unwritten items to the file at
    /// `history_path`, under its exclusive lock, in one write so that
    /// another session's appended items are never torn. Another session may
    /// have appended later or the same items: the next rewrite orders them
    /// and keeps each command once.
    fn save_internal_via_appending(&mut self, history_path: &wstr) -> Result<(), std::io::Error> {
        flogf!(
            history,
            "history '%s': saving %u items via appending",
            self.name,
            self.new_items
                .len()
                .saturating_sub(self.first_unwritten_new_item_index)
        );
        let mut locked_history_file =
            LockedFile::new(LockingMode::Exclusive(WriteMethod::Append), history_path)?;
        // A file replaced since it was read is read again when next needed.
        if Some(file_id_for_file(locked_history_file.get())?) != self.history_file_id {
            self.clear_file_state();
        }
        // A pending item is written too: it is hidden only from this
        // session's own searches while its command runs.
        let mut buffer = Vec::new();
        for item in self
            .new_items
            .iter()
            .skip(self.first_unwritten_new_item_index)
        {
            item.write_to(&mut buffer)?;
        }
        locked_history_file.get_mut().write_all(&buffer)?;
        fsync(locked_history_file.get())?;
        self.first_unwritten_new_item_index = self.new_items.len();
        // The file is ours as written: the next save does not take it for
        // another session's.
        self.history_file_id = Some(file_id_for_file(locked_history_file.get())?);
        Ok(())
    }

    /// Saves what is new: by appending, or by rewriting the file where
    /// `vacuum` says, items were deleted, or appending failed. A history in
    /// memory alone takes its items as saved.
    fn save(&mut self, vacuum: bool) {
        if self.first_unwritten_new_item_index >= self.new_items.len()
            && self.deleted_items.is_empty()
        {
            return;
        }
        self.compact_new_items();
        let history_path = match self.history_file_path() {
            Ok(Some(history_path)) => history_path,
            Ok(None) => {
                self.first_unwritten_new_item_index = self.new_items.len();
                self.deleted_items.clear();
                self.clear_file_state();
                return;
            }
            Err(error) => {
                flog!(history, "Saving history failed:", error);
                return;
            }
        };
        if !vacuum && self.deleted_items.is_empty() {
            match self.save_internal_via_appending(&history_path) {
                Ok(()) => return,
                Err(error) => flog!(history, "Appending to history failed:", error),
            }
        }
        if let Err(error) = self.save_internal_via_rewrite(&history_path) {
            flog!(history, "Rewriting history failed:", error);
        }
    }

    /// Saves unless a hold keeps the history from it: every
    /// [`VACUUM_FREQUENCY`]-th time by rewriting the file, the first time
    /// after a random count of saves so that a session of few commands
    /// rewrites it too.
    fn save_unless_disabled(&mut self) {
        if self.disable_automatic_save_counter > 0 {
            return;
        }
        let countdown_to_vacuum = self
            .countdown_to_vacuum
            .get_or_insert_with(|| rand::rng().random_range(0..VACUUM_FREQUENCY));
        let vacuum = *countdown_to_vacuum == 0;
        if vacuum {
            *countdown_to_vacuum = VACUUM_FREQUENCY;
        }
        *countdown_to_vacuum -= 1;
        let _profiler = TimeProfiler::new(
            &self.name,
            if vacuum {
                "save vacuum"
            } else {
                "save no vacuum"
            },
        );
        self.save(vacuum);
    }

    /// Whether this is the default session's history.
    fn is_default(&self) -> bool {
        self.name == DEFAULT_SESSION
    }

    /// Whether the history holds no item: where the file is not loaded,
    /// whether it is missing or empty, without reading it.
    fn is_empty(&mut self) -> bool {
        if !self.new_items.is_empty() {
            return false;
        }
        if let Some(file_contents) = &self.file_contents {
            return file_contents.is_empty();
        }
        let Ok(Some(path)) = self.history_file_path() else {
            return true;
        };
        wstat(&path).map_or(true, |metadata| metadata.len() == 0)
    }

    /// Deletes `command` from this session's items and, at the next save,
    /// from the file.
    fn remove(&mut self, command: &wstr) {
        self.deleted_items
            .insert(command.to_owned(), DeletionScope::AllSessions);
        for index in (0..self.new_items.len()).rev() {
            if self.new_items[index].str() != command {
                continue;
            }
            self.new_items.remove(index);
            // The first unwritten item stays the one it was.
            if index < self.first_unwritten_new_item_index {
                self.first_unwritten_new_item_index -= 1;
            }
        }
    }

    /// Lets a hold keep the history from saving by itself.
    fn disable_automatic_saving(&mut self) {
        self.disable_automatic_save_counter = self.disable_automatic_save_counter.saturating_add(1);
    }

    /// Ends a hold of [`Self::disable_automatic_saving`].
    fn enable_automatic_saving(&mut self) {
        self.disable_automatic_save_counter = self.disable_automatic_save_counter.saturating_sub(1);
    }

    /// Clears the history for good: this session's items and the file,
    /// which is kept, empty, so that bash's history is not imported again.
    fn clear(&mut self) {
        self.new_items.clear();
        self.deleted_items.clear();
        self.first_unwritten_new_item_index = 0;
        self.clear_file_state();
        if let Ok(Some(path)) = self.history_file_path()
            && let Err(error) = rewrite_via_temporary_file(&path, |_, _| {
                Ok(PotentialUpdate {
                    do_save: true,
                    data: (),
                })
            })
        {
            flog!(history_file, "Error clearing history file:", error);
        }
    }

    /// Clears this session's items, from the file too at the next save,
    /// where they are not older than the session.
    fn clear_session(&mut self) {
        for item in &self.new_items {
            self.deleted_items
                .insert(item.str().to_owned(), DeletionScope::SessionOnly);
        }
        self.new_items.clear();
        self.first_unwritten_new_item_index = 0;
    }

    /// Imports bash's history, `contents`: each line it can take
    /// ([`should_import_bash_history_line`]), all added now.
    fn populate_from_bash<R: BufRead>(&mut self, contents: R) {
        let timestamps = self.timestamps_as_of_now();
        for line in contents.split(b'\n').map_while(Result::ok) {
            let mut wide_line = bytes2wcstring(&line);
            trim_in_place(&mut wide_line, None);
            if should_import_bash_history_line(&wide_line) {
                self.add(
                    HistoryItem::new(wide_line, timestamps.clone(), PersistenceMode::Disk),
                    false,
                    false,
                );
            }
        }
        self.save_unless_disabled();
    }

    /// Takes in other sessions' items (`history merge`): the boundary moves
    /// to now, this session's items are saved and read back from the file,
    /// in order among the others'.
    fn incorporate_external_changes(&mut self) {
        let now = self.clock.now();
        // Nothing where the clock did not move forward.
        if now > self.boundary_timestamp {
            self.boundary_timestamp = now;
            self.clear_file_state();
            // An item kept in memory alone is lost here, as in fish.
            self.save(false);
            self.new_items.clear();
            self.first_unwritten_new_item_index = 0;
        }
    }

    /// Every command, newest first, each once: what `$history` holds.
    fn get_history(&mut self) -> Vec<WString> {
        let mut seen = HashSet::new();
        // A pending item is the newest; it is skipped.
        let skip = usize::from(self.has_pending_item);
        let mut result: Vec<WString> = self
            .new_items
            .iter()
            .rev()
            .skip(skip)
            .filter(|item| seen.insert(item.str().to_owned()))
            .map(|item| item.str().to_owned())
            .collect();
        let file_contents = self.load_old_if_needed();
        for &offset in file_contents.offsets().iter().rev() {
            if let Some(item) = file_contents.decode_item(offset)
                && seen.insert(item.str().to_owned())
            {
                result.push(item.str().to_owned());
            }
        }
        result
    }

    /// The commands at `indexes`, as `$history[n]` counts: 1 is the newest.
    /// An index past the end, or 0, gives the empty text.
    fn items_at_indexes(
        &mut self,
        indexes: impl IntoIterator<Item = usize>,
    ) -> HashMap<usize, WString> {
        let mut result = HashMap::new();
        for index in indexes {
            if let Entry::Vacant(slot) = result.entry(index) {
                let contents = match self.item_at_index(index) {
                    None => WString::new(),
                    Some(Cow::Borrowed(item)) => item.contents.clone(),
                    Some(Cow::Owned(item)) => item.contents,
                };
                slot.insert(contents);
            }
        }
        result
    }

    /// Sets the paths of the new item `snapshot` was taken of.
    fn set_valid_file_paths(&mut self, valid_file_paths: Vec<WString>, snapshot: &HistoryItem) {
        if let Some(item) = self.new_items.iter_mut().rev().find(|item| {
            item.last_added_timestamp() == snapshot.last_added_timestamp()
                && item.contents == snapshot.contents
        }) {
            item.required_paths = valid_file_paths;
        }
    }

    /// The item at `index`, 1 the newest resolved one; none for 0 and past
    /// the end.
    fn item_at_index(&mut self, index: usize) -> Option<Cow<'_, HistoryItem>> {
        let index = index.checked_sub(1)?;
        // At most one item is pending, the newest.
        let resolved_new_item_count =
            self.new_items.len() - usize::from(self.has_pending_item && !self.new_items.is_empty());
        if index < resolved_new_item_count {
            return Some(Cow::Borrowed(
                &self.new_items[resolved_new_item_count - index - 1],
            ));
        }
        let index = index - resolved_new_item_count;
        let file_contents = self.load_old_if_needed();
        let old_item_offsets = file_contents.offsets();
        let offset = *old_item_offsets.get(old_item_offsets.len().checked_sub(index + 1)?)?;
        file_contents.decode_item(offset).map(Cow::Owned)
    }

    /// How many items the history holds, a pending one not counted.
    fn size(&mut self) -> usize {
        let new_item_count =
            self.new_items.len() - usize::from(self.has_pending_item && !self.new_items.is_empty());
        new_item_count + self.load_old_if_needed().offsets().len()
    }
}

/// Whether an argument may name a file: not empty, no option.
fn string_could_be_path(potential_path: &wstr) -> bool {
    !(potential_path.is_empty() || potential_path.starts_with('-'))
}

/// Searches `history` backwards for `search_string`, calling `found` for
/// each match until it breaks or the parser is cancelled.
fn do_1_history_search(
    parser: &mut Parser,
    history: Arc<History>,
    search_type: SearchType,
    search_string: WString,
    case_sensitive: bool,
    mut found: impl FnMut(&mut Parser, &HistoryItem) -> ControlFlow<(), ()>,
) {
    let mut searcher = HistorySearch::new_with(
        history,
        search_string,
        search_type,
        SearchFlags {
            ignore_case: !case_sensitive,
            no_dedup: false,
        },
        0,
    );
    while !(parser.context().cancel_checker)()
        && searcher.go_to_next_match(SearchDirection::Backward)
    {
        if found(parser, searcher.current_item()).is_break() {
            break;
        }
    }
}

/// One item as `history search` writes it: the time it was last added by
/// `show_time`'s format in its zone (nothing where `format_local_time`
/// writes none), the command, highlighted where `colour_enabled` says, and
/// a NUL or a line feed.
fn format_history_record(
    item: &HistoryItem,
    show_time: Option<(&str, &TimeZone)>,
    null_terminate: bool,
    parser: &mut Parser,
    colour_enabled: bool,
) -> WString {
    let mut result = WString::new();
    if let Some((format, zone)) = show_time
        && let Some(time) =
            format_local_time(time_to_seconds(item.last_added_timestamp()), format, zone)
    {
        result.push_utfstr(&bytes2wcstring(time.as_bytes()));
    }
    if colour_enabled {
        result.push_utfstr(&bytes2wcstring(&highlight_and_colourise(
            item.str(),
            &mut parser.context(),
        )));
    } else {
        result.push_utfstr(item.str());
    }
    result.push(if null_terminate { '\0' } else { '\n' });
    result
}

/// Whether a line of bash's history is taken into the Shell's: not empty,
/// no comment, and none of what the Shell reads otherwise or not at all --
/// backticks, braces, globs, a trailing backslash (bash's lines go on),
/// `[[`, `]]`, `((`, `))`, here-documents -- and a line the Shell parses.
fn should_import_bash_history_line(line: &wstr) -> bool {
    if line.is_empty() || line.starts_with('#') {
        return false;
    }
    if line
        .chars()
        .any(|character| matches!(character, '`' | '{' | '*' | '\\'))
    {
        return false;
    }
    if [L!("[["), L!("]]"), L!("(("), L!("))"), L!("<<")]
        .into_iter()
        .any(|construct| subslice_position(line.as_char_slice(), construct).is_some())
    {
        return false;
    }
    if ast::parse(line, ParseTreeFlags::default(), None).errored() {
        return false;
    }
    // Incomplete strings are refused too.
    let mut errors = Vec::new();
    _ = detect_parse_errors(line, Some(&mut errors), false);
    errors.is_empty()
}

/// A history: this session's items and its file, shared by the line
/// editor, `history` and `$history`.
pub struct History {
    /// The history's state.
    implementation: Mutex<HistoryImpl>,
    /// Told whenever a hold on automatic saving ends: the paths of a
    /// command were looked for.
    holds_ended: Condvar,
}

impl std::fmt::Debug for History {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("History")
            .field("name", &self.imp().name)
            .finish_non_exhaustive()
    }
}

impl History {
    /// The history's state, locked. A panic while the lock was held may have
    /// left the state part-way through a change -- the first unsaved item's
    /// index out of step with the items, say -- and the Shell goes on with
    /// it as the panic left it: the first lock after the panic warns,
    /// naming the history, and clears the mark so that the warning is
    /// given once.
    fn imp(&self) -> MutexGuard<'_, HistoryImpl> {
        self.implementation.lock().unwrap_or_else(|poisoned| {
            let imp = poisoned.into_inner();
            flogf!(
                warning,
                "history '%s' was left part-way through a change by a panic; its next save may write items twice or miss some",
                imp.name
            );
            self.implementation.clear_poison();
            imp
        })
    }

    /// Adds `item`, pending where `pending` says (not found by searches
    /// until [`Self::resolve_pending`]), and saves.
    pub fn add(&self, item: HistoryItem, pending: bool) {
        self.imp().add(item, pending, true);
    }

    /// Adds the command `command` now, kept on disk (`history append`).
    pub fn add_commandline(&self, command: WString) {
        let mut imp = self.imp();
        let timestamps = imp.timestamps_as_of_now();
        imp.add(
            HistoryItem::new(command, timestamps, PersistenceMode::Disk),
            false,
            true,
        );
    }

    /// A history `id`, its file in `directory` or else the Shell's data
    /// directory, its time read from `clock`; not one of the process's.
    fn new_with_directory(id: HistoryId, directory: Option<WString>, clock: Clock) -> Arc<Self> {
        let name = match id {
            HistoryId::Memory(_) => WString::new(),
            HistoryId::Disk { session_id } => session_id,
        };
        Arc::new(Self {
            implementation: Mutex::new(HistoryImpl::new(name, directory, clock)),
            holds_ended: Condvar::new(),
        })
    }

    /// The process's history `id`, made where it is not yet.
    #[must_use]
    pub fn new(id: HistoryId) -> Arc<Self> {
        let mut histories = histories();
        Arc::clone(
            histories
                .entry(id.clone())
                .or_insert_with(|| Self::new_with_directory(id, None, Clock::System)),
        )
    }

    /// Whether this is the default session's history.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.imp().is_default()
    }

    /// Whether the history holds no item.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.imp().is_empty()
    }

    /// Deletes the command `command` (`history delete`).
    pub fn remove(&self, command: &wstr) {
        self.imp().remove(command);
    }

    /// Removes the newest items while they are ephemeral.
    pub fn remove_ephemeral_items(&self) {
        self.imp().remove_ephemeral_items();
    }

    /// Adds the command `command`, pending, kept as `persist_mode` says;
    /// then looks, on a background thread, for its arguments that name an
    /// existing file after expanding them in `vars`, and saves once it
    /// knows. A command that may end the Shell (`exit`, `reboot`,
    /// `restart`, `exec`) or `echo` is saved at once without its paths.
    pub fn add_pending_with_file_detection(
        self: &Arc<Self>,
        command: &wstr,
        vars: &EnvStack,
        persist_mode: PersistenceMode,
    ) {
        if command.is_empty() {
            return;
        }
        let mut needs_sync_write = false;
        let ast = ast::parse(command, ParseTreeFlags::default(), None);
        let mut potential_paths = Vec::new();
        for node in ast.walk() {
            if let Kind::Argument(argument) = node.kind() {
                let potential_path = argument.source(command);
                if string_could_be_path(potential_path) {
                    potential_paths.push(potential_path.to_owned());
                }
            } else if let Kind::DecoratedStatement(statement) = node.kind() {
                if statement.decoration() == StatementDecoration::Exec {
                    needs_sync_write = true;
                }
                let source = statement.command.source(command);
                let name = unescape_string(source, UnescapeStringStyle::default());
                let name = name.as_deref().unwrap_or(source);
                if [L!("exit"), L!("reboot"), L!("restart"), L!("echo")].contains(&name) {
                    needs_sync_write = true;
                }
            }
        }

        let wants_file_detection = !potential_paths.is_empty() && !needs_sync_write;
        let mut imp = self.imp();
        let item = HistoryItem::new(command.to_owned(), imp.timestamps_as_of_now(), persist_mode);
        let to_disk = persist_mode == PersistenceMode::Disk;
        if wants_file_detection {
            imp.disable_automatic_saving();
            let snapshot_item = item.clone();
            imp.add(item, true, to_disk);
            let thread_pool = Arc::clone(&imp.thread_pool);
            // The lock is not held while the paths are looked for.
            drop(imp);
            let vars_snapshot = vars.snapshot();
            let history = Arc::clone(self);
            thread_pool.perform(move || {
                let valid_file_paths = expand_and_detect_paths(potential_paths, &vars_snapshot);
                let mut imp = history.imp();
                if !valid_file_paths.is_empty() {
                    imp.set_valid_file_paths(valid_file_paths, &snapshot_item);
                }
                imp.enable_automatic_saving();
                if to_disk {
                    imp.save_unless_disabled();
                }
                drop(imp);
                history.holds_ended.notify_all();
            });
        } else {
            imp.add(item, true, to_disk);
            if to_disk && needs_sync_write {
                imp.save(false);
            }
        }
    }

    /// Waits until no hold keeps the history from saving: every command's
    /// paths were looked for.
    #[cfg(test)]
    pub(super) fn wait_until_paths_are_known(&self) {
        drop(
            self.holds_ended
                .wait_while(self.imp(), |imp| imp.disable_automatic_save_counter > 0)
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
    }

    /// Lets searches find the pending item.
    pub fn resolve_pending(&self) {
        self.imp().has_pending_item = false;
    }

    /// Saves what is new (`history save`).
    pub fn save(&self) {
        self.imp().save(false);
    }

    /// Writes to `streams` the items that match `search_args` by
    /// `search_type` (every item where there is none), newest first or
    /// with `reverse` oldest first, at most `max_items`, each as
    /// [`format_history_record`] writes it (`history search`). Returns
    /// false, with an error, for an empty search term; an output that
    /// fails ends the writing without an error.
    #[expect(
        clippy::too_many_arguments,
        clippy::fn_params_excessive_bools,
        reason = "the options of `history search` as builtins/history.rs (M2's) passes them; a struct of them waits for that file"
    )]
    pub fn search(
        self: &Arc<Self>,
        parser: &mut Parser,
        streams: &mut IoStreams,
        search_type: SearchType,
        search_args: &[&wstr],
        show_time_format: Option<&str>,
        max_items: usize,
        case_sensitive: bool,
        null_terminate: bool,
        reverse: bool,
        colour_enabled: bool,
    ) -> bool {
        let mut remaining = max_items;
        let mut collected = Vec::new();
        let mut output_error = false;
        // The zone the Shell's `$TZ` names now, read once for the search.
        let zone = show_time_format.map(|_| zone_of(parser.vars()));
        let show_time = show_time_format.zip(zone.as_ref());
        let mut write = |parser: &mut Parser, item: &HistoryItem| {
            if remaining == 0 {
                return ControlFlow::Break(());
            }
            remaining -= 1;
            let record =
                format_history_record(item, show_time, null_terminate, parser, colour_enabled);
            if reverse {
                collected.push(record);
            } else if !streams.out.append(&record) {
                // Most often the person ended the output (Ctrl-C).
                output_error = true;
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        };

        if search_args.is_empty() {
            do_1_history_search(
                parser,
                Arc::clone(self),
                SearchType::Contains,
                WString::new(),
                true,
                &mut write,
            );
        } else {
            for &search_string in search_args {
                if search_string.is_empty() {
                    streams
                        .error
                        .append(L!("Searching for the empty string isn't allowed"));
                    return false;
                }
                do_1_history_search(
                    parser,
                    Arc::clone(self),
                    search_type,
                    search_string.to_owned(),
                    case_sensitive,
                    &mut write,
                );
            }
        }
        for record in collected.into_iter().rev() {
            if output_error || !streams.out.append(&record) {
                output_error = true;
            }
        }
        // An output ended early is no failure of the search.
        true
    }

    /// Clears the history for good (`history clear`).
    pub fn clear(&self) {
        self.imp().clear();
    }

    /// Clears this session's items (`history clear-session`).
    pub fn clear_session(&self) {
        self.imp().clear_session();
    }

    /// Imports bash's history `contents`.
    pub fn populate_from_bash<R: BufRead>(&self, contents: R) {
        self.imp().populate_from_bash(contents);
    }

    /// Takes in other sessions' items (`history merge`).
    pub fn incorporate_external_changes(&self) {
        self.imp().incorporate_external_changes();
    }

    /// Every command, newest first, each once: what `$history` holds.
    #[must_use]
    pub fn get_history(&self) -> Vec<WString> {
        self.imp().get_history()
    }

    /// The commands at `indexes`, as `$history[n]` counts: 1 is the newest.
    #[must_use]
    pub fn items_at_indexes(
        &self,
        indexes: impl IntoIterator<Item = usize>,
    ) -> HashMap<usize, WString> {
        self.imp().items_at_indexes(indexes)
    }

    /// The item at `index`, 1 the newest; none for 0 and past the end.
    #[must_use]
    pub fn item_at_index(&self, index: usize) -> Option<HistoryItem> {
        self.imp().item_at_index(index).map(Cow::into_owned)
    }

    /// How many items the history holds.
    #[must_use]
    pub fn size(&self) -> usize {
        self.imp().size()
    }
}

/// Saves every history of the process: at its end.
pub fn save_all() {
    for history in histories().values() {
        history.save();
    }
}

/// The history `fish_history` in `vars` names.
pub fn history_id(vars: &dyn Environment) -> HistoryId {
    history_id_from_var(vars.get(L!("fish_history")))
}

/// The history the value of `fish_history` names: unset, the default
/// session's; empty, one in memory alone; a valid variable name, that
/// session's; anything else, the default session's, with an error logged.
pub fn history_id_from_var(history_name_var: Option<EnvVar>) -> HistoryId {
    let default = || HistoryId::Disk {
        session_id: DEFAULT_SESSION.to_owned(),
    };
    let Some(var) = history_name_var else {
        return default();
    };
    let session_id = var.as_string();
    if session_id.is_empty() {
        HistoryId::Memory(MemoryHistoryId::PrivateMode)
    } else if valid_var_name(&session_id) {
        HistoryId::Disk { session_id }
    } else {
        flog!(
            error,
            sprintf!(
                "History session ID '%s' is not a valid variable name. Falling back to `%s`.",
                &session_id,
                DEFAULT_SESSION
            ),
        );
        default()
    }
}

/// Of `paths`, those that name an existing file after variable and home
/// directory expansion in `vars`, as given; wildcards are not expanded, so
/// that `rm *` is suggested in an empty directory too, and command
/// substitutions are not run. Does disk I/O: on a background thread alone.
pub fn expand_and_detect_paths<P: IntoIterator<Item = WString>>(
    paths: P,
    vars: &dyn Environment,
) -> Vec<WString> {
    assert_is_background_thread();
    let working_directory = vars.get_pwd_slash();
    let context = &mut OperationContext::background(vars, EXPANSION_LIMIT_BACKGROUND);
    paths
        .into_iter()
        .filter(|path| {
            let mut expanded_path = path.clone();
            expand_one(&mut expanded_path, ExpandFlags::NO_IO, context, None)
                && path_is_valid(&expanded_path, &working_directory)
        })
        .collect()
}

/// Whether every path of `paths` names an existing file after expansion
/// in `context` (true for none), and `context` was not cancelled; on a
/// background thread alone.
pub fn all_paths_are_valid(paths: &[WString], context: &mut OperationContext<'_>) -> bool {
    assert_is_background_thread();
    let working_directory = context.vars().get_pwd_slash();
    paths.iter().all(|unexpanded_path| {
        let mut path = unexpanded_path.clone();
        !context.check_cancel()
            && expand_one(&mut path, ExpandFlags::NO_IO, context, None)
            && path_is_valid(&path, &working_directory)
    })
}

/// Starts private mode, which lasts as long as the Shell: no history
/// written (`fish_history` empty) and `fish_private_mode` set.
pub fn start_private_mode(vars: &EnvStack) {
    let global_mode = EnvSetMode::new_at_early_startup(EnvMode::GLOBAL);
    _ = vars.set_one(L!("fish_history"), global_mode, WString::new());
    _ = vars.set_one(L!("fish_private_mode"), global_mode, L!("1").to_owned());
}

/// Whether private mode is on.
pub fn in_private_mode(vars: &dyn Environment) -> bool {
    vars.get_unless_empty(L!("fish_private_mode")).is_some()
}

#[cfg(test)]
pub(super) mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use atomos_aosh_widestring::osstr2wcstring;

    use super::{Clock, History, HistoryId, VACUUM_FREQUENCY};
    use crate::prelude::*;

    /// A test's clock, moved by the test instead of waiting for the
    /// system's.
    pub(in crate::history) struct TestClock(Arc<AtomicU64>);

    impl TestClock {
        /// A clock at a moment of 2023.
        pub(in crate::history) fn new() -> Self {
            Self(Arc::new(AtomicU64::new(1_700_000_000)))
        }

        /// Moves the clock `seconds` forward.
        pub(in crate::history) fn advance(&self, seconds: u64) {
            self.0.fetch_add(seconds, Ordering::SeqCst);
        }

        /// The time now, by this clock.
        pub(in crate::history) fn now(&self) -> SystemTime {
            UNIX_EPOCH + Duration::from_secs(self.0.load(Ordering::SeqCst))
        }

        /// The history's clock reading this one.
        fn clock(&self) -> Clock {
            Clock::Test(Arc::clone(&self.0))
        }
    }

    /// The session `name`'s history with its file in `directory`, timed by
    /// `clock`, that rewrites its file at its [`VACUUM_FREQUENCY`]-th save
    /// rather than after a random count, so that a test knows when.
    pub(in crate::history) fn history_in(
        name: &str,
        directory: &Path,
        clock: &TestClock,
    ) -> Arc<History> {
        let history = History::new_with_directory(
            HistoryId::Disk {
                session_id: WString::from(name),
            },
            Some(osstr2wcstring(directory)),
            clock.clock(),
        );
        history.imp().countdown_to_vacuum = Some(VACUUM_FREQUENCY - 1);
        history
    }

    /// Whether `history` holds the command `text`.
    pub(in crate::history) fn history_contains(history: &History, text: &str) -> bool {
        (1..)
            .map_while(|index| history.item_at_index(index))
            .any(|item| item.str() == text)
    }

    /// A directory of the test's own, and its path as the history takes it.
    fn directory() -> atomos_syscall_process::temporary::TemporaryDirectory {
        crate::tests::prelude::scratch_directory()
    }

    mod places {
        use std::sync::Arc;

        use atomos_aosh_widestring::osstr2wcstring;

        use super::super::{
            Clock, DEFAULT_SESSION, History, HistoryId, HistoryImpl, MemoryHistoryId, file_path_in,
            history_id, history_id_from_var, save_all,
        };
        use super::{TestClock, directory, history_in};
        use crate::env::{EnvStack, EnvVar, EnvVarFlags};
        use crate::path::ValidatedPath;
        use crate::prelude::*;
        use crate::tests::prelude::serial;

        fn var(value: &str) -> EnvVar {
            EnvVar::new(WString::from(value), EnvVarFlags::default())
        }

        /// Verifies: REQ-SHELL-300, REQ-SHELL-313. Technique: partition. Oracle: fish 4.10.0's
        /// `doc_src/cmds/history.rst` (`fish_history` names the session; empty, no history is
        /// stored), fish 4.10.0's `history_id_from_var`, the upstream kept, for a name that is
        /// no variable name (the default session, an error logged), and the coordinator's ruling
        /// 7 of 2026-12-29 (the default session `aosh`). The page's `default` is a session of
        /// that name in fish 4.10.0's code too, which the Shell keeps; this test does not hold it.
        #[test]
        fn fish_history_names_the_session_whose_file_is_kept() {
            // The global scope, read below, is the one private mode's test sets.
            let _serial = serial();
            let aosh = HistoryId::Disk {
                session_id: WString::from("aosh"),
            };
            assert_eq!(history_id_from_var(None), aosh);
            assert_eq!(
                history_id_from_var(Some(var(""))),
                HistoryId::Memory(MemoryHistoryId::PrivateMode)
            );
            assert_eq!(
                history_id_from_var(Some(var("work"))),
                HistoryId::Disk {
                    session_id: WString::from("work")
                }
            );
            // Not a variable's name: the default session, an error logged.
            assert_eq!(history_id_from_var(Some(var("no/such name"))), aosh);
            assert_eq!(history_id(&EnvStack::new()), aosh);
            assert_eq!(DEFAULT_SESSION, "aosh");
        }

        /// Verifies: REQ-SHELL-300. Technique: partition. Oracle: fish 4.10.0's
        /// `doc_src/cmds/history.rst` (`fun` is kept in `fun_history`).
        #[test]
        fn a_session_s_file_is_its_name_and_history_in_the_directory() {
            let directory = directory();
            let clock = TestClock::new();
            let history = history_in("work", directory.path(), &clock);
            let path = history.imp().history_file_path().unwrap().unwrap();
            let expected = directory
                .path()
                .canonicalize()
                .unwrap()
                .join("work_history");
            assert_eq!(path, osstr2wcstring(expected));
            assert!(!history.is_default());
            assert!(history_in("aosh", directory.path(), &clock).is_default());
        }

        /// Verifies: REQ-SHELL-300, REQ-SHELL-427. Technique: partition. Oracle: the coordinator's
        /// ruling 7 of 2026-12-29, against the file name `HistoryImpl` gives the default session:
        /// `aosh_history`, never fish's `fish_history`.
        #[test]
        fn the_default_session_s_file_is_aosh_history_in_the_data_directory() {
            let history = HistoryImpl::new(WString::from("aosh"), None, Clock::System);
            let path = history.history_file_path().unwrap().unwrap();
            assert!(path.to_string().ends_with("/aosh_history"), "{path}");
            assert!(!path.to_string().contains("fish_history"));
        }

        /// Verifies: REQ-SHELL-313. Technique: partition. Oracle: fish 4.10.0's
        /// `doc_src/cmds/history.rst` (an empty `fish_history` stores no history).
        #[test]
        fn a_history_in_memory_alone_has_no_file() {
            let history = HistoryImpl::new(WString::new(), None, Clock::System);
            assert!(history.history_file_path().unwrap().is_none());
        }

        /// Verifies: REQ-SHELL-300. Technique: fault-injection. Oracle: an invariant: a data
        /// directory that cannot be reached gives an error, never a file elsewhere.
        #[test]
        fn a_data_directory_unreachable_at_the_start_gives_no_file() {
            let unreachable = ValidatedPath {
                path: L!("/nonexistent"),
                ok: false,
            };
            let error = file_path_in(&unreachable, L!("aosh")).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
            let missing = ValidatedPath {
                path: L!("/nonexistent/twice"),
                ok: true,
            };
            assert!(file_path_in(&missing, L!("aosh")).is_err());
        }

        /// Verifies: REQ-SHELL-300. Technique: partition. Oracle: an invariant: one id names one
        /// history in a process.
        #[test]
        fn one_id_is_one_history_of_the_process() {
            let first = History::new(HistoryId::Memory(MemoryHistoryId::BuiltinRead));
            let second = History::new(HistoryId::Memory(MemoryHistoryId::BuiltinRead));
            assert!(Arc::ptr_eq(&first, &second));
            assert!(format!("{first:?}").starts_with("History"));
            // A history in memory alone takes its items as saved.
            first.add_commandline(WString::from("read input"));
            save_all();
            assert!(!first.is_empty());
            assert!(first.imp().history_file_path().unwrap().is_none());
        }
    }

    mod private_mode {
        use super::super::{
            HistoryId, MemoryHistoryId, history_id, in_private_mode, start_private_mode,
        };
        use crate::env::{EnvMode, EnvSetMode, EnvStack};
        use crate::prelude::*;
        use crate::tests::prelude::serial;

        /// Private mode sets two variables in the global scope every
        /// `EnvStack` shares; this guard erases them again, so no later test
        /// finds the Shell private.
        struct ErasesPrivateMode(EnvStack);

        impl Drop for ErasesPrivateMode {
            fn drop(&mut self) {
                let global = EnvSetMode::new(EnvMode::GLOBAL, false);
                _ = self.0.remove(L!("fish_history"), global);
                _ = self.0.remove(L!("fish_private_mode"), global);
            }
        }

        /// Verifies: REQ-SHELL-313. Technique: state-transition. Oracle: fish 4.10.0's
        /// `doc_src/cmds/fish.rst` (`--private`).
        #[test]
        fn private_mode_keeps_the_history_in_memory() {
            let _serial = serial();
            let erases = ErasesPrivateMode(EnvStack::new());
            let vars = &erases.0;
            assert!(!in_private_mode(vars));
            start_private_mode(vars);
            assert!(in_private_mode(vars));
            assert_eq!(
                history_id(vars),
                HistoryId::Memory(MemoryHistoryId::PrivateMode)
            );
        }
    }

    mod file {
        use super::super::should_import_bash_history_line;
        use super::{TestClock, directory, history_in};
        use crate::history::item::{HistoryItem, PersistenceMode, Timestamps};
        use crate::prelude::*;
        use crate::tests::prelude::property;

        /// Verifies: REQ-SHELL-301, REQ-SHELL-302. Technique: property. Oracle: an invariant: an
        /// item saved reads back as it was.
        #[test]
        fn items_saved_are_read_back_as_they_were() {
            use rand::RngExt as _;
            let directory = directory();
            let clock = TestClock::new();
            let text = |random: &mut rand::rngs::SmallRng| -> WString {
                (0..random.random_range(1..=24))
                    .map(|_| match random.random_range(0..5) {
                        0 => '\\',
                        1 => '\n',
                        _ => char::from_u32(random.random_range(0x20..0x3000)).unwrap_or('x'),
                    })
                    .collect()
            };
            property(
                "items_saved_are_read_back_as_they_were",
                |random| {
                    (0..random.random_range(1..6))
                        .map(|number| {
                            let mut command = text(random);
                            command.push_utfstr(&sprintf!(" %d", number));
                            let paths: Vec<WString> = (0..random.random_range(0..4))
                                .map(|_| text(random))
                                .collect();
                            (command, paths)
                        })
                        .collect::<Vec<_>>()
                },
                |items| {
                    clock.advance(10);
                    let history = history_in("round_trip", directory.path(), &clock);
                    history.clear();
                    for (command, paths) in items {
                        let now = clock.now();
                        let mut item = HistoryItem::new(
                            command.clone(),
                            Timestamps {
                                last_added: now,
                                first_added: now,
                            },
                            PersistenceMode::Disk,
                        );
                        item.set_required_paths(paths.clone());
                        history.add(item, false);
                    }
                    history.save();
                    clock.advance(1);
                    let reader = history_in("round_trip", directory.path(), &clock);
                    let read: Vec<(WString, Vec<WString>)> = (1..=items.len())
                        .rev()
                        .filter_map(|index| reader.item_at_index(index))
                        .map(|item| (item.str().to_owned(), item.get_required_paths().to_vec()))
                        .collect();
                    (read == *items)
                        .then_some(())
                        .ok_or(format!("read back as {read:?}"))
                },
            );
        }

        /// Verifies: REQ-SHELL-302, REQ-SHELL-312. Technique: scenario. Oracle: fish 4.10.0's own
        /// test `test_history_formats` over fish's `tests/history_sample_*` files.
        #[test]
        fn fish_s_sample_files_and_bash_s_history_are_read_as_fish_reads_them() {
            let directory = directory();
            let clock = TestClock::new();
            let samples = crate::env::config_paths::workspace_root().join("tests");
            let install = |name: &str| {
                std::fs::copy(
                    samples.join(name),
                    directory.path().join(format!("{name}_history")),
                )
                .unwrap();
            };
            install("history_sample_fish_2_0");
            let imported = history_in("history_sample_fish_2_0", directory.path(), &clock);
            assert_eq!(
                imported.get_history(),
                [
                    WString::from("echo this has\\\nbackslashes"),
                    WString::from("function foo\necho bar\nend"),
                    WString::from("echo alpha"),
                ]
            );

            // bash's lines in reverse; white space inside kept (fish-shell issue 4908).
            let from_bash = history_in("bash_import", directory.path(), &clock);
            let file = std::fs::File::open(samples.join("history_sample_bash")).unwrap();
            from_bash.populate_from_bash(std::io::BufReader::new(file));
            assert_eq!(
                from_bash.get_history(),
                [
                    "EOF",
                    "sleep 123",
                    "posix_cmd_sub $(is supported but only splits on newlines)",
                    "posix_cmd_sub \"$(is supported)\"",
                    "a && echo valid construct",
                    "final line",
                    "echo supsup",
                    "export XVAR='exported'",
                    "history --help",
                    "echo foo",
                ]
                .map(WString::from)
            );

            install("history_sample_corrupt1");
            let corrupt = history_in("history_sample_corrupt1", directory.path(), &clock);
            assert_eq!(
                corrupt.get_history(),
                [
                    WString::from("no_newline_at_end_of_file"),
                    WString::from("this_command_is_ok")
                ]
            );

            install("history_sample_fish_1_x");
            let legacy = history_in("history_sample_fish_1_x", directory.path(), &clock);
            assert_eq!(legacy.get_history(), Vec::<WString>::new());
            assert_eq!(legacy.size(), 0);
        }

        /// Verifies: REQ-SHELL-312. Technique: partition. Oracle: fish 4.10.0's own test
        /// `test_history_formats` and fish's `tests/history_sample_bash` (a line is taken only
        /// where fish reads it as bash did).
        #[test]
        fn a_bash_line_is_taken_only_where_the_shell_reads_it_alike() {
            for (line, taken) in [
                ("ls -la", true),
                ("a && b", true),
                ("", false),
                ("# a comment", false),
                ("echo `date`", false),
                ("echo {a,b}", false),
                ("ls *.txt", false),
                ("continued \\", false),
                ("[[ -f x ]]", false),
                ("(( 1 + 1 ))", false),
                ("cat <<EOF", false),
                ("echo )", false),
                ("echo 'open", false),
            ] {
                assert_eq!(
                    should_import_bash_history_line(&WString::from(line)),
                    taken,
                    "{line:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-300. Technique: fault-injection. Oracle: an invariant: a save that
        /// fails loses no item the session holds.
        #[test]
        fn a_file_that_cannot_be_written_loses_no_item_in_memory() {
            let directory = directory();
            let clock = TestClock::new();
            // Its directory missing: no file path at all.
            let homeless = history_in("lost", &directory.path().join("missing"), &clock);
            homeless.add_commandline(WString::from("kept in memory"));
            homeless.save();
            assert_eq!(homeless.get_history(), [WString::from("kept in memory")]);
            assert!(!homeless.is_empty());
            // An item never written is deleted from memory alone.
            homeless.remove(L!("kept in memory"));
            assert!(homeless.is_empty());
            homeless.clear();
            assert!(homeless.is_empty());
            // A directory where the file belongs: neither appending nor a
            // rewrite can write it.
            std::fs::create_dir(directory.path().join("blocked_history")).unwrap();
            let blocked = history_in("blocked", directory.path(), &clock);
            blocked.add_commandline(WString::from("not written"));
            blocked.save();
            blocked.clear();
            assert_eq!(
                blocked.item_at_index(1).map(|item| item.str().to_owned()),
                None
            );
        }
    }

    mod sessions {
        use std::sync::Arc;

        use super::{TestClock, VACUUM_FREQUENCY, directory, history_contains, history_in};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-304. Technique: scenario. Oracle: fish 4.10.0's own test
        /// `test_history_races` and an invariant: no item lost or torn, each writer's order kept.
        #[test]
        fn concurrent_sessions_appending_lose_no_item_and_keep_each_one_s_order() {
            const WRITERS: usize = 4;
            const ITEMS: usize = 256;
            let directory = directory();
            let clock = Arc::new(TestClock::new());
            history_in("race", directory.path(), &clock).clear();
            let lines = |writer: usize| -> Vec<WString> {
                (0..ITEMS)
                    .map(|item| sprintf!("%u %u", writer, item))
                    .collect()
            };
            std::thread::scope(|scope| {
                for writer in 0..WRITERS {
                    let path = directory.path();
                    let clock = Arc::clone(&clock);
                    scope.spawn(move || {
                        let history = history_in("race", path, &clock);
                        for line in lines(writer) {
                            history.add_commandline(line);
                            history.save();
                        }
                    });
                }
            });
            clock.advance(2);
            let reader = history_in("race", directory.path(), &clock);
            let mut expected: Vec<Vec<WString>> = (0..WRITERS).map(lines).collect();
            // Newest first: each item is the last left of its writer's list.
            let mut count = 0;
            while let Some(item) = reader.item_at_index(count + 1) {
                count += 1;
                let list = expected
                    .iter_mut()
                    .find(|list| list.last().is_some_and(|last| last == item.str()))
                    .expect("each item read is the newest left of its writer's");
                list.pop();
            }
            assert_eq!(count, WRITERS * ITEMS);
            assert!(expected.iter().all(Vec::is_empty));
        }

        /// Verifies: REQ-SHELL-303. Technique: scenario. Oracle: fish 4.10.0's own test
        /// `test_history_merge` and fish 4.10.0's `doc_src/cmds/history.rst` (`merge`).
        #[test]
        fn other_sessions_items_are_hidden_until_merged_then_in_one_order() {
            let directory = directory();
            let clock = TestClock::new();
            let sessions = [
                history_in("merge", directory.path(), &clock),
                history_in("merge", directory.path(), &clock),
                history_in("merge", directory.path(), &clock),
            ];
            let texts = ["History 1", "History 2", "History 3"];
            let alternatives = ["History Alt 1", "History Alt 2", "History Alt 3"];
            for session in &sessions {
                session.clear();
            }
            clock.advance(1);
            for (session, text) in sessions.iter().zip(texts) {
                session.add_commandline(WString::from(text));
            }
            for session in &sessions {
                session.save();
            }
            for (index, session) in sessions.iter().enumerate() {
                for (other, text) in texts.iter().enumerate() {
                    assert_eq!(history_contains(session, text), index == other);
                }
            }
            // A session started later reads every item.
            clock.advance(1);
            let everything = history_in("merge", directory.path(), &clock);
            assert!(texts.iter().all(|text| history_contains(&everything, text)));

            for session in &sessions {
                session.incorporate_external_changes();
            }
            // Everyone in the same order (fish-shell issue 2312).
            let first = sessions[0].get_history();
            assert!(
                sessions
                    .iter()
                    .all(|session| session.get_history() == first)
            );
            for (session, text) in sessions.iter().zip(alternatives) {
                session.add_commandline(WString::from(text));
            }
            for (index, session) in sessions.iter().enumerate() {
                for (other, text) in alternatives.iter().enumerate() {
                    assert!(history_contains(session, texts[other]));
                    assert_eq!(history_contains(session, text), index == other);
                }
            }

            // Merging drops no item (fish-shell issue 3496); merging twice
            // in one second changes nothing.
            let writer = &sessions[0];
            let reader = &sessions[1];
            let more = ["Item 1", "Item 2", "Item 3", "Item 4"];
            for (index, text) in more.iter().enumerate() {
                clock.advance(1);
                writer.add_commandline(WString::from(*text));
                writer.incorporate_external_changes();
                reader.incorporate_external_changes();
                reader.incorporate_external_changes();
                assert!(
                    more.iter()
                        .take(index)
                        .all(|text| history_contains(reader, text))
                );
            }
            everything.clear();
        }

        /// Verifies: REQ-SHELL-305. Technique: scenario. Oracle: fish 4.10.0's own test
        /// `test_history_external_rewrites`.
        #[test]
        fn a_rewrite_by_another_session_keeps_what_this_one_read() {
            let directory = directory();
            let clock = TestClock::new();
            let first = history_in("rewritten", directory.path(), &clock);
            for number in 0..VACUUM_FREQUENCY {
                first.add_commandline(sprintf!("maybe vacuum %d", number));
            }
            first.add_commandline(WString::from("needle"));
            first.save();
            clock.advance(1);
            let second = history_in("rewritten", directory.path(), &clock);
            assert_eq!(second.item_at_index(1).unwrap().str(), "needle");
            for number in 0..VACUUM_FREQUENCY {
                second.add_commandline(sprintf!("vacuum again %d", number));
            }
            assert!(history_contains(&second, "needle"));
        }

        /// Verifies: REQ-SHELL-305. Technique: scenario. Oracle: fish 4.10.0's own test
        /// `test_history_external_rewrite_read_back_with_correct_ordering`.
        #[test]
        fn after_another_session_s_rewrite_items_read_back_in_their_new_order() {
            let directory = directory();
            let clock = TestClock::new();
            let first = history_in("reordered", directory.path(), &clock);
            for item in ["item 1", "item 2", "item 3"] {
                first.add_commandline(WString::from(item));
            }
            clock.advance(1);
            let second = history_in("reordered", directory.path(), &clock);
            clock.advance(1);
            for item in ["item 1", "item 3", "item 2"] {
                first.add_commandline(WString::from(item));
            }
            for number in 0..VACUUM_FREQUENCY {
                first.add_commandline(sprintf!("vacuum %d", number));
            }
            second.add_commandline(WString::from("trigger-reload"));
            let read: Vec<_> = (1..=5)
                .map(|index| {
                    second
                        .item_at_index(index)
                        .map(|item| item.str().to_string())
                })
                .collect();
            assert_eq!(
                read,
                [
                    Some("trigger-reload".to_owned()),
                    Some("item 2".to_owned()),
                    Some("item 3".to_owned()),
                    Some("item 1".to_owned()),
                    None
                ]
            );
        }

        /// Verifies: REQ-SHELL-305. Technique: scenario. Oracle: fish 4.10.0's own test
        /// `test_history_external_rewrite_increases_last_added_timestamp`.
        #[test]
        fn a_rewrite_keeps_a_command_s_first_and_newest_addition() {
            let directory = directory();
            let clock = TestClock::new();
            let first = history_in("timestamps", directory.path(), &clock);
            first.add_commandline(WString::from("needle"));
            first.save();
            clock.advance(1);
            let second = history_in("timestamps", directory.path(), &clock);
            assert!(history_contains(&second, "needle"));
            clock.advance(1);
            first.add_commandline(WString::from("something between"));
            first.add_commandline(WString::from("needle"));
            for number in 0..VACUUM_FREQUENCY {
                first.add_commandline(sprintf!("vacuum %d", number));
            }
            second.add_commandline(WString::from("trigger-reload"));
            let needle = second.item_at_index(2).unwrap();
            assert_eq!(needle.str(), "needle");
            let between = needle
                .last_added_timestamp()
                .duration_since(needle.first_added_timestamp())
                .unwrap()
                .as_secs();
            assert_eq!(between, 1);
        }

        /// Verifies: REQ-SHELL-440, REQ-SHELL-312. Technique: boundary. Oracle: fish 4.10.0's
        /// manual, the language page (`history`, the commands entered, newest first) and an
        /// invariant: each command listed once, at its newest addition.
        #[test]
        fn a_command_repeated_in_a_session_is_listed_once() {
            let directory = directory();
            let clock = TestClock::new();
            let history = history_in("compact", directory.path(), &clock);
            history.add_commandline(WString::from("a"));
            history.save();
            history.add_commandline(WString::from("b"));
            history.add_commandline(WString::from("a"));
            // Added again at once, it is the same item.
            history.add_commandline(WString::from("a"));
            assert_eq!(history.size(), 2);
            history.save();
            clock.advance(1);
            let reader = history_in("compact", directory.path(), &clock);
            assert_eq!(
                reader.get_history(),
                [WString::from("a"), WString::from("b")]
            );
            // bash's repeated lines are imported once.
            let imported = history_in("bash_repeats", directory.path(), &clock);
            imported.populate_from_bash(&b"ls\nls -la\nls\n"[..]);
            assert_eq!(
                imported.get_history(),
                [WString::from("ls"), WString::from("ls -la")]
            );
        }

        /// Verifies: REQ-SHELL-305. Technique: partition. Oracle: fish's
        /// `tests/history_sample_corrupt1` (unreadable items) and the format fish's
        /// `tests/history_sample_fish_2_0` shows (an item begins `- cmd:` with a command).
        #[test]
        fn a_rewrite_drops_empty_and_unreadable_items() {
            let directory = directory();
            let clock = TestClock::new();
            std::fs::write(
                directory.path().join("dropped_history"),
                "- cmd:\n  when: 1\n- cmdless line\n- cmd: kept\n  when: 2\n",
            )
            .unwrap();
            let reader = history_in("dropped", directory.path(), &clock);
            // The file is looked at, not read, to know it is not empty.
            assert!(!reader.is_empty());
            let history = history_in("dropped", directory.path(), &clock);
            for number in 0..VACUUM_FREQUENCY {
                history.add_commandline(sprintf!("vacuum %d", number));
            }
            let written =
                std::fs::read_to_string(directory.path().join("dropped_history")).unwrap();
            assert!(written.starts_with("- cmd: kept\n  when: 2\n"), "{written}");
            assert!(!written.contains("cmdless"));
        }

        /// Verifies: REQ-SHELL-305. Technique: fault-injection. Oracle: an invariant: an item
        /// that could not be appended is saved by a rewrite, which replaces the file.
        #[test]
        fn an_append_that_fails_is_saved_by_a_rewrite() {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            let directory = directory();
            let clock = TestClock::new();
            let path = directory.path().join("refusing_history");
            std::fs::write(&path, "- cmd: older\n  when: 1\n").unwrap();
            // Not to be opened for writing: appending fails, a rewrite
            // replaces the file through the directory.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
            let before = std::fs::metadata(&path).unwrap().ino();
            let history = history_in("refusing", directory.path(), &clock);
            history.add_commandline(WString::from("rewritten"));
            assert_ne!(std::fs::metadata(&path).unwrap().ino(), before);
            let written = std::fs::read_to_string(&path).unwrap();
            assert!(written.contains("- cmd: older\n"), "{written}");
            assert!(written.contains("- cmd: rewritten\n"), "{written}");
        }

        /// Verifies: REQ-SHELL-311. Technique: partition. Oracle: an invariant: paths are recorded
        /// only on an item the history still holds.
        #[test]
        fn paths_found_for_an_item_no_longer_there_are_dropped() {
            let directory = directory();
            let clock = TestClock::new();
            let history = history_in("gone", directory.path(), &clock);
            history.add_commandline(WString::from("cat notes"));
            let gone = history.item_at_index(1).unwrap();
            history.remove(L!("cat notes"));
            history.add_commandline(WString::from("ls"));
            history
                .imp()
                .set_valid_file_paths(vec![WString::from("notes")], &gone);
            assert_eq!(
                history.item_at_index(1).unwrap().get_required_paths(),
                Vec::<WString>::new()
            );
            assert_eq!(history.size(), 1);
        }
    }

    mod deleting {
        use super::{TestClock, directory, history_contains, history_in};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-430. Technique: state-transition. Oracle: fish 4.10.0's own test
        /// `test_history_clear` and fish 4.10.0's `doc_src/cmds/history.rst` (`clear`).
        #[test]
        fn clearing_empties_the_file_and_keeps_it() {
            let directory = directory();
            let clock = TestClock::new();
            let seed = history_in("clear", directory.path(), &clock);
            seed.add_commandline(WString::from("retained"));
            seed.save();
            clock.advance(1);
            let reader = history_in("clear", directory.path(), &clock);
            let writer = history_in("clear", directory.path(), &clock);
            assert_eq!(reader.item_at_index(1).unwrap().str(), "retained");
            writer.clear();
            let path = writer.imp().history_file_path().unwrap().unwrap();
            assert_eq!(crate::wutil::wstat(&path).unwrap().len(), 0);
            // A session that read the file keeps what it read.
            assert_eq!(reader.item_at_index(1).unwrap().str(), "retained");
            let fresh = history_in("clear", directory.path(), &clock);
            assert_eq!(fresh.size(), 0);
            assert!(fresh.is_empty());
            // Clearing makes the empty file where there was none.
            crate::wutil::wunlink(&path).unwrap();
            writer.clear();
            assert_eq!(crate::wutil::wstat(&path).unwrap().len(), 0);
            // A session that has not read the empty file knows it is empty.
            assert!(history_in("clear", directory.path(), &clock).is_empty());
            // Deleting from an empty file keeps it empty.
            writer.remove(L!("retained"));
            writer.save();
            assert_eq!(crate::wutil::wstat(&path).unwrap().len(), 0);
        }

        /// Verifies: REQ-SHELL-306. Technique: state-transition. Oracle: fish 4.10.0's
        /// `doc_src/cmds/history.rst` (`delete`).
        #[test]
        fn a_deleted_command_is_gone_from_this_session_and_the_file() {
            let directory = directory();
            let clock = TestClock::new();
            let history = history_in("delete", directory.path(), &clock);
            for item in ["keep", "drop", "also keep"] {
                history.add_commandline(WString::from(item));
            }
            history.save();
            history.add_commandline(WString::from("drop"));
            history.remove(L!("drop"));
            assert!(!history_contains(&history, "drop"));
            history.save();
            clock.advance(1);
            let reader = history_in("delete", directory.path(), &clock);
            assert_eq!(
                reader.get_history(),
                [WString::from("also keep"), WString::from("keep")]
            );
        }

        /// Verifies: REQ-SHELL-431. Technique: state-transition. Oracle: fish 4.10.0's
        /// `doc_src/cmds/history.rst` (`clear-session`).
        #[test]
        fn clearing_the_session_removes_its_own_items_and_keeps_older_ones() {
            let directory = directory();
            let clock = TestClock::new();
            let earlier = history_in("session", directory.path(), &clock);
            earlier.add_commandline(WString::from("older"));
            earlier.save();
            clock.advance(2);
            let session = history_in("session", directory.path(), &clock);
            clock.advance(1);
            session.add_commandline(WString::from("mine"));
            session.add_commandline(WString::from("older"));
            session.save();
            session.clear_session();
            session.save();
            clock.advance(1);
            let reader = history_in("session", directory.path(), &clock);
            assert_eq!(reader.get_history(), [WString::from("older")]);
        }
    }

    mod indexes {
        use super::{TestClock, directory, history_contains, history_in};
        use crate::env::EnvStack;
        use crate::history::PersistenceMode;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-310. Technique: boundary. Oracle: fish 4.10.0's manual, the language
        /// page (`history`, newest first) and an invariant: an index past the end, or 0, is the
        /// empty text.
        #[test]
        fn history_indexes_count_from_the_newest_and_past_the_end_are_empty() {
            let directory = directory();
            let clock = TestClock::new();
            let history = history_in("indexes", directory.path(), &clock);
            history.add_commandline(WString::from("old"));
            history.save();
            clock.advance(1);
            let history = history_in("indexes", directory.path(), &clock);
            history.add_commandline(WString::from("new"));
            let found = history.items_at_indexes([0, 1, 2, 3, 1]);
            assert_eq!(found.len(), 4);
            assert_eq!(found[&0], "");
            assert_eq!(found[&1], "new");
            assert_eq!(found[&2], "old");
            assert_eq!(found[&3], "");
            assert_eq!(history.size(), 2);
            assert!(history.item_at_index(0).is_none());
        }

        /// Verifies: REQ-SHELL-310, REQ-SHELL-440. Technique: state-transition. Oracle: fish
        /// 4.10.0's manual, the language page (`history`, the commands entered: one still running
        /// is not yet one).
        #[test]
        fn a_pending_command_is_found_only_once_resolved() {
            let directory = directory();
            let clock = TestClock::new();
            let history = history_in("pending", directory.path(), &clock);
            history.add_commandline(WString::from("done"));
            history.add_pending_with_file_detection(
                L!("echo running"),
                &EnvStack::new(),
                PersistenceMode::Disk,
            );
            assert_eq!(history.size(), 1);
            assert_eq!(history.item_at_index(1).unwrap().str(), "done");
            assert_eq!(history.get_history(), [WString::from("done")]);
            history.resolve_pending();
            assert_eq!(history.size(), 2);
            assert_eq!(history.item_at_index(1).unwrap().str(), "echo running");
            // `echo` is saved at once.
            clock.advance(1);
            let reader = history_in("pending", directory.path(), &clock);
            assert!(history_contains(&reader, "echo running"));
            // `exec` ends the Shell: saved at once too.
            history.add_pending_with_file_detection(
                L!("exec ls /"),
                &EnvStack::new(),
                PersistenceMode::Disk,
            );
            let reader = history_in("pending", directory.path(), &clock);
            assert!(history_contains(&reader, "exec ls /"));
            history.resolve_pending();
            // An empty command is never added.
            history.add_commandline(WString::new());
            history.add_pending_with_file_detection(
                L!(""),
                &EnvStack::new(),
                PersistenceMode::Disk,
            );
            assert_eq!(history.size(), 3);
        }

        /// Verifies: REQ-SHELL-309. Technique: state-transition. Oracle: fish 4.10.0's
        /// `doc_src/cmds/fish_should_add_to_history.rst` and fish 4.10.0's manual, the interactive
        /// page (a command begun with a space is kept until the next).
        #[test]
        fn an_ephemeral_command_lasts_until_the_next_and_none_kept_in_memory_is_written() {
            crate::tests::prelude::test_init();
            let directory = directory();
            let clock = TestClock::new();
            let vars = EnvStack::new();
            let history = history_in("ephemeral", directory.path(), &clock);
            history.add_pending_with_file_detection(
                L!(" secret"),
                &vars,
                PersistenceMode::Ephemeral,
            );
            history.resolve_pending();
            assert!(history_contains(&history, " secret"));
            history.remove_ephemeral_items();
            assert!(!history_contains(&history, " secret"));
            history.add_pending_with_file_detection(L!("exit"), &vars, PersistenceMode::Memory);
            history.resolve_pending();
            // Paths are looked for, but an item in memory alone is not saved.
            history.add_pending_with_file_detection(
                L!("cat notes"),
                &vars,
                PersistenceMode::Memory,
            );
            history.resolve_pending();
            history.wait_until_paths_are_known();
            assert!(history_contains(&history, "cat notes"));
            history.add_commandline(WString::from("written"));
            history.save();
            clock.advance(1);
            let reader = history_in("ephemeral", directory.path(), &clock);
            assert_eq!(reader.get_history(), [WString::from("written")]);
        }
    }

    mod paths {
        use atomos_aosh_widestring::osstr2wcstring;

        use super::{TestClock, directory, history_in};
        use crate::env::{EnvMode, EnvSetMode, EnvStack};
        use crate::history::{PersistenceMode, all_paths_are_valid};
        use crate::operation_context::{EXPANSION_LIMIT_BACKGROUND, OperationContext};
        use crate::prelude::*;
        use crate::tests::prelude::{serial, test_init};

        /// Verifies: REQ-SHELL-311. Technique: partition. Oracle: fish 4.10.0's own test
        /// `test_history_path_detection`.
        #[test]
        fn the_arguments_that_name_an_existing_file_are_recorded() {
            let _serial = serial();
            test_init();
            let history_directory = directory();
            let files = directory();
            std::fs::write(files.path().join("testfile"), []).unwrap();
            let file_path = osstr2wcstring(files.path().join("testfile"));
            let files_path = osstr2wcstring(files.path());
            let vars = EnvStack::new();
            let global = EnvSetMode::new(EnvMode::GLOBAL, false);
            _ = vars.set_one(L!("PWD"), global, files_path.clone());
            _ = vars.set_one(L!("HOME"), global, files_path);
            let clock = TestClock::new();
            let history = history_in("path_detection", history_directory.path(), &clock);
            let commands = [
                (WString::from("cmd0 not/a/valid/path"), vec![]),
                (
                    WString::from("cmd1 testfile"),
                    vec![WString::from("testfile")],
                ),
                (
                    L!("cmd2 ").to_owned() + &file_path[..],
                    vec![file_path.clone()],
                ),
                (
                    WString::from("cmd3  $HOME/testfile"),
                    vec![WString::from("$HOME/testfile")],
                ),
                (WString::from("cmd4  $HOME/notafile"), vec![]),
                (
                    WString::from("cmd5  ~/testfile"),
                    vec![WString::from("~/testfile")],
                ),
                (WString::from("cmd6  ~/notafile"), vec![]),
                // Wildcards are not expanded.
                (WString::from("cmd7  ~/*f*"), vec![]),
                (WString::from("cmd8  -option"), vec![]),
            ];
            for (command, _) in &commands {
                history.add_pending_with_file_detection(command, &vars, PersistenceMode::Disk);
            }
            history.resolve_pending();
            history.wait_until_paths_are_known();
            assert_eq!(history.size(), commands.len());
            for (index, (command, paths)) in commands.iter().rev().enumerate() {
                let item = history.item_at_index(index + 1).unwrap();
                assert_eq!(item.str(), command);
                assert_eq!(item.get_required_paths(), &paths[..], "{command}");
            }
        }

        /// Verifies: REQ-SHELL-311. Technique: partition. Oracle: fish 4.10.0's manual, the
        /// interactive page (autosuggestions from history only where their paths exist) and an
        /// invariant: a cancelled check validates nothing.
        #[test]
        fn a_suggestion_s_paths_are_valid_only_while_each_exists_and_none_cancelled() {
            test_init();
            let files = directory();
            std::fs::write(files.path().join("present"), []).unwrap();
            let vars = EnvStack::new();
            _ = vars.set_one(
                L!("PWD"),
                EnvSetMode::new(EnvMode::GLOBAL, false),
                osstr2wcstring(files.path()),
            );
            let verdicts = std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        let mut context =
                            OperationContext::background(&vars, EXPANSION_LIMIT_BACKGROUND);
                        let mut cancelled = OperationContext::background_with_cancel_checker(
                            &vars,
                            Box::new(|| true),
                            EXPANSION_LIMIT_BACKGROUND,
                        );
                        [
                            all_paths_are_valid(&[], &mut context),
                            all_paths_are_valid(&[WString::from("present")], &mut context),
                            all_paths_are_valid(
                                &[WString::from("present"), WString::from("absent")],
                                &mut context,
                            ),
                            all_paths_are_valid(&[WString::from("$")], &mut context),
                            all_paths_are_valid(&[WString::from("present")], &mut cancelled),
                        ]
                    })
                    .join()
                    .unwrap()
            });
            assert_eq!(verdicts, [true, true, false, false, false]);
        }
    }

    mod diagnostics {
        use std::os::fd::AsRawFd as _;
        use std::sync::Arc;

        use super::super::histories;
        use super::{TestClock, VACUUM_FREQUENCY, directory, history_in};
        use crate::flog::{activate_flog_categories_by_pattern, set_flog_file_fd};
        use crate::history::{History, HistoryId, MemoryHistoryId};
        use crate::prelude::*;
        use crate::tests::prelude::serial;

        /// The process's log sent to a file while it lives, with
        /// `categories` on; dropped, a failed assertion's unwinding included,
        /// it sends the log back to standard error and turns them off.
        struct LogCapture {
            /// The categories it turned on.
            categories: &'static [&'static str],
        }

        impl LogCapture {
            /// Sends the log to `file` and turns `categories` on.
            fn start(file: &std::fs::File, categories: &'static [&'static str]) -> Self {
                set_flog_file_fd(file.as_raw_fd());
                if !categories.is_empty() {
                    activate_flog_categories_by_pattern(&WString::from(categories.join(",")));
                }
                Self { categories }
            }
        }

        impl Drop for LogCapture {
            fn drop(&mut self) {
                if !self.categories.is_empty() {
                    let off: Vec<String> = self
                        .categories
                        .iter()
                        .map(|category| format!("-{category}"))
                        .collect();
                    activate_flog_categories_by_pattern(&WString::from(off.join(",")));
                }
                set_flog_file_fd(libc::STDERR_FILENO);
            }
        }

        /// Verifies: REQ-SHELL-336. Technique: scenario. Oracle: fish
        /// 4.10.0's `doc_src/cmds/fish.rst` (`--debug` and its categories),
        /// the lines naming this test's own session and offset.
        #[test]
        fn the_history_categories_log_loads_saves_and_skipped_lines() {
            let _serial = serial();
            let directory = directory();
            let clock = TestClock::new();
            let log_path = directory.path().join("log");
            let log = std::fs::File::create(&log_path).unwrap();
            // A long first item, so that the skipped line's offset is this
            // test's alone.
            let contents = format!("- cmd: {}\n  when: 1\nnot an item\n", "o".repeat(4_075));
            let skipped = contents.find("not an item").unwrap();
            std::fs::write(
                directory.path().join("logged_by_diagnostics_history"),
                &contents,
            )
            .unwrap();
            let capture = LogCapture::start(&log, &["history", "history-file", "profile-history"]);
            let history = history_in("logged_by_diagnostics", directory.path(), &clock);
            let size = history.size();
            history.add_commandline(WString::from("appended"));
            for number in 1..VACUUM_FREQUENCY {
                history.add_commandline(sprintf!("vacuum %d", number));
            }
            drop(capture);
            assert_eq!(size, 1);
            let logged = std::fs::read_to_string(&log_path).unwrap();
            let name = "history 'logged_by_diagnostics'";
            for line in [
                format!("history: ignoring corrupted history entry around offset {skipped}\n"),
                format!("history: {name}: loaded 1 old items\n"),
                format!("history: {name}: saving 1 items via appending\n"),
                format!("history: {name}: saving 1 items via rewrite\n"),
                format!("profile-history: {name}, load_old: "),
                format!("profile-history: {name}, save no vacuum: "),
                format!("profile-history: {name}, save vacuum: "),
            ] {
                assert!(logged.contains(&line), "{line:?} not in {logged:?}");
            }
        }

        /// Verifies: REQ-SHELL-445. Technique: fault-injection. Oracle: an
        /// invariant: a panic while a lock is held is warned of once, at
        /// the lock's next use, naming the history (CONTRIBUTING's detect
        /// and warn).
        #[test]
        fn a_panic_during_a_change_is_warned_of_once_naming_the_history() {
            let _serial = serial();
            let directory = directory();
            let clock = TestClock::new();
            let log_path = directory.path().join("log");
            let log = std::fs::File::create(&log_path).unwrap();
            let history = history_in("interrupted_by_a_panic", directory.path(), &clock);
            let capture = LogCapture::start(&log, &[]);
            let held = Arc::clone(&history);
            let interrupted = std::thread::spawn(move || {
                let _list = histories();
                let _imp = held.imp();
                std::panic::resume_unwind(Box::new("interrupted"));
            })
            .join();
            assert!(interrupted.is_err());
            assert_eq!(history.size(), 0);
            assert_eq!(history.size(), 0);
            // The list's next use warns too.
            drop(History::new(HistoryId::Memory(
                MemoryHistoryId::BuiltinRead,
            )));
            drop(capture);
            let logged = std::fs::read_to_string(&log_path).unwrap();
            let warning = "warning: history 'interrupted_by_a_panic' was left part-way through a change by a panic;";
            assert_eq!(logged.matches(warning).count(), 1, "{logged:?}");
            assert!(
                logged.contains(
                    "warning: the list of histories was left part-way through a change by a panic\n"
                ),
                "{logged:?}"
            );
        }
    }

    mod output {
        use std::os::fd::AsRawFd as _;
        use std::path::Path;
        use std::sync::Arc;

        use super::super::History;
        use super::{TestClock, directory, history_in};
        use crate::env::{EnvMode, EnvSetMode};
        use crate::history::SearchType;
        use crate::io::{FdOutputStream, IoChain, IoStreams, OutputStream, StringOutputStream};
        use crate::prelude::*;
        use crate::tests::prelude::{TestParser, serial, test_init};

        /// The output and errors of `history search`, and its verdict.
        struct Searched {
            out: String,
            error_output: String,
            verdict: bool,
        }

        /// `history search` over `history` for `terms` with these options;
        /// colours are set to red where `colour` says.
        fn search(
            history: &Arc<History>,
            terms: &[&str],
            show_time: Option<&str>,
            max: usize,
            null: bool,
            reverse: bool,
            colour: bool,
        ) -> Searched {
            let parser = &mut TestParser::new();
            if colour {
                let global = EnvSetMode::new(EnvMode::GLOBAL, false);
                for role in [L!("fish_color_command"), L!("fish_color_error")] {
                    _ = parser.vars().set_one(role, global, WString::from("red"));
                }
            }
            let mut out = OutputStream::String(StringOutputStream::new());
            let mut error_output = OutputStream::String(StringOutputStream::new());
            let io_chain = IoChain::new();
            let mut streams = IoStreams::new(&mut out, &mut error_output, &io_chain);
            let terms: Vec<WString> = terms.iter().map(|term| WString::from(*term)).collect();
            let terms: Vec<&wstr> = terms.iter().map(|term| &**term).collect();
            let verdict = history.search(
                parser,
                &mut streams,
                SearchType::Contains,
                &terms,
                show_time,
                max,
                true,
                null,
                reverse,
                colour,
            );
            if colour {
                // The colours are the whole process's: a later test reads them.
                let global = EnvSetMode::new(EnvMode::GLOBAL, false);
                for role in [L!("fish_color_command"), L!("fish_color_error")] {
                    _ = parser.vars().remove(role, global);
                }
            }
            Searched {
                out: out.contents().to_string(),
                error_output: error_output.contents().to_string(),
                verdict,
            }
        }

        /// A history of `ls`, `echo one`, `echo two`, a second apart.
        fn three(directory: &Path, clock: &TestClock) -> Arc<History> {
            let history = history_in("output", directory, clock);
            for command in ["ls", "echo one", "echo two"] {
                clock.advance(1);
                history.add_commandline(WString::from(command));
            }
            history
        }

        /// Verifies: REQ-SHELL-307, REQ-SHELL-433, REQ-SHELL-435, REQ-SHELL-436. Technique:
        /// decision-table. Oracle: fish 4.10.0's `doc_src/cmds/history.rst` (newest to oldest,
        /// `--reverse`, `--max`, `--null`).
        #[test]
        fn a_search_writes_newest_first_or_reversed_at_most_max_each_ended() {
            let _serial = serial();
            test_init();
            let directory = directory();
            let clock = TestClock::new();
            let history = three(directory.path(), &clock);
            let all = search(&history, &[], None, usize::MAX, false, false, false);
            assert_eq!(
                (all.out.as_str(), all.verdict),
                ("echo two\necho one\nls\n", true)
            );
            let echo = search(&history, &["echo"], None, usize::MAX, false, true, false);
            assert_eq!(echo.out, "echo one\necho two\n");
            let one = search(&history, &["echo"], None, 1, true, false, false);
            assert_eq!(one.out, "echo two\0");
            let both = search(
                &history,
                &["one", "ls"],
                None,
                usize::MAX,
                false,
                false,
                false,
            );
            assert_eq!(both.out, "echo one\nls\n");
        }

        /// Verifies: REQ-SHELL-439. Technique: partition. Oracle: fish 4.10.0's builtin `history`
        /// (its error `Searching for the empty string isn't allowed`).
        #[test]
        fn an_empty_search_term_is_refused() {
            let _serial = serial();
            test_init();
            let directory = directory();
            let clock = TestClock::new();
            let history = three(directory.path(), &clock);
            let refused = search(&history, &["ls", ""], None, usize::MAX, false, false, false);
            assert!(!refused.verdict);
            assert_eq!(
                refused.error_output,
                "Searching for the empty string isn't allowed"
            );
        }

        /// Verifies: REQ-SHELL-308. Technique: partition. Oracle: fish 4.10.0's
        /// `doc_src/cmds/history.rst` (`--show-time`, any `strftime` format, `%s` the seconds since
        /// the epoch).
        #[test]
        fn show_time_writes_each_item_s_time_by_its_format() {
            let _serial = serial();
            test_init();
            let directory = directory();
            let clock = TestClock::new();
            let history = three(directory.path(), &clock);
            let timed = search(
                &history,
                &["ls"],
                Some("%s "),
                usize::MAX,
                false,
                false,
                false,
            );
            assert_eq!(timed.out, "1700000001 ls\n");
            // A format with a NUL, or an empty text, writes no time.
            let nul = search(
                &history,
                &["ls"],
                Some("%s\0"),
                usize::MAX,
                false,
                false,
                false,
            );
            assert_eq!(nul.out, "ls\n");
            let empty = search(&history, &["ls"], Some(""), usize::MAX, false, false, false);
            assert_eq!(empty.out, "ls\n");
        }

        /// Verifies: REQ-SHELL-308. Technique: state-transition. Oracle: POSIX `TZ` (`UTC-3`
        /// is three hours east of UTC) and fish 4.10.0's manual, the language page (`TZ`
        /// changes the Shell's idea of local time at once).
        #[test]
        fn show_time_writes_the_time_in_the_zone_of_the_shell_s_tz_variable() {
            let _serial = serial();
            test_init();
            let directory = directory();
            let clock = TestClock::new();
            let history = three(directory.path(), &clock);
            let parser = &mut TestParser::new();
            // A local of the test's parser: the global scope stays as it is.
            let local = EnvSetMode::new(EnvMode::LOCAL, false);
            let mut hours = Vec::new();
            for zone in ["UTC0", "UTC-3"] {
                _ = parser.vars().set_one(L!("TZ"), local, WString::from(zone));
                let mut out = OutputStream::String(StringOutputStream::new());
                let mut error_output = OutputStream::String(StringOutputStream::new());
                let io_chain = IoChain::new();
                let mut streams = IoStreams::new(&mut out, &mut error_output, &io_chain);
                assert!(history.search(
                    parser,
                    &mut streams,
                    SearchType::Contains,
                    &[L!("ls")],
                    Some("%H "),
                    usize::MAX,
                    true,
                    false,
                    false,
                    false,
                ));
                hours.push(out.contents().to_string());
            }
            // The item was added at 2023-11-14T22:13:21Z.
            assert_eq!(hours, ["22 ls\n", "01 ls\n"]);
        }

        /// Verifies: REQ-SHELL-437. Technique: partition. Oracle: fish 4.10.0's
        /// `doc_src/cmds/history.rst` (`--color`) and fish 4.10.0's manual, the interactive page
        /// (`fish_color_command`).
        #[test]
        fn a_coloured_search_highlights_the_command() {
            let _serial = serial();
            test_init();
            let directory = directory();
            let clock = TestClock::new();
            let history = three(directory.path(), &clock);
            let coloured = search(&history, &["ls"], None, usize::MAX, false, false, true);
            assert!(coloured.out.contains("\u{1b}[31m"), "{:?}", coloured.out);
            assert!(coloured.out.contains("ls"));
            assert!(coloured.out.ends_with('\n'));
        }

        /// Verifies: REQ-SHELL-438. Technique: fault-injection. Oracle: an invariant: an output
        /// that went away (as under `history | head`) ends the writing and is no failure of the
        /// search.
        #[test]
        fn an_output_that_fails_ends_the_search_without_an_error() {
            let _serial = serial();
            test_init();
            let directory = directory();
            let clock = TestClock::new();
            let history = three(directory.path(), &clock);
            let read_only = std::fs::File::open("/dev/null").unwrap();
            for reverse in [false, true] {
                let parser = &mut TestParser::new();
                let mut out = OutputStream::Fd(FdOutputStream::new(read_only.as_raw_fd()));
                let mut error_output = OutputStream::Null;
                let io_chain = IoChain::new();
                let mut streams = IoStreams::new(&mut out, &mut error_output, &io_chain);
                assert!(history.search(
                    parser,
                    &mut streams,
                    SearchType::Contains,
                    &[],
                    None,
                    usize::MAX,
                    true,
                    false,
                    reverse,
                    false,
                ));
            }
        }
    }
}
