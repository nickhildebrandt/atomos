// SPDX-License-Identifier: GPL-3.0-or-later

//! A search of a folder and the folders below it by name, as GNOME Files
//! 52 searches one (`src/nautilus-search-engine.c`): through the desktop's
//! central search where its index holds the folder, as upstream asks
//! Tracker for a location Tracker indexes, and by a walk of the folder
//! where it does not -- a folder outside the home, one the index leaves
//! out or holds closed, or a home not walked yet -- as upstream's simple
//! engine walks one (`src/nautilus-search-engine-simple.c`; roadmap
//! M22.54).
//!
//! A [`Query`] is what was typed as the desktop's one pattern reads it
//! ([`atomos_matching::Pattern`], decision 0205): its words, parted by
//! Unicode's `White_Space` and each folded by the one folding -- Unicode's
//! compatibility caseless match, its stacking marks and default-ignorable
//! code points removed -- and a name matches where it holds every word,
//! case and accents folded away either way round. The index matches by the
//! same pattern, so that a folder searched through it and a folder walked
//! find the same names.
//!
//! - [`indexed`]: the names the index found beneath the folder -- which
//!   the program asks it for (`atomos-search-interface`'s `Find`), naming
//!   whether hidden names are wanted -- each read as a listing reads an
//!   entry ([`crate::listing::entry`]), one gone since left out, and, where
//!   hidden entries are not searched, one that a folder's `.hidden` file
//!   or a backup's `~` hides on its way down from the folder, which the
//!   index does not know of; then the directories beneath the folder the
//!   index holds closed -- a repository's metadata, `node_modules`, a
//!   tagged cache, which it leaves out (decision 0205, point 4) -- walked,
//!   where the index has not reached.
//! - [`walked`]: the folder walked by the descriptor walk the index walks
//!   by too ([`atomos_tree_walk`]): each folder beneath it opened by its
//!   path from the folder searched, never through a link -- a link is
//!   found, never followed -- and on the folder's own file system alone, so that a
//!   search of `/` does not walk `/proc`; each folder's entries read from
//!   its descriptor, and where hidden entries are not searched, a hidden
//!   entry neither found nor walked.
//!
//! Either is bounded by a count of hits, a cancel flag and a deadline; a
//! walk by the count of folders it holds to walk next as well. The index
//! searches every depth; so does the walk.
//!
//! How a search ended is its [`Outcome`], one for the walk and the index:
//! how many hits it reported; what ended it or cut it short -- the hits'
//! bound with more found, the folders' bound of a walk, an index that
//! answered fewer names than it found, an index that could not be asked, a
//! cancel, the deadline -- each told apart ([`Ending`]); and the folders
//! beneath the one searched that could not be read, passed over, where the
//! path that searched knows them: every folder a walk opens, the folders
//! the index holds closed among them ([`PassedOver`]). The index's answer
//! names no folder it could not read itself (roadmap M22.834): a search
//! through it that found nothing says that the index may have left such
//! folders out ([`Outcome::index_unread`]). [`Outcome::count`] and
//! [`Outcome::gaps`] say them to a person, one sentence a state, never
//! "nothing found" for a search that left something out, or may have.
//!
//! Upstream ranks its hits for a relevance a view may sort by; Files'
//! views sort search results as any folder's, so no relevance is reckoned.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::ops::ControlFlow;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use atomos_gettext::Message;
use atomos_matching::Pattern;
use atomos_syscall::malformed::Unreadable;
use atomos_syscall_process::Errno;
use atomos_tree_walk::{Descent, Root};
use atomos_uri::file::{self, Host};

use crate::listing::{self, Entry, Error, Named};
use crate::messages::Text;

/// The longest query text, in bytes: far longer than any name a query
/// could match, and the most the central search is asked with.
pub const LONGEST_QUERY: usize = 4096;

/// The most folders a walk holds to walk next.
pub const MOST_PENDING: usize = 1_000_000;

/// The most folders of the index's names a search holds open at once,
/// each read against while it is: far below the process's limit of
/// descriptors, and enough for the names of one folder or a few to come
/// together, as a ranking by depth brings them.
const FOLDERS_OPEN: usize = 64;

/// What a person searches for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// What was typed, as the central search is asked with it.
    text: String,
    /// What a name is matched by.
    pattern: Pattern,
}

impl Query {
    /// The query `text` makes, or none for a text with no word -- empty,
    /// white space alone, or marks and default-ignorable code points alone,
    /// which would find every name -- or one longer than
    /// [`LONGEST_QUERY`].
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        if text.len() > LONGEST_QUERY {
            return None;
        }
        Pattern::new(text).map(|pattern| Self {
            text: text.to_owned(),
            pattern,
        })
    }

    /// What was typed.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Whether `name` holds every word.
    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        self.pattern.contained_rank(name).is_some()
    }
}

/// How far a search goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SearchBounds {
    /// Whether hidden entries are searched, and walked.
    pub hidden: bool,
    /// The most hits reported.
    pub results: usize,
    /// When the search stops, where the caller has a time.
    pub deadline: Option<Deadline>,
}

impl SearchBounds {
    /// Hidden entries passed over, ten thousand hits, no deadline.
    pub const DEFAULT: Self = Self {
        hidden: false,
        results: 10_000,
        deadline: None,
    };
}

/// When a search stops: the moment, and the time it was given, which its
/// end says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Deadline {
    /// The moment.
    at: Instant,
    /// The time from the moment it was set to the moment.
    allowed: Duration,
}

impl Deadline {
    /// The moment `allowed` from now; none where the clock holds no such
    /// moment.
    #[must_use]
    pub fn after(allowed: Duration) -> Option<Self> {
        Instant::now()
            .checked_add(allowed)
            .map(|at| Self { at, allowed })
    }
}

/// An entry a search found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Where it is.
    pub path: PathBuf,
    /// What it is.
    pub entry: Entry,
}

/// What ended a search, or cut it short: where more than one did, the one
/// that ended it -- the hits' bound, a cancel, the deadline, the index not
/// asked -- else the first that cut it short and let it go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ending {
    /// Everything was searched.
    Complete,
    /// The hits reached their bound, and another was found: there are more.
    Results,
    /// A walk held [`MOST_PENDING`] folders to walk next and left the
    /// folders past them out: there may be more.
    Folders,
    /// The index found more names, or directories it holds closed, than it
    /// answered with: there may be more.
    Index,
    /// The person's search could not be asked: nothing was searched.
    NotAsked,
    /// The caller cancelled the search.
    Cancelled,
    /// The deadline passed, which allowed the time it holds.
    PastDeadline(Duration),
}

/// The folders beneath the folder searched that could not be read, passed
/// over -- not one gone since it was found, nor one that became a file or
/// a link, nor one on another file system, which no search enters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct PassedOver {
    /// How many.
    pub count: u64,
    /// The first of them by its path's bytes, whatever order they were
    /// met in: the same on every machine (§5d rule 41).
    pub first: Option<PathBuf>,
}

/// How a search ended, and what it left out.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Outcome {
    /// How many hits it reported.
    pub shown: usize,
    /// What ended it, or cut it short.
    pub ending: Ending,
    /// The folders it could not read.
    pub passed_over: PassedOver,
    /// Whether it asked the index, whose answer names no folder the index
    /// could not read, so that such folders may be left out unnamed
    /// (roadmap M22.834).
    pub index_unread: bool,
}

// What a search's end says (new in the port: GNOME Files 52 says neither
// how many it found nor what it left out, roadmap M22.54; clarity round 57).

/// How many hits a search shows, `%d` their count.
pub const RESULTS: Message = Message::counted("%d result", "%d results");
/// A search ended by its hits' bound, `%d` the hits shown.
pub const FIRST_RESULTS: Message = Message::counted(
    "Showing the first %d result; there are more.",
    "Showing the first %d results; there are more.",
);
/// A walk cut short by the folders it holds to walk next, `%d` their most.
pub const FOLDERS_HELD: Message = Message::counted(
    "The search held %d folder to search next and left the others out; there may be more.",
    "The search held %d folders to search next and left the others out; there may be more.",
);
/// An index that answered fewer names than it found.
pub const INDEX_INCOMPLETE: Message =
    Message::new("The search service did not list every match; there may be more.");
/// An index that could not be asked.
pub const NOT_ASKED: Message =
    Message::new("The search service did not answer, so nothing was searched.");
/// A search ended by its deadline with hits, `%d` the seconds it had.
pub const STOPPED_SO_FAR: Message = Message::counted(
    "The search stopped after %d second; these are the results so far.",
    "The search stopped after %d seconds; these are the results so far.",
);
/// A search ended by its deadline with none, `%d` the seconds it had.
pub const STOPPED_EMPTY: Message = Message::counted(
    "The search stopped after %d second and found nothing so far.",
    "The search stopped after %d seconds and found nothing so far.",
);
/// A search through the index that found nothing, whose answer names no
/// folder the index could not read (roadmap M22.834).
pub const INDEX_UNREAD: Message = Message::new(
    "Nothing was found, but the search service may have left out folders it could not read.",
);
/// Folders a search could not read, `%d` their count, `%s` the name of the
/// first.
pub const PASSED_OVER: Message = Message::counted(
    "%d folder could not be searched: \u{201c}%s\u{201d}.",
    "%d folders could not be searched, among them \u{201c}%s\u{201d}.",
);

impl Outcome {
    /// How many hits the search shows, as a person reads it.
    #[must_use]
    pub fn count(&self) -> Text {
        Text::counted(RESULTS, u64::try_from(self.shown).unwrap_or(u64::MAX), &[])
    }

    /// What the search left out, one sentence each, as a person reads it:
    /// what ended it or cut it short; where it asked the index, found
    /// nothing and was not cut short, that the index may have left out
    /// folders it could not read; then the folders it passed over. Nothing
    /// for a search that searched everything, or that was cancelled, which
    /// is no longer shown.
    #[must_use]
    pub fn gaps(&self) -> Vec<Text> {
        let count = |number: usize| u64::try_from(number).unwrap_or(u64::MAX);
        let ended = match self.ending {
            Ending::Complete | Ending::Cancelled => None,
            Ending::Results => Some(Text::counted(FIRST_RESULTS, count(self.shown), &[])),
            Ending::Folders => Some(Text::counted(FOLDERS_HELD, count(MOST_PENDING), &[])),
            Ending::Index => Some(Text::of(INDEX_INCOMPLETE)),
            Ending::NotAsked => Some(Text::of(NOT_ASKED)),
            Ending::PastDeadline(allowed) => Some(Text::counted(
                if self.shown == 0 {
                    STOPPED_EMPTY
                } else {
                    STOPPED_SO_FAR
                },
                allowed.as_secs(),
                &[],
            )),
        };
        // Every other ending says itself that not everything was searched:
        // "nothing was found" beside it would contradict it.
        let unread = (self.index_unread && self.shown == 0 && self.ending == Ending::Complete)
            .then(|| Text::of(INDEX_UNREAD));
        let passed = self.passed_over.first.as_deref().map(|first| {
            let name = first.file_name().unwrap_or(first.as_os_str());
            Text::counted(
                PASSED_OVER,
                self.passed_over.count,
                &[&name.to_string_lossy()],
            )
        });
        ended.into_iter().chain(unread).chain(passed).collect()
    }
}

/// The search under way: its bounds and what it reported.
struct Reporting<'a> {
    bounds: &'a SearchBounds,
    cancel: &'a AtomicBool,
    found: &'a mut dyn FnMut(Hit),
    hits: usize,
    /// The first bound that cut the search short and let it go on.
    short: Option<Ending>,
    /// The folders it could not read.
    passed_over: PassedOver,
}

impl<'a> Reporting<'a> {
    /// A search within `bounds` that ends at `cancel`, its hits handed to
    /// `found`.
    fn new(
        bounds: &'a SearchBounds,
        cancel: &'a AtomicBool,
        found: &'a mut dyn FnMut(Hit),
    ) -> Self {
        Self {
            bounds,
            cancel,
            found,
            hits: 0,
            short: None,
            passed_over: PassedOver::default(),
        }
    }

    /// How the search ends before its next hit, where it does.
    fn ended(&self) -> Option<Ending> {
        // Ordering: Relaxed -- a cancel flag that is only polled and publishes no data: on
        // seeing it the search only ends, reading nothing the canceller wrote before it.
        if self.cancel.load(Ordering::Relaxed) {
            return Some(Ending::Cancelled);
        }
        self.bounds
            .deadline
            .filter(|deadline| Instant::now() >= deadline.at)
            .map(|deadline| Ending::PastDeadline(deadline.allowed))
    }

    /// `hit` reported, or how the search ends instead.
    fn reported(&mut self, hit: Hit) -> Option<Ending> {
        if self.hits == self.bounds.results {
            return Some(Ending::Results);
        }
        self.hits += 1;
        (self.found)(hit);
        None
    }

    /// The search cut short by `ending`, where nothing cut it short before.
    fn cut_short(&mut self, ending: Ending) {
        self.short.get_or_insert(ending);
    }

    /// The folder at `path` passed over, as it could not be read.
    fn passed_over(&mut self, path: PathBuf) {
        self.passed_over.count += 1;
        let first = self
            .passed_over
            .first
            .as_ref()
            .is_none_or(|first| path.as_os_str().as_bytes() < first.as_os_str().as_bytes());
        if first {
            self.passed_over.first = Some(path);
        }
    }

    /// How the search went, where `ended` ended it, if anything did;
    /// `index_unread` whether it asked the index.
    fn outcome(self, ended: Option<Ending>, index_unread: bool) -> Outcome {
        Outcome {
            shown: self.hits,
            ending: ended.or(self.short).unwrap_or(Ending::Complete),
            passed_over: self.passed_over,
            index_unread,
        }
    }
}

/// What the central search's index answered for a folder it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Indexed<'a> {
    /// The `file` URIs of the names beneath the folder that match, best
    /// first.
    pub found: &'a [String],
    /// Whether every name that matched, and every directory closed, is
    /// among them.
    pub complete: bool,
    /// The `file` URIs of the directories beneath the folder the index
    /// holds closed -- without their contents -- which are walked here.
    pub closed: &'a [String],
}

/// The names the index found beneath `folder` handed to `found` as hits,
/// each read as a listing reads it, and then the directories it holds
/// closed walked for `query`, as [`walked`] walks a folder: where the index
/// has not reached. A URI that names no local path beneath the folder, and
/// an entry gone since, is passed over; where hidden entries are not
/// searched, so is one a folder's `.hidden` file, or a backup's `~`, hides
/// on the way down from `folder`; and a closed directory that cannot be
/// read, as a walk passes over a folder below, said in the outcome. The
/// outcome marks that the index was asked ([`Outcome::index_unread`]).
pub fn indexed(
    folder: &Path,
    answer: &Indexed<'_>,
    query: &Query,
    bounds: &SearchBounds,
    cancel: &AtomicBool,
    found: &mut dyn FnMut(Hit),
) -> Outcome {
    let mut reporting = Reporting::new(bounds, cancel, found);
    let ended = indexed_reporting(folder, answer, query, &mut reporting);
    reporting.outcome(ended, true)
}

/// [`indexed`], reported to `reporting`: what ended it, where anything did.
fn indexed_reporting(
    folder: &Path,
    answer: &Indexed<'_>,
    query: &Query,
    reporting: &mut Reporting<'_>,
) -> Option<Ending> {
    if !answer.complete {
        reporting.cut_short(Ending::Index);
    }
    let bounds = reporting.bounds;
    let mut lists: BTreeMap<PathBuf, BTreeSet<OsString>> = BTreeMap::new();
    let mut open: BTreeMap<PathBuf, OwnedFd> = BTreeMap::new();
    for uri in answer.found {
        if let Some(ended) = reporting.ended() {
            return Some(ended);
        }
        let Some(path) = beneath(folder, uri, bounds, &mut lists) else {
            continue;
        };
        let Some(entry) = read_in(&path, &mut open, &mut lists) else {
            continue;
        };
        if let Some(ended) = reporting.reported(Hit { path, entry }) {
            return Some(ended);
        }
    }
    // An answer cut short that filled the hits' bound: the index found
    // more than are shown.
    if !answer.complete && reporting.hits == bounds.results {
        return Some(Ending::Results);
    }
    // Closed directories on the folder's own file system alone, as a walk
    // enters no other (the port's D7): a mount the index holds closed is
    // not walked here either.
    let mount = listing::opened(folder)
        .ok()
        .and_then(|directory| atomos_tree_walk::mount_of(&directory).ok())
        .map(|mount| mount.id);
    for uri in answer.closed {
        let Some(path) = beneath(folder, uri, bounds, &mut lists) else {
            continue;
        };
        match walked_holding(&path, mount, query, reporting, MOST_PENDING) {
            Ok(None) => {}
            Ok(Some(ended)) => return Some(ended),
            Err(error) => {
                if unread(&error) {
                    reporting.passed_over(path);
                }
            }
        }
    }
    None
}

/// Whether `error`, of a folder beneath the one searched, is one that
/// could not be read -- the person may not, or the system failed -- rather
/// than one no longer there as a folder, or a search cancelled.
fn unread(error: &Error) -> bool {
    matches!(error, Error::PermissionDenied { .. } | Error::Io { .. })
}

/// The entry at `path` -- a name the index found -- read against its
/// folder's descriptor as a listing reads one: each folder opened, and its
/// `.hidden` file read, once a search, in `open` and `lists`, at most
/// [`FOLDERS_OPEN`] folders open at once. None where it, or its folder, is
/// gone.
fn read_in(
    path: &Path,
    open: &mut BTreeMap<PathBuf, OwnedFd>,
    lists: &mut BTreeMap<PathBuf, BTreeSet<OsString>>,
) -> Option<Entry> {
    let (parent, name) = (path.parent()?, path.file_name()?);
    if !open.contains_key(parent) {
        if open.len() == FOLDERS_OPEN {
            open.clear();
        }
        open.insert(parent.to_path_buf(), listing::looked_at(parent).ok()?);
    }
    let directory = open.get(parent)?;
    let hidden = lists
        .entry(parent.to_path_buf())
        .or_insert_with(|| listing::hidden_in(directory));
    let named = Named {
        name: name.to_owned(),
        file_type: None,
    };
    listing::entry_in(directory, named, hidden)
}

/// The local path `uri` names beneath `folder` -- not the folder, nothing
/// above it -- where it is to be searched: none where it names none, or
/// where hidden entries are not searched and a name on its way down is
/// hidden.
fn beneath(
    folder: &Path,
    uri: &str,
    bounds: &SearchBounds,
    lists: &mut BTreeMap<PathBuf, BTreeSet<OsString>>,
) -> Option<PathBuf> {
    let path = file::read(uri)
        .ok()
        .filter(|read| read.host == Host::Local)?
        .path;
    let inside = path.strip_prefix(folder).ok()?;
    let names = inside
        .components()
        .all(|part| matches!(part, Component::Normal(_)));
    let shown = names
        && !inside.as_os_str().is_empty()
        && (bounds.hidden || !hidden_beneath(folder, inside, lists));
    shown.then_some(path)
}

/// Whether a name on the way from `folder` down to `beneath` is hidden in
/// its folder: by a leading dot, a trailing `~`, or the folder's `.hidden`
/// file -- each folder's read once into `lists`.
fn hidden_beneath(
    folder: &Path,
    beneath: &Path,
    lists: &mut BTreeMap<PathBuf, BTreeSet<OsString>>,
) -> bool {
    let mut at = folder.to_path_buf();
    for name in beneath {
        let list = lists
            .entry(at.clone())
            .or_insert_with(|| listing::hidden_of(&at));
        if listing::is_hidden(name, list) {
            return true;
        }
        at.push(name);
    }
    false
}

/// The error the kernel's `errno` is for `folder`.
fn failed(folder: &Path, errno: Errno) -> Error {
    Error::of(folder, std::io::Error::from(errno))
}

/// What a folder's reading gave: its descriptor, its entries and the names
/// its `.hidden` file holds.
type Reading = Result<(OwnedFd, Vec<atomos_tree_walk::Entry>, BTreeSet<OsString>), Errno>;

/// Searches `folder` and the folders below it for `query` by walking them,
/// handing each hit to `found` as it is found.
///
/// # Errors
///
/// An [`Error`] where `folder` does not exist, is no folder or cannot be
/// read. A folder below it that cannot be read is passed over, and said in
/// the outcome.
pub fn walked(
    folder: &Path,
    query: &Query,
    bounds: &SearchBounds,
    cancel: &AtomicBool,
    found: &mut dyn FnMut(Hit),
) -> Result<Outcome, Error> {
    let mut reporting = Reporting::new(bounds, cancel, found);
    let ended = walked_holding(folder, None, query, &mut reporting, MOST_PENDING)?;
    Ok(reporting.outcome(ended, false))
}

/// [`walked`], reported to `reporting`, holding at most `most_pending`
/// folders to walk next: what ended it, where anything did; nothing walked
/// where `folder` lies on another mount than `on`, where it names one. The
/// walk runs on the caller's thread alone, each folder read and searched
/// before the next is opened (rulebook R4.6: a model never spawns a
/// thread), so it holds one folder's descriptor at a time, beside those its
/// descent keeps on the way down ([`atomos_tree_walk::KEPT`] at most).
fn walked_holding(
    folder: &Path,
    on: Option<u64>,
    query: &Query,
    reporting: &mut Reporting<'_>,
    most_pending: usize,
) -> Result<Option<Ending>, Error> {
    let directory = listing::opened(folder)?;
    let mount = atomos_tree_walk::mount_of(&directory).map_err(|errno| failed(folder, errno))?;
    if on.is_some_and(|on| on != mount.id) {
        return Ok(None);
    }
    let root = Root::new(directory).map_err(|errno| failed(folder, errno))?;
    let hidden_wanted = reporting.bounds.hidden;
    let mut outcome = Ok(None);
    let mut pending = 0_usize;
    let read = |descent: &mut Descent<'_>, path: &Vec<u8>| -> Reading {
        // The folder searched is read through its own descriptor, which it
        // was opened by to be read: one that may be read and not searched
        // (`r--`) is searched by its names, as its listing lists them,
        // where its `.` could not be opened beneath it.
        let directory = if path.is_empty() {
            atomos_syscall::io::dup(root.directory())?
        } else {
            descent.opened(path)?
        };
        // Bytes the kernel wrote that are no directory's records are a
        // reading that failed, as an error of the kernel's is.
        let entries =
            atomos_tree_walk::entries(&directory).map_err(|unreadable| match unreadable {
                Unreadable::Kernel(errno) => errno,
                Unreadable::Malformed(_) => Errno::IO,
            })?;
        let hidden = listing::hidden_in(&directory);
        Ok((directory, entries, hidden))
    };
    let below = |path: &[u8]| folder.join(PathBuf::from(OsString::from_vec(path.to_vec())));
    let _ = atomos_tree_walk::walk(
        0,
        Vec::new(),
        || root.descent(),
        read,
        |path, reading| {
            pending = pending.saturating_sub(1);
            let (directory, entries, hidden) = match reading {
                Ok(reading) => reading,
                // The folder searched itself must be read; one below it that
                // cannot be is passed over, and said where it is no longer
                // there as a folder -- gone, a file or a link now -- or lies
                // on another file system, which no search enters.
                Err(errno) if path.is_empty() => {
                    outcome = Err(failed(folder, errno));
                    return ControlFlow::Break(());
                }
                Err(errno) => {
                    if ![Errno::NOENT, Errno::NOTDIR, Errno::XDEV].contains(&errno) {
                        reporting.passed_over(below(&path));
                    }
                    return ControlFlow::Continue(Vec::new());
                }
            };
            let mut next = Vec::new();
            for entry in entries {
                if let Some(ended) = reporting.ended() {
                    outcome = Ok(Some(ended));
                    return ControlFlow::Break(());
                }
                let name = OsString::from_vec(entry.name.clone());
                if !hidden_wanted && listing::is_hidden(&name, &hidden) {
                    continue;
                }
                let mut inner = path.clone();
                if !inner.is_empty() {
                    inner.push(b'/');
                }
                inner.extend_from_slice(&entry.name);
                if entry.is_directory() {
                    if pending < most_pending {
                        pending += 1;
                        next.push(inner.clone());
                    } else {
                        reporting.cut_short(Ending::Folders);
                    }
                }
                if !query.matches(&name.to_string_lossy()) {
                    continue;
                }
                let named = Named {
                    name,
                    file_type: entry.kind,
                };
                // An entry gone since the folder was listed is no hit.
                let hit = listing::entry_in(&directory, named, &hidden).map(|read| Hit {
                    path: below(&inner),
                    entry: read,
                });
                if let Some(ended) = hit.and_then(|hit| reporting.reported(hit)) {
                    outcome = Ok(Some(ended));
                    return ControlFlow::Break(());
                }
            }
            ControlFlow::Continue(next)
        },
    );
    outcome
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use super::{
        Ending, Hit, MOST_PENDING, Outcome, PassedOver, Query, Reporting, SearchBounds,
        walked_holding,
    };

    /// The crate's own folder, which holds `src` and `tests`.
    const CRATE: &str = env!("CARGO_MANIFEST_DIR");

    /// Verifies: R4.6. Technique: boundary. Oracle: relation.
    ///
    /// A walk holds a bounded count of folders to walk next, and says it
    /// was cut short by that bound where it held no more -- told apart from
    /// the hits' bound: no folder held, and every folder -- the walk that
    /// holds every one finds more, complete.
    #[test]
    fn folders_past_the_pending_bound_truncate_the_walk() {
        let query = Query::new("s").expect("a query");
        let cancel = AtomicBool::new(false);
        let found = |most_pending: usize| -> (usize, Ending) {
            let mut count = 0;
            let outcome = {
                let mut counted = |_: Hit| count += 1;
                let mut reporting = Reporting::new(&SearchBounds::DEFAULT, &cancel, &mut counted);
                let ended =
                    walked_holding(Path::new(CRATE), None, &query, &mut reporting, most_pending)
                        .expect("walked");
                reporting.outcome(ended, false)
            };
            assert_eq!(outcome.shown, count);
            (count, outcome.ending)
        };
        let (held, cut) = found(0);
        assert_eq!(cut, Ending::Folders);
        let (deeper, whole) = found(usize::MAX);
        assert_eq!(whole, Ending::Complete);
        assert!(deeper > held, "the whole walk finds more");
    }

    /// Verifies: R23.6. Technique: partition. Oracle: specification.
    ///
    /// Of the folders a search passes over, each is counted and the one
    /// named is the first by its path's bytes, whichever order they are met
    /// in (§5d rule 41): one met after a smaller one, and one met after a
    /// larger one. Inputs: `/b`, `/c`, `/a` in that order. Judged by: the
    /// count and the smallest path.
    #[test]
    fn the_folder_named_is_the_first_by_its_bytes_in_any_order_met() {
        let cancel = AtomicBool::new(false);
        let mut ignored = |_: Hit| {};
        let mut reporting = Reporting::new(&SearchBounds::DEFAULT, &cancel, &mut ignored);
        let firsts: Vec<Option<PathBuf>> = ["/b", "/c", "/a"]
            .into_iter()
            .map(|path| {
                reporting.passed_over(PathBuf::from(path));
                reporting.passed_over.first.clone()
            })
            .collect();
        assert_eq!(
            firsts,
            [
                Some(PathBuf::from("/b")),
                Some(PathBuf::from("/b")),
                Some(PathBuf::from("/a"))
            ]
        );
        assert_eq!(reporting.outcome(None, false).passed_over.count, 3);
    }

    /// What a person reads of a search that showed `shown` and ended by
    /// `ending`, `passed` folders passed over, the first `locked`, through
    /// the index or not as `index` says.
    fn said_of(shown: usize, ending: Ending, passed: u64, index: bool) -> Vec<String> {
        let outcome = Outcome {
            shown,
            ending,
            passed_over: PassedOver {
                count: passed,
                first: (passed > 0).then(|| PathBuf::from("/home/ana/locked")),
            },
            index_unread: index,
        };
        outcome.gaps().iter().map(ToString::to_string).collect()
    }

    /// What a person reads of a walk that showed `shown` and ended by
    /// `ending`, `passed` folders passed over, the first `locked`.
    fn gaps(shown: usize, ending: Ending, passed: u64) -> Vec<String> {
        said_of(shown, ending, passed, false)
    }

    /// Verifies: R23.6. Technique: partition. Oracle: specification.
    ///
    /// Each way a search ends is said in its own sentence, the figure of its
    /// bound in it, and the folders passed over after it; a search that
    /// searched everything, or was cancelled, says nothing more (clarity
    /// round 57, root S). Inputs: every ending, with hits and without, none
    /// passed over, one and two. Judged by: the sentences the brief names.
    #[test]
    fn each_end_is_said_in_its_own_sentence() {
        let none: Vec<String> = Vec::new();
        assert_eq!(gaps(3, Ending::Complete, 0), none);
        assert_eq!(gaps(3, Ending::Cancelled, 0), none);
        assert_eq!(
            gaps(10_000, Ending::Results, 0),
            ["Showing the first 10000 results; there are more."]
        );
        assert_eq!(
            gaps(7, Ending::Folders, 0),
            [format!(
                "The search held {MOST_PENDING} folders to search next and left the others out; there may be more."
            )]
        );
        assert_eq!(
            gaps(3, Ending::Index, 0),
            ["The search service did not list every match; there may be more."]
        );
        assert_eq!(
            gaps(0, Ending::NotAsked, 0),
            ["The search service did not answer, so nothing was searched."]
        );
        // The time Files gives a search is said by its own test, with its
        // figure; a deadline of no time says its figure the same way.
        let late = Ending::PastDeadline(Duration::ZERO);
        assert_eq!(
            gaps(3, late, 0),
            ["The search stopped after 0 seconds; these are the results so far."]
        );
        assert_eq!(
            gaps(0, late, 0),
            ["The search stopped after 0 seconds and found nothing so far."]
        );
        assert_eq!(
            gaps(0, Ending::Complete, 1),
            ["1 folder could not be searched: \u{201c}locked\u{201d}."]
        );
        assert_eq!(
            gaps(2, Ending::Results, 2),
            [
                "Showing the first 2 results; there are more.",
                "2 folders could not be searched, among them \u{201c}locked\u{201d}."
            ]
        );
        let one = Outcome {
            shown: 1,
            ending: Ending::Complete,
            passed_over: PassedOver::default(),
            index_unread: true,
        };
        assert_eq!(one.count().to_string(), "1 result");
    }

    /// Verifies: R23.6. Technique: partition. Oracle: specification.
    ///
    /// A search through the index that found nothing says that the index may
    /// have left out folders it could not read, as its answer names none
    /// (roadmap M22.834; the coordinator's ruling on searchsaid's review,
    /// decision 1) -- never "nothing found" as though every folder were read;
    /// one with hits, one whose end says itself that not everything was
    /// searched, and a walk, which names what it could not read, do not.
    /// Inputs: through the index and walked, with hits and without, each
    /// ending. Judged by: the coordinator's ruling.
    #[test]
    fn an_index_that_found_nothing_may_have_left_out_folders_it_could_not_read() {
        const UNREAD: &str = "Nothing was found, but the search service may have left out folders it could not read.";
        assert_eq!(said_of(0, Ending::Complete, 0, true), [UNREAD]);
        assert_eq!(
            said_of(0, Ending::Index, 0, true),
            ["The search service did not list every match; there may be more."]
        );
        assert_eq!(
            said_of(0, Ending::Complete, 1, true),
            [
                UNREAD,
                "1 folder could not be searched: \u{201c}locked\u{201d}."
            ]
        );
        let none: Vec<String> = Vec::new();
        assert_eq!(said_of(1, Ending::Complete, 0, true), none);
        assert_eq!(said_of(0, Ending::Complete, 0, false), none);
        assert_eq!(said_of(0, Ending::Cancelled, 0, true), none);
        assert_eq!(
            said_of(0, Ending::PastDeadline(Duration::ZERO), 0, true),
            ["The search stopped after 0 seconds and found nothing so far."]
        );
        assert_eq!(
            said_of(0, Ending::NotAsked, 0, true),
            ["The search service did not answer, so nothing was searched."]
        );
    }
}
