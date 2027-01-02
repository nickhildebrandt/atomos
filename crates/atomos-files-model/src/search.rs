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
//!   hidden entries are not searched, one that a folder's `.hidden` list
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
//! searches every depth; so does the walk. Every folder's `.hidden` list is
//! asked through one set of lists a search ([`crate::hidden`]): what it
//! holds is bounded by a count of folders and of names, and dropped when
//! the search ends.
//!
//! Upstream ranks its hits for a relevance a view may sort by; Files'
//! views sort search results as any folder's, so no relevance is reckoned.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::ops::ControlFlow;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use atomos_journal::Process;
use atomos_matching::Pattern;
use atomos_syscall::malformed::Unreadable;
use atomos_syscall_process::Errno;
use atomos_tree_walk::{Descent, Root};
use atomos_uri::file::{self, Host};

use crate::hidden::{Lists, Saying};
use crate::listing::{self, Entry, Error, Named};

/// The longest query text, in bytes: far longer than any name a query
/// could match, and the most the central search is asked with.
pub const LONGEST_QUERY: usize = 4096;

/// The most folders a walk holds to walk next.
pub(crate) const MOST_PENDING: usize = 1_000_000;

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
    pub deadline: Option<Instant>,
}

impl SearchBounds {
    /// Hidden entries passed over, ten thousand hits, no deadline.
    pub const DEFAULT: Self = Self {
        hidden: false,
        results: 10_000,
        deadline: None,
    };
}

/// An entry a search found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Where it is.
    pub path: PathBuf,
    /// What it is.
    pub entry: Entry,
}

/// How a search ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// Everything was searched.
    Complete,
    /// The hits, or the folders to walk, reached their bound; or the index
    /// found more than it answered with.
    Truncated,
    /// The caller cancelled the search.
    Cancelled,
    /// The deadline passed.
    PastDeadline,
}

/// The search under way: its bounds and what it reported.
struct Reporting<'a> {
    bounds: &'a SearchBounds,
    cancel: &'a AtomicBool,
    found: &'a mut dyn FnMut(Hit),
    hits: usize,
}

impl Reporting<'_> {
    /// How the search ends before its next hit, where it does.
    fn ended(&self) -> Option<Outcome> {
        // Ordering: Relaxed -- a cancel flag that is only polled and publishes no data: on
        // seeing it the search only ends, reading nothing the canceller wrote before it.
        if self.cancel.load(Ordering::Relaxed) {
            return Some(Outcome::Cancelled);
        }
        if self
            .bounds
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Some(Outcome::PastDeadline);
        }
        None
    }

    /// `hit` reported, or how the search ends instead.
    fn reported(&mut self, hit: Hit) -> Option<Outcome> {
        if self.hits == self.bounds.results {
            return Some(Outcome::Truncated);
        }
        self.hits += 1;
        (self.found)(hit);
        None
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
/// searched, so is one a folder's `.hidden` list, or a backup's `~`, hides
/// on the way down from `folder`; and a closed directory that cannot be
/// read, as a walk passes over a folder below. A `.hidden` list past its
/// bound is said by `saying`.
pub fn indexed(
    folder: &Path,
    saying: Saying<'_>,
    answer: &Indexed<'_>,
    query: &Query,
    bounds: &SearchBounds,
    cancel: &AtomicBool,
    found: &mut dyn FnMut(Hit),
) -> Outcome {
    let mut journal = Process;
    let mut lists = Lists::new(saying, &mut journal);
    let mut reporting = Reporting {
        bounds,
        cancel,
        found,
        hits: 0,
    };
    indexed_through(folder, answer, query, &mut reporting, &mut lists)
}

/// [`indexed`], reported to `reporting`, its `.hidden` lists asked through
/// `lists`.
fn indexed_through(
    folder: &Path,
    answer: &Indexed<'_>,
    query: &Query,
    reporting: &mut Reporting<'_>,
    lists: &mut Lists<'_>,
) -> Outcome {
    let bounds = reporting.bounds;
    let mut open: BTreeMap<PathBuf, OwnedFd> = BTreeMap::new();
    let mut whole = answer.complete;
    for uri in answer.found {
        if let Some(ended) = reporting.ended() {
            return ended;
        }
        let Some(path) = beneath(folder, uri, bounds, lists) else {
            continue;
        };
        let Some(entry) = read_in(&path, bounds, &mut open, lists) else {
            continue;
        };
        if let Some(ended) = reporting.reported(Hit { path, entry }) {
            return ended;
        }
    }
    // Closed directories on the folder's own file system alone, as a walk
    // enters no other (the port's D7): a mount the index holds closed is
    // not walked here either.
    let mount = listing::opened(folder)
        .ok()
        .and_then(|directory| atomos_tree_walk::mount_of(&directory).ok())
        .map(|mount| mount.id);
    for uri in answer.closed {
        if reporting.hits == bounds.results {
            return Outcome::Truncated;
        }
        let Some(path) = beneath(folder, uri, bounds, lists) else {
            continue;
        };
        match walked_holding(&path, mount, query, reporting, MOST_PENDING, lists) {
            Ok(Outcome::Complete) | Err(_) => {}
            Ok(Outcome::Truncated) => whole = false,
            Ok(ended) => return ended,
        }
    }
    if whole {
        Outcome::Complete
    } else {
        Outcome::Truncated
    }
}

/// The entry at `path` -- a name the index found -- read against its
/// folder's descriptor as a listing reads one: each folder opened once a
/// search, in `open`, at most [`FOLDERS_OPEN`] folders open at once, and
/// its `.hidden` list asked through `lists` where hidden entries are
/// searched -- where they are not, [`beneath`] has passed over every hidden
/// one. None where it, or its folder, is gone.
fn read_in(
    path: &Path,
    bounds: &SearchBounds,
    open: &mut BTreeMap<PathBuf, OwnedFd>,
    lists: &mut Lists<'_>,
) -> Option<Entry> {
    let (parent, name) = (path.parent()?, path.file_name()?);
    if !open.contains_key(parent) {
        if open.len() == FOLDERS_OPEN {
            open.clear();
        }
        open.insert(parent.to_path_buf(), listing::looked_at(parent).ok()?);
    }
    let directory = open.get(parent)?;
    let hidden = bounds.hidden && lists.hides(parent, Some(directory), name);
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
    lists: &mut Lists<'_>,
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
/// list, asked through `lists`.
fn hidden_beneath(folder: &Path, beneath: &Path, lists: &mut Lists<'_>) -> bool {
    let mut at = folder.to_path_buf();
    for name in beneath {
        if lists.hides(&at, None, name) {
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

/// What a folder's reading gave: its descriptor and its entries.
type Reading = Result<(OwnedFd, Vec<atomos_tree_walk::Entry>), Errno>;

/// Searches `folder` and the folders below it for `query` by walking them,
/// handing each hit to `found` as it is found; a `.hidden` list past its
/// bound said by `saying`.
///
/// # Errors
///
/// An [`Error`] where `folder` does not exist, is no folder or cannot be
/// read. A folder below it that cannot be read is passed over.
pub fn walked(
    folder: &Path,
    saying: Saying<'_>,
    query: &Query,
    bounds: &SearchBounds,
    cancel: &AtomicBool,
    found: &mut dyn FnMut(Hit),
) -> Result<Outcome, Error> {
    let mut journal = Process;
    let mut lists = Lists::new(saying, &mut journal);
    let mut reporting = Reporting {
        bounds,
        cancel,
        found,
        hits: 0,
    };
    walked_holding(
        folder,
        None,
        query,
        &mut reporting,
        MOST_PENDING,
        &mut lists,
    )
}

/// [`walked`], reported to `reporting`, holding at most `most_pending`
/// folders to walk next, each folder's `.hidden` list asked through
/// `lists`; nothing walked where `folder` lies on another mount than `on`,
/// where it names one. The walk runs on the caller's thread alone, each
/// folder read and searched before the next is opened (rulebook R4.6: a
/// model never spawns a thread), so it holds one folder's descriptor at a
/// time, beside those its descent keeps on the way down
/// ([`atomos_tree_walk::KEPT`] at most).
fn walked_holding(
    folder: &Path,
    on: Option<u64>,
    query: &Query,
    reporting: &mut Reporting<'_>,
    most_pending: usize,
    lists: &mut Lists<'_>,
) -> Result<Outcome, Error> {
    let directory = listing::opened(folder)?;
    let mount = atomos_tree_walk::mount_of(&directory).map_err(|errno| failed(folder, errno))?;
    if on.is_some_and(|on| on != mount.id) {
        return Ok(Outcome::Complete);
    }
    let root = Root::new(directory).map_err(|errno| failed(folder, errno))?;
    let hidden_wanted = reporting.bounds.hidden;
    let mut outcome = Ok(Outcome::Complete);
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
        Ok((directory, entries))
    };
    let _ = atomos_tree_walk::walk(
        0,
        Vec::new(),
        || root.descent(),
        read,
        |path, reading| {
            pending = pending.saturating_sub(1);
            let (directory, entries) = match reading {
                Ok(reading) => reading,
                // The folder searched itself must be read; one below it that
                // cannot be is passed over.
                Err(errno) if path.is_empty() => {
                    outcome = Err(failed(folder, errno));
                    return ControlFlow::Break(());
                }
                Err(_) => return ControlFlow::Continue(Vec::new()),
            };
            let at = folder.join(PathBuf::from(OsString::from_vec(path.clone())));
            let mut next = Vec::new();
            for entry in entries {
                if let Some(ended) = reporting.ended() {
                    outcome = Ok(ended);
                    return ControlFlow::Break(());
                }
                let name = OsString::from_vec(entry.name.clone());
                let hidden = lists.hides(&at, Some(&directory), &name);
                if hidden && !hidden_wanted {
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
                        outcome = Ok(Outcome::Truncated);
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
                let hit = listing::entry_in(&directory, named, hidden).map(|read| Hit {
                    path: folder.join(PathBuf::from(OsString::from_vec(inner))),
                    entry: read,
                });
                if let Some(ended) = hit.and_then(|hit| reporting.reported(hit)) {
                    outcome = Ok(ended);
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
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::AtomicBool;

    use atomos_journal::Recording;
    use atomos_journal::message::files::FILES_HIDDEN_LIST_PASSED_OVER;
    use atomos_testkit::address_space;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Hit, Indexed, Outcome, Query, Reporting, SearchBounds, indexed_through, walked_holding,
    };
    use crate::hidden::tests::filling;
    use crate::hidden::{FOLDERS_HELD, Lists, MOST_NAMES, Said, Saying};

    /// The crate's own folder, which holds `src` and `tests`.
    const CRATE: &str = env!("CARGO_MANIFEST_DIR");

    /// The variable that makes this test binary the bounded process of
    /// [`a_search_of_folders_sharing_one_long_list_holds_a_bounded_count_of_names`].
    const BOUNDED: &str = "ATOMOS_FILES_MODEL_SEARCH_BOUNDED";

    /// The folders of the search of
    /// [`a_search_of_folders_sharing_one_long_list_holds_a_bounded_count_of_names`].
    const FOLDERS: usize = 1000;

    /// Verifies: R4.6. Technique: boundary. Oracle: relation.
    ///
    /// A walk holds a bounded count of folders to walk next, and says it
    /// was cut short where it held no more: no folder held, and every
    /// folder -- the walk that holds every one finds more, complete.
    #[test]
    fn folders_past_the_pending_bound_truncate_the_walk() {
        let query = Query::new("s").expect("a query");
        let cancel = AtomicBool::new(false);
        let found = |most_pending: usize| -> (usize, Outcome) {
            let mut count = 0;
            let mut journal = Recording::default();
            let said = Said::new();
            let outcome = {
                let mut reporting = Reporting {
                    bounds: &SearchBounds::DEFAULT,
                    cancel: &cancel,
                    found: &mut |_: Hit| count += 1,
                    hits: 0,
                };
                let mut lists = Lists::new(Saying::new(Path::new(CRATE), &said), &mut journal);
                walked_holding(
                    Path::new(CRATE),
                    None,
                    &query,
                    &mut reporting,
                    most_pending,
                    &mut lists,
                )
            };
            (count, outcome.expect("walked"))
        };
        let (held, cut) = found(0);
        assert_eq!(cut, Outcome::Truncated);
        let (deeper, whole) = found(usize::MAX);
        assert_eq!(whole, Outcome::Complete);
        assert!(deeper > held, "the whole walk finds more");
    }

    /// Verifies: REQ-SEC-288. Technique: boundary. Oracle: specification.
    ///
    /// A search whose hits lie in a thousand folders sharing one
    /// hard-linked `.hidden` list of a mebibyte of names -- a received
    /// tree, nearly free on disk -- holds at most [`FOLDERS_HELD`] x
    /// [`MOST_NAMES`] names at once, in a process whose address space is
    /// bounded to 256 MiB beyond what it maps: a set of every name a folder,
    /// kept for the whole search, held 17.8 MB a folder, some 17.8 GB
    /// (codequality-r20-1). Inputs: boundary values -- two hits a folder, so
    /// that each folder is asked twice and its list read into a set. Judged
    /// by: the most names held at once and the sets built, counted by the
    /// search's lists (§5d rule 45: a count, never a resident size), every
    /// hit found, the bound said once, and the bounded process's end.
    #[test]
    fn a_search_of_folders_sharing_one_long_list_holds_a_bounded_count_of_names() {
        if std::env::var_os(BOUNDED).is_none() {
            let output = address_space::alone(
                "search::tests::a_search_of_folders_sharing_one_long_list_holds_a_bounded_count_of_names",
                BOUNDED,
                "1",
                Timeout::Start,
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert!(
                output.status.success(),
                "{}: {}",
                output.status,
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        address_space::bound(1 << 28)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let scratch = tempfile::tempdir().expect("a scratch folder");
        let home = scratch.path();
        let list = home.join("list");
        fs::write(&list, filling()).expect("the list");
        let mut found = Vec::new();
        for at in 0..FOLDERS {
            let folder = home.join(format!("received-{at:04}"));
            fs::create_dir(&folder).expect("a folder");
            atomos_testkit::links::hard(&list, folder.join(".hidden")).expect("the list linked");
            for name in ["hit-a", "hit-b"] {
                fs::write(folder.join(name), b"").expect("a hit");
                found.push(atomos_uri::file::write(&folder.join(name)).expect("a URI"));
            }
        }
        let answer = Indexed {
            found: &found,
            complete: true,
            closed: &[],
        };
        let query = Query::new("hit").expect("a query");
        let cancel = AtomicBool::new(false);
        let mut journal = Recording::default();
        let said = Said::new();
        let mut hits = 0_usize;
        let (outcome, peak, sets) = {
            let mut reporting = Reporting {
                bounds: &SearchBounds::DEFAULT,
                cancel: &cancel,
                found: &mut |_: Hit| hits += 1,
                hits: 0,
            };
            let mut lists = Lists::new(Saying::new(home, &said), &mut journal);
            let outcome = indexed_through(home, &answer, &query, &mut reporting, &mut lists);
            (outcome, lists.peak(), lists.sets())
        };
        assert_eq!((outcome, hits), (Outcome::Complete, 2 * FOLDERS));
        assert!(
            (MOST_NAMES..=FOLDERS_HELD * MOST_NAMES).contains(&peak),
            "{peak} names held at once"
        );
        assert_eq!(sets, FOLDERS, "each folder's set; the home has no list");
        assert_eq!(journal.of(&FILES_HIDDEN_LIST_PASSED_OVER).len(), 1);
    }
}
