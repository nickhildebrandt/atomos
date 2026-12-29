// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-search-engine-simple.c`, `src/nautilus-file-utilities.c`,
//! `src/nautilus-query.c`, `src/nautilus-search-hit.c`; ported to Rust, bounded, on one file system
//! and matched by the desktop's one folding.
//!
//! A search of a folder and the folders below it by name: the simple
//! search engine of GNOME Files (`src/nautilus-search-engine-simple.c`,
//! `nautilus_iterate_directory_recursive` of
//! `src/nautilus-file-utilities.c`), the query it matches
//! (`src/nautilus-query.c`) and the relevance a hit is sorted by
//! (`src/nautilus-search-hit.c`).
//!
//! A [`Query`] is the typed text without its leading and trailing white
//! space, split at white space into words -- Unicode's `White_Space`, as
//! the desktop's one matching splits, so that the ideographic space an
//! input method types parts words too, where upstream splits at the ASCII
//! space alone -- each folded by the
//! desktop's one folding ([`atomos_matching::folded`], decision 0205:
//! Unicode's compatibility caseless match of Unicode 18.0.0, its stacking
//! marks and default-ignorable code points removed); a name matches
//! where, folded alike, it holds every
//! word. Case and accents both fold away, either way round: the query
//! "e" finds a name's "\u{e9}" and the query "\u{e9}" finds "e", as the
//! desktop's own lists find them -- where upstream folds case alone and
//! leaves the accent typed to be found (#2264, the port record's D6).
//! A word that folds to nothing -- marks or default-ignorable code points
//! alone -- is no word.
//!
//! The folding is of each character on its own, so the folding of a name
//! is the foldings of its parts one after another: a name that holds a
//! text holds it folded, whatever stands before or after it. Upstream's
//! decomposition (`g_utf8_normalize`, NFD) puts a text's marks in
//! canonical order with those of the character after it, so that the
//! query "\u{e8}" missed a name "\u{e8}" followed by a mark of a lower
//! combining class -- with U+0316 or U+10EF0 (class 220) after it,
//! `"e\u{300}"` became `"e\u{10ef0}\u{300}"`.
//!
//! [`search`] walks breadth-first, a level of folders at a time, each
//! folder's entries in the order of their names' bytes. A link is reported
//! but never followed; a folder already walked -- by its device and inode,
//! as upstream's `visited` set has it -- is neither reported nor walked
//! again; a folder that cannot be read is passed over; and, where hidden
//! entries are not searched, a hidden entry is neither reported nor walked.
//! The search is bounded by a depth, a count of hits, a cancel flag and a
//! deadline, and by the count of folders it holds to walk next.
//!
//! The port's D: upstream's walk in its default mode enters any folder
//! that is on the starting folder's file system or is not on a remote
//! one; here no folder on another file system is entered at all
//! (`st_dev`), so that a search of `/` does not walk `/proc` and a search
//! of the home folder does not wander into a disk mounted below it. And
//! upstream counts recency by the later of a hit's change and access;
//! the model reads no access time, and counts its change alone.

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use atomos_matching::folded;

use crate::listing::{self, Entry, Error};

/// The longest query text, in bytes: far longer than any name a query
/// could match.
pub const LONGEST_QUERY: usize = 4096;

/// The most folders a search holds to walk at the next level.
pub(crate) const MOST_PENDING: usize = 1_000_000;

/// The lowest rank of a match (`MIN_RANK`).
const MIN_RANK: f64 = 10.0;
/// The highest rank of a match (`MAX_RANK`).
const MAX_RANK: f64 = 50.0;
/// What divides the letters after a match before they lower its rank
/// (`RANK_SCALE_FACTOR`).
const RANK_SCALE_FACTOR: f64 = 100.0;

/// What a person searches for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Query {
    /// The words, folded, in the order typed; a run of white space leaves
    /// an empty word, which every name holds, as upstream's split leaves
    /// it.
    /// A word that folds to nothing is left out.
    words: Vec<String>,
}

impl Query {
    /// The query `text` makes, or none for a text that is empty or white
    /// space alone, as upstream has no query then, for one whose every
    /// word folds to nothing -- marks or default-ignorable code points
    /// alone, which would find every name -- or for one longer than
    /// [`LONGEST_QUERY`].
    ///
    /// The text is split at white space before it is folded, so that a
    /// space the folding makes -- the spacing diaeresis' compatibility
    /// form, a space and a mark -- stays a part of its word.
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.len() > LONGEST_QUERY {
            return None;
        }
        let words: Vec<String> = text
            .split(char::is_whitespace)
            .filter_map(|word| {
                let made = folded(word);
                (word.is_empty() || !made.is_empty()).then_some(made)
            })
            .collect();
        words
            .iter()
            .any(|word| !word.is_empty())
            .then_some(Self { words })
    }

    /// Whether `name` holds every word.
    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        self.rank(name).is_some()
    }

    /// How well `name` matches, from 10 to 50, where it holds every word
    /// (`nautilus_query_matches_string`): 50, less the bytes before the
    /// last word's match, less a hundredth of the bytes after each word's
    /// first match, the last word's leading place in the name -- bytes of
    /// the name folded, as upstream counts them in the name prepared.
    #[must_use]
    pub fn rank(&self, name: &str) -> Option<f64> {
        let folded = folded(name);
        let mut offset = 0;
        let mut after = 0;
        for word in &self.words {
            offset = folded.find(word.as_str())?;
            after += folded.len() - offset - word.len();
        }
        Some((MAX_RANK - count(offset) - count(after) / RANK_SCALE_FACTOR).max(MIN_RANK))
    }
}

/// A count as the rank reckons it.
fn count(bytes: usize) -> f64 {
    f64::from(u32::try_from(bytes).unwrap_or(u32::MAX))
}

/// How far a search goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SearchBounds {
    /// Whether hidden entries are searched, and walked.
    pub hidden: bool,
    /// The most hits reported.
    pub results: usize,
    /// How many levels below the starting folder are walked: 0 searches
    /// the folder's own entries alone.
    pub depth: usize,
    /// When the search stops, where the caller has a time.
    pub deadline: Option<Instant>,
}

impl SearchBounds {
    /// Hidden entries passed over, ten thousand hits, 64 levels deep, no
    /// deadline.
    pub const DEFAULT: Self = Self {
        hidden: false,
        results: 10_000,
        depth: 64,
        deadline: None,
    };
}

/// An entry a search found.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    /// Where it is.
    pub path: PathBuf,
    /// What it is.
    pub entry: Entry,
    /// How well its name matched ([`Query::rank`]).
    pub rank: f64,
    /// How many folders below the starting folder its own folder is: 0
    /// for the starting folder's own entries.
    pub depth: usize,
}

/// The length of a day, in seconds.
const DAY: i64 = 24 * 60 * 60;

impl Hit {
    /// The relevance search results are sorted by, highest first, at the
    /// time `now` (seconds since the epoch), as
    /// `nautilus_search_hit_compute_scores` reckons it: 10000 less 1000
    /// for each folder down, under ten; for a hit below the starting
    /// folder's own entries, up to 100 for a change in the last days; and
    /// ten times its rank, at most 500.
    #[must_use]
    pub fn relevance(&self, now: i64) -> f64 {
        let proximity = if self.depth < 10 {
            10_000.0 - 1_000.0 * count(self.depth)
        } else {
            0.0
        };
        let recency = if self.depth == 0 {
            0.0
        } else {
            match self
                .entry
                .modified
                .map_or(i64::MAX, |modified| now.saturating_sub(modified) / DAY)
            {
                91.. => 0.0,
                31..=90 => 10.0,
                15..=30 => 30.0,
                8..=14 => 50.0,
                2..=7 => 70.0,
                _ => 100.0,
            }
        };
        let matched = if self.rank > 0.0 {
            (10.0 * self.rank).min(500.0)
        } else {
            0.0
        };
        recency + proximity + matched
    }
}

/// How a search ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// Everything within the depth was searched.
    Complete,
    /// The hits, or the folders to walk, reached their bound.
    Truncated,
    /// The caller cancelled the search.
    Cancelled,
    /// The deadline passed.
    PastDeadline,
}

/// Searches `root` and the folders below it for `query`, handing each hit
/// to `found` as it is found.
///
/// # Errors
///
/// An [`Error`] where `root` does not exist, is no folder or cannot be
/// read. A folder below it that cannot be read is passed over.
pub fn search(
    root: &Path,
    query: &Query,
    bounds: &SearchBounds,
    cancel: &AtomicBool,
    found: &mut dyn FnMut(Hit),
) -> Result<Outcome, Error> {
    searched(root, query, bounds, cancel, found, MOST_PENDING)
}

/// [`search`], holding at most `most_pending` folders to walk at a level.
fn searched(
    root: &Path,
    query: &Query,
    bounds: &SearchBounds,
    cancel: &AtomicBool,
    found: &mut dyn FnMut(Hit),
    most_pending: usize,
) -> Result<Outcome, Error> {
    let metadata = std::fs::metadata(root).map_err(|source| Error::of(root, source))?;
    let mut walk = Walk {
        query,
        bounds,
        cancel,
        found,
        device: metadata.dev(),
        visited: HashSet::from([(metadata.dev(), metadata.ino())]),
        hits: 0,
        most_pending,
        truncated: false,
    };
    let mut level = vec![root.to_path_buf()];
    let mut depth = 0;
    while !level.is_empty() {
        let mut next = Vec::new();
        for folder in &level {
            match walk.folder(folder, depth, &mut next) {
                Ok(Some(outcome)) => return Ok(outcome),
                Err(error) if depth == 0 => return Err(error),
                Ok(None) | Err(_) => {}
            }
        }
        level = next;
        depth += 1;
    }
    Ok(if walk.truncated {
        Outcome::Truncated
    } else {
        Outcome::Complete
    })
}

/// A search under way.
struct Walk<'a> {
    /// What is searched for.
    query: &'a Query,
    /// How far.
    bounds: &'a SearchBounds,
    /// The caller's cancel flag.
    cancel: &'a AtomicBool,
    /// Where each hit goes.
    found: &'a mut dyn FnMut(Hit),
    /// The device of the starting folder.
    device: u64,
    /// The folders walked or held to walk, by device and inode.
    visited: HashSet<(u64, u64)>,
    /// How many hits were reported.
    hits: usize,
    /// The most folders held to walk at the next level.
    most_pending: usize,
    /// Whether anything was left out by a bound.
    truncated: bool,
}

impl Walk<'_> {
    /// Searches `folder`'s entries, at `depth`, holding the folders below
    /// it to walk in `next`; the outcome where the search ends here.
    fn folder(
        &mut self,
        folder: &Path,
        depth: usize,
        next: &mut Vec<PathBuf>,
    ) -> Result<Option<Outcome>, Error> {
        let (names, truncated) =
            match listing::names(folder, listing::Bounds::DEFAULT.entries, self.cancel) {
                Err(Error::Cancelled) => return Ok(Some(Outcome::Cancelled)),
                listed => listed?,
            };
        self.truncated |= truncated;
        let hidden = if self.bounds.hidden {
            std::collections::BTreeSet::new()
        } else {
            listing::hidden_of(folder)
        };
        for listing::Named { name, .. } in names {
            if self.cancel.load(Ordering::Relaxed) {
                return Ok(Some(Outcome::Cancelled));
            }
            if self
                .bounds
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
            {
                return Ok(Some(Outcome::PastDeadline));
            }
            if !self.bounds.hidden && listing::is_hidden(&name, &hidden) {
                continue;
            }
            let path = folder.join(&name);
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let walked =
                depth < self.bounds.depth && metadata.is_dir() && metadata.dev() == self.device;
            if walked && !self.visited.insert((metadata.dev(), metadata.ino())) {
                continue;
            }
            let entry = listing::entry_of(&path, name, &metadata, &hidden);
            if let Some(rank) = self.query.rank(&entry.display_name) {
                if self.hits == self.bounds.results {
                    return Ok(Some(Outcome::Truncated));
                }
                self.hits += 1;
                (self.found)(Hit {
                    path: path.clone(),
                    entry,
                    rank,
                    depth,
                });
            }
            if walked {
                if next.len() < self.most_pending {
                    next.push(path);
                } else {
                    self.truncated = true;
                }
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::ffi::OsString;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;
    use std::sync::atomic::AtomicBool;

    use super::{Outcome, Query, SearchBounds, Walk, searched};

    /// The crate's own folder, which holds `src` and `tests`.
    const CRATE: &str = env!("CARGO_MANIFEST_DIR");

    #[test]
    fn folders_past_the_pending_bound_truncate_the_search() {
        let query = Query {
            words: vec!["s".to_owned()],
        };
        let mut count = 0;
        let outcome = searched(
            Path::new(CRATE),
            &query,
            &SearchBounds::DEFAULT,
            &AtomicBool::new(false),
            &mut |_| count += 1,
            0,
        );
        assert!(matches!(outcome, Ok(Outcome::Truncated)));
        let mut deeper = 0;
        let whole = searched(
            Path::new(CRATE),
            &query,
            &SearchBounds::DEFAULT,
            &AtomicBool::new(false),
            &mut |_| deeper += 1,
            usize::MAX,
        );
        assert!(matches!(whole, Ok(Outcome::Complete)));
        assert!(deeper > count, "the whole search finds more");
    }

    #[test]
    fn a_folder_walked_before_is_neither_found_nor_walked_again() {
        let query = Query {
            words: vec!["s".to_owned()],
        };
        let source = std::fs::metadata(Path::new(CRATE).join("src"))
            .map_or((0, 0), |metadata| (metadata.dev(), metadata.ino()));
        let cancel = AtomicBool::new(false);
        let mut names: Vec<OsString> = Vec::new();
        let mut found = |hit: super::Hit| names.push(hit.entry.name);
        let mut walk = Walk {
            query: &query,
            bounds: &SearchBounds::DEFAULT,
            cancel: &cancel,
            found: &mut found,
            device: source.0,
            visited: HashSet::from([source]),
            hits: 0,
            most_pending: usize::MAX,
            truncated: false,
        };
        let mut next = Vec::new();
        assert!(matches!(
            walk.folder(Path::new(CRATE), 0, &mut next),
            Ok(None)
        ));
        assert!(!next.iter().any(|folder| folder.ends_with("src")));
        assert!(next.iter().any(|folder| folder.ends_with("tests")));
        drop(walk);
        assert!(names.contains(&OsString::from("tests")));
        assert!(
            !names.contains(&OsString::from("src")),
            "src is not found again"
        );
    }
}
