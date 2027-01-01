// SPDX-License-Identifier: GPL-3.0-or-later

//! A search of a folder and below it (roadmap M22.54): the query as the
//! desktop's one pattern reads it; the walk where the index does not hold
//! the folder -- held to upstream's tree, links, hidden entries and every
//! bound; and the names the index found, read as Files shows them. The
//! seeded tree's differential against the deleted walk's recorded results,
//! through the index and by the walk, is the search service's own test
//! (`atomos-search`'s `tests/files.rs`, §5d rule 4).

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common {
    pub(crate) mod tree;
}

use std::fs;
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use atomos_files_model::engine;
use atomos_files_model::listing::{Error, Kind};
use atomos_files_model::search::{
    Deadline, Ending, Hit, Indexed, LONGEST_QUERY, Outcome, PassedOver, Query, SearchBounds,
    indexed, walked,
};
use atomos_matching::folded;
use atomos_search_interface::find::{self, FOUND, Found};
use atomos_syscall_process::Errno;
use atomos_testkit::bus::Scripted;
use proptest::collection::vec;
use proptest::prelude::*;
use tempfile::TempDir;

use common::tree::{Scratch, scratch};

/// A directory for one test, under Cargo's temporary directory.
fn search_directory() -> TempDir {
    tempfile::Builder::new()
        .prefix("search-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Makes the paths below `root`: a folder where a path ends in a slash, an
/// empty file otherwise.
fn search_tree(root: &Path, paths: &[&str]) {
    for path in paths {
        let made = match path.strip_suffix('/') {
            Some(folder) => fs::create_dir_all(root.join(folder)),
            None => fs::write(root.join(path), b""),
        };
        made.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

/// The query of `text`, which must make one.
fn query(text: &str) -> Query {
    Query::new(text).unwrap_or_else(|| panic!("{text:?} makes a query"))
}

/// The hits of a walk of `root`, relative to `relative_to`, sorted, and what
/// ended it.
fn walked_below(
    root: &Path,
    relative_to: &Path,
    text: &str,
    bounds: &SearchBounds,
) -> (Vec<String>, Ending) {
    let mut found = Vec::new();
    let outcome = walked(
        root,
        &query(text),
        bounds,
        &AtomicBool::new(false),
        &mut |hit| {
            found.push(hit);
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(outcome.shown, found.len(), "each hit counted");
    let mut relative: Vec<String> = found
        .iter()
        .map(|hit| {
            hit.path
                .strip_prefix(relative_to)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    relative.sort();
    (relative, outcome.ending)
}

/// The hits of a walk of `root`, relative to it, sorted, and what ended it.
fn hits(root: &Path, text: &str, bounds: &SearchBounds) -> (Vec<String>, Ending) {
    walked_below(root, root, text, bounds)
}

/// Upstream's test tree.
const HIERARCHY: &str = include_str!("fixtures/search/hierarchy.tsv");

/// Bounds that search every entry, hidden ones too.
const EVERYTHING: SearchBounds = SearchBounds {
    hidden: true,
    ..SearchBounds::DEFAULT
};

/// Verifies: R18.2. Technique: differential. Oracle: reference.
///
/// A search finds in upstream's test tree what upstream's simple engine finds
/// in it, at any depth (GNOME Files 52,
/// `test/displayless/test-nautilus-search-engine-simple.c`). Inputs: upstream's
/// own case. Judged by: the rows `tests/fixtures/search/ hierarchy.tsv` marks
/// found at any depth; upstream's own expectation, of a search of the folder's
/// own entries alone, has no counterpart: Files searches every depth, as the
/// index does.
#[test]
fn upstreams_tree_is_searched_as_recorded() {
    let rows: Vec<(String, bool)> = HIERARCHY
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let [path, found, _] = fields[..] else {
                panic!("{line:?} has three fields");
            };
            (path.to_owned(), found.ends_with("yes"))
        })
        .collect();
    let directory = search_directory();
    let paths: Vec<&str> = rows.iter().map(|(path, _)| path.as_str()).collect();
    search_tree(directory.path(), &paths);
    let (found, outcome) = hits(directory.path(), "engine_simple", &SearchBounds::DEFAULT);
    assert_eq!(outcome, Ending::Complete);
    let mut expected: Vec<String> = rows
        .iter()
        .filter(|(_, any)| *any)
        .map(|(path, _)| path.trim_end_matches('/').to_owned())
        .collect();
    expected.sort();
    assert_eq!(found, expected);
}

#[test]
fn case_and_accents_fold_away_either_way() {
    let shown = |text: &str, name: &str| query(text).matches(name);
    assert!(shown("REPORT", "Annual report.pdf"));
    assert!(
        shown("cafe", "Caf\u{e9}"),
        "a query finds the letter under an accent"
    );
    assert!(shown("cafe", "Cafe\u{301}"));
    assert!(
        shown("caf\u{e9}", "Cafe"),
        "an accent typed finds the letter without it (decision 0205)"
    );
    assert!(shown("strasse", "Stra\u{df}e.txt"));
    // A vowel sign of class 0 is a part of its letter, and still tells
    // two words apart.
    assert!(!shown("\u{915}\u{93f}", "\u{915}\u{93e}"));
}

#[test]
fn a_text_of_marks_alone_makes_no_query() {
    assert_eq!(Query::new("\u{301}\u{316}"), None);
    // A word of marks alone beside another is no word: it does not find
    // every name.
    let words = query("a \u{301}");
    assert!(words.matches("Ab"));
    assert!(!words.matches("b"));
    assert_eq!(words.text(), "a \u{301}", "the text asked with as typed");
}

#[test]
fn every_word_must_be_found_in_any_order() {
    let words = query("  tax 2026 ");
    assert!(words.matches("2026 Tax return"));
    assert!(!words.matches("Tax return 2025"));
    // Any white space splits, as the desktop's one matching splits: the
    // ideographic space an input method types too.
    assert!(
        query("\u{65C5}\u{884C}\u{3000}\u{5199}\u{771F}")
            .matches("\u{5199}\u{771F}_\u{65C5}\u{884C}.jpg")
    );
    assert!(query("a\u{2003}b").matches("b-a"));
    // A space the folding makes is no split: the spacing diaeresis folds
    // to a space and stays a part of its word.
    assert!(query("a\u{a8}b").matches("a b"));
    assert!(!query("a\u{a8}b").matches("ab"));
}

#[test]
fn a_blank_or_overlong_text_makes_no_query() {
    assert_eq!(Query::new(""), None);
    assert_eq!(Query::new(" \t\n"), None);
    assert_eq!(
        Query::new("\u{3000}\u{a0}"),
        None,
        "white space of any kind"
    );
    assert_eq!(Query::new(&"a".repeat(LONGEST_QUERY + 1)), None);
    assert!(Query::new(&"a".repeat(LONGEST_QUERY)).is_some());
    // NEL, U+0085, is Unicode's white space.
    assert_eq!(Query::new("\u{85}"), None);
    assert!(query("a\u{85}b").matches("b-a"));
}

#[test]
fn a_link_is_found_but_never_followed() {
    let directory = search_directory();
    search_tree(directory.path(), &["real/", "real/target"]);
    std::os::unix::fs::symlink("real", directory.path().join("target-link"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (found, _) = hits(directory.path(), "target", &EVERYTHING);
    assert_eq!(found, ["real/target", "target-link"]);
}

#[test]
fn hidden_entries_are_neither_found_nor_walked_unless_asked() {
    let directory = search_directory();
    search_tree(
        directory.path(),
        &[
            ".cache/",
            ".cache/note",
            "old~",
            "listed",
            "open/",
            "open/note",
        ],
    );
    fs::write(directory.path().join(".hidden"), b"listed\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (found, _) = hits(directory.path(), "e", &SearchBounds::DEFAULT);
    assert_eq!(found, ["open", "open/note"]);
    let (all, _) = hits(directory.path(), "e", &EVERYTHING);
    assert_eq!(
        all,
        [
            ".cache",
            ".cache/note",
            ".hidden",
            "listed",
            "open",
            "open/note"
        ]
    );
}

#[test]
fn a_hit_carries_its_entry() {
    let directory = search_directory();
    search_tree(directory.path(), &["a/", "a/song.ogg"]);
    let mut found: Vec<Hit> = Vec::new();
    let outcome = walked(
        directory.path(),
        &query("song"),
        &SearchBounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |hit| found.push(hit),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(outcome.ending, Ending::Complete);
    let [hit] = &found[..] else {
        panic!("one hit, not {}", found.len());
    };
    assert_eq!(hit.path, directory.path().join("a/song.ogg"));
    assert_eq!(hit.entry.kind, Kind::File);
    assert_eq!(hit.entry.display_name, "song.ogg");
}

#[test]
fn the_count_of_hits_is_bounded() {
    let directory = search_directory();
    search_tree(directory.path(), &["a1", "a2", "a3"]);
    let bounds = SearchBounds {
        results: 2,
        ..SearchBounds::DEFAULT
    };
    let (found, outcome) = hits(directory.path(), "a", &bounds);
    assert_eq!((found.len(), outcome), (2, Ending::Results));
    let exact = SearchBounds {
        results: 3,
        ..SearchBounds::DEFAULT
    };
    assert_eq!(hits(directory.path(), "a", &exact).1, Ending::Complete);
}

#[test]
fn a_search_ends_at_a_cancel_and_at_its_deadline() {
    let directory = search_directory();
    search_tree(directory.path(), &["a1", "a2", "sub/", "sub/a3"]);
    let cancel = AtomicBool::new(true);
    let outcome = walked(
        directory.path(),
        &query("a"),
        &SearchBounds::DEFAULT,
        &cancel,
        &mut |_| {},
    );
    assert!(matches!(
        outcome.map(|ended| ended.ending),
        Ok(Ending::Cancelled)
    ));
    let cancel = AtomicBool::new(false);
    let mut count = 0;
    let outcome = walked(
        directory.path(),
        &query("a"),
        &SearchBounds::DEFAULT,
        &cancel,
        &mut |_| {
            count += 1;
            // Ordering: Relaxed -- a cancel flag that publishes no data: the search that polls
            // it only ends, reading nothing written before it.
            cancel.store(true, Ordering::Relaxed);
        },
    );
    assert!(matches!(
        outcome.map(|ended| ended.ending),
        Ok(Ending::Cancelled)
    ));
    assert_eq!(count, 1);
    let past = SearchBounds {
        deadline: Deadline::after(Duration::ZERO),
        ..SearchBounds::DEFAULT
    };
    assert_eq!(
        hits(directory.path(), "a", &past),
        (Vec::new(), Ending::PastDeadline(Duration::ZERO))
    );
}

#[test]
fn the_starting_folder_must_be_read_and_the_rest_may_not() {
    let directory = search_directory();
    let any = query("x");
    let missing = walked(
        &directory.path().join("missing"),
        &any,
        &SearchBounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    );
    assert!(matches!(missing, Err(Error::NotFound { .. })));
    search_tree(directory.path(), &["x-file", "closed/", "closed/x-inside"]);
    let file = walked(
        &directory.path().join("x-file"),
        &any,
        &SearchBounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    );
    assert!(matches!(file, Err(Error::NotAFolder { .. })));
    let closed = directory.path().join("closed");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the folder this test laid, closed to provoke"
    )]
    fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o000))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let readable = fs::read_dir(&closed).is_ok();
    let (found, outcome) = hits(directory.path(), "x", &SearchBounds::DEFAULT);
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the folder this test laid, opened again"
    )]
    fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(outcome, Ending::Complete);
    if !readable {
        assert_eq!(
            found,
            ["x-file"],
            "a folder below that cannot be read is passed over"
        );
    }
}

/// Verifies: R13.2. Technique: fault-injection. Oracle: observation.
///
/// A folder searched that cannot be read to its end is an error, never a search
/// that found nothing: the starting folder must be read. Inputs: state
/// transition -- a folder opened, removed, then searched by its descriptor's
/// path. Judged by: getdents64(2)'s `ENOENT` for a removed directory.
#[test]
fn a_folder_removed_before_it_is_searched_is_an_error() {
    let directory = search_directory();
    let gone = directory.path().join("gone");
    fs::create_dir(&gone).expect("a folder");
    let held = fs::File::open(&gone).expect("opened");
    fs::remove_dir(&gone).expect("removed");
    let through = Path::new("/proc/self/fd").join(held.as_raw_fd().to_string());
    let searched = walked(
        &through,
        &query("x"),
        &SearchBounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    );
    assert!(
        matches!(searched, Err(Error::NotFound { .. })),
        "{searched:?}"
    );
}

/// Verifies: R18.2. Technique: partition. Oracle: specification.
///
/// An entry whose information may not be read is shown with what its folder
/// says of it, as a listing shows it (listing's specification), within the
/// folder searched and below it. Inputs: equivalence partitioning -- a folder
/// that may be read but not searched, walked into and searched itself. Judged
/// by: the folder's listing, which names the entry and its type.
#[test]
fn an_entry_whose_information_may_not_be_read_is_what_its_folder_says() {
    let directory = search_directory();
    search_tree(directory.path(), &["shut/", "shut/x-inside", "x-outside"]);
    let shut = directory.path().join("shut");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the folder this test laid, closed to provoke"
    )]
    fs::set_permissions(&shut, std::os::unix::fs::PermissionsExt::from_mode(0o444))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let closed = fs::symlink_metadata(shut.join("x-inside")).is_err();
    let mut found: Vec<Hit> = Vec::new();
    let outcome = walked(
        directory.path(),
        &query("x"),
        &SearchBounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |hit| found.push(hit),
    );
    // The folder itself searched: by its names, as its listing lists them.
    let (within, searched) = hits(&shut, "x", &SearchBounds::DEFAULT);
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the folder this test laid, opened again"
    )]
    fs::set_permissions(&shut, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        (within, searched),
        (vec!["x-inside".to_owned()], Ending::Complete)
    );
    assert!(matches!(
        outcome.map(|ended| ended.ending),
        Ok(Ending::Complete)
    ));
    found.sort_by(|one, other| one.path.cmp(&other.path));
    let inside = found
        .iter()
        .find(|hit| hit.path.ends_with("shut/x-inside"))
        .unwrap_or_else(|| panic!("the entry inside is found"));
    assert_eq!(inside.entry.kind, Kind::File);
    // Its time, where it could not be read, is not known.
    assert_eq!(inside.entry.modified.is_none(), closed);
}

/// The `file` URI of `path`.
fn uri(path: &Path) -> String {
    atomos_uri::file::write(path).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What Files lists of an index's answer for `folder` -- the names
/// `found` beneath it, whether they are all, the folders `closed` beneath
/// it -- searched for `text`, relative to the folder, and what ended it.
fn indexed_in(
    folder: &Path,
    (found, complete, closed): (&[&str], bool, &[&str]),
    text: &str,
    bounds: &SearchBounds,
    cancel: &AtomicBool,
) -> (Vec<String>, Ending) {
    let uris = |paths: &[&str]| -> Vec<String> {
        paths.iter().map(|path| uri(&folder.join(path))).collect()
    };
    let (found, closed) = (uris(found), uris(closed));
    let answer = Indexed {
        found: &found,
        complete,
        closed: &closed,
    };
    let mut hits = Vec::new();
    let outcome = indexed(folder, &answer, &query(text), bounds, cancel, &mut |hit| {
        hits.push(
            hit.path
                .strip_prefix(folder)
                .expect("beneath the folder")
                .to_string_lossy()
                .into_owned(),
        );
    });
    assert_eq!(outcome.shown, hits.len(), "each hit counted");
    (hits, outcome.ending)
}

/// [`indexed_in`] of the names `found` alone, for a text every name holds,
/// never cancelled.
fn indexed_below(
    folder: &Path,
    found: &[&str],
    complete: bool,
    bounds: &SearchBounds,
) -> (Vec<String>, Ending) {
    let never = AtomicBool::new(false);
    indexed_in(folder, (found, complete, &[]), "a", bounds, &never)
}

/// Verifies: R18.2. Technique: partition. Oracle: specification.
///
/// The names the index found are shown as Files shows an entry, and Files' own
/// hiding -- a folder's `.hidden` file, a backup's `~`, which the index does
/// not know -- holds for them as for a walk (roadmap M22.54; clarity round 36,
/// A36-3). Inputs: equivalence partitioning -- a hit hidden by its folder's
/// list, by a list of a folder above, by `~`, not hidden, gone, and a URI
/// outside the folder or of no local file. Judged by: the walk's own hiding of
/// the same tree.
#[test]
fn the_index_s_names_are_shown_as_entries_and_hidden_as_a_walk_hides_them() {
    let directory = search_directory();
    search_tree(
        directory.path(),
        &[
            "shown",
            "listed",
            "old~",
            "shade/",
            "shade/inside",
            "open/",
            "open/note",
        ],
    );
    fs::write(directory.path().join(".hidden"), b"listed\nshade\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let named = [
        "shown",
        "listed",
        "old~",
        "shade/inside",
        "open/note",
        "gone",
    ];
    let (found, outcome) = indexed_below(directory.path(), &named, true, &SearchBounds::DEFAULT);
    assert_eq!(
        (found, outcome),
        (
            vec!["shown".to_owned(), "open/note".to_owned()],
            Ending::Complete
        )
    );
    let (all, _) = indexed_below(directory.path(), &named, true, &EVERYTHING);
    assert_eq!(
        all,
        ["shown", "listed", "old~", "shade/inside", "open/note"]
    );
    // A name outside the folder, the folder itself and what is no local
    // file's URI are passed over.
    let strays = [
        uri(Path::new("/elsewhere-of-atomos/x")),
        uri(&directory.path().join("..")),
        uri(directory.path()),
        "file://elsewhere/x".to_owned(),
        "no uri".to_owned(),
    ];
    let mut count = 0;
    let answer = Indexed {
        found: &strays,
        complete: true,
        closed: &strays,
    };
    let outcome = indexed(
        directory.path(),
        &answer,
        &query("x"),
        &EVERYTHING,
        &AtomicBool::new(false),
        &mut |_| count += 1,
    );
    assert_eq!((count, outcome.ending), (0, Ending::Complete));
}

/// Verifies: R4.6. Technique: state-transition. Oracle: specification.
///
/// Each folder the index's names lie in is opened, and its `.hidden` file
/// read, once a search, not once a name (the independent review of
/// filesonsearch, finding 4): states -- a folder's first name read, its
/// `.hidden` file then rewritten to hide the next, the next read. Judged by:
/// the next name shown as the folder's list read at the first, not hidden.
#[test]
fn a_folder_s_hidden_list_is_read_once_a_search_of_the_index_s_names() {
    let directory = search_directory();
    search_tree(
        directory.path(),
        &["Documents/", "Documents/a report", "Documents/b report"],
    );
    let found = [
        uri(&directory.path().join("Documents/a report")),
        uri(&directory.path().join("Documents/b report")),
    ];
    let answer = Indexed {
        found: &found,
        complete: true,
        closed: &[],
    };
    let list = directory.path().join("Documents/.hidden");
    let mut hits = Vec::new();
    let outcome = indexed(
        directory.path(),
        &answer,
        &query("report"),
        &EVERYTHING,
        &AtomicBool::new(false),
        &mut |hit| {
            if hits.is_empty() {
                fs::write(&list, b"b report\n").expect("the list rewritten");
            }
            hits.push((hit.entry.display_name, hit.entry.hidden));
        },
    );
    assert_eq!(outcome.ending, Ending::Complete);
    assert_eq!(
        hits,
        [
            ("a report".to_owned(), false),
            ("b report".to_owned(), false)
        ]
    );
}

/// Verifies: R4.6. Technique: boundary. Oracle: specification.
///
/// The folders a search of the index's names holds open are bounded, and a
/// name of a folder let go is read all the same: one folder past the most
/// held open at once, each holding one name. Judged by: every name found,
/// in the index's order.
#[test]
fn the_folders_held_open_for_the_index_s_names_are_bounded() {
    let directory = search_directory();
    let names: Vec<String> = (0..=64)
        .map(|number| format!("{number:02}/report"))
        .collect();
    for name in &names {
        let folder = directory
            .path()
            .join(name.split('/').next().expect("a folder"));
        fs::create_dir(&folder).expect("a folder");
        fs::write(folder.join("report"), b"").expect("a name");
    }
    let found: Vec<&str> = names.iter().map(String::as_str).collect();
    let (hits, outcome) = indexed_below(directory.path(), &found, true, &EVERYTHING);
    assert_eq!(outcome, Ending::Complete);
    assert_eq!(hits, names);
}

/// Verifies: R4.6. Technique: boundary. Oracle: specification.
///
/// The index's answer is bounded as a walk is, and says where the index found
/// more than it answered with (roadmap M22.54). Inputs: boundary values of the
/// hits, the index's own word that it left names out, a cancel and a deadline.
/// Judged by: the bounds' meaning.
#[test]
fn the_index_s_names_are_bounded_as_a_walk_is() {
    let directory = search_directory();
    search_tree(directory.path(), &["a1", "a2", "a3"]);
    let named = ["a1", "a2", "a3"];
    let two = SearchBounds {
        results: 2,
        ..SearchBounds::DEFAULT
    };
    assert_eq!(
        indexed_below(directory.path(), &named, true, &two).1,
        Ending::Results
    );
    assert_eq!(
        indexed_below(directory.path(), &named, false, &SearchBounds::DEFAULT),
        (named.map(str::to_owned).to_vec(), Ending::Index)
    );
    // An answer cut short that fills the hits' bound: the index found more
    // than are shown.
    let three = SearchBounds {
        results: 3,
        ..SearchBounds::DEFAULT
    };
    assert_eq!(
        indexed_below(directory.path(), &named, false, &three).1,
        Ending::Results
    );
    let (never, cancel) = (AtomicBool::new(false), AtomicBool::new(true));
    let answer = (named.as_slice(), true, [].as_slice());
    let cancelled = indexed_in(
        directory.path(),
        answer,
        "a",
        &SearchBounds::DEFAULT,
        &cancel,
    );
    assert_eq!(cancelled.1, Ending::Cancelled);
    let past = SearchBounds {
        deadline: Deadline::after(Duration::ZERO),
        ..SearchBounds::DEFAULT
    };
    let late = indexed_in(directory.path(), answer, "a", &past, &never);
    assert_eq!(late.1, Ending::PastDeadline(Duration::ZERO));
}

/// Verifies: R18.2. Technique: partition, boundary. Oracle: specification.
///
/// The folders the index holds closed beneath the folder searched are
/// walked where it has not reached (roadmap M22.54; decision 0205, point
/// 4): one not hidden walked, a hidden one only where hidden entries are
/// searched, one gone passed over, one on another mount not walked (the
/// port's D7); and the walks bounded as the search is -- the hits across
/// two folders, a cancel.
#[test]
fn the_folders_the_index_holds_closed_are_walked() {
    let directory = search_directory();
    search_tree(
        directory.path(),
        &[
            "node_modules/",
            "node_modules/pad/",
            "node_modules/pad/report.js",
            "node_modules/report.md",
            ".git/",
            ".git/report",
            "cache/",
            "cache/report.bin",
        ],
    );
    let never = AtomicBool::new(false);
    let closed = ["node_modules", ".git", "gone"];
    let answer = ([].as_slice(), true, closed.as_slice());
    let walked_closed = |bounds: &SearchBounds| {
        let (mut found, outcome) = indexed_in(directory.path(), answer, "report", bounds, &never);
        found.sort();
        (found, outcome)
    };
    let modules = ["node_modules/pad/report.js", "node_modules/report.md"];
    assert_eq!(
        walked_closed(&SearchBounds::DEFAULT),
        (modules.map(str::to_owned).to_vec(), Ending::Complete)
    );
    let mut every = vec![".git/report"];
    every.extend(modules);
    assert_eq!(
        walked_closed(&EVERYTHING),
        (
            every.into_iter().map(str::to_owned).collect(),
            Ending::Complete
        )
    );
    // `/proc` is a mount of its own beneath `/`: held closed, not walked.
    let proc_closed = Indexed {
        found: &[],
        complete: true,
        closed: &[uri(Path::new("/proc"))],
    };
    let mut beneath_root = 0;
    let outcome = indexed(
        Path::new("/"),
        &proc_closed,
        &query("self"),
        &SearchBounds::DEFAULT,
        &never,
        &mut |_| beneath_root += 1,
    );
    assert_eq!((beneath_root, outcome.ending), (0, Ending::Complete));
    let one = SearchBounds {
        results: 1,
        ..SearchBounds::DEFAULT
    };
    let two_closed = ([].as_slice(), true, ["node_modules", "cache"].as_slice());
    let (cut, outcome) = indexed_in(directory.path(), two_closed, "report", &one, &never);
    assert_eq!((cut.len(), outcome), (1, Ending::Results));
    let cancel = AtomicBool::new(true);
    let cancelled = indexed_in(directory.path(), two_closed, "report", &one, &cancel);
    assert_eq!(cancelled, (Vec::new(), Ending::Cancelled));
}

/// The tree clarity round 57's strand F searched in Files (clarity-r57,
/// strand-f-files.md section 3, `clarity_search`): three reports, one of
/// them two folders down; one in `locked/`, a folder of mode 000 once laid;
/// a file 70 folders deep; and 10,050 files in `many/`. Its folder is a
/// [`Scratch`], which opens `locked/` to its owner again as it is dropped,
/// so that it can be removed.
struct ClaritySearch {
    /// The folder searched.
    directory: Scratch,
}

/// How deep the deep file lies.
const DEEP: usize = 70;
/// How many files `many/` holds: past the hits' bound of
/// [`SearchBounds::DEFAULT`].
const MANY: usize = 10_050;

impl ClaritySearch {
    /// The tree laid, `locked/` closed: the test process may not open it,
    /// asserted first, so that the case it tests happens.
    fn laid() -> Self {
        let directory = scratch();
        let root = directory.path();
        search_tree(
            root,
            &[
                "report.txt",
                "Documents/",
                "Documents/report-2025.txt",
                "Documents/old/",
                "Documents/old/report-2024.txt",
                "locked/",
                "locked/report-secret.txt",
                "many/",
            ],
        );
        let deep = root.join(Self::deep_folder());
        fs::create_dir_all(&deep).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        fs::write(deep.join("deepmatch.txt"), b"")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for number in 0..MANY {
            fs::write(root.join(format!("many/hit-{number:05}.txt")), b"")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let laid = Self { directory };
        laid.mode_of_locked(0o000);
        let refused = fs::read_dir(laid.locked())
            .map(drop)
            .map_err(|error| error.raw_os_error());
        assert_eq!(
            refused,
            Err(Some(Errno::ACCESS.raw_os_error())),
            "the test process may not open locked/"
        );
        laid
    }

    /// The path of the folders above the deep file, beneath the root.
    fn deep_folder() -> String {
        vec!["d"; DEEP].join("/")
    }

    /// The folder searched.
    fn path(&self) -> &Path {
        self.directory.path()
    }

    /// The folder that may not be read.
    fn locked(&self) -> PathBuf {
        self.path().join("locked")
    }

    /// `locked/` given `mode`.
    fn mode_of_locked(&self, mode: u32) {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the folder this test laid, closed to provoke or opened again"
        )]
        fs::set_permissions(
            self.locked(),
            std::os::unix::fs::PermissionsExt::from_mode(mode),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

/// What a person reads of `outcome`: its count, then what it left out.
fn read_out(outcome: &Outcome) -> (String, Vec<String>) {
    (
        outcome.count().to_string(),
        outcome.gaps().iter().map(ToString::to_string).collect(),
    )
}

/// The sentence of `locked/` passed over.
const LOCKED: &str = "1 folder could not be searched: \u{201c}locked\u{201d}.";

/// The sentence of a search through the index that found nothing, whose
/// answer names no folder the index could not read (roadmap M22.834).
const UNREAD: &str =
    "Nothing was found, but the search service may have left out folders it could not read.";

/// Verifies: R23.6. Technique: partition. Oracle: specification.
///
/// A walk of clarity round 57's tree says how many it found and what it
/// could not search, and never nothing found for a search that passed a
/// folder over (clarity round 57, root S): the three reports, with the
/// folder of mode 000 passed over and named; the match in it alone, no
/// hit but the folder said; the file 70 folders deep, found; and the 10,050
/// matches, cut at the hits' bound with more said. Inputs: equivalence
/// partitioning of the tree's four searches. Judged by: the tree as laid.
#[test]
fn the_clarity_tree_walked_says_its_count_and_its_gaps() {
    let tree = ClaritySearch::laid();
    let walk = |text: &str| -> (Vec<String>, Outcome) {
        let mut found = Vec::new();
        let outcome = walked(
            tree.path(),
            &query(text),
            &SearchBounds::DEFAULT,
            &AtomicBool::new(false),
            &mut |hit| found.push(hit.path),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut relative: Vec<String> = found
            .iter()
            .map(|path| {
                path.strip_prefix(tree.path())
                    .expect("beneath the folder")
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        relative.sort();
        (relative, outcome)
    };
    let passed_over = PassedOver {
        count: 1,
        first: Some(tree.locked()),
    };
    let (reports, outcome) = walk("report");
    assert_eq!(
        reports,
        [
            "Documents/old/report-2024.txt",
            "Documents/report-2025.txt",
            "report.txt"
        ]
    );
    assert_eq!(
        outcome,
        Outcome {
            shown: 3,
            ending: Ending::Complete,
            passed_over: passed_over.clone(),
            index_unread: false,
        }
    );
    assert_eq!(
        read_out(&outcome),
        ("3 results".to_owned(), vec![LOCKED.to_owned()])
    );
    let (secret, outcome) = walk("secret");
    assert_eq!(secret, Vec::<String>::new());
    assert_eq!(
        read_out(&outcome),
        ("0 results".to_owned(), vec![LOCKED.to_owned()]),
        "a folder passed over is said where nothing was found"
    );
    let (deep, outcome) = walk("deepmatch");
    assert_eq!(
        deep,
        [format!("{}/deepmatch.txt", ClaritySearch::deep_folder())]
    );
    assert_eq!((outcome.shown, outcome.ending), (1, Ending::Complete));
    let (many, outcome) = walk("hit-");
    assert_eq!(many.len(), SearchBounds::DEFAULT.results);
    assert_eq!(
        outcome,
        Outcome {
            shown: 10_000,
            ending: Ending::Results,
            passed_over,
            index_unread: false,
        }
    );
    assert_eq!(
        read_out(&outcome),
        (
            "10000 results".to_owned(),
            vec![
                "Showing the first 10000 results; there are more.".to_owned(),
                LOCKED.to_owned()
            ]
        )
    );
}

/// Verifies: R23.6. Technique: state-transition. Oracle: specification.
///
/// A folder listed and gone before the walk opens it, or become a file, is
/// not said as a folder the search could not read: it is no longer there as
/// a folder (clarity round 57, root S). States: `gone/` removed and
/// `filed/` made a file by the first hit's report, after the folder
/// searched was listed and before either was opened. Judged by: the hits
/// and an outcome with nothing passed over.
#[test]
fn a_folder_gone_or_become_a_file_since_it_was_listed_is_not_passed_over() {
    let directory = scratch();
    let root = directory.path();
    search_tree(root, &["hit-a.txt", "hit-b.txt", "gone/", "filed/"]);
    let mut hits = 0;
    let outcome = walked(
        root,
        &query("hit"),
        &SearchBounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {
            if hits == 0 {
                fs::remove_dir(root.join("gone"))
                    .and_then(|()| fs::remove_dir(root.join("filed")))
                    .and_then(|()| fs::write(root.join("filed"), b""))
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            }
            hits += 1;
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        outcome,
        Outcome {
            shown: 2,
            ending: Ending::Complete,
            passed_over: PassedOver::default(),
            index_unread: false,
        }
    );
    assert_eq!(read_out(&outcome), ("2 results".to_owned(), Vec::new()));
}

/// Verifies: R23.6. Technique: partition. Oracle: specification.
///
/// Of the folders a search could not read, the one named is the first by
/// its path's bytes, not the first the walk met, so that the same tree is
/// said the same way on every machine (§5d rule 41); each is counted.
/// Inputs: two folders of mode 000, `z/` met first, beside the folder
/// searched, and `a/a/` below another. Judged by: the names laid.
#[test]
fn the_folder_named_passed_over_is_the_first_by_its_bytes() {
    let directory = scratch();
    let root = directory.path();
    search_tree(root, &["z/", "z/x", "a/", "a/a/", "a/a/x", "x"]);
    for closed in ["z", "a/a"] {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the folders this test laid, closed to provoke"
        )]
        fs::set_permissions(
            root.join(closed),
            std::os::unix::fs::PermissionsExt::from_mode(0o000),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    let outcome = walked(
        root,
        &query("x"),
        &SearchBounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        (outcome.shown, &outcome.passed_over),
        (
            1,
            &PassedOver {
                count: 2,
                first: Some(root.join("a/a")),
            }
        )
    );
    assert_eq!(
        read_out(&outcome).1,
        ["2 folders could not be searched, among them \u{201c}a\u{201d}."]
    );
}

/// A bus on which the person's search answers its one question with
/// `found`, for a search of the home at `home`: its hits beneath the
/// folder searched, relative to it and sorted, and how the search ended.
fn behind_the_index(
    home: &Path,
    text: &str,
    found: Option<Found>,
    bounds: &SearchBounds,
) -> (Vec<String>, Outcome) {
    let bus = found.map(|found| {
        Scripted::serve(move |client| {
            client.authenticate(false);
            client.welcome();
            let call = client.message();
            client.send(&find::answer(&call, &found).expect("an answer"));
        })
    });
    let mut hits = Vec::new();
    let outcome = engine::searched(
        home,
        home,
        bus.as_ref()
            .map(Scripted::address)
            .ok_or(atomos_dbus::address::Unnamed::Session),
        &query(text),
        bounds,
        &AtomicBool::new(false),
        &mut |hit| {
            hits.push(
                hit.path
                    .strip_prefix(home)
                    .expect("beneath the home")
                    .to_string_lossy()
                    .into_owned(),
            );
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if let Some(bus) = bus {
        bus.ended();
    }
    hits.sort();
    (hits, outcome)
}

/// Verifies: R23.6. Technique: partition. Oracle: specification.
///
/// Clarity round 57's tree as the home, searched through an index of the
/// test's own, says its count and what it left out as the walk does, and
/// what only the index's path knows (clarity round 57, root S): the reports
/// the index found, with `locked/` among the directories it holds closed,
/// walked and passed over, named; `locked/` unread by the index's own walk,
/// which its answer names nowhere (roadmap M22.834), nothing found said as
/// perhaps not everything read; the index's answer cut at its bound of
/// 10,000, more said; an answer of three names that says it is not whole,
/// "there may be more"; a service not asked, nothing searched; and the
/// deadline, with nothing found by then. Inputs: equivalence partitioning
/// of the index's answers, a bus not named, a deadline past. Judged by: the
/// answers the index of the test's own gave, and the coordinator's ruling
/// on the review's decision 1.
#[test]
fn the_clarity_tree_behind_an_index_says_its_count_and_its_gaps() {
    let tree = ClaritySearch::laid();
    let home = tree.path();
    let uris = |paths: &[&str]| -> Vec<String> {
        paths.iter().map(|path| uri(&home.join(path))).collect()
    };
    let reports = [
        "report.txt",
        "Documents/report-2025.txt",
        "Documents/old/report-2024.txt",
    ];
    let held = |found: Vec<String>, complete: bool, closed: &[&str]| Found::Held {
        found,
        complete,
        closed: uris(closed),
    };
    let (found, outcome) = behind_the_index(
        home,
        "report",
        Some(held(uris(&reports), true, &["locked"])),
        &SearchBounds::DEFAULT,
    );
    assert_eq!(found.len(), 3);
    assert_eq!(
        (outcome.ending, &outcome.passed_over),
        (
            Ending::Complete,
            &PassedOver {
                count: 1,
                first: Some(tree.locked()),
            }
        )
    );
    assert_eq!(
        read_out(&outcome),
        ("3 results".to_owned(), vec![LOCKED.to_owned()])
    );
    let (found, outcome) = behind_the_index(
        home,
        "secret",
        Some(held(Vec::new(), true, &[])),
        &SearchBounds::DEFAULT,
    );
    assert_eq!(found, Vec::<String>::new());
    assert_eq!(
        read_out(&outcome),
        ("0 results".to_owned(), vec![UNREAD.to_owned()]),
        "nothing found through the index is never said as everything read"
    );
    let many: Vec<String> = (0..FOUND)
        .map(|number| uri(&home.join(format!("many/hit-{number:05}.txt"))))
        .collect();
    let (found, outcome) = behind_the_index(
        home,
        "hit-",
        Some(held(many, false, &[])),
        &SearchBounds::DEFAULT,
    );
    assert_eq!(found.len(), 10_000);
    assert_eq!(
        read_out(&outcome),
        (
            "10000 results".to_owned(),
            vec!["Showing the first 10000 results; there are more.".to_owned()]
        )
    );
    let (found, outcome) = behind_the_index(
        home,
        "report",
        Some(held(uris(&reports), false, &[])),
        &SearchBounds::DEFAULT,
    );
    assert_eq!(found.len(), 3);
    assert_eq!(
        read_out(&outcome),
        (
            "3 results".to_owned(),
            vec!["The search service did not list every match; there may be more.".to_owned()]
        )
    );
    let (found, outcome) = behind_the_index(home, "report", None, &SearchBounds::DEFAULT);
    assert_eq!(found, Vec::<String>::new());
    assert_eq!(
        read_out(&outcome),
        (
            "0 results".to_owned(),
            vec!["The search service did not answer, so nothing was searched.".to_owned()]
        )
    );
    let past = SearchBounds {
        deadline: Deadline::after(Duration::ZERO),
        ..SearchBounds::DEFAULT
    };
    let (found, outcome) =
        behind_the_index(home, "report", Some(held(uris(&reports), true, &[])), &past);
    assert_eq!(found, Vec::<String>::new());
    assert_eq!(outcome.ending, Ending::PastDeadline(Duration::ZERO));
    assert_eq!(
        read_out(&outcome).1,
        ["The search stopped after 0 seconds and found nothing so far."]
    );
}

/// A run of white space, perhaps empty: Unicode's `White_Space` (the
/// regular expression's `\s`), which a query is trimmed of and split at.
fn blank() -> impl Strategy<Value = String> {
    "\\s{0,3}"
}

/// A run of anything but white space, perhaps empty, and perhaps one that
/// folds to nothing.
fn run() -> impl Strategy<Value = String> {
    "\\S{0,4}"
}

/// A word that folds to something.
fn word() -> impl Strategy<Value = String> {
    "\\S{1,4}".prop_filter("a word folds to something", |word| !folded(word).is_empty())
}

/// Every character that folds to nothing -- the marks that stack on their
/// base, and whatever else the folding removes -- read from the folding
/// over the whole code space.
static FOLDING_TO_NOTHING: LazyLock<Vec<char>> = LazyLock::new(|| {
    ('\0'..=char::MAX)
        .filter(|character| folded(character.encode_utf8(&mut [0; 4])).is_empty())
        .collect()
});

/// A word that folds to nothing: characters that each fold to nothing, the
/// folding being of each character on its own.
fn folding_to_nothing() -> impl Strategy<Value = String> {
    vec(prop::sample::select(FOLDING_TO_NOTHING.as_slice()), 1..4).prop_map(String::from_iter)
}

/// A text that makes a query, as [`Query::new`] specifies it: one word
/// that folds to something, among any white space and any other runs,
/// far within [`LONGEST_QUERY`]. Wherever the runs around it join it, the
/// word that holds it folds to something too, the folding being of each
/// character on its own.
fn query_text() -> impl Strategy<Value = String> {
    let pieces = || vec(prop_oneof![blank(), run()], 0..4);
    (pieces(), word(), pieces())
        .prop_map(|(before, word, after)| [before.concat(), word, after.concat()].concat())
}

/// A text that makes no query: white space alone, words that fold to
/// nothing, or both, in any order.
fn wordless_text() -> impl Strategy<Value = String> {
    vec(prop_oneof![blank(), folding_to_nothing()], 0..6).prop_map(|pieces| pieces.concat())
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    // The folding is of each character on its own, so a name holds a
    // word's folding whatever stands around the word: any prefix and any
    // suffix, a mark at its start among them, and so it holds each word of
    // any text that makes a query.
    #[test]
    fn a_query_matches_a_name_that_holds_its_text(prefix in any::<String>(), text in query_text(), suffix in any::<String>()) {
        let name = format!("{prefix}{text}{suffix}");
        prop_assert!(query(&text).matches(&name));
    }

    // The other half: no word, or none that folds to something, is no
    // query, for it would find every name.
    #[test]
    fn a_text_without_a_word_that_folds_to_something_makes_no_query(text in wordless_text()) {
        prop_assert_eq!(Query::new(&text), None);
    }
}

/// The distinct names of the files beneath `directory`, gathered into
/// `names`.
fn gathered(directory: &Path, names: &mut std::collections::BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            names.insert(name.to_owned());
        }
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            gathered(&entry.path(), names);
        }
    }
}

/// The same trials in every run, drawn from the workspace's one seeded
/// generator.
struct Random(atomos_syscall_process::random::Seeded);

impl Random {
    /// A number below `bound`, which is above zero.
    fn below(&mut self, bound: usize) -> usize {
        let most = u64::try_from(bound.saturating_sub(1)).unwrap_or(u64::MAX);
        usize::try_from(self.0.up_to(most)).unwrap_or(0)
    }
}

/// The words of `name`: its runs of letters and digits, split where a
/// lower-case letter is followed by an upper-case one.
fn words_of(name: &str) -> Vec<&str> {
    let mut words = Vec::new();
    let mut start: Option<usize> = None;
    let mut after_lower = false;
    for (at, character) in name.char_indices() {
        if character.is_alphanumeric() {
            if after_lower
                && character.is_uppercase()
                && let Some(begun) = start.take()
            {
                words.extend(name.get(begun..at));
            }
            start.get_or_insert(at);
        } else if let Some(begun) = start.take() {
            words.extend(name.get(begun..at));
        }
        after_lower = character.is_lowercase();
    }
    if let Some(begun) = start {
        words.extend(name.get(begun..));
    }
    words
}

/// What is typed to find `target`, for a trial of `kind`: the first three
/// to five letters of one of its words of three or more, or three to five
/// characters from anywhere in it; none where it has neither.
fn typed(kind: &str, target: &str, random: &mut Random) -> Option<String> {
    if kind == "prefix" {
        let words: Vec<&str> = words_of(target)
            .into_iter()
            .filter(|word| word.chars().count() >= 3)
            .collect();
        let word = words.get(random.below(words.len().max(1)))?;
        let length = 3 + random.below(3);
        return Some(word.chars().take(length).collect());
    }
    let characters: Vec<char> = target.chars().collect();
    let length = 3 + random.below(3);
    if characters.len() < length.max(5) {
        return None;
    }
    let start = random.below(characters.len() - length + 1);
    let text: String = characters.iter().skip(start).take(length).collect();
    (text.trim().chars().count() == length).then_some(text)
}

/// Where a rank puts a target among the names it finds: one more than
/// those it ranks higher, or as high and before it in the one order of
/// names, as a list shows them.
fn position<R: PartialOrd>(
    names: &[String],
    target: usize,
    rank: impl Fn(usize) -> Option<R>,
) -> Option<(usize, usize)> {
    let own = rank(target)?;
    let target_name = names.get(target)?;
    let mut before = 0;
    let mut found = 0;
    for (index, name) in names.iter().enumerate() {
        let Some(other) = rank(index) else {
            continue;
        };
        found += 1;
        let ahead = match other.partial_cmp(&own) {
            Some(std::cmp::Ordering::Greater) => true,
            Some(std::cmp::Ordering::Equal) => {
                atomos_matching::compare_file_names(name, target_name) == std::cmp::Ordering::Less
            }
            _ => false,
        };
        before += usize::from(ahead && index != target);
    }
    Some((before + 1, found))
}

/// The summary of a rank's positions: the mean reciprocal rank, the share
/// first and in the first ten, the median and the 90th percentile.
fn rank_summary(label: &str, positions: &mut [usize]) -> String {
    let count = positions.len().max(1);
    let share = |within: usize| {
        let inside = positions.iter().filter(|&&place| place <= within).count();
        format!(
            "{:.1} %",
            100.0 * f64::from(u32::try_from(inside).unwrap_or(u32::MAX))
                / f64::from(u32::try_from(count).unwrap_or(u32::MAX))
        )
    };
    let reciprocal: f64 = positions
        .iter()
        .map(|&place| 1.0 / f64::from(u32::try_from(place).unwrap_or(u32::MAX)))
        .sum::<f64>()
        / f64::from(u32::try_from(count).unwrap_or(u32::MAX));
    let (first, ten) = (share(1), share(10));
    positions.sort_unstable();
    let at = |fraction: usize| {
        positions
            .get(positions.len() * fraction / 10)
            .copied()
            .unwrap_or(0)
    };
    format!(
        "{label}: MRR {reciprocal:.4}, first {first}, top 10 {ten}, median {}, 90th percentile {}",
        at(5),
        at(9)
    )
}

/// Where each rank puts each trial's name -- its position and how many
/// names it found -- the contained rank and the fuzzy rank, in turn; the
/// trials shared among the processors. Files' upstream rank, the third
/// the measurement compared, left Files with its search through the names
/// index.
fn positions(
    names: &[String],
    candidates: &[atomos_matching::Candidate],
    trials: &[(usize, String)],
) -> Vec<[(usize, usize); 2]> {
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let chunk = trials.len().div_ceil(threads);
    std::thread::scope(|scope| {
        let running: Vec<_> = trials
            .chunks(chunk)
            .map(|some| {
                scope.spawn(move || {
                    some.iter()
                        .filter_map(|(target, text)| {
                            let pattern = atomos_matching::Pattern::new(text)?;
                            let candidate = |index: usize| candidates.get(index);
                            Some([
                                position(names, *target, |index| {
                                    candidate(index)
                                        .and_then(|found| pattern.contained(found))
                                        .map(|found| found.rank())
                                })?,
                                position(names, *target, |index| {
                                    candidate(index)
                                        .and_then(|found| pattern.fuzzy(found))
                                        .map(|found| found.rank())
                                })?,
                            ])
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        running
            .into_iter()
            .flat_map(|thread| {
                thread
                    .join()
                    .unwrap_or_else(|_| panic!("a thread of the trials panicked"))
            })
            .collect()
    })
}

/// Measurement 0393: a known-item search over the names beneath
/// `/usr/share` and `/usr/lib`. For 3,000 names each, what is typed to
/// find one -- the start of one of its words, or characters from anywhere
/// in it -- and where the one matching's contained rank and its fuzzy rank
/// put the name among those each finds.
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0393 is taken again, alone, in a release build"]
fn a_known_name_found_by_each_rank() {
    let mut gathered_names = std::collections::BTreeSet::new();
    for directory in ["/usr/share", "/usr/lib"] {
        gathered(Path::new(directory), &mut gathered_names);
    }
    let names: Vec<String> = gathered_names.into_iter().collect();
    let candidates: Vec<atomos_matching::Candidate> = names
        .iter()
        .map(|name| atomos_matching::Candidate::new(name))
        .collect();
    println!("names {}", names.len());
    for kind in ["prefix", "substring"] {
        let mut random = Random(atomos_syscall_process::random::Seeded::new(
            0x9E37_79B9_7F4A_7C15,
        ));
        let mut trials = Vec::new();
        while trials.len() < 3_000 {
            let target = random.below(names.len());
            let Some(text) = names
                .get(target)
                .and_then(|name| typed(kind, name, &mut random))
            else {
                continue;
            };
            trials.push((target, text));
        }
        let measured = positions(&names, &candidates, &trials);
        assert_eq!(
            measured.len(),
            trials.len(),
            "every rank finds every name sought"
        );
        let column = |which: usize| -> Vec<usize> {
            measured
                .iter()
                .filter_map(|three| three.get(which).map(|&(place, _)| place))
                .collect()
        };
        let found = |which: usize| -> usize {
            let mut sizes: Vec<usize> = measured
                .iter()
                .filter_map(|three| three.get(which).map(|&(_, size)| size))
                .collect();
            sizes.sort_unstable();
            sizes.get(sizes.len() / 2).copied().unwrap_or(0)
        };
        let (contained, fuzzy) = (column(0), column(1));
        let better = |one: &[usize], other: &[usize]| {
            let wins = one
                .iter()
                .zip(other)
                .filter(|(own, theirs)| own < theirs)
                .count();
            let losses = one
                .iter()
                .zip(other)
                .filter(|(own, theirs)| own > theirs)
                .count();
            format!("better than the fuzzy rank in {wins}, worse in {losses}")
        };
        println!(
            "{kind}: {} trials; names found, median: contained {}, fuzzy {}; contained {}",
            measured.len(),
            found(0),
            found(1),
            better(&contained, &fuzzy)
        );
        for (label, mut positions) in [("contained", contained), ("fuzzy", fuzzy)] {
            println!("{kind} {}", rank_summary(label, &mut positions));
        }
    }
}
