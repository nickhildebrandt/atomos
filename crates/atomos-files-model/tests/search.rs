// SPDX-License-Identifier: GPL-3.0-or-later

//! A search of a folder and below it: upstream's query matching and rank,
//! its test tree in tests/fixtures/search/hierarchy.tsv, the walk's
//! breadth-first order, links, hidden entries, file systems, every bound,
//! and a hit's relevance.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use atomos_files_model::listing::{Entry, Error, Kind};
use atomos_files_model::search::{Hit, LONGEST_QUERY, Outcome, Query, SearchBounds, search};
use atomos_matching::folded;
use proptest::collection::vec;
use proptest::prelude::*;
use tempfile::TempDir;

/// Upstream's test tree.
const HIERARCHY: &str = include_str!("fixtures/search/hierarchy.tsv");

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

/// The hits of a search of `root`, relative to it, and how it ended.
fn hits(root: &Path, text: &str, bounds: &SearchBounds) -> (Vec<String>, Outcome) {
    let mut found = Vec::new();
    let outcome = search(
        root,
        &query(text),
        bounds,
        &AtomicBool::new(false),
        &mut |hit| {
            found.push(hit);
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let relative = found
        .iter()
        .map(|hit| {
            hit.path
                .strip_prefix(root)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    (relative, outcome)
}

/// Bounds that search every entry, hidden ones too.
const EVERYTHING: SearchBounds = SearchBounds {
    hidden: true,
    ..SearchBounds::DEFAULT
};

#[test]
fn upstreams_tree_is_searched_as_recorded() {
    let rows: Vec<(String, bool, bool)> = HIERARCHY
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let [path, found, _] = fields[..] else {
                panic!("{line:?} has three fields");
            };
            (
                path.to_owned(),
                found.starts_with("yes"),
                found.ends_with("yes"),
            )
        })
        .collect();
    let directory = search_directory();
    let paths: Vec<&str> = rows.iter().map(|(path, _, _)| path.as_str()).collect();
    search_tree(directory.path(), &paths);
    for (depth, deep) in [(0, false), (64, true)] {
        let bounds = SearchBounds {
            depth,
            ..SearchBounds::DEFAULT
        };
        let (found, outcome) = hits(directory.path(), "engine_simple", &bounds);
        assert_eq!(outcome, Outcome::Complete);
        let mut expected: Vec<String> = rows
            .iter()
            .filter(|(_, shallow, any)| if deep { *any } else { *shallow })
            .map(|(path, _, _)| path.trim_end_matches('/').to_owned())
            .collect();
        expected.sort();
        let mut found = found;
        found.sort();
        assert_eq!(found, expected, "depth {depth}");
    }
    assert_eq!(
        hits(
            directory.path(),
            "engine_simple",
            &SearchBounds {
                depth: 0,
                ..SearchBounds::DEFAULT
            }
        )
        .0
        .len(),
        3
    );
}

#[test]
fn the_walk_goes_breadth_first_in_the_order_of_names() {
    let directory = search_directory();
    search_tree(
        directory.path(),
        &["b/", "b/x1", "a/", "a/x2", "a/deep/", "a/deep/x3", "x0"],
    );
    let (found, _) = hits(directory.path(), "x", &EVERYTHING);
    assert_eq!(found, ["x0", "a/x2", "b/x1", "a/deep/x3"]);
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
    assert!(shown("caf\u{e9}", "CAFE\u{301}"));
    assert!(shown("\u{3a3}\u{39f}\u{3a6}", "\u{3c3}\u{3bf}\u{3c6}"));
    // Full case folding, where lowering leaves two spellings apart.
    assert!(shown("strasse", "Stra\u{df}e.txt"));
    assert!(shown("\u{fb01}le", "Profile"));
    // A capital sigma lowers to the final sigma at a word's end, which
    // the middle of a longer name never holds; the folding makes one
    // sigma of both.
    assert!(shown(
        "\u{39f}\u{394}\u{39f}\u{3a3}",
        "\u{39f}\u{394}\u{39f}\u{3a3}\u{3a4}\u{3a1}\u{3a9}\u{39c}\u{391}"
    ));
    // A vowel sign of class 0 is a part of its letter, and still tells
    // two words apart.
    assert!(!shown("\u{915}\u{93f}", "\u{915}\u{93e}"));
}

#[test]
fn a_name_holds_its_text_whatever_mark_follows_it() {
    // The property test's case (2026-12-22): "\u{e8}" decomposes to "e"
    // and the grave above (class 230); U+10EF0, a mark below assigned after
    // Unicode 16 (class 220 in Unicode 18.0.0's tables, which the folding
    // is of), after it was put before the grave by NFD's
    // canonical order, so that the decomposed query was no longer a part
    // of the decomposed name. The grave below U+0316, of Unicode 1.1 and
    // the same class, did the same, as did U+1E8D0, a Mende Kikakui mark
    // of class 220, the case the property had found before.
    for mark in ['\u{10ef0}', '\u{316}', '\u{1e8d0}'] {
        let name = format!("\u{e8}{mark}");
        assert!(query("\u{e8}").matches(&name), "{name:?}");
        assert_eq!(query("\u{e8}").rank(&name), Some(50.0));
    }
}

#[test]
fn a_text_of_marks_alone_makes_no_query() {
    assert_eq!(Query::new("\u{301}\u{316}"), None);
    // A word of marks alone beside another is no word: it neither finds
    // every name nor moves a match's rank.
    let words = query("a \u{301}");
    assert!(words.matches("Ab"));
    assert!(!words.matches("b"));
    assert_eq!(words, query("a"));
    assert_eq!(
        query("report \u{301}").rank("my report"),
        query("report").rank("my report")
    );
}

#[test]
fn every_word_must_be_found_in_any_order() {
    let words = query("  tax 2026 ");
    assert!(words.matches("2026 Tax return"));
    assert!(!words.matches("Tax return 2025"));
    // A run of spaces leaves an empty word, which every name holds.
    assert!(query("a  b").matches("ab"));
    // Any white space splits, as the desktop's one matching splits: the
    // ideographic space an input method types too.
    assert!(
        query("\u{65C5}\u{884C}\u{3000}\u{5199}\u{771F}")
            .matches("\u{5199}\u{771F}_\u{65C5}\u{884C}.jpg")
    );
    assert!(query("a\u{3000}b").matches("ab"));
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
}

#[test]
fn a_next_line_alone_makes_no_query_and_parts_words_as_any_white_space() {
    // The property test's case (2026-12-23): NEL, U+0085, is Unicode's
    // white space, which a query is trimmed of and split at, so that the
    // text "\u{85}" alone holds no word.
    assert_eq!(Query::new("\u{85}"), None);
    assert!(query("a\u{85}b").matches("b-a"));
    assert_eq!(query("a\u{85}b"), query("a b"));
    assert_eq!(query("\u{85}a\u{85}"), query("a"));
}

#[test]
fn a_match_is_ranked_as_upstream_ranks_it() {
    let rank = |text: &str, name: &str| query(text).rank(name);
    assert_eq!(rank("abc", "abc"), Some(50.0));
    assert_eq!(rank("abc", "abcdef"), Some(50.0 - 3.0 / 100.0));
    assert_eq!(rank("abc", "xabc"), Some(49.0));
    // The last word's place, and the letters after each word's match.
    assert_eq!(rank("b a", "ab"), Some(50.0 - 1.0 / 100.0));
    assert_eq!(rank("z", &format!("{}z", "y".repeat(60))), Some(10.0));
    assert_eq!(rank("q", "abc"), None);
}

#[test]
fn a_link_is_found_but_never_followed() {
    let directory = search_directory();
    search_tree(directory.path(), &["real/", "real/target"]);
    std::os::unix::fs::symlink("real", directory.path().join("target-link"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (found, _) = hits(directory.path(), "target", &EVERYTHING);
    assert_eq!(found, ["target-link", "real/target"]);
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
            ".hidden",
            "listed",
            "open",
            ".cache/note",
            "open/note"
        ]
    );
}

#[test]
fn a_hit_carries_its_entry_rank_and_depth() {
    let directory = search_directory();
    search_tree(directory.path(), &["a/", "a/song.ogg"]);
    let mut found = Vec::new();
    let outcome = search(
        directory.path(),
        &query("song"),
        &SearchBounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |hit| found.push(hit),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(outcome, Outcome::Complete);
    let [hit] = &found[..] else {
        panic!("one hit, not {}", found.len());
    };
    assert_eq!(hit.path, directory.path().join("a/song.ogg"));
    assert_eq!((hit.entry.kind, hit.depth), (Kind::File, 1));
    assert_eq!(hit.rank, 50.0 - 4.0 / 100.0);
}

#[test]
fn the_count_of_hits_is_bounded() {
    let directory = search_directory();
    search_tree(directory.path(), &["a1", "a2", "a3"]);
    let bounds = SearchBounds {
        results: 2,
        ..SearchBounds::DEFAULT
    };
    assert_eq!(
        hits(directory.path(), "a", &bounds),
        (vec!["a1".to_owned(), "a2".to_owned()], Outcome::Truncated)
    );
    let exact = SearchBounds {
        results: 3,
        ..SearchBounds::DEFAULT
    };
    assert_eq!(hits(directory.path(), "a", &exact).1, Outcome::Complete);
}

#[test]
fn a_search_ends_at_a_cancel_and_at_its_deadline() {
    let directory = search_directory();
    search_tree(directory.path(), &["a1", "a2", "sub/", "sub/a3"]);
    let cancel = AtomicBool::new(true);
    let outcome = search(
        directory.path(),
        &query("a"),
        &SearchBounds::DEFAULT,
        &cancel,
        &mut |_| {},
    );
    assert!(matches!(outcome, Ok(Outcome::Cancelled)));
    let cancel = AtomicBool::new(false);
    let mut count = 0;
    let outcome = search(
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
    assert!(matches!(outcome, Ok(Outcome::Cancelled)));
    assert_eq!(count, 1);
    let past = SearchBounds {
        deadline: Some(Instant::now()),
        ..SearchBounds::DEFAULT
    };
    assert_eq!(
        hits(directory.path(), "a", &past),
        (Vec::new(), Outcome::PastDeadline)
    );
}

#[test]
fn the_starting_folder_must_be_read_and_the_rest_may_not() {
    let directory = search_directory();
    let any = query("x");
    let missing = search(
        &directory.path().join("missing"),
        &any,
        &SearchBounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    );
    assert!(matches!(missing, Err(Error::NotFound { .. })));
    search_tree(directory.path(), &["x-file", "closed/", "closed/x-inside"]);
    let file = search(
        &directory.path().join("x-file"),
        &any,
        &SearchBounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    );
    assert!(matches!(file, Err(Error::NotAFolder { .. })));
    let closed = directory.path().join("closed");
    fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o000))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let readable = fs::read_dir(&closed).is_ok();
    let (found, outcome) = hits(directory.path(), "x", &SearchBounds::DEFAULT);
    fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(outcome, Outcome::Complete);
    if !readable {
        assert_eq!(
            found,
            ["x-file"],
            "a folder below that cannot be read is passed over"
        );
    }
}

#[test]
fn an_entry_whose_information_may_not_be_read_is_passed_over() {
    let directory = search_directory();
    search_tree(directory.path(), &["shut/", "shut/x-inside", "x-outside"]);
    let shut = directory.path().join("shut");
    fs::set_permissions(&shut, std::os::unix::fs::PermissionsExt::from_mode(0o444))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let closed = fs::symlink_metadata(shut.join("x-inside")).is_err();
    let (found, outcome) = hits(directory.path(), "x", &SearchBounds::DEFAULT);
    fs::set_permissions(&shut, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(outcome, Outcome::Complete);
    if closed {
        assert_eq!(found, ["x-outside"]);
    } else {
        // A superuser reads any entry's information.
        assert_eq!(found, ["x-outside", "shut/x-inside"]);
    }
}

/// A hit at `depth`, changed at `modified`, ranked `rank`.
fn hit_at(depth: usize, modified: Option<i64>, rank: f64) -> Hit {
    Hit {
        path: PathBuf::from("/x"),
        entry: Entry {
            name: "x".into(),
            display_name: "x".to_owned(),
            kind: Kind::File,
            size: 0,
            modified,
            hidden: false,
        },
        rank,
        depth,
    }
}

#[test]
fn relevance_adds_proximity_recency_and_the_match() {
    let day = 24 * 60 * 60;
    let now = 1_000 * day;
    assert_eq!(hit_at(0, Some(now), 50.0).relevance(now), 10_000.0 + 500.0);
    assert_eq!(
        hit_at(1, Some(now), 20.0).relevance(now),
        9_000.0 + 100.0 + 200.0
    );
    for (days, bonus) in [
        (1, 100.0),
        (2, 70.0),
        (7, 70.0),
        (8, 50.0),
        (14, 50.0),
        (15, 30.0),
        (30, 30.0),
        (31, 10.0),
        (90, 10.0),
        (91, 0.0),
    ] {
        assert_eq!(
            hit_at(2, Some(now - days * day), 0.0).relevance(now),
            8_000.0 + bonus,
            "{days} days"
        );
    }
    assert_eq!(hit_at(2, None, 0.0).relevance(now), 8_000.0);
    assert_eq!(hit_at(12, Some(now + day), 0.0).relevance(now), 100.0);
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
        let made = query(&text);
        prop_assert!(made.matches(&name));
        let rank = made.rank(&name).unwrap_or_default();
        prop_assert!((10.0..=50.0).contains(&rank));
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
fn summary(label: &str, positions: &mut [usize]) -> String {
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
/// names it found -- Files' upstream rank, the contained rank and the
/// fuzzy rank, in turn; the trials shared among the processors.
fn positions(
    names: &[String],
    candidates: &[atomos_matching::Candidate],
    trials: &[(usize, String)],
) -> Vec<[(usize, usize); 3]> {
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let chunk = trials.len().div_ceil(threads);
    std::thread::scope(|scope| {
        let running: Vec<_> = trials
            .chunks(chunk)
            .map(|some| {
                scope.spawn(move || {
                    some.iter()
                        .filter_map(|(target, text)| {
                            let upstream = Query::new(text)?;
                            let pattern = atomos_matching::Pattern::new(text)?;
                            let candidate = |index: usize| candidates.get(index);
                            Some([
                                position(names, *target, |index| {
                                    names.get(index).and_then(|name| upstream.rank(name))
                                })?,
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
/// in it -- and where Files' upstream rank, the one matching's contained
/// rank and its fuzzy rank put the name among those each finds.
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
        let (upstream, contained, fuzzy) = (column(0), column(1), column(2));
        let better = |one: &[usize]| {
            let wins = one
                .iter()
                .zip(&upstream)
                .filter(|(own, theirs)| own < theirs)
                .count();
            let losses = one
                .iter()
                .zip(&upstream)
                .filter(|(own, theirs)| own > theirs)
                .count();
            format!("better than upstream in {wins}, worse in {losses}")
        };
        println!(
            "{kind}: {} trials; names found, median: upstream {}, contained {}, \
             fuzzy {}; contained {}; fuzzy {}",
            measured.len(),
            found(0),
            found(1),
            found(2),
            better(&contained),
            better(&fuzzy)
        );
        for (label, mut positions) in [
            ("upstream", upstream.clone()),
            ("contained", contained),
            ("fuzzy", fuzzy),
        ] {
            println!("{kind} {}", summary(label, &mut positions));
        }
    }
}
