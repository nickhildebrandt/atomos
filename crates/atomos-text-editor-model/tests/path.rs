// SPDX-License-Identifier: GPL-3.0-or-later

//! A path written short, the home directory as `~`, and back: upstream's
//! src/editor-path.c as GLib and the C library run it, row by row in
//! tests/fixtures/path/rows.tsv (made by make-fixtures.py beside it), the
//! port's departures each said there, and against that program itself on
//! paths made at random.

mod common;

use atomos_text_editor_model::path::{collapse, expand};
use proptest::prelude::*;
use proptest::strategy::ValueTree;

use common::oracle::ask;
use common::table::{rows, text_of};

/// Upstream's answers, and the port's where it departs.
const ROWS: &str = include_str!("fixtures/path/rows.tsv");

/// The program that runs upstream's functions.
const ORACLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/path/oracle.py");

/// A path and a home directory of the table, and the port's answer.
struct Case {
    /// The case's line in the file, from one.
    line: usize,
    /// `collapse` or `expand`.
    operation: String,
    /// The path.
    path: String,
    /// The home directory.
    home: String,
    /// The port's answer.
    answer: String,
    /// Why the port departs from upstream, where it does.
    why: String,
}

/// The cases of the table.
fn cases() -> Vec<Case> {
    rows(ROWS)
        .into_iter()
        .map(|(line, fields)| {
            let [operation, path, home, answer, why] = fields[..] else {
                panic!("line {line} has five fields");
            };
            Case {
                line,
                operation: operation.to_owned(),
                path: text_of(path, line),
                home: text_of(home, line),
                answer: text_of(answer, line),
                why: why.to_owned(),
            }
        })
        .collect()
}

/// What the port answers for a row's operation.
fn ported(operation: &str, path: &str, home: &str) -> String {
    match operation {
        "collapse" => collapse(path, home),
        "expand" => expand(path, home),
        other => panic!("no operation {other:?}"),
    }
}

/// Upstream's answers for paths and their home directories.
fn ask_editor_path(operation: &str, pairs: &[(String, String)]) -> Vec<String> {
    let request = atomos_json::json!({ "op": operation, "items": pairs });
    let answers = ask(ORACLE, &[request]).remove(0);
    atomos_json::from_value(answers)
        .unwrap_or_else(|error| panic!("the oracle's answer: {}", atomos_error::said(&error)))
}

#[test]
fn every_row_answers_as_recorded() {
    let cases = cases();
    assert!(cases.len() > 20, "the table holds its cases");
    for row in cases {
        assert_eq!(
            ported(&row.operation, &row.path, &row.home),
            row.answer,
            "line {}: {} {:?} at home {:?}",
            row.line,
            row.operation,
            row.path,
            row.home
        );
    }
}

#[test]
fn every_departure_from_upstream_says_upstreams_answer() {
    let departures: Vec<Case> = cases()
        .into_iter()
        .filter(|row| !row.why.is_empty())
        .collect();
    assert!(departures.len() >= 6, "the departures are recorded");
    for row in departures {
        assert!(
            row.why.starts_with("upstream: "),
            "line {} says upstream's answer",
            row.line
        );
    }
}

#[test]
fn a_home_directory_is_a_prefix_only_before_a_separator() {
    assert_eq!(collapse("/home/annabel/x", "/home/ann"), "/home/annabel/x");
    assert_eq!(collapse("/home/ann/x", "/home/ann"), "~/x");
    assert_eq!(collapse("/home/ann/x", "/home/ann/"), "~/x");
}

#[test]
fn a_home_directory_is_matched_by_its_name_without_trailing_separators() {
    assert_eq!(collapse("/home/ann", "/home/ann/"), "~/");
    assert_eq!(collapse("/home/ann/", "/home/ann//"), "~/");
    assert_eq!(collapse("/home/ann//", "/home/ann//"), "~/");
    assert_eq!(collapse("/home/ann/x", "/home/ann//"), "~/x");
    assert_eq!(collapse("/home/annabel", "/home/ann/"), "/home/annabel");
}

/// The path property testing found collapsing to a path that collapses
/// otherwise (the seed in path.proptest-regressions), with its neighbours:
/// `~` alone, with a separator, with a run of them, and with one before a
/// name, at a home directory written without a trailing separator, with
/// one and with two. Each answer is the path collapsed once, and collapses
/// to itself.
#[test]
fn a_run_of_separators_after_a_tilde_collapses_once_for_all() {
    let homes = ["/home/ann", "/home/ann/", "/home/ann//"];
    let rows: [(&str, [&str; 3]); 6] = [
        ("~", ["~/", "~/", "~/"]),
        ("~/", ["~/", "~/", "~/"]),
        ("~//", ["~//", "~//", "~/"]),
        ("~///", ["~///", "~///", "~///"]),
        ("~//x", ["~/x", "~/x", "~/x"]),
        ("~///x//", ["~/x//", "~/x//", "~/x//"]),
    ];
    for (path, answers) in rows {
        for (home, answer) in homes.into_iter().zip(answers) {
            let once = collapse(path, home);
            assert_eq!(once, answer, "{path:?} at home {home:?}");
            assert_eq!(
                collapse(&expand(&once, home), home),
                once,
                "{path:?} at home {home:?} collapses to itself"
            );
        }
    }
}

#[test]
fn a_tilde_is_expanded_to_the_home_directory() {
    assert_eq!(expand("~", "/home/ann"), "/home/ann");
    assert_eq!(expand("~/a/b", "/home/ann"), "/home/ann/a/b");
    assert_eq!(expand("~ann/a", "/home/ann"), "/home/ann/~ann/a");
    assert_eq!(collapse("~/a", "/home/ann"), "~/a");
}

#[test]
fn an_empty_home_directory_collapses_nothing() {
    assert_eq!(collapse("/etc/fstab", ""), "/etc/fstab");
    assert_eq!(collapse("notes", ""), "notes");
}

/// A path of the characters that matter to the functions and of the names
/// of the home directories that [`a_home`] gives, so that a path at or
/// below a home directory, absolute, is made too.
fn a_path() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop::sample::select(vec![
            "/",
            "a",
            "n",
            "~",
            " ",
            ".",
            "'",
            "$",
            "/home/ann",
            "/h",
        ]),
        0..12,
    )
    .prop_map(|parts| parts.concat())
}

/// A home directory as `g_get_home_dir` gives one: absolute.
fn a_home() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "/home/ann",
        "/home/ann/",
        "/home/ann//",
        "/",
        "/h",
        "//a",
    ])
    .prop_map(str::to_owned)
}

/// The file a path names on Linux: each run of separators is one, and a
/// trailing separator names the directory before it.
fn file_named_by(path: &str) -> String {
    let components: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let joined = components.join("/");
    if path.starts_with('/') {
        format!("/{joined}")
    } else {
        joined
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn collapsing_twice_changes_nothing_more(path in a_path(), home in a_home()) {
        let once = collapse(&path, &home);
        prop_assert_eq!(collapse(&expand(&once, &home), &home), once);
    }

    #[test]
    fn a_collapsed_path_names_the_file_its_path_names(path in a_path(), home in a_home()) {
        let collapsed = collapse(&path, &home);
        prop_assert_eq!(
            file_named_by(&expand(&collapsed, &home)),
            file_named_by(&expand(&path, &home))
        );
    }

    #[test]
    fn an_expanded_path_is_absolute(path in a_path(), home in a_home()) {
        prop_assert!(expand(&path, &home).starts_with('/'));
    }

    #[test]
    fn a_path_outside_the_home_directory_stays_as_it_is(rest in "[a-z/]{0,12}") {
        let path = format!("/srv/{rest}");
        prop_assert_eq!(collapse(&path, "/home/ann"), path);
    }
}

/// Whether the port departs from upstream for a path, by the rules the
/// module's documentation states: it expands `~`, collapses nothing for an
/// empty home directory, takes the home directory for a prefix only
/// before a separator, and matches a home directory written with trailing
/// separators by its name, without them; and glibc's `wordexp` splits a
/// quoted path that starts with an apostrophe into an empty word and the
/// rest, so upstream expands such a path to the home directory. Upstream
/// joins a relative path to the home directory with a separator, so only
/// an absolute one can depart by the prefix; by the name, a path departs
/// as it is expanded, a relative one too.
fn departs(path: &str, home: &str) -> bool {
    let unseparated = path.starts_with('/')
        && path != home
        && !home.ends_with('/')
        && path
            .strip_prefix(home)
            .is_some_and(|rest| !rest.starts_with('/'));
    path.starts_with('~')
        || path.starts_with('\'')
        || home.is_empty()
        || unseparated
        || departs_by_name(&expand(path, home), home)
}

/// Whether the port departs from upstream for an expanded path by matching
/// a home directory written with trailing separators by its name. Upstream
/// cuts the home directory off as written: a path that is the name alone,
/// or the name and a run of separators other than the home directory's
/// own, upstream leaves whole or collapses with fewer separators; and a
/// path whose name is followed by fewer separators than the home directory
/// ends in, it leaves whole.
fn departs_by_name(expanded: &str, home: &str) -> bool {
    let name = home.trim_end_matches('/');
    let trailing = &home[name.len()..];
    !name.is_empty()
        && !trailing.is_empty()
        && expanded != home
        && expanded.strip_prefix(name).is_some_and(|rest| {
            (rest.is_empty() || rest.starts_with('/'))
                && (rest.trim_start_matches('/').is_empty() || !rest.starts_with(trailing))
        })
}

#[test]
#[ignore = "an oracle: needs the pinned python3 and GLib, and the mechanism stage runs it"]
fn upstream_answers_as_the_port_on_random_paths() {
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let mut pairs = Vec::new();
    for _ in 0..4000 {
        let path = a_path()
            .new_tree(&mut runner)
            .unwrap_or_else(|why| panic!("a path is made: {why}"))
            .current();
        let home = a_home()
            .new_tree(&mut runner)
            .unwrap_or_else(|why| panic!("a home is made: {why}"))
            .current();
        if !departs(&path, &home) {
            pairs.push((path, home));
        }
    }
    for operation in ["collapse", "expand"] {
        let answers = ask_editor_path(operation, &pairs);
        assert_eq!(answers.len(), pairs.len(), "every pair is answered");
        for ((path, home), answer) in pairs.iter().zip(answers) {
            assert_eq!(
                ported(operation, path, home),
                answer,
                "{operation} {path:?} at home {home:?}"
            );
        }
    }
}
