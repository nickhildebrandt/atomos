// SPDX-License-Identifier: Apache-2.0

//! §5d rules 7 and 32: where a crate's files lie (finding S10 of the
//! review that wrote the rules).
//!
//! - Nothing but Rust is under a crate's `src/`: what a library compiles in
//!   is in its `data/`.
//! - A test's inputs are in `tests/fixtures/<topic>/` and its goldens in
//!   `tests/golden/<id>/`: every file under a crate's `tests/` that is no
//!   Rust lies in one of the two.
//! - But for the failing cases of a property test, `*.proptest-regressions`,
//!   which proptest keeps beside the test's own file, under `src/` or
//!   `tests/` (§5d rule 51, whose rule holds each beside its Rust).
//! - A crate reads nothing from another crate's `src/` or `tests/`: what
//!   two crates need sits in the `data/` of the crate that owns it. A path
//!   a string literal of a crate's Rust climbs (`..`) into
//!   `atomos-<other>/src` or `atomos-<other>/tests` with -- an
//!   `include_str!`, a path joined -- is allowed only in a file
//!   `ci/data-places.tsv` names with its reason; a row whose file names no
//!   such path, or is gone, is said, so that the list only shrinks.
//!   Comments are not read. `fuzz/` is no crate of the workspace, and reads
//!   fixtures and corpora.
//! - A screen kept from a QEMU run under a crate's
//!   `tests/fixtures/desktop/`, where no `make-fixtures.*` makes it, has its
//!   source beside it: `<name>.source.txt`, its name without its
//!   extensions, which says the commit, the test, the run and the date, a
//!   line `commit: `, `test: `, `run: ` and `date: ` each.
//!
//! The rule's own cases write their climbing paths split over the parts of
//! a `concat!`, since the rule reads every literal as written: whole, they
//! would climb out of this crate.

use std::collections::BTreeMap;

use atomos_tsv::list;
use proc_macro2::TokenTree;
use regex::Regex;

use crate::domains::in_crate;
use crate::{Case, Class, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-DATA-1";

/// The files allowed to climb into another crate's sources, each with why.
const LISTED: &str = "ci/data-places.tsv";

/// The list's columns, as its header declares them: read by the lists'
/// reader, for each row is a debt and carries a debt's columns
/// (C-LISTS-1).
const COLUMNS: [&str; 2] = ["path", "why"];

/// A path climbing into a crate's `src/` or `tests/`.
const CLIMBING: &str = r"\.\./(?:.*/)?(atomos-[a-z0-9-]+)/(src|tests)(?:/|$)";

/// This rule's source, where its own expression refused is said.
const SOURCE: &str = "crates/atomos-conformance/src/data_places.rs";

/// Where in a crate the screens kept from QEMU runs lie.
const KEPT_SCREENS: &str = "tests/fixtures/desktop/";

/// The kinds of picture a kept screen is.
const PICTURES: &[&str] = &[".ppm.gz", ".ppm", ".png"];

/// What a kept screen's source says, a line each.
const SOURCE_FIELDS: &[&str] = &["commit", "test", "run", "date"];

/// What is missing of the source of the picture at `path`, at `inside` of
/// its crate: none where it is no screen kept under [`KEPT_SCREENS`], where
/// a generator beside it makes it, or where its source is whole.
fn unsourced(tree: &Tree, path: &str, inside: &str) -> Option<String> {
    inside.strip_prefix(KEPT_SCREENS)?;
    let (directory, name) = path.rsplit_once('/')?;
    if !PICTURES.iter().any(|kind| name.ends_with(kind)) {
        return None;
    }
    let directory = format!("{directory}/");
    let generated = tree.under(&[directory.as_str()]).any(|(other, _)| {
        other
            .strip_prefix(directory.as_str())
            .is_some_and(|rest| rest.starts_with("make-fixtures."))
    });
    if generated {
        return None;
    }
    let stem = name.split('.').next().unwrap_or(name);
    let source = format!("{directory}{stem}.source.txt");
    let Some(text) = tree.file(&source) else {
        return Some(format!(
            "is a screen kept from a QEMU run with no generator and no source beside it \
             (§5d rule 32): write {source}, a line `commit: `, `test: `, `run: ` and `date: ` each"
        ));
    };
    let text = String::from_utf8_lossy(text);
    let missing: Vec<&str> = SOURCE_FIELDS
        .iter()
        .copied()
        .filter(|field| {
            !text.lines().any(|line| {
                line.strip_prefix(*field)
                    .and_then(|rest| rest.strip_prefix(": "))
                    .is_some_and(|value| !value.trim().is_empty())
            })
        })
        .collect();
    (!missing.is_empty()).then(|| {
        format!(
            "is a screen kept from a QEMU run whose source {source} does not say its {} (§5d \
             rule 32): add a line `<what>: <value>` for each",
            missing.join(", ")
        )
    })
}

/// The string literals of the Rust file at `path` of `bytes`, from its
/// tokens as the run read them ([`crate::syntax::lexed`]): each with the
/// line it begins on and what it holds as written, its escapes unread --
/// strings, byte strings, C strings and raw strings of any number of `#`.
/// A comment holds none, a documentation comment, which the lexer hands on
/// as an attribute's string, among them; a file that is no Rust holds none
/// here, the rule that reads it as Rust says it cannot.
fn literals(path: &str, bytes: &[u8]) -> Vec<(usize, String)> {
    let Ok((text, tokens)) = crate::syntax::lexed(path, bytes, ID) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut streams = vec![tokens];
    while let Some(stream) = streams.pop() {
        for token in stream {
            match token {
                TokenTree::Group(group) => streams.push(group.stream()),
                TokenTree::Literal(literal) => {
                    let span = literal.span();
                    // A documentation comment begins with its `/`.
                    if text.as_bytes().get(span.byte_range().start) == Some(&b'/') {
                        continue;
                    }
                    if let Some(value) = string_value(&literal.to_string()) {
                        found.push((span.byte_range().start, span.start().line, value.to_owned()));
                    }
                }
                TokenTree::Ident(_) | TokenTree::Punct(_) => {}
            }
        }
    }
    // In the order the file writes them.
    found.sort_unstable();
    found
        .into_iter()
        .map(|(_, line, value)| (line, value))
        .collect()
}

/// What the string literal written `written` holds as written, its
/// escapes unread: its quotes, its prefix -- `b`, `c`, `r` and a raw
/// string's `#`s -- and a suffix after it taken off; none where `written`
/// is no string but a number or a character.
fn string_value(written: &str) -> Option<&str> {
    let unprefixed = written
        .strip_prefix('b')
        .or_else(|| written.strip_prefix('c'))
        .unwrap_or(written);
    if let Some(raw) = unprefixed.strip_prefix('r') {
        let hashes = raw.len() - raw.trim_start_matches('#').len();
        let inner = raw[hashes..].strip_prefix('"')?;
        let closing = format!("\"{}", "#".repeat(hashes));
        return inner.rfind(&closing).map(|end| &inner[..end]);
    }
    let inner = unprefixed.strip_prefix('"')?;
    inner.rfind('"').map(|end| &inner[..end])
}

/// Where a file of a crate lies wrongly, and every path of its Rust into
/// another crate's sources but where the list allows it.
fn check(tree: &Tree) -> Vec<Finding> {
    checked(tree, CLIMBING)
}

/// What is wrong with where a file lies, at `inside` of its crate, a
/// `rust` file or not; none where it lies right.
fn misplaced(inside: &str, rust: bool) -> Option<&'static str> {
    // The failing cases a property test keeps, beside its own file.
    if rust || inside.ends_with(".proptest-regressions") {
        return None;
    }
    if inside.starts_with("src/") {
        return Some(
            "is data under src/: what the crate compiles in goes to its data/, a test's input \
             to tests/fixtures/<topic>/",
        );
    }
    let under = inside.strip_prefix("tests/")?;
    let placed = ["fixtures/", "golden/"].iter().any(|kind| {
        under
            .strip_prefix(kind)
            .and_then(|topic| topic.split_once('/'))
            .is_some_and(|(topic, file)| !topic.is_empty() && !file.is_empty())
    });
    (!placed).then_some(
        "is in neither tests/fixtures/<topic>/ nor tests/golden/<id>/ (§5d rule 32): move it \
         under the topic of the tests that read it, and follow every path that names it",
    )
}

/// The files the list of `tree` allows to climb, each with whether it is
/// seen climbing -- none yet -- and a finding for each fault of the list.
/// A list that is not there allows nothing.
fn allowed(tree: &Tree) -> (BTreeMap<String, bool>, Vec<Finding>) {
    let mut listed = BTreeMap::new();
    let mut findings = Vec::new();
    let Some(bytes) = tree.file(LISTED) else {
        return (listed, findings);
    };
    let text = String::from_utf8_lossy(bytes);
    let finding = |line: usize, message: String| Finding {
        path: LISTED.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    match list::declaration(&text, &COLUMNS) {
        Err(undeclared) => findings.push(finding(0, atomos_error::said(&undeclared))),
        Ok(declaration) => {
            let (rows, misread) = list::rows(&text, &declaration);
            for (line, why) in misread {
                let row = text.lines().nth(line - 1).unwrap_or_default();
                findings.push(finding(
                    line,
                    format!(
                        "lists {row}, which {why}; its reason says, after a tab, why it reads \
                         another crate's source and what would end the exception"
                    ),
                ));
            }
            for row in rows {
                listed.insert(row.first, false);
            }
        }
    }
    (listed, findings)
}

/// [`check`], by the expression of a path `climbing`; where it is refused,
/// a finding saying so: a rule that cannot look never passes.
fn checked(tree: &Tree, climbing: &str) -> Vec<Finding> {
    let climbing = match Regex::new(climbing) {
        Ok(climbing) => climbing,
        Err(error) => {
            return vec![Finding {
                path: SOURCE.to_owned(),
                line: 0,
                column: 0,
                rule: ID,
                message: format!(
                    "its expression of a climbing path is refused: {}",
                    atomos_error::said(&error)
                ),
            }];
        }
    };
    let (mut listed, mut findings) = allowed(tree);
    let mut finding = |path: &str, line: usize, message: String| {
        findings.push(Finding {
            path: path.to_owned(),
            line,
            column: 0,
            rule: ID,
            message,
        });
    };
    // A path under crates/ in no crate -- a component's own file -- holds
    // no crate's data.
    let in_crates = tree.under(&["crates/"]).filter_map(|(path, bytes)| {
        in_crate(path).map(|found| (path, bytes, found.folder, found.within))
    });
    for (path, bytes, krate, inside) in in_crates {
        let rust = crate::syntax::is_rust(path);
        let placed = misplaced(inside, rust).map(str::to_owned);
        for why in placed.into_iter().chain(unsourced(tree, path, inside)) {
            finding(path, 0, why);
        }
        if !rust {
            continue;
        }
        for (line, value) in literals(path, bytes) {
            for climbed in climbing.captures_iter(&value) {
                let (Some(other), Some(kind)) = (climbed.get(1), climbed.get(2)) else {
                    continue;
                };
                if other.as_str() == krate {
                    continue;
                }
                if let Some(used) = listed.get_mut(path) {
                    *used = true;
                    continue;
                }
                finding(
                    path,
                    line,
                    format!(
                        "reads {}/{}, another crate's: what two crates need sits in the data/ of \
                         the crate that owns it; reach it through that crate's API or a path into \
                         its data/",
                        other.as_str(),
                        kind.as_str()
                    ),
                );
            }
        }
    }
    for (entry, used) in listed {
        if !used && tree.judges(&entry) {
            finding(
                LISTED,
                0,
                format!(
                    "lists {entry}, which names no path into another crate's src/ or tests/ now: \
                     take the line out, the list only shrinks"
                ),
            );
        }
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "§5d rule 7",
    holds: "a crate's data is in its data/, a test's in tests/fixtures/<topic>/ or \
            tests/golden/<id>/, a screen kept from a QEMU run has its source beside it, and a \
            crate's Rust climbs into another crate's sources only where ci/data-places.tsv says \
            why",
    // Positive (decision 0279): every file's place matched to the places
    // its kind has, and every climbing path to the list's rows, both ways.
    class: Class::Positive,
    set: Set::Lint,
    // A kept screen is judged by its source beside it, and by a generator
    // there: a finding rests on another file.
    reach: Reach::Tree,
    places: &["crates/", LISTED],
    check,
    breakers: &[
        Case {
            name: "data under src/",
            files: &[("crates/atomos-a/src/table.tsv", "a\tb\n")],
            links: &[],
        },
        Case {
            name: "a test's input beside the tests",
            files: &[("crates/atomos-a/tests/input.yaml", "a: b\n")],
            links: &[],
        },
        Case {
            name: "a raw string climbing into another crate's tests",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                concat!(
                    "//! A.\npub const T: &str = include_str!(r#\"../../atomos",
                    "-b/tests/fixtures/t/x\"#);\n"
                ),
            )],
            links: &[],
        },
        Case {
            name: "a list's row without its reason, and one whose file climbs no more",
            files: &[
                (
                    LISTED,
                    "# Files.\n# kind: exceptions\n# columns:\tpath\twhy\n\
                     crates/atomos-a/build.rs\ncrates/atomos-b/build.rs\tit did\n",
                ),
                (
                    "crates/atomos-a/build.rs",
                    concat!("fn main() { let _ = \"../atomos", "-c/src/lib.rs\"; }\n"),
                ),
            ],
            links: &[],
        },
        Case {
            name: "a list whose header declares other columns",
            files: &[
                (
                    LISTED,
                    "# kind: exceptions\n# columns:\tfile\twhy\n\
                     crates/atomos-a/build.rs\thashes the sources of atomos-b\n",
                ),
                (
                    "crates/atomos-a/build.rs",
                    concat!("fn main() { let _ = \"../atomos", "-b/src\"; }\n"),
                ),
            ],
            links: &[],
        },
        Case {
            name: "a kept screen without its source",
            files: &[("crates/atomos-a/tests/fixtures/desktop/open.ppm.gz", "P6")],
            links: &[],
        },
        Case {
            name: "a kept screen whose source says no run and an empty date",
            files: &[
                ("crates/atomos-a/tests/fixtures/desktop/open.ppm.gz", "P6"),
                (
                    "crates/atomos-a/tests/fixtures/desktop/open.source.txt",
                    "commit: 0123\ntest: t\ndate: \n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "Rust under src/, fixtures, goldens and regressions in place, a kept screen with its \
               source, one a generator makes and a picture of another topic, a path into the \
               crate's own sources and into another's data/, one in a comment, and a listed \
               file's",
        files: &[
            (
                "crates/atomos-a/src/lib.rs",
                concat!(
                    "//! A.\n// \"../atomos",
                    "-b/src\"\n/* \"../atomos",
                    "-b/tests\" */\npub const C: char = '\"';\n\
                     pub const D: &[u8] = b\"../atomos",
                    "-a/src/x\";\npub const E: &str = \"../../atomos-b/data/t\";\n"
                ),
            ),
            ("crates/atomos-a/data/table.tsv", "a\n"),
            ("crates/atomos-a/tests/fixtures/topic/input.yaml", "a: b\n"),
            ("crates/atomos-a/tests/golden/id/out.txt", "x\n"),
            ("crates/atomos-a/tests/rules.proptest-regressions", "cc 0\n"),
            ("crates/atomos-a/src/search.proptest-regressions", "cc 0\n"),
            (
                "crates/atomos-a/tests/window/menu.proptest-regressions",
                "cc 0\n",
            ),
            ("crates/atomos-a/tests/fixtures/desktop/open.ppm.gz", "P6"),
            (
                "crates/atomos-a/tests/fixtures/desktop/open.source.txt",
                "commit: 0123\ntest: t\nrun: r\ndate: 2026-12-26\n",
            ),
            ("crates/atomos-b/tests/fixtures/desktop/made.png", "PNG"),
            (
                "crates/atomos-b/tests/fixtures/desktop/screens/made.png",
                "PNG",
            ),
            (
                "crates/atomos-b/tests/fixtures/desktop/screens/make-fixtures.sh",
                "#!/bin/sh\n",
            ),
            (
                "crates/atomos-b/tests/fixtures/desktop/make-fixtures.sh",
                "#!/bin/sh\n",
            ),
            ("crates/atomos-b/tests/fixtures/other/kept.png", "PNG"),
            (
                LISTED,
                "# kind: exceptions\n# columns:\tpath\twhy\n\
                 crates/atomos-a/build.rs\tuntil: 2027-02-28\trow: M0.164\thashes the sources \
                 of atomos-b\n",
            ),
            (
                "crates/atomos-a/build.rs",
                concat!("fn main() { let _ = \"../atomos", "-b/src\"; }\n"),
            ),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use super::{RULE, checked, literals, string_value};

    /// Verifies: REQ-CI-50. Technique: partition. Oracle: specification
    /// (the Rust Reference's string, raw string, byte string, C string,
    /// character and comment tokens).
    /// Every kind of string is read as written, on the line it begins; a
    /// comment, a documentation comment, a character and a number hide no
    /// string, and a file that is no Rust holds none.
    #[test]
    fn the_strings_of_rust_are_read_and_comments_and_characters_are_passed_over() {
        let text = "/// \"doc\"\n//! \"inner\"\nfn f() { a(\"x\\\"y\", r##\"q\"#\"##, b\"z\", c\"w\", br\"v\",                     'c', '\\'', '\\u{1F600}', b'\\n', 1_u8)\n\
                    // \"comment\"\n/* \"block\" */ m!(r#\"multi\nline\"#); }\n";
        let read: Vec<(usize, String)> = literals("a.rs", text.as_bytes());
        assert_eq!(
            read,
            [
                (3, "x\\\"y".to_owned()),
                (3, "q\"#".to_owned()),
                (3, "z".to_owned()),
                (3, "w".to_owned()),
                (3, "v".to_owned()),
                (5, "multi\nline".to_owned()),
            ]
        );
        assert_eq!(literals("b.rs", b"fn f( { \"s\""), []);
        assert_eq!(literals("c.rs", &[0xff, b'"', b's', b'"']), []);
        assert_eq!(string_value("\"s\"suffix"), Some("s"));
        assert_eq!(string_value("'c'"), None);
        assert_eq!(string_value("b'c'"), None);
        assert_eq!(string_value("1_u8"), None);
        assert_eq!(string_value("r#\"never closed"), None);
    }

    /// Verifies: REQ-CI-50. Technique: partition. Oracle: specification
    /// (CONTRIBUTING §5d rules 7 and 32).
    /// Each misplaced file and climbing path is said with its remedy, and
    /// each row of the list that allows nothing: one out of the list's
    /// form, whose climb is then said too, and one whose file climbs no
    /// more; and a list whose header declares other columns than its
    /// reader reads.
    #[test]
    fn each_file_out_of_place_and_each_climb_is_said_with_its_remedy() {
        let said = |case: usize| -> Vec<String> {
            let mut said: Vec<String> = (RULE.check)(&RULE.breakers[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect();
            said.sort();
            said
        };
        assert_eq!(
            said(0),
            [
                "crates/atomos-a/src/table.tsv:0:0: is data under src/: what the crate compiles in \
              goes to its data/, a test's input to tests/fixtures/<topic>/ (C-DATA-1, §5d rule 7)"
            ]
        );
        assert!(
            said(1)[0].contains("is in neither tests/fixtures/<topic>/ nor tests/golden/<id>/")
        );
        assert_eq!(
            said(2),
            [
                "crates/atomos-a/src/lib.rs:2:0: reads atomos-b/tests, another crate's: what two \
              crates need sits in the data/ of the crate that owns it; reach it through that \
              crate's API or a path into its data/ (C-DATA-1, §5d rule 7)"
            ]
        );
        assert_eq!(
            said(3),
            [
                "ci/data-places.tsv:0:0: lists crates/atomos-b/build.rs, which names no path into \
                 another crate's src/ or tests/ now: take the line out, the list only shrinks \
                 (C-DATA-1, §5d rule 7)",
                "ci/data-places.tsv:4:0: lists crates/atomos-a/build.rs, which has no column \
                 `why`, which its list declares: write it, a tab before it; its reason says, \
                 after a tab, why it reads another crate's source and what would end the \
                 exception (C-DATA-1, §5d rule 7)",
                "crates/atomos-a/build.rs:1:0: reads atomos-c/src, another crate's: what two \
                 crates need sits in the data/ of the crate that owns it; reach it through that \
                 crate's API or a path into its data/ (C-DATA-1, §5d rule 7)",
            ]
        );
        assert_eq!(
            said(4),
            [
                "ci/data-places.tsv:0:0: declares the columns `file why`, where its reader reads \
                 `path why` (C-DATA-1, §5d rule 7)",
                "crates/atomos-a/build.rs:1:0: reads atomos-b/src, another crate's: what two \
                 crates need sits in the data/ of the crate that owns it; reach it through that \
                 crate's API or a path into its data/ (C-DATA-1, §5d rule 7)",
            ]
        );
        assert_eq!(
            said(5),
            [
                "crates/atomos-a/tests/fixtures/desktop/open.ppm.gz:0:0: is a screen kept from a \
                 QEMU run with no generator and no source beside it (§5d rule 32): write \
                 crates/atomos-a/tests/fixtures/desktop/open.source.txt, a line `commit: `, \
                 `test: `, `run: ` and `date: ` each (C-DATA-1, §5d rule 7)"
            ]
        );
        assert_eq!(
            said(6),
            [
                "crates/atomos-a/tests/fixtures/desktop/open.ppm.gz:0:0: is a screen kept from a \
                 QEMU run whose source crates/atomos-a/tests/fixtures/desktop/open.source.txt \
                 does not say its run, date (§5d rule 32): add a line `<what>: <value>` for each \
                 (C-DATA-1, §5d rule 7)"
            ]
        );
    }

    /// Verifies: REQ-CI-50. Technique: partition. Oracle: specification.
    /// What the rule admits passes: every place of a crate's files, and a
    /// file under `crates/` that is no crate's.
    #[test]
    fn what_the_rule_admits_passes_and_a_file_of_no_crate_is_none_of_its_business() {
        for case in RULE.passers {
            let mut tree = case.tree();
            assert!((RULE.check)(&tree).is_empty(), "{}", case.name);
            tree.insert("crates/README.md", "# The crates.\n");
            assert!((RULE.check)(&tree).is_empty(), "{}", case.name);
        }
    }

    /// Verifies: REQ-CI-50. Technique: fault-injection. Oracle: specification
    /// (defect D8: a rule that cannot look never passes).
    #[test]
    fn an_expression_that_finds_no_crate_and_one_refused_are_no_pass() {
        let tree = RULE.breakers[2].tree();
        assert_eq!(checked(&tree, r"\.\./"), []);
        let refused = checked(&tree, "(");
        assert!(
            refused[0]
                .message
                .starts_with("its expression of a climbing path is refused"),
            "{refused:?}"
        );
    }
}
