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
//!
//! The rule's own cases write their climbing paths split over the parts of
//! a `concat!`, since the rule reads every literal as written: whole, they
//! would climb out of this crate.

use std::collections::BTreeMap;

use atomos_tsv::list;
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

/// The string literals of Rust's `text`, each with where it begins and
/// what it holds as written, its escapes unread: raw strings of any number
/// of `#`, strings and byte strings. Comments and character literals are
/// passed over, so that a quote in either begins no string.
fn literals(text: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        if rest.starts_with("//") {
            at += rest.find('\n').unwrap_or(rest.len());
            continue;
        }
        if let Some(end) = rest.strip_prefix("/*").and_then(|inner| inner.find("*/")) {
            at += end + 4;
            continue;
        }
        if let Some(after) = rest.strip_prefix('r') {
            let hashes = after.len() - after.trim_start_matches('#').len();
            if let Some(inner) = after[hashes..].strip_prefix('"') {
                let closing = format!("\"{}", "#".repeat(hashes));
                if let Some(end) = inner.find(&closing) {
                    found.push((at, &inner[..end]));
                    at += 1 + hashes + 1 + end + closing.len();
                    continue;
                }
            }
        }
        let quoted = rest.strip_prefix("b\"").or_else(|| rest.strip_prefix('"'));
        if let Some((inner, end)) = quoted.and_then(|inner| Some((inner, closed(inner)?))) {
            found.push((at, &inner[..end]));
            at += rest.len() - inner.len() + end + 1;
            continue;
        }
        let character = rest.strip_prefix("b'").or_else(|| rest.strip_prefix('\''));
        if let Some((inner, length)) =
            character.and_then(|inner| Some((inner, character_literal(inner)?)))
        {
            at += rest.len() - inner.len() + length;
            continue;
        }
        at += rest.chars().next().map_or(1, char::len_utf8);
    }
    found
}

/// Where the string `inner` begins closes -- the index of its closing
/// quote -- an escape passing over the character after it.
fn closed(inner: &str) -> Option<usize> {
    let mut characters = inner.char_indices();
    while let Some((at, character)) = characters.next() {
        match character {
            '\\' => {
                characters.next()?;
            }
            '"' => return Some(at),
            _ => {}
        }
    }
    None
}

/// How long the character literal `inner` begins is, its closing quote
/// included: one character but a quote, a backslash or a newline, or an
/// escape -- `\u{...}`, `\xNN` or a backslash and any character.
fn character_literal(inner: &str) -> Option<usize> {
    let mut characters = inner.chars();
    let first = characters.next()?;
    let length = match first {
        '\'' | '\n' => return None,
        '\\' => {
            let escaped = characters.as_str();
            let unicode = escaped.strip_prefix("u{").and_then(|digits| {
                let count = digits.len()
                    - digits
                        .trim_start_matches(|c: char| c.is_ascii_hexdigit())
                        .len();
                (count > 0 && digits[count..].starts_with('}')).then_some(3 + count + 1)
            });
            let hexadecimal = escaped.strip_prefix('x').and_then(|digits| {
                (digits.len() >= 2 && digits.as_bytes()[..2].iter().all(u8::is_ascii_hexdigit))
                    .then_some(4)
            });
            unicode
                .or(hexadecimal)
                .or_else(|| escaped.chars().next().map(|any| 1 + any.len_utf8()))?
        }
        other => other.len_utf8(),
    };
    inner[length..].starts_with('\'').then_some(length + 1)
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
        if let Some(why) = misplaced(inside, rust) {
            finding(path, 0, why.to_owned());
        }
        if !rust {
            continue;
        }
        let text = String::from_utf8_lossy(bytes);
        for (at, value) in literals(&text) {
            for climbed in climbing.captures_iter(value) {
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
                let line = text[..at].matches('\n').count() + 1;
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
            tests/golden/<id>/, and a crate's Rust climbs into another crate's sources only \
            where ci/data-places.tsv says why",
    // Positive (decision 0279): every file's place matched to the places
    // its kind has, and every climbing path to the list's rows, both ways.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &[],
        context: &[LISTED],
    },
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
    ],
    passers: &[Case {
        name: "Rust under src/, fixtures, goldens and regressions in place, a path into the \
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
    use super::{RULE, character_literal, checked, literals};

    /// Verifies: REQ-CI-50. Technique: partition. Oracle: specification
    /// (the Rust Reference's string, raw string, byte string, character and
    /// comment tokens).
    /// Every kind of string is read as written; a comment and a character
    /// literal hide no string, and a string never closed is none.
    #[test]
    fn the_strings_of_rust_are_read_and_comments_and_characters_are_passed_over() {
        let text = "a(\"x\\\"y\", r##\"q\"#\"##, b\"z\", 'c', '\\'', '\\u{1F600}', '\\x41', b'\\n')\n\
                    // \"comment\"\n/* \"block\" */ r#\"multi\nline\"# \"open";
        let read: Vec<&str> = literals(text).into_iter().map(|(_, value)| value).collect();
        assert_eq!(read, ["x\\\"y", "q\"#", "z", "multi\nline"]);
        assert_eq!(literals("x /* never closed \"s\""), [(18, "s")]);
        assert_eq!(literals("r#\"never closed"), []);
        assert_eq!(literals("'a"), []);
        assert_eq!(character_literal("\\x4"), None);
        assert_eq!(character_literal("\\u{}'"), None);
        assert_eq!(character_literal("\\u{4}'"), Some(6));
        assert_eq!(character_literal("\n'"), None);
        assert_eq!(character_literal(""), None);
        assert_eq!(character_literal("\\"), None);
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
