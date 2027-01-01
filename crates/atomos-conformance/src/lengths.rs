// SPDX-License-Identifier: Apache-2.0

//! §5d rule 10: no Rust source is longer than 3,000 lines.
//!
//! The limit is the one rustc's own tidy holds its sources to (`LINES =
//! 3000`, finding S6 of the code-structure audit): a file that long is
//! several modules, and is split along its seams, a module a file. A file
//! that must be longer -- a generated table -- is on `ci/long-files.tsv`
//! with its reason, and the list only shrinks: a row whose file is 3,000
//! lines or fewer, or gone, is a finding. Every Rust file of the tree is
//! counted, tests and fuzz targets as much as a crate's `src/`, and a line
//! is what `wc -l` counts, a line feed: the last line of a file that does
//! not end in one is not counted, as rustfmt ends every file in one.
//!
//! It ports the shell's `check_long_files`, with one divergence: an absent
//! list, which the shell read as an empty one, is a finding (D8).

use crate::listed::Listed;
use crate::syntax::is_rust;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-LENGTH-1";

/// The most lines a Rust file may have.
const LIMIT: usize = 3000;

/// The list of the files allowed to be longer, from the repository's root.
const LIST: &str = "ci/long-files.tsv";

/// How a row of the list is written, as a finding of a row without a
/// column says.
const FORM: &str = "the path of a file longer than the limit, a tab, and why";

/// Every file of the tree: a Rust file may be anywhere, and the list is
/// one of them, named too, so that its absence is said where it belongs
/// ([`crate::placed`]).
const PLACES: &[&str] = &["", LIST];

/// The list of the cases, its header alone.
const HEADER: (&str, &str) = (LIST, "# Rust sources longer than 3,000 lines.\n");

/// [`LIMIT`] and one line feeds.
const OVER_LINES: [u8; LIMIT + 1] = [b'\n'; LIMIT + 1];

/// A Rust file one line over the limit.
const OVER: &str = match std::str::from_utf8(&OVER_LINES) {
    Ok(text) => text,
    Err(_) => "",
};

/// A Rust file at the limit: [`OVER`] but its last line.
const AT: &str = match OVER.split_at_checked(LIMIT) {
    Some((at, _)) => at,
    None => "",
};

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "no Rust file is longer than 3,000 lines but those ci/long-files.tsv names with their \
            reasons, and the list names no other",
    verifies: &["REQ-CI-51"],
    // Positive (decision 0279): every Rust file's length is stated against
    // the limit, and the list of exceptions is matched to the files over
    // it, both ways.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[LIST],
    },
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a Rust file one line over the limit, unlisted",
            files: &[HEADER, ("crates/atomos-testd/src/counter_example.rs", OVER)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-testd/src/counter_example.rs",
                line: 0,
                says: "is 3001 lines long, over 3000",
            }]),
        },
        Breaker {
            name: "a long test file outside a crate's src",
            files: &[HEADER, ("fuzz/targets/read.rs", OVER)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read.rs",
                line: 0,
                says: "is 3001 lines long, over 3000",
            }]),
        },
        Breaker {
            name: "a listed file at the limit",
            files: &[
                (LIST, "crates/a/src/lib.rs\tgenerated\n"),
                ("crates/a/src/lib.rs", AT),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/long-files.tsv",
                line: 1,
                says: "lists crates/a/src/lib.rs, which is no file over 3000 lines now",
            }]),
        },
        Breaker {
            name: "a listed file that is gone",
            files: &[(LIST, "crates/a/src/gone.rs\tgenerated\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/long-files.tsv",
                line: 1,
                says: "lists crates/a/src/gone.rs, which is no file over 3000 lines now",
            }]),
        },
        Breaker {
            name: "a long file listed without its reason",
            files: &[
                (LIST, "crates/a/src/lib.rs\n"),
                ("crates/a/src/lib.rs", OVER),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/long-files.tsv",
                line: 1,
                says: "lists crates/a/src/lib.rs without all of its columns",
            }]),
        },
        Breaker {
            name: "no list",
            files: &[("crates/a/src/lib.rs", "fn f() {}\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/long-files.tsv",
                line: 0,
                says: "is no file of the tree, and the rule reads its exceptions there",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a file at the limit, a long one listed with its reason, and a long file that is \
                   no Rust",
            files: &[
                (
                    LIST,
                    "# Rust sources longer than 3,000 lines.\n\ncrates/a/src/table.rs\tgenerated: \
                     a table of the codes\n",
                ),
                ("crates/a/src/lib.rs", AT),
                ("crates/a/src/table.rs", OVER),
                ("docs/long.md", OVER),
                ("crates/a/src/lib.rs.orig", OVER),
            ],
            links: &[],
        },
        Case {
            name: "the list's header alone",
            files: &[HEADER, ("crates/a/src/lib.rs", "fn f() {}")],
            links: &[],
        },
    ]),
};

/// How many lines `bytes` has, as `wc -l` counts them: its line feeds,
/// one fewer than the pieces they cut it into.
fn lines(bytes: &[u8]) -> usize {
    bytes.split(|byte| *byte == b'\n').count() - 1
}

/// Every Rust file over the limit that the list does not name, every row
/// of the list that names no such file, and every row it cannot take.
fn check(tree: &Tree) -> Vec<Finding> {
    if let Some(absent) = Listed::absent(tree, LIST, ID) {
        return vec![absent];
    }
    let (list, mut findings) = Listed::read(tree, LIST, 1, ID, FORM);
    let mut kept = Vec::new();
    for (path, bytes) in tree.under(PLACES).filter(|(path, _)| is_rust(path)) {
        let length = lines(bytes);
        if length <= LIMIT {
            continue;
        }
        if list.admits(&[path]) {
            kept.push(vec![path.to_owned()]);
            continue;
        }
        findings.push(Finding {
            path: path.to_owned(),
            line: 0,
            column: 0,
            rule: ID,
            message: format!(
                "is {length} lines long, over {LIMIT}: split it along its seams, a module a \
                 file; a file that must be longer goes on {LIST} with why"
            ),
        });
    }
    findings.extend(list.unused(tree, &kept, ID, |key| {
        format!("lists {}, which is no file over {LIMIT} lines now", key[0])
    }));
    findings
}

#[cfg(test)]
mod tests {
    use super::{AT, LIMIT, OVER, RULE, lines};
    use crate::Tree;

    /// Verifies: REQ-CI-51. Technique: boundary. Oracle: specification.
    /// A line is a line feed, as `wc -l` counts it; the cases' files lie on
    /// either side of the limit.
    #[test]
    fn a_file_s_lines_are_its_line_feeds() {
        assert_eq!(lines(b""), 0);
        assert_eq!(lines(b"fn f() {}"), 0);
        assert_eq!(lines(b"a\nb\n"), 2);
        assert_eq!(lines(b"a\r\nb"), 1);
        assert_eq!(lines(AT.as_bytes()), LIMIT);
        assert_eq!(lines(OVER.as_bytes()), LIMIT + 1);
    }

    /// Verifies: REQ-CI-51. Technique: partition. Oracle: specification.
    /// Each kind of failure is said at its place: an unlisted long file as a
    /// whole, with its length, and the list's rows at their lines.
    #[test]
    fn each_failure_is_said_at_its_place() {
        let said = |case: usize| -> Vec<String> {
            (RULE.check)(&RULE.breakers.all()[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            said(0),
            [
                "crates/atomos-testd/src/counter_example.rs:0:0: is 3001 lines long, over 3000: \
                 split it along its seams, a module a file; a file that must be longer goes on \
                 ci/long-files.tsv with why (C-LENGTH-1)"
            ]
        );
        assert_eq!(
            said(2),
            [
                "ci/long-files.tsv:1:0: lists crates/a/src/lib.rs, which is no file over 3000 \
                 lines now: take the row out, the list only shrinks (C-LENGTH-1)"
            ]
        );
        assert_eq!(said(3).len(), 1);
        // A row without its reason still excepts its file: one finding,
        // the row's.
        let unreasoned = said(4);
        assert_eq!(unreasoned.len(), 1);
        assert!(
            unreasoned[0].starts_with("ci/long-files.tsv:1:0: lists crates/a/src/lib.rs without"),
            "{unreasoned:?}"
        );
        assert_eq!(
            said(5),
            [
                "ci/long-files.tsv:0:0: is no file of the tree, and the rule reads its exceptions \
                 there: restore the list -- its header alone, where nothing is excepted \
                 (C-LENGTH-1)"
            ]
        );
    }

    /// Verifies: REQ-CI-51. Technique: metamorphic. Oracle: invariant.
    /// Listing an unlisted long file with its reason turns its finding into
    /// none; listing a short one turns none into one.
    #[test]
    fn listing_a_file_moves_its_finding_to_the_list() {
        let mut tree = Tree::new();
        tree.insert("ci/long-files.tsv", "");
        tree.insert("crates/a/src/long.rs", OVER);
        tree.insert("crates/a/src/short.rs", AT);
        assert_eq!((RULE.check)(&tree).len(), 1);
        tree.insert("ci/long-files.tsv", "crates/a/src/long.rs\ta table\n");
        assert_eq!((RULE.check)(&tree), []);
        tree.insert(
            "ci/long-files.tsv",
            "crates/a/src/long.rs\ta table\ncrates/a/src/short.rs\ta table\n",
        );
        let found = (RULE.check)(&tree);
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].path.as_str(), found[0].line),
            ("ci/long-files.tsv", 2)
        );
    }
}
