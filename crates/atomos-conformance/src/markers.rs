// SPDX-License-Identifier: Apache-2.0

//! §9: no commit holds a conflict's marker.
//!
//! A merge or a pick that stops leaves each place it could not resolve
//! between Git's markers -- `<<<<<<<` before ours, `|||||||` before the
//! base where the style shows it, `=======` between, `>>>>>>>` after
//! theirs -- and a fold's own row merge once left `<<<CONFLICT` beside a
//! row it could not resolve. A file committed with one is a conflict
//! nobody resolved. The rule reads every text file of the tree -- a file
//! with a NUL byte is no text, and Git merges none line by line: a line
//! that begins with seven of `<`, `|` or `>` and ends there or
//! goes on after a space, or with `<<<CONFLICT`, is a marker. `=======`
//! alone is not read as one: it underlines a heading in Markdown.

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-COMMIT-1";

/// The beginnings of a marker's line, each followed by a space or the
/// line's end.
const MARKERS: [&[u8]; 3] = [b"<<<<<<<", b"|||||||", b">>>>>>>"];

/// The marker the shell's row merge wrote, followed by anything.
const ROW_MARKER: &[u8] = b"<<<CONFLICT";

/// Whether `line` is a conflict's marker.
fn is_marker(line: &[u8]) -> bool {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    line.starts_with(ROW_MARKER)
        || MARKERS.iter().any(|marker| {
            line.strip_prefix(*marker)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(b" "))
        })
}

/// Whether `bytes`, a file's, hold a line that is a conflict's marker as
/// the rule reads it: none where they hold a NUL byte, which no text does.
#[must_use]
pub fn holds_a_marker(bytes: &[u8]) -> bool {
    !bytes.contains(&0) && bytes.split(|byte| *byte == b'\n').any(is_marker)
}

/// Every line of the tree that is a conflict's marker.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES).filter(|(_, bytes)| !bytes.contains(&0)) {
        for (number, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
            if is_marker(line) {
                findings.push(Finding {
                    path: path.to_owned(),
                    line: number + 1,
                    column: 1,
                    rule: ID,
                    message: format!(
                        "\"{}\" is a conflict's marker: resolve the conflict it stands in \
                         (cargo xtask fold merge), and commit what is resolved",
                        String::from_utf8_lossy(line).trim_end()
                    ),
                });
            }
        }
    }
    findings
}

/// Every file of the tree.
const PLACES: &[&str] = &[""];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "no file holds a conflict's marker",
    verifies: &[],
    // Positive (decision 0279): every file of a commit is a resolved
    // text, no line of it a conflict's marker.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &[],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a conflict Git left in a table",
            files: &[(
                "docs/QUESTIONS.md",
                "| Q-1 | a |\n<<<<<<< HEAD\n| Q-2 | ours |\n=======\n| Q-2 | theirs |\n>>>>>>> abc (theirs)\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/QUESTIONS.md",
                    line: 2,
                    says: "is a conflict's marker",
                },
                Expected {
                    path: "docs/QUESTIONS.md",
                    line: 6,
                    says: "is a conflict's marker",
                },
            ]),
        },
        Breaker {
            name: "the base's marker of the diff3 style alone",
            files: &[("crates/a/src/lib.rs", "fn a() {}\n|||||||\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/src/lib.rs",
                line: 2,
                says: "is a conflict's marker",
            }]),
        },
        Breaker {
            name: "the shell's row merge's marker",
            files: &[(
                "docs/planning/roadmap.md",
                "| M1.1 | a |\n<<<CONFLICT M1.1\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/planning/roadmap.md",
                line: 2,
                says: "is a conflict's marker",
            }]),
        },
        Breaker {
            name: "a marker on a line a carriage return ends",
            files: &[("ci/list.tsv", "a\r\n>>>>>>>\r\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/list.tsv",
                line: 2,
                says: "is a conflict's marker",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a Markdown heading underlined, and arrows in text and code",
        files: &[
            ("docs/a.md", "Title\n=======\n\nA <<<<<<< in the text.\n"),
            ("images/a.bin", "\0\n<<<<<<<\n"),
            (
                "crates/a/src/lib.rs",
                "// <<<<<<< HEAD is Git's marker\nlet x = a >>>>>>>= 1;\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::is_marker;

    #[test]
    fn a_marker_is_seven_of_its_character_and_nothing_or_a_space_after() {
        assert!(is_marker(b"<<<<<<<"));
        assert!(is_marker(b"<<<<<<< HEAD"));
        assert!(is_marker(b">>>>>>> 1a2b (fix)\r"));
        assert!(is_marker(b"||||||| base"));
        assert!(is_marker(b"<<<CONFLICT M0.1"));
        assert!(!is_marker(b"<<<<<<<<"));
        assert!(!is_marker(b"======="));
        assert!(!is_marker(b" <<<<<<< indented"));
        assert!(!is_marker(b"<<<<<<"));
        assert!(!is_marker(b""));
    }
}
