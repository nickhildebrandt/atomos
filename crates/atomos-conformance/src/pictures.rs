// SPDX-License-Identifier: Apache-2.0

//! §8a, a picture's words are read against it: every picture
//! `manual/pictures.yaml` names has a pin in `manual/pictures.lock`, every
//! pin is a picture's, and each source's bytes in the index are the ones
//! its pin keeps the SHA-256 of.
//!
//! The manual's build holds a picture's pixels to its pin, but only where
//! the manual is built -- the documentation stage, hours after the commit
//! that blessed a test's picture anew and left its alt text and caption as
//! they were (2026-12-30: s3c dimmed a button of Files' search, and the
//! release's run of the README found it). This rule holds the same at
//! every commit by the bytes alone: exact, with no decoder and no history,
//! so that it costs one SHA-256 of each source. A source written again
//! with the same pixels -- a PNG compressed otherwise -- is red too, and
//! `cargo xtask manual update` pins it once its words were read again.
//!
//! The list and the lock are read by their one definition,
//! `atomos_manual_pictures`, which the manual's build writes the lock by.

use std::collections::BTreeSet;

use atomos_manual_pictures::{LIST, LOCK, PIN};

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id, written beside its paragraph, CONTRIBUTING.md's §8a.
const ID: &str = "C-PICTURES-1";

/// What the rule reads: the list, the lock, and the crates whose tests
/// keep the reference pictures.
const PLACES: &[&str] = &[LIST, LOCK, "crates/"];

/// A list of one picture, for the cases.
const LISTED: (&str, &str) = (
    LIST,
    "pictures:\n  - id: app-main\n    source: crates/app/tests/golden/main/window.png\n    \
     alt: \"The app's main window.\"\n    caption: \"What to see.\"\n",
);

/// The picture's source, as the cases hold it: its bytes are all the rule
/// reads of it.
const SOURCE: (&str, &str) = ("crates/app/tests/golden/main/window.png", "one\n");

/// The lock that pins [`LISTED`] to [`SOURCE`]: a pixel digest the rule
/// reads as a pin's word alone, and the SHA-256 of the source's bytes,
/// computed elsewhere (Python's hashlib).
const PINNED: (&str, &str) = (
    LOCK,
    "# The pins.\n\
     app-main 1111111111111111111111111111111111111111111111111111111111111111 \
     2c8b08da5ce60398e1f19af0e5dccc744df274b826abe585eaba68c525434806\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every picture manual/pictures.yaml names has a pin in manual/pictures.lock, every pin \
            is a picture's, and each source's bytes are the ones its pin keeps the SHA-256 of",
    verifies: &[],
    // It states that each picture's source is what its pin says.
    class: Class::Positive,
    set: Set::Lint,
    // The tree's: a pin is judged by the file its picture names.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a source blessed anew and not pinned",
            files: &[
                LISTED,
                PINNED,
                ("crates/app/tests/golden/main/window.png", "two\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/app/tests/golden/main/window.png",
                line: 0,
                says: "is the picture app-main of the manual, and not the bytes its alt text and caption were read against",
            }]),
        },
        Breaker {
            name: "a picture of no pin",
            files: &[LISTED, (LOCK, "# No pins.\n"), SOURCE],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 0,
                says: "names the picture app-main, which",
            }]),
        },
        Breaker {
            name: "a pin of no picture",
            files: &[
                LISTED,
                (
                    LOCK,
                    "app-main 1111111111111111111111111111111111111111111111111111111111111111 \
                     2c8b08da5ce60398e1f19af0e5dccc744df274b826abe585eaba68c525434806\n\
                     gone 1111111111111111111111111111111111111111111111111111111111111111 \
                     2c8b08da5ce60398e1f19af0e5dccc744df274b826abe585eaba68c525434806\n",
                ),
                SOURCE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LOCK,
                line: 2,
                says: "pins gone, which",
            }]),
        },
        Breaker {
            name: "a pin of the lock's form before the source's digest",
            files: &[
                LISTED,
                (
                    LOCK,
                    "app-main 1111111111111111111111111111111111111111111111111111111111111111\n",
                ),
                SOURCE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LOCK,
                line: 1,
                says: "line 1, is not a picture's id, the SHA-256 of its pixels and the SHA-256 of its source",
            }]),
        },
        Breaker {
            name: "a list with no lock",
            files: &[LISTED, SOURCE],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 0,
                says: "names the picture app-main, which",
            }]),
        },
        Breaker {
            name: "a source not in the index",
            files: &[LISTED, PINNED],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 0,
                says: "names the picture app-main as crates/app/tests/golden/main/window.png, which is no file of the index",
            }]),
        },
        Breaker {
            name: "a list that does not read",
            files: &[(LIST, "pictures:\n  - id: a\n    colour: red\n"), PINNED],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 0,
                says: "does not read: ",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a picture pinned to its source's bytes",
            files: &[LISTED, PINNED, SOURCE],
            links: &[],
        },
        Case {
            name: "no pictures yet",
            files: &[SOURCE],
            links: &[],
        },
    ]),
};

/// A finding at `path` and `line` (nought for the file as a whole).
fn at(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// `path`'s text in `tree`: none where it is no file of it; a finding
/// where it is no text.
fn text<'a>(tree: &'a Tree, path: &str) -> Result<Option<&'a str>, Finding> {
    tree.file(path)
        .map(|bytes| {
            std::str::from_utf8(bytes)
                .map_err(|why| at(path, 0, format!("is no text the rule can read ({why})")))
        })
        .transpose()
}

/// The pictures and the pins of `tree`, each held to the other and to its
/// source's bytes.
fn check(tree: &Tree) -> Vec<Finding> {
    let (list, lock) = match (text(tree, LIST), text(tree, LOCK)) {
        (Ok(list), Ok(lock)) => (list, lock),
        (list, lock) => return list.err().into_iter().chain(lock.err()).collect(),
    };
    let entries = match list.map(atomos_manual_pictures::listed).transpose() {
        Ok(entries) => entries.unwrap_or_default(),
        Err(error) => {
            return vec![at(
                LIST,
                0,
                format!("does not read: {}", atomos_error::said(&error)),
            )];
        }
    };
    let pinned = match atomos_manual_pictures::pins(lock.unwrap_or_default()) {
        Ok(pinned) => pinned,
        Err(malformed) => {
            return vec![at(
                LOCK,
                malformed.line,
                format!("{}: run `{PIN}`", atomos_error::said(&malformed)),
            )];
        }
    };
    let mut findings = Vec::new();
    for entry in &entries {
        let (id, source) = (&entry.id, &entry.source);
        let Some(pin) = pinned.get(id) else {
            findings.push(at(
                LIST,
                0,
                format!(
                    "names the picture {id}, which {LOCK} does not pin: look at {source}, read its \
                     alt text and caption against it, then run `{PIN}`"
                ),
            ));
            continue;
        };
        let Some(bytes) = tree.file(source) else {
            findings.push(at(
                LIST,
                0,
                format!(
                    "names the picture {id} as {source}, which is no file of the index: restore it, \
                     or name the test's picture it is now"
                ),
            ));
            continue;
        };
        if atomos_manual_pictures::source(bytes) != pin.source {
            findings.push(at(
                source,
                0,
                format!(
                    "is the picture {id} of the manual, and not the bytes its alt text and caption \
                     were read against ({LOCK}): look at it, mend what its words no longer say, \
                     then run `{PIN}`"
                ),
            ));
        }
    }
    let named: BTreeSet<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
    for id in pinned.keys().filter(|id| !named.contains(id.as_str())) {
        let line = lock
            .unwrap_or_default()
            .lines()
            .position(|line| line.split(' ').next() == Some(id.as_str()))
            .map_or(0, |index| index + 1);
        findings.push(at(
            LOCK,
            line,
            format!("pins {id}, which {LIST} does not name: run `{PIN}`"),
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{LISTED, PINNED, SOURCE, check};
    use crate::Tree;

    /// Verifies: C-PICTURES-1. Names, for a source blessed anew, the source
    /// itself, and for a pin of no picture, the pin's line. Technique:
    /// the breakers' trees, read whole. Oracle: the rule's paragraph -- the
    /// place a person opens to mend it.
    #[test]
    fn a_finding_names_the_source_or_the_pin_s_line() {
        let tree = |files: &[(&str, &str)]| {
            let mut tree = Tree::new();
            for (path, text) in files {
                tree.insert(*path, text.as_bytes());
            }
            tree
        };
        let blessed = check(&tree(&[
            LISTED,
            PINNED,
            ("crates/app/tests/golden/main/window.png", "two\n"),
        ]));
        assert_eq!(blessed.len(), 1, "{blessed:#?}");
        assert_eq!(
            (blessed[0].path.as_str(), blessed[0].line),
            ("crates/app/tests/golden/main/window.png", 0)
        );
        let gone = check(&tree(&[
            LISTED,
            (
                PINNED.0,
                &format!("{}gone {} {}\n", PINNED.1, "1".repeat(64), "2".repeat(64)),
            ),
            SOURCE,
        ]));
        assert_eq!(gone.len(), 1, "{gone:#?}");
        assert_eq!((gone[0].path.as_str(), gone[0].line), (PINNED.0, 3));
    }
}
