// SPDX-License-Identifier: Apache-2.0

//! R22.89, "locked" has one producer (the coordinator's ruling r144-2,
//! D-20261230-1224-2; archreview-r145's finding R145-1): whether a person's
//! session is locked is what the compositor's own lock state says, which it
//! serves as `de.ts13.atomos.Compositor.Lock`. logind's `LockedHint` is an
//! output only: systemd lets the session's owner set it without polkit, so
//! any process of the person could say the screen unlocked while it is
//! locked. Nothing of atomos reads it.
//!
//! A reading of the property needs its name -- a `Get` of it, a
//! `PropertiesChanged`'s entry matched against it, an arm that takes it --
//! so the name is what this rule holds: [`RULE`] finds every string of a
//! crate's Rust that is exactly `LockedHint` outside the files and the
//! directories [`ALLOWED`] names, each with its reason. The list is the
//! inventory as the rule was laid, which only shrinks: a reader asks the
//! compositor's lock, and a new place that must name the hint -- a stand-in
//! of logind, a test that sends it -- is a row a change adds here, which
//! review sees. A file the list names by itself that names the hint no more
//! is a finding too, so that a reading taken out takes its row with it; a
//! directory is named whole, and is not held to name it.
//!
//! It reads a crate's code -- its `src/` and its build script -- outside its
//! tests: a test module within a source file is its file's own, and a row
//! naming the file would pass the file's code with it. Every other Rust
//! file of a crate -- its `tests/`, `benches/` and `examples/` -- it reads
//! whole, so that a test that names the hint is seen and its directory
//! named. `SetLockedHint`, the method the compositor tells logind by, is no
//! reading and another string; a comment and a documentation comment are
//! comments. A file that names the hint and that the lexer refuses is a
//! finding (fail closed). What it cannot see, said: the name put together
//! from pieces at run time, or written within a longer string, which review
//! holds.

use crate::helpers::{Kind, every_lexeme, production_lexemes};
use crate::syntax::{self, is_production, is_rust};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rulebook's rule, its id the book's own number (decision 0279).
const ID: &str = "R22.89";

/// The crates, whose Rust the rule reads.
const PLACES: &[&str] = &["crates/"];

/// This file, whose list and cases write the name the rule finds.
const ITSELF: &str = "crates/atomos-conformance/src/locked_hint.rs";

/// The property's name, as logind's `org.freedesktop.login1.Session`
/// serves it.
const HINT: &str = "LockedHint";

/// The files, and the directories, each ending in `/`, that may name the
/// hint, each with its reason, in the order of their crates: the inventory
/// as the rule was laid (2026-12-31).
const ALLOWED: &[(&str, &str)] = &[
    (
        "crates/atomos-hardware-harness/src/claims/resize.rs",
        "the hardware harness's claim, a test tool that asks logind whether the session on a \
         test image shows locked to know when to type keys there: no boundary of atomos's, and \
         it decides nothing of a machine's; 05-logindclient moves it onto the typed client",
    ),
    (
        "crates/atomos-hotplug/src/presence/logind.rs",
        "still a reading today: hotplug's presence asks a session's hint and hears it change; \
         its carrier is the block 04-hotpluglock, which re-lays the presence onto the \
         compositor's lock interface (D-20261230-1224-2) and takes this row off",
    ),
    (
        "crates/atomos-hotplug/tests/",
        "the tests' stand-in of logind, which serves the hint and sends its change",
    ),
    (
        "crates/atomos-settingsd/tests/",
        "the tests that send the hint on the stand-in's bus, as any process of the person may",
    ),
    (
        "crates/atomos-testkit/src/logind/",
        "logind's stand-in: its interface serves the property, and its SetLockedHint sends the \
         change",
    ),
    (
        "crates/atomos-testkit/tests/",
        "the stand-in's own tests, which hold it to what logind serves",
    ),
];

/// The row of [`ALLOWED`] that holds `path`: the file itself, or a
/// directory above it.
fn allowed(path: &str) -> Option<&'static str> {
    ALLOWED.iter().map(|(place, _)| *place).find(|place| {
        if place.ends_with('/') {
            path.starts_with(place)
        } else {
            path == *place
        }
    })
}

/// A place in a file: its line and column.
type Place = (usize, usize);

/// The finding at `place` in `path`, saying `message`.
fn finding(path: &str, (line, column): Place, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// Every string of the crates' Rust that names the hint outside the files
/// [`ALLOWED`] names, and every file it names by itself that names the
/// hint no more.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if path == ITSELF || !is_rust(path) {
            continue;
        }
        let named: Vec<Place> = if syntax::holds(bytes, HINT.as_bytes()) {
            let read = if is_production(path) {
                production_lexemes(path, bytes, ID)
            } else {
                every_lexeme(path, bytes, ID)
            };
            match read {
                Err(unread) => {
                    findings.push(unread);
                    continue;
                }
                Ok(lexemes) => lexemes
                    .iter()
                    .filter(
                        |lexeme| matches!(&lexeme.kind, Kind::Text(text) if text.as_str() == HINT),
                    )
                    .map(|lexeme| (lexeme.line, lexeme.column))
                    .collect(),
            }
        } else {
            Vec::new()
        };
        match allowed(path) {
            None => findings.extend(named.into_iter().map(|place| {
                finding(
                    path,
                    place,
                    format!(
                        "names logind's {HINT}, which nothing of atomos reads: any process of \
                         the session's owner sets it without polkit, and \"locked\" has one \
                         producer, the compositor's own lock state -- ask \
                         de.ts13.atomos.Compositor.Lock, or list this file with its reason in \
                         {ITSELF}, which review sees (D-20261230-1224-2)"
                    ),
                )
            })),
            Some(row) if row == path && named.is_empty() => findings.push(finding(
                path,
                (0, 0),
                format!(
                    "is listed in {ITSELF} as a file that names logind's {HINT} and names it no \
                     more: take it off the list"
                ),
            )),
            Some(_) => {}
        }
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: ID,
    holds: "nothing of atomos reads logind's LockedHint: \"locked\" has one producer, the \
            compositor's own lock state",
    // Security (decision 0279): that nothing reads a hint any process of
    // the person may set is the property itself (D-20261230-1224-2).
    class: Class::Security,
    set: Set::Lint,
    // A file's findings rest on that file alone, and on the list this
    // file holds.
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: &[
        Case {
            name: "a settings daemon that asks logind for the hint",
            files: &[(
                "crates/atomos-settingsd/src/program.rs",
                "fn f(s: &System) -> bool { session_property(s, \"LockedHint\") }",
            )],
            links: &[],
        },
        Case {
            name: "the hint in a macro's tokens, in a pattern's arm and as a raw string",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f(n: Option<&str>) -> bool { matches!(n, Some(\"LockedHint\")) }\n\
                 fn g(c: &str) -> u8 { match c { \"LockedHint\" => 1, _ => 0 } }\n\
                 const H: &str = r\"LockedHint\";\n",
            )],
            links: &[],
        },
        Case {
            name: "a test of a crate the list does not name",
            files: &[(
                "crates/atomos-compositor/tests/lock.rs",
                "fn f(b: &Bus) -> bool { b.session(\"LockedHint\") }\n",
            )],
            links: &[],
        },
        Case {
            name: "a file listed that names the hint no more",
            files: &[(
                "crates/atomos-hotplug/src/presence/logind.rs",
                "fn f() {}\n",
            )],
            links: &[],
        },
        Case {
            name: "a source the lexer refuses",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f() { \"LockedHint\"; \"open }",
            )],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "the setter, comments, a test module, longer strings, and the files and the \
               directories the list names",
        files: &[
            (
                "crates/atomos-alpha/src/lib.rs",
                "//! Reads no `LockedHint`.\n\
                 /// Not \"LockedHint\" either.\n\
                 fn f(b: &Bus) { b.call(\"SetLockedHint\", true); }\n\
                 // session_property(s, \"LockedHint\")\n\
                 /* \"LockedHint\" */\n\
                 const A: &str = \"LockedHints\";\n\
                 const B: &str = \"org.freedesktop.login1.Session\";\n\
                 #[cfg(test)]\nmod tests { const H: &str = \"LockedHint\"; }\n\
                 #[test]\nfn t() { let _ = \"LockedHint\"; }\n",
            ),
            (
                "crates/atomos-compositor/tests/logind.rs",
                "fn f(s: &StandIn) -> bool { s.calls().contains(\"SetLockedHint 1\") }\n",
            ),
            (
                "crates/atomos-hotplug/src/presence/logind.rs",
                "fn f(t: &T) -> bool { t.truth(\"LockedHint\") }\n",
            ),
            (
                "crates/atomos-settingsd/tests/common/bus.rs",
                "fn f() { send(session_changed(\"LockedHint\", true)); }\n",
            ),
            (
                "crates/atomos-testkit/src/logind/interface.rs",
                "const P: Property = Property { name: \"LockedHint\" };\n",
            ),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use super::{ALLOWED, RULE};
    use crate::domains::by_crate;

    /// The places the rule finds in `files`, each `path:line:column`, in
    /// order.
    fn found(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = crate::Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        let mut found: Vec<String> = (RULE.check)(&tree)
            .into_iter()
            .map(|finding| format!("{}:{}:{}", finding.path, finding.line, finding.column))
            .collect();
        found.sort();
        found
    }

    /// Verifies: R22.89. Technique: fault-injection (a file that names the
    /// hint and is no text the lexer reads). Oracle: the crate's reading of
    /// Rust -- a file it cannot read is a finding, never passed over.
    /// Breaker: an unread file passed over finds nothing.
    #[test]
    fn a_file_naming_the_hint_that_cannot_be_read_is_found() {
        let mut tree = crate::Tree::new();
        tree.insert(
            "crates/atomos-alpha/src/lib.rs",
            b"const HINT: &str = \"LockedHint\"; \xff\n",
        );
        let found = (RULE.check)(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].path, "crates/atomos-alpha/src/lib.rs");
    }

    /// Verifies: R22.89. Technique: example. Oracle: specification
    /// (D-20261230-1224-2) -- a finding says the file and its place, why
    /// nothing reads the hint, what to ask instead, and the list a file
    /// that must name it is named in. Breaker: a message that named no
    /// list, or the place of the call rather than of the string, fails the
    /// comparison.
    #[test]
    fn what_it_finds_says_where_and_why() {
        let found = (RULE.check)(&RULE.breakers[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-settingsd/src/program.rs:1:48: names logind's LockedHint, which \
                 nothing of atomos reads: any process of the session's owner sets it without \
                 polkit, and \"locked\" has one producer, the compositor's own lock state -- \
                 ask de.ts13.atomos.Compositor.Lock, or list this file with its reason in \
                 crates/atomos-conformance/src/locked_hint.rs, which review sees \
                 (D-20261230-1224-2) (R22.89)"
            ]
        );
    }

    /// Verifies: R22.89. Technique: partition (a macro's literal, an arm's
    /// pattern, a raw string, a test of a crate not listed, a listed file
    /// that names it no more). Oracle: specification -- each string that is
    /// the hint is found at its own place, and a stale row at its file.
    /// Breaker: a matcher that read only the code outside macros, or only
    /// `src/`, or kept a row whose reading went, misses a place here.
    #[test]
    fn each_reading_outside_the_list_is_found_at_its_place() {
        assert_eq!(
            found(RULE.breakers[1].files),
            [
                "crates/atomos-alpha/src/lib.rs:1:50",
                "crates/atomos-alpha/src/lib.rs:2:33",
                "crates/atomos-alpha/src/lib.rs:3:17",
            ]
        );
        assert_eq!(
            found(RULE.breakers[2].files),
            ["crates/atomos-compositor/tests/lock.rs:1:35"]
        );
        assert_eq!(
            found(RULE.breakers[3].files),
            ["crates/atomos-hotplug/src/presence/logind.rs:0:0"]
        );
    }

    /// Verifies: R22.89. Technique: partition (the setter's name, a longer
    /// string, comments, a test module, a listed file, a listed directory,
    /// a listed directory that names it nowhere, the rule's own source).
    /// Oracle: specification -- only a string that is exactly the hint,
    /// outside the list, is a reading. Breaker: a matcher that took
    /// `SetLockedHint` or a comment for a reading, or held a directory to
    /// name it, finds something here.
    #[test]
    fn the_setter_comments_and_what_the_list_names_pass() {
        assert_eq!(found(RULE.passers[0].files), Vec::<String>::new());
        assert_eq!(
            found(&[
                (
                    "crates/atomos-hotplug/tests/presence.rs",
                    "fn f(b: &Bus) { b.call(\"SetLockedHint\", true); }\n",
                ),
                (
                    "crates/atomos-conformance/src/locked_hint.rs",
                    "const H: &str = \"LockedHint\";\n",
                ),
                (
                    "crates/atomos-compositor/src/logind.rs",
                    "fn f(b: &Bus) { b.call(\"SetLockedHint\", (true,)); }\n",
                ),
            ]),
            Vec::<String>::new()
        );
    }

    /// Verifies: R22.89. Technique: exhaustive. Oracle: specification --
    /// every row once, in the order of the crates ([`by_crate`]), each a
    /// Rust file or a directory, each with its reason. Breaker: a row
    /// added out of order, twice, or with no reason fails here.
    #[test]
    fn each_row_is_listed_once_in_order_with_its_reason() {
        let places: Vec<&str> = ALLOWED.iter().map(|(place, _)| *place).collect();
        let mut sorted = places.clone();
        sorted.sort_by_key(|path| by_crate(path));
        sorted.dedup();
        assert_eq!(sorted, places);
        for (place, reason) in ALLOWED {
            assert!(place.starts_with("crates/"), "{place}");
            let source = std::path::Path::new(place)
                .extension()
                .is_some_and(|extension| extension == "rs");
            assert!(place.ends_with('/') || source, "{place}");
            assert!(!reason.is_empty(), "{place}");
        }
    }
}
