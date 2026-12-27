// SPDX-License-Identifier: Apache-2.0

//! §7 and M0.17, the test kinds: `docs/test-kinds.md` says of each crate,
//! kind by kind, what the tree holds.
//!
//! The table has a row for every crate -- a directory under `crates/` --
//! and four cells after its name, unit, integration, property and fuzz,
//! each `yes` or `no -- <why>`. A `yes` the tree has no such test for, a
//! `no` it has one for, a crate without a row, a row for no crate, a
//! second row for one, a row of other than four kinds and a cell of
//! neither form are each a finding: the table is what a reviewer reads, so
//! it may not drift from what is there.
//!
//! What the tree holds is one inventory, read from the tokens of the files:
//!
//! - **unit**: an item under a test's attribute -- `#[test]`, or any path
//!   that ends in `test`, `#[tokio::test]` -- in a Rust file under the
//!   crate's `src/`. A product's file and a test module under `src/` alike
//!   hold unit tests, and every Rust file there is one or the other (the
//!   crate's [`TestCode`](crate::test_code)), so no file under `src/` is
//!   passed over;
//! - **integration**: a test target Cargo finds under the crate's
//!   `tests/`, `tests/<name>.rs` or `tests/<name>/main.rs`;
//! - **property**: an invocation of `proptest!`, by that path or by
//!   `proptest::proptest!`, in any Rust file of the crate;
//! - **fuzz**: a target, a Rust file directly under `fuzz/targets/`, that
//!   names the crate's library by a path -- `atomos_x::..`, `use atomos_x`,
//!   `extern crate atomos_x` -- the identifier whole.
//!
//! A Rust file that holds no `test` in its text is not lexed: no test's
//! attribute and no `proptest!` can be written without it.
//!
//! It ports the shell's `check_test_kinds`, whose probes were substring
//! searches over the text: `#[test]` and `proptest!` in comments, strings
//! and any file counted; a fuzz target counted for every crate whose
//! library's name is a prefix of a name it writes -- `atomos_calculator`
//! within `atomos_calculator_model` -- and a test target in a directory of
//! its own, `tests/<name>/main.rs`, not at all. Its table was read from any
//! line that began with a crate's name; a row of other than four kinds
//! went unsaid, its missing cells read as empty, and a row whose name was
//! no `atomos-` name was never held to a crate.

use std::collections::BTreeMap;

use proc_macro2::{TokenStream, TokenTree};

use crate::syntax::{self, is_punct, is_test_function_attribute, unraw};
use crate::test_code::CRATES;
use crate::unsafety::{attribute, is_separator, streams};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-INVENTORY-3";

/// The table.
const TABLE: &str = "docs/test-kinds.md";

/// Where the fuzz targets are.
const TARGETS: &str = "fuzz/targets/";

/// What the rule reads: the table, the crates and the fuzz targets.
const PLACES: &[&str] = &[TABLE, CRATES, TARGETS];

/// The table's header, cell by cell.
const HEADER: [&str; 5] = ["Crate", "Unit", "Integration", "Property", "Fuzz"];

/// A kind of test, in the table's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Kind {
    /// A `#[test]` under `src/`.
    Unit,
    /// A test target under `tests/`.
    Integration,
    /// A `proptest!`.
    Property,
    /// A fuzz target that names the crate.
    Fuzz,
}

impl Kind {
    /// Every kind, in the table's order.
    const ALL: [Self; 4] = [Self::Unit, Self::Integration, Self::Property, Self::Fuzz];

    /// The kind's word, as the shell's messages said it.
    fn word(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Integration => "integration",
            Self::Property => "property",
            Self::Fuzz => "fuzz",
        }
    }

    /// What the tree is asked for the kind, of the crate `name`.
    fn asked(self, name: &str) -> String {
        match self {
            Self::Unit => "a #[test] in a Rust file under its src/".to_owned(),
            Self::Integration => {
                "a test target under its tests/, tests/<name>.rs or tests/<name>/main.rs".to_owned()
            }
            Self::Property => "a proptest! invocation in a Rust file of it".to_owned(),
            Self::Fuzz => format!(
                "a target under {TARGETS} that names its library, {}",
                library(name)
            ),
        }
    }
}

/// The library's name of the crate `name`: its name, `-` written `_`.
fn library(name: &str) -> String {
    name.replace('-', "_")
}

/// A tree with one crate, the case's: unit, integration and property
/// tests, and the target that fuzzes it -- its library ...
const LIBRARY: (&str, &str) = (
    "crates/atomos-a/src/lib.rs",
    "#[cfg(test)]\nmod tests {\n    #[test]\n    fn f() {}\n    proptest::proptest! {}\n}\n",
);

/// ... its test program ...
const PROGRAM: (&str, &str) = ("crates/atomos-a/tests/a.rs", "fn main() {}\n");

/// ... and its fuzz target. Each a constant of its own, which a case's
/// list of files takes as it is, where an element of a list would be a
/// value computed.
const TARGET: (&str, &str) = ("fuzz/targets/read_a.rs", "use atomos_a::read;\n");

/// The table's head, before its rows.
const HEAD: &str = "# The test kinds\n\n| Crate | Unit | Integration | Property | Fuzz |\n| --- | --- | --- | --- | --- |\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "docs/test-kinds.md says of each crate, kind by kind, what tests the tree holds of it",
    verifies: &["REQ-CI-42"],
    // A property over the inventory of the tests (decision 0279): the
    // table equals what the tree holds of each kind.
    class: Class::TestRegistry,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a yes the tree has no test for",
            files: &[
                (
                    TABLE,
                    "# The test kinds\n\n| Crate | Unit | Integration | Property | Fuzz |\n| --- | --- | --- | --- | --- |\n\
                     | atomos-a | yes | yes | yes | yes |\n| atomos-b | yes | yes | yes | yes |\n",
                ),
                LIBRARY,
                PROGRAM,
                TARGET,
                (
                    "crates/atomos-b/src/lib.rs",
                    "// #[test] proptest!\nconst T: &str = \"#[test]\";\n",
                ),
                (
                    "crates/atomos-b/tests/window/common.rs",
                    "#[test]\nfn f() {}\n",
                ),
                ("fuzz/targets/read_b.rs", "use atomos_b_model::read;\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: TABLE,
                    line: 6,
                    says: "has unit tests, and the tree has none",
                },
                Expected {
                    path: TABLE,
                    line: 6,
                    says: "has integration tests, and the tree has none",
                },
                Expected {
                    path: TABLE,
                    line: 6,
                    says: "has property tests, and the tree has none",
                },
                Expected {
                    path: TABLE,
                    line: 6,
                    says: "has fuzz tests, and the tree has none",
                },
            ]),
        },
        Breaker {
            name: "a no the tree has a test for",
            files: &[
                (
                    TABLE,
                    "# The test kinds\n\n| Crate | Unit | Integration | Property | Fuzz |\n| --- | --- | --- | --- | --- |\n\
                     | atomos-a | no -- x | no -- x | no -- x | no -- x |\n",
                ),
                LIBRARY,
                PROGRAM,
                TARGET,
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: TABLE,
                    line: 5,
                    says: "has no unit tests, and",
                },
                Expected {
                    path: TABLE,
                    line: 5,
                    says: "has no integration tests, and",
                },
                Expected {
                    path: TABLE,
                    line: 5,
                    says: "has no property tests, and",
                },
                Expected {
                    path: TABLE,
                    line: 5,
                    says: "has no fuzz tests, and",
                },
            ]),
        },
        Breaker {
            name: "a crate without a row",
            files: &[(TABLE, HEAD), LIBRARY, PROGRAM, TARGET],
            links: &[],
            expects: Cases::of(&[Expected {
                path: TABLE,
                line: 0,
                says: "has no row for the crate atomos-a",
            }]),
        },
        Breaker {
            name: "a row for no crate, a second row, a row of three kinds and a cell of neither form",
            files: &[
                (
                    TABLE,
                    "# The test kinds\n\n| Crate | Unit | Integration | Property | Fuzz |\n| --- | --- | --- | --- | --- |\n\
                     | atomos-a | yes | yes | yes | yes |\n| atomos-a | yes | yes | yes | yes |\n\
                     | atomos-gone | yes | yes | yes | yes |\n| atomos-b | yes | yes | yes |\n\
                     | atomos-c | yes | no | no -- | maybe |\n",
                ),
                LIBRARY,
                PROGRAM,
                TARGET,
                ("crates/atomos-b/src/lib.rs", ""),
                ("crates/atomos-c/src/lib.rs", "#[test]\nfn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: TABLE,
                    line: 6,
                    says: "has a second row for atomos-a",
                },
                Expected {
                    path: TABLE,
                    line: 7,
                    says: "has a row for atomos-gone, which is no crate",
                },
                Expected {
                    path: TABLE,
                    line: 8,
                    says: "row has 3 kinds of 4",
                },
                Expected {
                    path: TABLE,
                    line: 9,
                    says: "atomos-c's integration is \"no\", and is yes or no -- with why",
                },
                Expected {
                    path: TABLE,
                    line: 9,
                    says: "atomos-c's property is \"no --\", and is yes or no -- with why",
                },
                Expected {
                    path: TABLE,
                    line: 9,
                    says: "atomos-c's fuzz is \"maybe\", and is yes or no -- with why",
                },
            ]),
        },
        Breaker {
            name: "no table",
            files: &[LIBRARY],
            links: &[],
            expects: Cases::of(&[Expected {
                path: TABLE,
                line: 0,
                says: "is gone, and with it each crate's test kinds",
            }]),
        },
        Breaker {
            name: "a page without the table's header",
            files: &[
                (
                    TABLE,
                    "# The test kinds\n\n| atomos-a | yes | yes | yes | yes |\n",
                ),
                LIBRARY,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: TABLE,
                line: 0,
                says: "has no table of the test kinds",
            }]),
        },
        Breaker {
            name: "no crate",
            files: &[(TABLE, HEAD)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: CRATES,
                line: 0,
                says: "holds no crate",
            }]),
        },
        Breaker {
            name: "a crate's file that does not lex",
            files: &[
                (
                    TABLE,
                    "# The test kinds\n\n| Crate | Unit | Integration | Property | Fuzz |\n| --- | --- | --- | --- | --- |\n\
                     | atomos-a | yes | yes | yes | yes |\n",
                ),
                LIBRARY,
                PROGRAM,
                TARGET,
                ("crates/atomos-a/src/test.rs", "fn test() { \"open }\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/test.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a table that says what the tree holds",
        files: &[
            (
                TABLE,
                "# The test kinds\n\n| Crate | Unit | Integration | Property | Fuzz |\n| --- | --- | --- | --- | --- |\n\
                 | atomos-a | yes | yes | yes | yes |\n\
                 | atomos-a-model | yes | yes | no -- the app's | no -- the app's |\n\nAfter the table.\n",
            ),
            LIBRARY,
            PROGRAM,
            TARGET,
            (
                "crates/atomos-a-model/src/lib.rs",
                "#[tokio::test(flavor = \"current_thread\")]\nasync fn f() {}\n// proptest! {}\n",
            ),
            (
                "crates/atomos-a-model/tests/window/main.rs",
                "fn main() {}\n",
            ),
            (
                "crates/atomos-a-model/tests/window/common.rs",
                "fn f() {}\n",
            ),
            (
                "fuzz/targets/nested/read_a_model.rs",
                "use atomos_a_model::read;\n",
            ),
            ("fuzz/targets/README.md", "atomos_a_model::read\n"),
        ],
        links: &[],
    }]),
};

/// What the tree holds of each kind of test, by crate: for each kind, the
/// first file that is one.
type Inventory = BTreeMap<String, [Option<String>; 4]>;

/// The tree's inventory of the tests, and a finding for each file it
/// cannot read.
fn inventory(tree: &Tree) -> (Inventory, Vec<Finding>) {
    let mut crates: Inventory = BTreeMap::new();
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(&[CRATES]) {
        let Some((name, within)) = crate::domains::in_crate(path)
            .filter(|krate| !krate.within.is_empty())
            .map(|krate| (krate.folder, krate.within))
        else {
            continue;
        };
        let held = crates.entry(name.to_owned()).or_default();
        if !syntax::is_rust(path) {
            continue;
        }
        let mut found = [false; 4];
        found[1] = is_test_target(within);
        if syntax::holds(bytes, b"test") {
            match syntax::lexed(path, bytes, ID) {
                Ok((_, tokens)) => {
                    let (unit, property) = tested(tokens);
                    found[0] = unit && within.starts_with("src/");
                    found[2] = property;
                }
                Err(unread) => findings.push(unread),
            }
        }
        for (first, here) in held.iter_mut().zip(found) {
            if here && first.is_none() {
                *first = Some(path.to_owned());
            }
        }
    }
    for (path, bytes) in tree.under(&[TARGETS]) {
        let directly = path
            .strip_prefix(TARGETS)
            .is_some_and(|name| !name.contains('/'));
        if !directly || !syntax::is_rust(path) {
            continue;
        }
        let tokens = match syntax::lexed(path, bytes, ID) {
            Ok((_, tokens)) => tokens,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let libraries = libraries(tokens);
        for (name, held) in &mut crates {
            if held[3].is_none() && libraries.contains(&library(name)) {
                held[3] = Some(path.to_owned());
            }
        }
    }
    (crates, findings)
}

/// Whether `within`, a path in a crate, is a test target Cargo finds:
/// `tests/<name>.rs` or `tests/<name>/main.rs`.
fn is_test_target(within: &str) -> bool {
    within
        .strip_prefix("tests/")
        .is_some_and(|rest| match rest.split_once('/') {
            None => true,
            Some((_, file)) => file == "main.rs",
        })
}

/// Whether `tokens` hold an item under a test's attribute, and whether
/// they invoke `proptest!`.
fn tested(tokens: TokenStream) -> (bool, bool) {
    let mut unit = false;
    let mut property = false;
    for stream in streams(tokens) {
        for at in 0..stream.len() {
            unit |= matches!(attribute(&stream, at), Some((false, body)) if is_test_function_attribute(&body));
            property |= is_proptest(&stream, at);
        }
    }
    (unit, property)
}

/// Whether a `proptest!` is invoked at `at` of `stream`: by that path, or by
/// `proptest::proptest!`, a leading `::` either way.
fn is_proptest(stream: &[TokenTree], at: usize) -> bool {
    let is_proptest = |token: Option<&TokenTree>| matches!(token, Some(TokenTree::Ident(word)) if word == "proptest");
    if !is_proptest(stream.get(at)) {
        return false;
    }
    let invoked = matches!(
        stream.get(at + 1),
        Some(TokenTree::Punct(bang)) if bang.as_char() == '!'
            && !(bang.spacing() == proc_macro2::Spacing::Joint && is_punct(stream.get(at + 2), '='))
    );
    // The segments before it: none, or `proptest` alone.
    let segment_before = |end: usize| {
        end >= 3
            && is_separator(stream, end - 2)
            && matches!(stream.get(end - 3), Some(TokenTree::Ident(_)))
    };
    let path = if segment_before(at) {
        is_proptest(stream.get(at - 3)) && !segment_before(at - 3)
    } else {
        true
    };
    invoked && path
}

/// Every name the tokens write as a crate's: the first segment of a path,
/// `x::..`, and what a `use` or an `extern crate` names.
fn libraries(tokens: TokenStream) -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::new();
    for stream in streams(tokens) {
        for (at, token) in stream.iter().enumerate() {
            let TokenTree::Ident(word) = token else {
                continue;
            };
            let after_a_segment = at >= 3
                && is_separator(&stream, at - 2)
                && matches!(stream.get(at - 3), Some(TokenTree::Ident(_)));
            let used = at
                .checked_sub(1)
                .and_then(|before| stream.get(before))
                .is_some_and(|before| {
                    matches!(before, TokenTree::Ident(keyword) if keyword == "use" || keyword == "crate")
                });
            if used || (is_separator(&stream, at + 1) && !after_a_segment) {
                names.insert(unraw(word));
            }
        }
    }
    names
}

/// A row of the table: its line, and each cell's column and text.
#[derive(Debug)]
struct Row<'a> {
    /// Its line, from one.
    line: usize,
    /// Its first cell, the crate's name: its column, from one, and its
    /// text, trimmed.
    name: (usize, &'a str),
    /// Each cell after it, as its first.
    kinds: Vec<(usize, &'a str)>,
}

/// The cells of `line`, a table's row: between its `|`s, each with the
/// column it starts at; none where the line is no row.
fn cells(line: &str) -> Option<Vec<(usize, &str)>> {
    let inner = line.trim_end().strip_prefix('|')?;
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    let mut cells = Vec::new();
    let mut offset = 1;
    for cell in inner.split('|') {
        let leading = cell.len() - cell.trim_start().len();
        let column = line[..offset + leading].chars().count() + 1;
        cells.push((column, cell.trim()));
        offset += cell.len() + 1;
    }
    Some(cells)
}

/// The table's rows, after its header and the line under it; none where
/// the page has no such header.
fn rows(text: &str) -> Option<Vec<Row<'_>>> {
    let mut lines = text.lines().enumerate();
    lines.find(|(_, line)| {
        cells(line).is_some_and(|cells| cells.iter().map(|(_, cell)| *cell).eq(HEADER))
    })?;
    Some(
        lines
            .skip(1)
            .map_while(|(index, line)| {
                cells(line).map(|cells| {
                    // A row has a first cell, however empty: `|` splits
                    // into one at least.
                    let mut cells = cells.into_iter();
                    Row {
                        line: index + 1,
                        name: cells.next().unwrap_or_default(),
                        kinds: cells.collect(),
                    }
                })
            })
            .collect(),
    )
}

/// What a cell says: that the crate has the kind, or has none, with why.
fn said(cell: &str) -> Option<bool> {
    if cell == "yes" {
        return Some(true);
    }
    cell.strip_prefix("no -- ")
        .filter(|why| !why.trim().is_empty())
        .map(|_| false)
}

/// A finding at `line` and `column` of the table.
fn at(line: usize, column: usize, message: String) -> Finding {
    Finding {
        path: TABLE.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// Every place where the table and the tree disagree, and every file the
/// rule cannot read.
fn check(tree: &Tree) -> Vec<Finding> {
    let Some(bytes) = tree.file(TABLE) else {
        return vec![at(
            0,
            0,
            "is gone, and with it each crate's test kinds (M0.17): restore the table".to_owned(),
        )];
    };
    let text = String::from_utf8_lossy(bytes);
    let Some(rows) = rows(&text) else {
        return vec![at(
            0,
            0,
            "has no table of the test kinds, whose header is | Crate | Unit | Integration | \
             Property | Fuzz |: restore it"
                .to_owned(),
        )];
    };
    // A file the rule cannot read may hold any kind of test: what it
    // cannot read is the finding, not every cell it may decide.
    let (crates, unread) = inventory(tree);
    if !unread.is_empty() {
        return unread;
    }
    let mut findings = Vec::new();
    if crates.is_empty() {
        findings.push(Finding {
            path: CRATES.to_owned(),
            line: 0,
            column: 0,
            rule: ID,
            message: "holds no crate, and the test kinds' rule reads them: nothing to read is no \
                      pass (\u{a7}10)"
                .to_owned(),
        });
    }
    let mut rowed: BTreeMap<&str, usize> = BTreeMap::new();
    for row in &rows {
        let (column, name) = row.name;
        let kinds = row.kinds.as_slice();
        if let Some(first) = rowed.get(name) {
            findings.push(at(
                row.line,
                column,
                format!("has a second row for {name}, the first on line {first}: one row a crate"),
            ));
            continue;
        }
        rowed.insert(name, row.line);
        match crates.get(name) {
            None => findings.push(at(
                row.line,
                column,
                format!("has a row for {name}, which is no crate under {CRATES}: take the row out"),
            )),
            Some(_) if kinds.len() != Kind::ALL.len() => findings.push(at(
                row.line,
                column,
                format!(
                    "{name}'s row has {} kinds of 4 -- unit, integration, property and fuzz, each \
                     yes or no -- with why",
                    kinds.len()
                ),
            )),
            Some(held) => findings.extend(row_said(name, row.line, kinds, held)),
        }
    }
    for name in crates
        .keys()
        .filter(|name| !rowed.contains_key(name.as_str()))
    {
        findings.push(at(
            0,
            0,
            format!("has no row for the crate {name}: add one, each kind yes or no -- with why"),
        ));
    }
    findings
}

/// The findings of the four `kinds` of the row at `line` for the crate
/// `name`, against what the tree `held` of each.
fn row_said(
    name: &str,
    line: usize,
    kinds: &[(usize, &str)],
    held: &[Option<String>; 4],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for ((kind, (column, cell)), first) in Kind::ALL.into_iter().zip(kinds).zip(held) {
        let word = kind.word();
        match (said(cell), first) {
            (None, _) => findings.push(at(
                line,
                *column,
                format!("{name}'s {word} is \"{cell}\", and is yes or no -- with why"),
            )),
            (Some(true), None) => findings.push(at(
                line,
                *column,
                format!(
                    "says {name} has {word} tests, and the tree has none -- {}: write one, or say \
                     no -- with why",
                    kind.asked(name)
                ),
            )),
            (Some(false), Some(file)) => findings.push(at(
                line,
                *column,
                format!("says {name} has no {word} tests, and {file} is one: say yes"),
            )),
            _ => {}
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{RULE, cells, check, inventory, libraries, tested};
    use crate::Tree;
    use crate::syntax::is_test_function_attribute;

    /// The tokens of `source`.
    fn tokens(source: &str) -> proc_macro2::TokenStream {
        source.parse().expect("tokens")
    }

    /// Verifies: REQ-CI-42. Technique: partition (each form of a test's
    /// attribute and of `proptest!`, and their look-alikes: a comment, a
    /// string, a `cfg`, another macro, another crate's `proptest!`, a
    /// comparison). Oracle: specification -- the Rust reference's
    /// attributes and macro invocations.
    #[test]
    fn a_test_and_a_proptest_are_read_from_the_tokens_alone() {
        for (source, expected) in [
            ("#[test]\nfn f() {}", (true, false)),
            ("#[::core::prelude::v1::test]\nfn f() {}", (true, false)),
            (
                "#[tokio::test(flavor = \"current_thread\")]\nasync fn f() {}",
                (true, false),
            ),
            ("mod m { #[test] fn f() {} }", (true, false)),
            ("#[cfg(test)]\nmod tests {}", (false, false)),
            ("#[test_case(1)]\nfn f() {}", (false, false)),
            ("#[test = 1]\nfn f() {}", (false, false)),
            ("#[test[1]]\nfn f() {}", (false, false)),
            ("#![test]", (false, false)),
            ("// #[test]\nconst T: &str = \"#[test]\";", (false, false)),
            (
                "proptest! { #[test] fn a_planted_property_holds_in_every_case(x in 0..1) {} }",
                (true, true),
            ),
            ("proptest::proptest! {}", (false, true)),
            ("::proptest::proptest! {}", (false, true)),
            ("fn f() { x(proptest!(|(x in 0..1)| {})); }", (false, true)),
            ("other::proptest! {}", (false, false)),
            ("a::proptest::proptest! {}", (false, false)),
            ("proptest::prop_compose! {}", (false, false)),
            ("use proptest::proptest;", (false, false)),
            ("let b = proptest != 1;", (false, false)),
            ("// proptest! {}", (false, false)),
        ] {
            assert_eq!(tested(tokens(source)), expected, "{source}");
        }
        assert!(!is_test_function_attribute(&[]));
    }

    /// Verifies: REQ-CI-42. Technique: partition (a path, a `use`, an
    /// `extern crate`, a longer name, a name inside a
    /// path, a comment). Oracle: specification -- a crate is named by the
    /// first segment of a path, or by what `use` and `extern crate` name.
    #[test]
    fn a_fuzz_target_names_a_library_by_a_path_s_first_segment_whole() {
        let names = libraries(tokens(
            "use atomos_a::read;\nextern crate atomos_b;\nuse atomos_c as c;\n\
             fuzz_target!(|d: &[u8]| { atomos_d::read(d); ::atomos_e::f(); });\n\
             let y = atomos_g_model::read;\n// atomos_h::read\n\
             let z = atomos_i;\nlet w = m::atomos_j::k;\n",
        ));
        for name in [
            "atomos_a",
            "atomos_b",
            "atomos_c",
            "atomos_d",
            "atomos_e",
            "atomos_g_model",
        ] {
            assert!(names.contains(name), "{name} in {names:?}");
        }
        for name in ["atomos_g", "atomos_h", "atomos_i", "atomos_j"] {
            assert!(!names.contains(name), "{name} in {names:?}");
        }
    }

    /// Verifies: REQ-CI-42. Technique: partition (Cargo's test targets and
    /// what is none: a module of one, a file in a subdirectory, a test in
    /// `benches/`). Oracle: specification -- Cargo's target discovery.
    #[test]
    fn an_integration_test_is_a_target_cargo_finds_under_tests() {
        assert!(super::is_test_target("tests/plan.rs"));
        assert!(super::is_test_target("tests/window/main.rs"));
        assert!(!super::is_test_target("tests/window/common.rs"));
        assert!(!super::is_test_target("tests/a/b/main.rs"));
        assert!(!super::is_test_target("benches/plan.rs"));
        assert!(!super::is_test_target("src/tests/plan.rs"));
    }

    /// Verifies: REQ-CI-42. Technique: partition (a row with and without
    /// its outer pipes, cells padded, a line that is no row). Oracle:
    /// specification -- GitHub Flavored Markdown's table rows.
    #[test]
    fn a_row_s_cells_are_read_between_its_pipes_with_their_columns() {
        assert_eq!(
            cells("| atomos-a |  yes | no -- x |"),
            Some(vec![(3, "atomos-a"), (15, "yes"), (21, "no -- x")])
        );
        assert_eq!(cells("|a|b"), Some(vec![(2, "a"), (4, "b")]));
        assert_eq!(cells("| \u{e9} | b |"), Some(vec![(3, "\u{e9}"), (7, "b")]));
        assert_eq!(cells("a | b"), None);
    }

    /// Each finding of the breaker named `name`, as it is said.
    fn breaker(name: &str) -> Vec<String> {
        let case = RULE
            .breakers
            .all()
            .iter()
            .find(|breaker| breaker.name == name)
            .expect("a breaker of the name");
        check(&case.tree())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Verifies: REQ-CI-42. Technique: partition (each of the rule's
    /// findings of a row or a cell). Oracle: specification -- M0.17's table
    /// and the shell's messages.
    #[test]
    fn each_breaker_is_found_at_the_cell_or_the_row_that_breaks_the_rule() {
        let rule = "(C-INVENTORY-3)";
        assert_eq!(
            breaker("a yes the tree has no test for"),
            [
                format!(
                    "docs/test-kinds.md:6:14: says atomos-b has unit tests, and the tree has none \
                     -- a #[test] in a Rust file under its src/: write one, or say no -- with why \
                     {rule}"
                ),
                format!(
                    "docs/test-kinds.md:6:20: says atomos-b has integration tests, and the tree \
                     has none -- a test target under its tests/, tests/<name>.rs or \
                     tests/<name>/main.rs: write one, or say no -- with why {rule}"
                ),
                format!(
                    "docs/test-kinds.md:6:26: says atomos-b has property tests, and the tree has \
                     none -- a proptest! invocation in a Rust file of it: write one, or say no -- \
                     with why {rule}"
                ),
                format!(
                    "docs/test-kinds.md:6:32: says atomos-b has fuzz tests, and the tree has none \
                     -- a target under fuzz/targets/ that names its library, atomos_b: write one, \
                     or say no -- with why {rule}"
                ),
            ]
        );
        assert_eq!(
            breaker("a no the tree has a test for"),
            [
                format!(
                    "docs/test-kinds.md:5:14: says atomos-a has no unit tests, and \
                     crates/atomos-a/src/lib.rs is one: say yes {rule}"
                ),
                format!(
                    "docs/test-kinds.md:5:24: says atomos-a has no integration tests, and \
                     crates/atomos-a/tests/a.rs is one: say yes {rule}"
                ),
                format!(
                    "docs/test-kinds.md:5:34: says atomos-a has no property tests, and \
                     crates/atomos-a/src/lib.rs is one: say yes {rule}"
                ),
                format!(
                    "docs/test-kinds.md:5:44: says atomos-a has no fuzz tests, and \
                     fuzz/targets/read_a.rs is one: say yes {rule}"
                ),
            ]
        );
        assert_eq!(
            breaker("a crate without a row"),
            [format!(
                "docs/test-kinds.md:0:0: has no row for the crate atomos-a: add one, each kind yes \
                 or no -- with why {rule}"
            )]
        );
        assert_eq!(
            breaker(
                "a row for no crate, a second row, a row of three kinds and a cell of neither form"
            ),
            [
                format!(
                    "docs/test-kinds.md:6:3: has a second row for atomos-a, the first on line 5: \
                     one row a crate {rule}"
                ),
                format!(
                    "docs/test-kinds.md:7:3: has a row for atomos-gone, which is no crate under \
                     crates/: take the row out {rule}"
                ),
                format!(
                    "docs/test-kinds.md:8:3: atomos-b's row has 3 kinds of 4 -- unit, integration, \
                     property and fuzz, each yes or no -- with why {rule}"
                ),
                format!(
                    "docs/test-kinds.md:9:20: atomos-c's integration is \"no\", and is yes or no \
                     -- with why {rule}"
                ),
                format!(
                    "docs/test-kinds.md:9:25: atomos-c's property is \"no --\", and is yes or no \
                     -- with why {rule}"
                ),
                format!(
                    "docs/test-kinds.md:9:33: atomos-c's fuzz is \"maybe\", and is yes or no -- \
                     with why {rule}"
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (each of the rule's
    /// findings of the whole page or tree). Oracle: specification -- M0.17's
    /// table and \u{a7}10's "nothing to read is no pass".
    #[test]
    fn each_breaker_of_the_whole_is_found_once_at_its_place() {
        let rule = "(C-INVENTORY-3)";
        assert_eq!(
            breaker("no table"),
            [format!(
                "docs/test-kinds.md:0:0: is gone, and with it each crate's test kinds (M0.17): \
                 restore the table {rule}"
            )]
        );
        assert_eq!(
            breaker("a page without the table's header"),
            [format!(
                "docs/test-kinds.md:0:0: has no table of the test kinds, whose header is | Crate \
                 | Unit | Integration | Property | Fuzz |: restore it {rule}"
            )]
        );
        assert_eq!(
            breaker("no crate"),
            [format!(
                "crates/:0:0: holds no crate, and the test kinds' rule reads them: nothing to read \
                 is no pass (\u{a7}10) {rule}"
            )]
        );
        let unread = breaker("a crate's file that does not lex");
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert!(
            unread[0].starts_with("crates/atomos-a/src/test.rs:0:0: is no Rust the rule can read"),
            "{unread:?}"
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (the shell's false
    /// answers: a model's library that holds the app's name, a test in a
    /// comment, a target in a directory of its own). Oracle: specification
    /// -- the inventory's four kinds, read from the tokens.
    #[test]
    fn the_inventory_answers_where_the_shell_s_substrings_did_not() {
        let mut tree = Tree::new();
        for (path, text) in [
            ("crates/atomos-a/src/lib.rs", "// #[test] proptest!\n"),
            ("crates/atomos-a/tests/window/main.rs", "fn main() {}\n"),
            ("crates/atomos-a-model/src/lib.rs", "fn f() {}\n"),
            ("crates/atomos-a/README.md", "#[test]\n"),
            ("crates/README.md", "#[test]\n"),
            ("fuzz/targets/read.rs", "use atomos_a_model::read;\n"),
            ("fuzz/targets/broken.rs", "fn f() { \"open }\n"),
        ] {
            tree.insert(path, text);
        }
        let (crates, unread) = inventory(&tree);
        assert_eq!(
            crates.get("atomos-a").cloned(),
            Some([
                None,
                Some("crates/atomos-a/tests/window/main.rs".to_owned()),
                None,
                None
            ])
        );
        assert_eq!(
            crates.get("atomos-a-model").cloned(),
            Some([None, None, None, Some("fuzz/targets/read.rs".to_owned())])
        );
        assert_eq!(crates.len(), 2);
        let unread: Vec<&str> = unread.iter().map(|finding| finding.path.as_str()).collect();
        assert_eq!(unread, ["fuzz/targets/broken.rs"]);
    }

    /// Verifies: REQ-CI-42.
    ///
    /// REQ-CI-42, roadmap M3.82. Technique: partition (a crate
    /// under a flat domain, under a component, and a place's own file).
    /// Oracle: specification (a crate is read by its folder under its
    /// place, as it is read flat).
    /// After the move, each crate is inventoried by its folder's name, its
    /// kinds read from its paths under its place.
    #[test]
    fn the_inventory_reads_each_crate_under_its_place() {
        let mut tree = Tree::new();
        for (path, text) in [
            (
                "crates/desktop/apps/a/atomos-a/src/lib.rs",
                "#[test]\nfn t() {}\n",
            ),
            (
                "crates/desktop/apps/a/atomos-a/tests/window/main.rs",
                "fn main() {}\n",
            ),
            ("crates/foundation/atomos-b/src/lib.rs", "fn f() {}\n"),
            ("crates/foundation/README.md", "#[test]\n"),
            ("fuzz/targets/read.rs", "use atomos_b::read;\n"),
        ] {
            tree.insert(path, text);
        }
        let (crates, unread) = inventory(&tree);
        assert_eq!(unread, []);
        assert_eq!(
            crates,
            [
                (
                    "atomos-a".to_owned(),
                    [
                        Some("crates/desktop/apps/a/atomos-a/src/lib.rs".to_owned()),
                        Some("crates/desktop/apps/a/atomos-a/tests/window/main.rs".to_owned()),
                        None,
                        None
                    ]
                ),
                (
                    "atomos-b".to_owned(),
                    [None, None, None, Some("fuzz/targets/read.rs".to_owned())]
                ),
            ]
            .into_iter()
            .collect()
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: metamorphic. Oracle: invariant
        /// -- a file added under a crate's `benches/` that holds every kind
        /// of test changes nothing the rule finds, being none of the four
        /// kinds' places but for its property test, which the crate's row
        /// already says.
        #[test]
        fn a_crate_s_table_is_found_alike_with_a_file_beside_its_tests(
            unit in any::<bool>(),
            property in any::<bool>(),
            name in "[a-z]{1,8}",
        ) {
            let mut tree = Tree::new();
            let cell = |has: bool| if has { "yes" } else { "no -- none" };
            tree.insert(
                super::TABLE,
                format!(
                    "| Crate | Unit | Integration | Property | Fuzz |\n| --- | --- | --- | --- | --- |\n\
                     | atomos-a | {} | no -- none | {} | no -- none |\n",
                    cell(unit),
                    cell(property)
                ),
            );
            let mut source = String::new();
            if unit {
                source.push_str("#[test]\nfn f() {}\n");
            }
            if property {
                source.push_str("proptest::proptest! {}\n");
            }
            tree.insert("crates/atomos-a/src/lib.rs", source);
            let before = check(&tree);
            prop_assert_eq!(&before, &Vec::new());
            tree.insert(
                format!("crates/atomos-a/benches/{name}.rs"),
                if property { "#[test]\nfn f() {}\nproptest! {}\n" } else { "#[test]\nfn f() {}\n" },
            );
            prop_assert_eq!(check(&tree), before);
        }

        /// Verifies: REQ-CI-42. Technique: property. Oracle: invariant --
        /// any page is read without a panic, each finding at a line it
        /// has.
        #[test]
        fn any_page_is_read_and_found_only_at_its_own_lines(text in "[a-z|\\- \n]{0,300}") {
            let mut tree = Tree::new();
            tree.insert(
                super::TABLE,
                format!("| Crate | Unit | Integration | Property | Fuzz |\n{text}"),
            );
            tree.insert("crates/atomos-a/src/lib.rs", "");
            let lines = text.lines().count() + 1;
            for finding in check(&tree) {
                prop_assert_eq!(finding.path.as_str(), super::TABLE);
                prop_assert!(finding.line <= lines, "{}", finding);
            }
        }
    }
}
