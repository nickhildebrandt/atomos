// SPDX-License-Identifier: Apache-2.0

//! C-TEST-35 (CONTRIBUTING.md §5d rule 35, §7): a timeout is a category --
//! one of `atomos_testkit::timeout::Timeout`'s, named for what a test waits
//! for -- never a literal.
//!
//! A literal duration a test writes -- `Duration::from_secs(30)`, any of
//! `Duration`'s constructors from a count (`from_nanos` to `from_weeks`,
//! `from_secs_f32`, `from_secs_f64`) given numbers and the arithmetic
//! between them alone, `60 * 5`, its path written with `std::time::` or
//! `core::time::` or without -- is one of three things:
//!
//! - a pause the test makes, the whole start of what it hands to a
//!   `sleep(...)`: passed over, the pause being the subject of §5d rule 44
//!   (C-TEST-44);
//! - a timeout, a bound whose end fails the test: found, since a timeout is
//!   a category;
//! - the test's subject -- a duration handed to the code under test, a time
//!   computed with, a window whose end is what the test expects, a bound
//!   asserted on what the code took -- listed in `ci/test-durations.tsv`
//!   by its file and the literal as rustfmt writes it, with why.
//!
//! The list and the code are held to each other both ways (class P,
//! positive: the list is what the tests write): a literal its file's row
//! does not name is found where it is written, and a row whose file's
//! tests write its literal no more is found on its line, so that the list
//! only shrinks. A row covers its literal each time its file writes it.
//!
//! What a test is, is the crate's one reading ([`TestCode`]): a file the
//! compiler compiles only into a test -- under a crate's `tests/`,
//! `benches/` or `examples/`, one that says `#![cfg(test)]` of itself, one
//! every declaration of which passes a test's `cfg`, as the `tests.rs` a
//! `#[cfg(test)] mod tests;` takes -- and, in a product's file, an item
//! under `#[test]` or a test's `cfg` ([`is_test_attribute`]), read from
//! its tokens where it stands: a test module inline, a test function, a
//! constant only the tests compile, and what an attribute of such an item
//! is handed, a test case's arguments. A test's attribute marks its item
//! to its end ([`Reach`]): a `const`, `static`, `let`, `type` or `use` to
//! its `;` alone, whatever blocks its value holds; any other item to its
//! `;` or the end of its body, the first brace group outside the angles
//! of its generics, never a block a const generic argument is written in
//! (`impl Foo<{ N }> { .. }`). One on a field or a match's arm that ends
//! in no brace group marks the fields and arms after it too: the stricter
//! reading, never a literal of a test passed. A file's comments and the
//! insides of its string literals are no code, and a macro's tokens are
//! code, as they are to the compiler that expands them. `Duration` is the
//! standard library's, by that name: jiff's `SignedDuration` is a
//! calendar's arithmetic, never a wait's bound. `crates/atomos-testkit/src/
//! timeout.rs`, the categories' home, is passed over as a whole: its tests
//! hold each category to its value, written as a literal.
//!
//! The rows are read by the lists' one reader against the list's
//! declaration -- `path`, `the literal` and `why`, a debt's `until:` and
//! `row:` before the reason -- and their form, their debts and their
//! growth are the lists' rules' (C-LISTS-1, C-LISTS-2): a row that reader
//! refuses names nothing here, so that its literal is found as unlisted.

use std::collections::BTreeMap;

use atomos_tsv::declaration::{Column, declared};
use atomos_tsv::list::rows;

use crate::flat::{self, Delimiter, Spacing, Stream, Token};
use crate::syntax::{is_rust, is_test_attribute, lexed, place};
use crate::test_code::{CRATES, TestCode};
use crate::unsafety::{attribute, is_separator};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-TEST-35";

/// The list of the durations that are a test's subject.
const LIST: &str = "ci/test-durations.tsv";

/// The categories' home, whose tests hold each category to its value.
const CATEGORIES: &str = "crates/atomos-testkit/src/timeout.rs";

/// The columns the list declares, which its rows are read by.
const COLUMNS: [&str; 3] = ["path", "the literal", "why"];

/// `Duration`'s constructors from a count of a unit.
const CONSTRUCTORS: &[&str] = &[
    "from_nanos",
    "from_micros",
    "from_millis",
    "from_secs",
    "from_mins",
    "from_hours",
    "from_days",
    "from_weeks",
    "from_secs_f32",
    "from_secs_f64",
];

/// The operators a literal's arithmetic is written with.
const OPERATORS: &[char] = &['+', '-', '*', '/', '%'];

/// What a file that writes a literal duration holds in its text: no file
/// without it is lexed.
const WRITTEN: &[u8] = b"Duration::from_";

/// A literal duration a test writes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Literal {
    /// Its line, from one.
    line: usize,
    /// Its column, from one.
    column: usize,
    /// Its text as rustfmt writes it: `Duration::from_secs(60 * 5)`.
    text: String,
}

/// The list's rows, by their file and literal.
type Rows = BTreeMap<(String, String), Listed>;

/// A row of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Listed {
    /// Its line in the list, from one.
    line: usize,
    /// Whether its file's tests write its literal.
    covers: bool,
}

/// The rule's findings in `tree`.
fn check(tree: &Tree) -> Vec<Finding> {
    // A list the rule cannot read is one cause: its literals are not said
    // one by one beside it.
    let (mut listed, mut findings) = match tree.file(LIST).map(read_list) {
        Some(Ok(read)) => read,
        Some(Err(unread)) => return vec![unread],
        None => (BTreeMap::new(), Vec::new()),
    };
    let code = TestCode::of(tree);
    for (path, bytes) in tree.under(&[CRATES]) {
        if !is_rust(path) || path == CATEGORIES || !contains(bytes, WRITTEN) {
            continue;
        }
        let whole = code.is_test_code(path);
        if !whole && !code.is_product(path) {
            continue;
        }
        let tokens = match lexed(path, bytes, ID) {
            Ok((_, tokens)) => tokens,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        for literal in literals(tokens.stream(), whole) {
            match listed.get_mut(&(path.to_owned(), literal.text.clone())) {
                Some(row) => row.covers = true,
                None => findings.push(Finding {
                    path: path.to_owned(),
                    line: literal.line,
                    column: literal.column,
                    rule: ID,
                    message: format!(
                        "writes {}, a literal duration in a test that {LIST} does not list for \
                         this file: a timeout is one of atomos_testkit::timeout::Timeout's \
                         categories, named for what is waited for; a duration that is the \
                         test's subject is listed there by its file and literal, with why",
                        literal.text
                    ),
                }),
            }
        }
    }
    for ((path, text), row) in &listed {
        if !row.covers {
            findings.push(Finding {
                path: LIST.to_owned(),
                line: row.line,
                column: 0,
                rule: ID,
                message: format!(
                    "lists {text} in {path}, which no test of that file writes -- a pause, the \
                     product's code and another spelling are none: take the row out, the list \
                     only shrinks"
                ),
            });
        }
    }
    findings
}

/// The list's rows by their file and literal, each its line, with the
/// findings of a second row of one literal in one file; or the finding
/// that the rule cannot read the list.
fn read_list(bytes: &[u8]) -> Result<(Rows, Vec<Finding>), Finding> {
    let finding = |line: usize, message: String| Finding {
        path: LIST.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Err(finding(
            0,
            "is no UTF-8 text, so no duration of a test is listed: write the list as text"
                .to_owned(),
        ));
    };
    let declaration = declared(text, false).ok().filter(|declaration| {
        declaration.columns == COLUMNS.map(|name| Column::Named(name.to_owned()))
    });
    let Some(declaration) = declaration else {
        return Err(finding(
            0,
            "does not declare the columns path, the literal and why, by which the rule reads \
             its rows: write `# kind: data` and `# columns:<TAB>path<TAB>the literal<TAB>why` \
             before its first row"
                .to_owned(),
        ));
    };
    let mut listed = Rows::new();
    let mut findings = Vec::new();
    // A row the lists' reader refuses is the lists' rule's to say.
    let (read, _) = rows(text, &declaration);
    for row in read {
        // The subject is the path and the literal, a tab between: the
        // declared columns the reader joins.
        let path = row.first.as_str();
        let literal = row.subject.get(path.len() + 1..).unwrap_or_default();
        let key = (path.to_owned(), literal.to_owned());
        if let Some(first) = listed.get(&key) {
            findings.push(finding(
                row.line,
                format!(
                    "lists {literal} in {path} a second time, beside line {}: one row covers \
                     each time the file writes it; keep one of the two, the debt where either \
                     is one",
                    first.line
                ),
            ));
            continue;
        }
        listed.insert(
            key,
            Listed {
                line: row.line,
                covers: false,
            },
        );
    }
    Ok((listed, findings))
}

/// Whether `haystack` holds `needle`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Every literal duration `tokens` write in a test's code -- all of them
/// where the file is test code as a `whole`, else those within an item a
/// test's attribute stands on -- but those a `sleep` is handed.
fn literals(tokens: Stream<'_>, whole: bool) -> Vec<Literal> {
    let mut found = Vec::new();
    // Each group to read: its tokens, whether they are a test's, and
    // whether they are what a `sleep(...)` is handed.
    let mut open: Vec<(Vec<Token<'_>>, bool, bool)> =
        vec![(tokens.into_iter().collect(), whole, false)];
    while let Some((stream, mut tested, paused)) = open.pop() {
        // Whether the item to come is a test's, by the run of attributes
        // before it: a test's among them marks it, until its `;` or its
        // body's end (`reach`); `angles` counts the `<` of its generics
        // still open, within which a brace group is an argument's block.
        let mut testing = false;
        let mut reach = Reach::Body;
        let mut angles = 0_usize;
        let mut at = 0;
        while at < stream.len() {
            if attribute(&stream, at).is_some() {
                // The run's inner attributes say what the group around them
                // is, its outer ones what the item after them is: a `//!`
                // stands as an inner `doc` before a file's first item.
                let (mut inner_test, mut outer_test) = (false, false);
                let mut bodies = Vec::new();
                while let Some((inner, body)) = attribute(&stream, at) {
                    let test = is_test_attribute(&body);
                    if inner {
                        inner_test |= test;
                    } else {
                        outer_test |= test;
                    }
                    bodies.push(body);
                    at += if inner { 3 } else { 2 };
                }
                tested |= inner_test;
                testing = outer_test;
                reach = Reach::of(&stream, at);
                angles = 0;
                // What an attribute is handed is code of what it stands on:
                // a test case's arguments, `#[case(Duration::from_secs(5))]`.
                open.extend(
                    bodies
                        .into_iter()
                        .map(|body| (body, tested || testing, false)),
                );
                continue;
            }
            if let Some((literal, after)) = duration(&stream, at) {
                if (tested || testing) && !(paused && at == 0) {
                    found.push(literal);
                }
                at = after;
                continue;
            }
            match &stream[at] {
                Token::Group(group) => {
                    let handed_to_sleep = group.delimiter() == Delimiter::Parenthesis
                        && at
                            .checked_sub(1)
                            .and_then(|before| stream.get(before))
                            .is_some_and(
                                |before| matches!(before, Token::Ident(word) if word == "sleep"),
                            );
                    open.push((
                        group.stream().into_iter().collect(),
                        tested || testing,
                        handed_to_sleep,
                    ));
                    if group.delimiter() == Delimiter::Brace && reach == Reach::Body && angles == 0
                    {
                        testing = false;
                    }
                }
                Token::Punct(punct) => match punct.as_char() {
                    ';' => testing = false,
                    '<' => angles += 1,
                    // An arrow's or a match arm's `>` closes no generics.
                    '>' if !is_joined(&stream, at, &['-', '=']) => {
                        angles = angles.saturating_sub(1);
                    }
                    _ => {}
                },
                Token::Ident(_) | Token::Literal(_) => {}
            }
            at += 1;
        }
    }
    found.sort_by_key(|literal| (literal.line, literal.column));
    found
}

/// How far a test's attribute reaches over the item it stands on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// To the item's `;` alone: a `const`, `static`, `let`, `type` or
    /// `use`, whose value may hold a block of its own.
    Semicolon,
    /// To the item's `;` or the end of its body, the first brace group
    /// outside its generics' angles: a function, a module, an `impl` and
    /// every other item, a field and a match's arm.
    Body,
}

impl Reach {
    /// The reach of the item that starts at `at` of `stream`, its
    /// visibility read past.
    fn of(stream: &[Token<'_>], at: usize) -> Self {
        let word = |index: usize| match stream.get(index) {
            Some(Token::Ident(word)) => Some(word.as_str()),
            _ => None,
        };
        let mut start = at;
        if word(start) == Some("pub") {
            start += 1;
            if matches!(stream.get(start), Some(Token::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
            {
                start += 1;
            }
        }
        match word(start) {
            // `const fn`, `const unsafe fn`, `const async fn` and `const
            // extern fn` are functions.
            Some("const") => match word(start + 1) {
                Some("fn" | "unsafe" | "async" | "extern") => Self::Body,
                _ => Self::Semicolon,
            },
            Some("static" | "let" | "type" | "use") => Self::Semicolon,
            _ => Self::Body,
        }
    }
}

/// Whether the punctuation at `at` of `stream` is joined to one of
/// `before`, the token before it: the `>` of `->` and `=>`.
fn is_joined(stream: &[Token<'_>], at: usize, before: &[char]) -> bool {
    at.checked_sub(1)
        .and_then(|index| stream.get(index))
        .is_some_and(|token| {
            matches!(token, Token::Punct(punct) if punct.spacing() == Spacing::Joint && before.contains(&punct.as_char()))
        })
}

/// The literal duration `stream` writes from `at` on, with where its
/// tokens end: `Duration::<constructor>(<number> [<operator> <number>]..)`,
/// `std::time::` or `core::time::` before it or nothing.
fn duration(stream: &[Token<'_>], at: usize) -> Option<(Literal, usize)> {
    let word = |index: usize, expected: &[&str]| matches!(stream.get(index), Some(Token::Ident(word)) if expected.iter().any(|one| word == one));
    let start = if word(at, &["std", "core"])
        && is_separator(stream, at + 1)
        && word(at + 3, &["time"])
        && is_separator(stream, at + 4)
    {
        at + 6
    } else {
        at
    };
    if !word(start, &["Duration"]) || !is_separator(stream, start + 1) {
        return None;
    }
    let Some(Token::Ident(constructor)) = stream.get(start + 3) else {
        return None;
    };
    let constructor = constructor.as_str();
    if !CONSTRUCTORS.contains(&constructor) {
        return None;
    }
    let Some(Token::Group(argument)) = stream.get(start + 4) else {
        return None;
    };
    if argument.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let argument = arithmetic(argument.stream())?;
    let (line, column) = place(stream[at].span());
    Some((
        Literal {
            line,
            column,
            text: format!("Duration::{constructor}({argument})"),
        },
        start + 5,
    ))
}

/// `tokens` as rustfmt writes them, where they are numbers and the
/// operators between them alone: `60 * 5`.
fn arithmetic(tokens: Stream<'_>) -> Option<String> {
    let mut written = Vec::new();
    for (index, token) in tokens.into_iter().enumerate() {
        let fits = match &token {
            // A number, as syn reads the literal proc-macro2 lexes anew
            // from its text.
            Token::Literal(_) if index % 2 == 0 => {
                matches!(
                    syn::parse2::<syn::Lit>(flat::rebuilt([token])),
                    Ok(syn::Lit::Int(_) | syn::Lit::Float(_))
                )
            }
            Token::Punct(punct) if index % 2 == 1 => {
                OPERATORS.contains(&punct.as_char()) && punct.spacing() == Spacing::Alone
            }
            _ => false,
        };
        if !fits {
            return None;
        }
        written.push(token.to_string());
    }
    (written.len() % 2 == 1).then(|| written.join(" "))
}

/// A test's file that waits 30 s on a literal.
const WAITS: &str = "fn waits(r: R) {\n    r.recv_timeout(Duration::from_secs(30));\n}\n";

/// C-TEST-35.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every literal duration a test writes is a pause or a duration ci/test-durations.tsv \
            lists for its file as the test's subject, never a timeout, and every row of the list \
            a literal its file's tests write",
    // A timeout never a literal, the half of rule 35 a reading holds (the
    // shell's `check_test_durations` held it before this port).
    verifies: &["C-WAITS-2"],
    // A table matched to the tree (decision 0279's classes), both ways, as
    // C-TEST-44's.
    class: Class::Positive,
    // Whether a file is test code rests on the module that declares it,
    // and a row on the file it names: the tree's reach, as C-TEST-44's.
    reach: crate::Reach::Tree,
    places: &[LIST, CRATES],
    set: Set::Lint,
    reads: crate::Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a literal timeout in a crate's tests",
            files: &[("crates/a/tests/t.rs", WAITS)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/tests/t.rs",
                line: 2,
                says: "writes Duration::from_secs(30), a literal duration in a test that ci/test-durations.tsv does not list for this file: a timeout is one of",
            }]),
        },
        Breaker {
            name: "a literal timeout in the tests of a crate in its domain's folder",
            files: &[("crates/foundation/atomos-b/tests/t.rs", WAITS)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/foundation/atomos-b/tests/t.rs",
                line: 2,
                says: "writes Duration::from_secs(30), a literal duration in a test that ci/test-durations.tsv does not list for this file: a timeout is one of",
            }]),
        },
        Breaker {
            name: "a literal in the test module of a library's file",
            files: &[(
                "crates/a/src/lib.rs",
                "fn f() {}\n#[cfg(test)]\nmod tests {\n    fn waits(r: R) {\n        \
                 r.recv_timeout(std::time::Duration::from_millis(60 * 5));\n    }\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/src/lib.rs",
                line: 5,
                says: "writes Duration::from_millis(60 * 5), a literal duration in a test that ci/test-durations.tsv does not list for this file: a timeout is one of",
            }]),
        },
        Breaker {
            name: "a literal in the tests.rs a #[cfg(test)] mod tests; takes",
            files: &[
                (
                    "crates/a/src/task/mod.rs",
                    "fn f() {}\n#[cfg(test)]\nmod tests;\n",
                ),
                ("crates/a/src/task/tests.rs", WAITS),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/src/task/tests.rs",
                line: 2,
                says: "writes Duration::from_secs(30), a literal duration in a test that ci/test-durations.tsv does not list for this file: a timeout is one of",
            }]),
        },
        Breaker {
            name: "a literal in a file a test's #[path] module takes",
            files: &[
                (
                    "crates/a/src/lib.rs",
                    "#[cfg(all(test, unix))]\n#[path = \"cases/waits.rs\"]\nmod waits;\n",
                ),
                ("crates/a/src/cases/waits.rs", WAITS),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/src/cases/waits.rs",
                line: 2,
                says: "writes Duration::from_secs(30), a literal duration in a test that ci/test-durations.tsv does not list for this file: a timeout is one of",
            }]),
        },
        Breaker {
            name: "a literal under #[test] in a product's file, and in a macro's tokens",
            files: &[(
                "crates/a/src/lib.rs",
                "#[test]\nfn waits() {\n    assert!(r.recv_timeout(Duration::from_secs_f64(0.5)).is_ok());\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/src/lib.rs",
                line: 3,
                says: "writes Duration::from_secs_f64(0.5), a literal duration in a test that ci/test-durations.tsv does not list for this file: a timeout is one of",
            }]),
        },
        Breaker {
            name: "a row its file writes no more",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\tthe literal\twhy\ncrates/a/tests/t.rs\tDuration::from_secs(7)\ta file's age\n",
                ),
                ("crates/a/tests/t.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/test-durations.tsv",
                line: 3,
                says: "lists Duration::from_secs(7) in crates/a/tests/t.rs, which no test of that file writes -- a pause, the product's code and another spelling are none: take the",
            }]),
        },
        Breaker {
            name: "a row whose literal stands in its file's product code alone",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\tthe literal\twhy\ncrates/a/src/lib.rs\tDuration::from_secs(7)\ta file's age\n",
                ),
                (
                    "crates/a/src/lib.rs",
                    "const AGE: Duration = Duration::from_secs(7);\n#[cfg(test)]\nmod tests {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/test-durations.tsv",
                line: 3,
                says: "lists Duration::from_secs(7) in crates/a/src/lib.rs, which no test of that file writes -- a pause, the product's code and another spelling are none: take the",
            }]),
        },
        Breaker {
            name: "a second row of one literal in one file",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\tthe literal\twhy\ncrates/a/tests/t.rs\tDuration::from_secs(30)\ta lease\ncrates/a/tests/t.rs\tDuration::from_secs(30)\ta lease\n",
                ),
                ("crates/a/tests/t.rs", WAITS),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/test-durations.tsv",
                line: 4,
                says: "lists Duration::from_secs(30) in crates/a/tests/t.rs a second time, beside line 3: one row covers each time the file writes it; keep one of the two, the debt",
            }]),
        },
        Breaker {
            name: "a list of other columns",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\twhy\ncrates/a/tests/t.rs\ta lease\n",
                ),
                ("crates/a/tests/t.rs", WAITS),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/test-durations.tsv",
                line: 0,
                says: "does not declare the columns path, the literal and why, by which the rule reads its rows: write `# kind: data` and `# columns:<TAB>path<TAB>the",
            }]),
        },
        Breaker {
            name: "a row without its reason, which lists nothing",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\tthe literal\twhy\ncrates/a/tests/t.rs\tDuration::from_secs(30)\n",
                ),
                ("crates/a/tests/t.rs", WAITS),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/tests/t.rs",
                line: 2,
                says: "writes Duration::from_secs(30), a literal duration in a test that ci/test-durations.tsv does not list for this file: a timeout is one of",
            }]),
        },
        Breaker {
            name: "a test's file with a literal that is no Rust",
            files: &[(
                "crates/a/tests/t.rs",
                "fn waits() { Duration::from_secs(30); \"open }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/tests/t.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 39: cannot parse string into token stream; the compiler refuses it too)",
            }]),
        },
        Breaker {
            name: "a hexadecimal count, every operator, and a sleep handed more than a pause",
            files: &[(
                "crates/a/tests/t.rs",
                "fn f() {\n    g(Duration::from_nanos(0x1_2345_6789));\n    \
                 g(Duration::from_mins(10 + 200 * 75 / 60 % 7 - 1));\n    \
                 sleep(x + Duration::from_millis(5));\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 2,
                    says: "writes Duration::from_nanos(0x1_2345_6789), a literal duration in a test that ci/test-durations.tsv does not list for this file: a timeout is one of",
                },
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 3,
                    says: "writes Duration::from_mins(10 + 200 * 75 / 60 % 7 - 1), a literal duration in a test that ci/test-durations.tsv does not list for this file: a timeout is one",
                },
                Expected {
                    path: "crates/a/tests/t.rs",
                    line: 4,
                    says: "writes Duration::from_millis(5), a literal duration in a test that ci/test-durations.tsv does not list for this file: a timeout is one of",
                },
            ]),
        },
        Breaker {
            name: "a test's constant whose value holds a block, and a test's impl of a const \
                   generic argument",
            files: &[(
                "crates/a/src/lib.rs",
                "#[cfg(test)]\npub(crate) const D: Duration = { X }.saturating_add(Duration::from_secs(30));\n\
                 #[cfg(test)]\nimpl Foo<{ N }> {\n    fn f() { g(Duration::from_secs(4)) }\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/a/src/lib.rs",
                    line: 2,
                    says: "writes Duration::from_secs(30), a literal duration in a test that ci/test-durations.tsv does not list for this file: a timeout is one of",
                },
                Expected {
                    path: "crates/a/src/lib.rs",
                    line: 5,
                    says: "writes Duration::from_secs(4), a literal duration in a test that ci/test-durations.tsv does not list for this file: a timeout is one of",
                },
            ]),
        },
        Breaker {
            name: "a test case's argument in its attribute",
            files: &[(
                "crates/a/src/lib.rs",
                "#[rstest]\n#[case(Duration::from_secs(5))]\n#[test]\nfn waits(#[case] bound: Duration) {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/src/lib.rs",
                line: 2,
                says: "writes Duration::from_secs(5), a literal duration in a test that ci/test-durations.tsv does not list for this file: a timeout is one of",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a subject listed, a debt's columns beside it, a pause and the categories' home",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\tthe literal\twhy\n\
                     crates/a/tests/t.rs\tDuration::from_hours(47 + 24 * 3)\ta file's age\n\
                     crates/a/src/task/tests.rs\tDuration::from_mins(3)\tuntil: 2027-01-31\trow: M0.162\thow long a job ran\n",
                ),
                (
                    "crates/a/tests/t.rs",
                    "fn ages() {\n    age(Duration::from_hours(47 + 24 * 3));\n    \
                     age(std::time::Duration::from_hours(47+24*3));\n    \
                     std::thread::sleep(Duration::from_millis(5));\n    \
                     sleep(core::time::Duration::from_millis(5) * 2);\n}\n",
                ),
                ("crates/a/src/task/mod.rs", "#[cfg(test)]\nmod tests;\n"),
                (
                    "crates/a/src/task/tests.rs",
                    "fn ran() {\n    said(Duration::from_mins(3));\n}\n",
                ),
                (
                    CATEGORIES,
                    "#[cfg(test)]\nmod tests {\n    fn answer() {\n        \
                     assert_eq!(Timeout::Answer.duration(), Duration::from_secs(30));\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a product's literals, and a test's durations that are no literal",
            files: &[
                (
                    "crates/a/src/lib.rs",
                    "const AGE: Duration = Duration::from_secs(7);\n\
                     #[cfg(any(test, feature = \"kms\"))]\nconst KMS: Duration = Duration::from_secs(8);\n\
                     #[cfg(not(test))]\nconst OFF: Duration = Duration::from_secs(9);\n\
                     #[cfg(test)]\nmod tests {\n    // Duration::from_secs(30) in a comment\n    \
                     const SAID: &str = \"Duration::from_secs(30)\";\n    \
                     fn waits(n: u64) {\n        \
                     r.recv_timeout(Duration::from_secs(n));\n        \
                     r.recv_timeout(Duration::from_secs(-1));\n        \
                     r.recv_timeout(Duration::from_secs(1 2));\n        \
                     r.recv_timeout(Duration::from_secs(N * 2));\n        \
                     r.recv_timeout(Duration::new(30, 0));\n        \
                     r.recv_timeout(Duration::MAX);\n        \
                     let ways = [1, 2].map(Duration::from_secs);\n        \
                     m!(Duration::<u64>::from_secs(30), Duration::from_secs[30]);\n        \
                     r.recv_timeout(Timeout::Answer.duration());\n    }\n}\n",
                ),
                ("crates/a/README.md", "Duration::from_secs(30)\n"),
                ("crates/a/notes.rs", "fn f() { Duration::from_secs(30); }\n"),
                (
                    "crates/a/tests/t.rs",
                    "fn f() { at.checked_add(jiff::SignedDuration::from_hours(1)); }\n",
                ),
                (
                    "crates/b/src/lib.rs",
                    "//! A crate.\n#[cfg(test)]\nuse x as _;\nconst C: Duration = Duration::from_secs(3);\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "no list and no literal",
            files: &[("crates/a/src/lib.rs", "fn f() {}\n")],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{CONSTRUCTORS, RULE, WAITS};
    use crate::Tree;

    /// The list's header, as `ci/test-durations.tsv` declares it.
    const HEADER: &str = "# kind: data\n# columns:\tpath\tthe literal\twhy\n";

    /// What the rule says of `tree`, a line each.
    fn said_of(tree: &Tree) -> Vec<String> {
        (RULE.check)(tree).iter().map(ToString::to_string).collect()
    }

    /// What the rule says of the breaker named `name`.
    fn said(name: &str) -> Vec<String> {
        let case = RULE
            .breakers
            .all()
            .iter()
            .find(|case| case.name == name)
            .unwrap_or_else(|| panic!("no breaker '{name}'"));
        said_of(&case.tree())
    }

    /// The finding of an unlisted `literal` at `place` of `path`.
    fn unlisted(path: &str, place: &str, literal: &str) -> String {
        format!(
            "{path}:{place}: writes {literal}, a literal duration in a test that \
             ci/test-durations.tsv does not list for this file: a timeout is one of \
             atomos_testkit::timeout::Timeout's categories, named for what is waited for; a \
             duration that is the test's subject is listed there by its file and literal, with \
             why (C-TEST-35)"
        )
    }

    /// Verifies: REQ-CI-547. Technique: partition and syntax testing --
    /// each place test code is: a crate's `tests/`, in `crates/` itself or
    /// in its domain's folder (roadmap M3.82), an inline test module,
    /// the `tests.rs` a `#[cfg(test)] mod tests;` takes (train F's split of
    /// `crates/atomos-ci/src/task.rs`), a file a test's `#[path]` module
    /// takes, a `#[test]` function of a product's file and a test case's
    /// attribute; and each form of a count: a float, a hexadecimal number,
    /// every operator, a prefixed path, a sleep handed more than a pause.
    /// Oracle: specification (§5d rule 35; the module graph as the compiler
    /// resolves it), each literal said once at its place, in rustfmt's
    /// spelling.
    #[test]
    fn a_literal_is_found_wherever_the_compiler_compiles_it_into_a_test() {
        assert_eq!(
            said("a literal timeout in a crate's tests"),
            [unlisted(
                "crates/a/tests/t.rs",
                "2:20",
                "Duration::from_secs(30)"
            )]
        );
        assert_eq!(
            said("a literal timeout in the tests of a crate in its domain's folder"),
            [unlisted(
                "crates/foundation/atomos-b/tests/t.rs",
                "2:20",
                "Duration::from_secs(30)"
            )]
        );
        assert_eq!(
            said("a literal in the test module of a library's file"),
            [unlisted(
                "crates/a/src/lib.rs",
                "5:24",
                "Duration::from_millis(60 * 5)"
            )]
        );
        assert_eq!(
            said("a literal in the tests.rs a #[cfg(test)] mod tests; takes"),
            [unlisted(
                "crates/a/src/task/tests.rs",
                "2:20",
                "Duration::from_secs(30)"
            )]
        );
        assert_eq!(
            said("a literal in a file a test's #[path] module takes"),
            [unlisted(
                "crates/a/src/cases/waits.rs",
                "2:20",
                "Duration::from_secs(30)"
            )]
        );
        assert_eq!(
            said("a literal under #[test] in a product's file, and in a macro's tokens"),
            [unlisted(
                "crates/a/src/lib.rs",
                "3:28",
                "Duration::from_secs_f64(0.5)"
            )]
        );
        assert_eq!(
            said("a hexadecimal count, every operator, and a sleep handed more than a pause"),
            [
                unlisted(
                    "crates/a/tests/t.rs",
                    "2:7",
                    "Duration::from_nanos(0x1_2345_6789)"
                ),
                unlisted(
                    "crates/a/tests/t.rs",
                    "3:7",
                    "Duration::from_mins(10 + 200 * 75 / 60 % 7 - 1)"
                ),
                unlisted("crates/a/tests/t.rs", "4:15", "Duration::from_millis(5)"),
            ]
        );
        assert_eq!(
            said(
                "a test's constant whose value holds a block, and a test's impl of a const \
                 generic argument"
            ),
            [
                unlisted("crates/a/src/lib.rs", "2:53", "Duration::from_secs(30)"),
                unlisted("crates/a/src/lib.rs", "5:16", "Duration::from_secs(4)"),
            ]
        );
        assert_eq!(
            said("a test case's argument in its attribute"),
            [unlisted(
                "crates/a/src/lib.rs",
                "2:8",
                "Duration::from_secs(5)"
            )]
        );
    }

    /// Verifies: REQ-CI-547. Technique: fault injection, partitioned -- a
    /// row of nothing, a row of a literal the product writes, a second row
    /// of one literal, a row the lists' reader refuses, a list of other
    /// columns, a list that is no text, a file that is no Rust. Oracle:
    /// specification (§5d rule 35: the list only shrinks; one finding for
    /// one cause).
    #[test]
    fn a_row_that_covers_nothing_and_a_list_or_file_the_rule_cannot_read_are_each_said() {
        let stale = "ci/test-durations.tsv:3:0: lists Duration::from_secs(7) in \
                     crates/a/tests/t.rs, which no test of that file writes -- a pause, the \
                     product's code and another spelling are none: take the row out, the list \
                     only shrinks (C-TEST-35)";
        assert_eq!(said("a row its file writes no more"), [stale]);
        assert_eq!(
            said("a row whose literal stands in its file's product code alone"),
            [stale.replace("crates/a/tests/t.rs", "crates/a/src/lib.rs")]
        );
        assert_eq!(
            said("a second row of one literal in one file"),
            [
                "ci/test-durations.tsv:4:0: lists Duration::from_secs(30) in crates/a/tests/t.rs \
              a second time, beside line 3: one row covers each time the file writes it; keep \
              one of the two, the debt where either is one (C-TEST-35)"
            ]
        );
        assert_eq!(
            said("a list of other columns"),
            [
                "ci/test-durations.tsv:0:0: does not declare the columns path, the literal and \
              why, by which the rule reads its rows: write `# kind: data` and `# \
              columns:<TAB>path<TAB>the literal<TAB>why` before its first row (C-TEST-35)"
            ]
        );
        // Columns of a figure and a key beside the three: no list the rule
        // reads either.
        let mut figured = Tree::new();
        figured.insert(
            "ci/test-durations.tsv",
            "# kind: data\n# columns:\tpath\t[lines:]\tthe literal\t#seconds\twhy\n"
                .as_bytes()
                .to_vec(),
        );
        assert_eq!(
            said_of(&figured),
            [
                "ci/test-durations.tsv:0:0: does not declare the columns path, the literal and \
              why, by which the rule reads its rows: write `# kind: data` and `# \
              columns:<TAB>path<TAB>the literal<TAB>why` before its first row (C-TEST-35)"
            ]
        );
        assert_eq!(
            said("a row without its reason, which lists nothing"),
            [unlisted(
                "crates/a/tests/t.rs",
                "2:20",
                "Duration::from_secs(30)"
            )]
        );
        let unread = said("a test's file with a literal that is no Rust");
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert!(
            unread[0].starts_with("crates/a/tests/t.rs:0:0: is no Rust the rule can read (")
                && unread[0].ends_with("; the compiler refuses it too) (C-TEST-35)"),
            "{unread:?}"
        );
        let mut binary = Tree::new();
        binary.insert("ci/test-durations.tsv", b"# kind: data\n\xff\n".to_vec());
        binary.insert("crates/a/tests/t.rs", WAITS);
        assert_eq!(
            said_of(&binary),
            [
                "ci/test-durations.tsv:0:0: is no UTF-8 text, so no duration of a test is listed: \
              write the list as text (C-TEST-35)"
            ]
        );
    }

    /// Verifies: REQ-CI-547. Technique: partition -- the tests as a whole
    /// by an inner `#![cfg(test)]`, an item a test's `cfg` stands on whose
    /// attribute run holds another, and the item after it, which is the
    /// product's again. Oracle: specification (the reference's `cfg`).
    #[test]
    fn a_test_s_attribute_marks_its_item_to_its_end_and_no_further() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/a/src/lib.rs",
            "mod inner {\n    #![cfg(test)]\n    const A: Duration = Duration::from_secs(1);\n}\n\
             #[doc = \"a constant\"]\n#[cfg(test)]\nconst B: Duration = Duration::from_secs(2);\n\
             const C: Duration = Duration::from_secs(3);\n\
             #[cfg(test)]\nfn d() { e(Duration::from_secs(4)) }\nfn f() { g(Duration::from_secs(5)) }\n",
        );
        assert_eq!(
            said_of(&tree),
            [
                unlisted("crates/a/src/lib.rs", "3:25", "Duration::from_secs(1)"),
                unlisted("crates/a/src/lib.rs", "7:21", "Duration::from_secs(2)"),
                unlisted("crates/a/src/lib.rs", "10:12", "Duration::from_secs(4)"),
            ]
        );
    }

    /// Verifies: REQ-CI-547. Technique: partition of an item's kinds by
    /// where a test's attribute stops -- a `const fn` and a `pub(crate)`
    /// function with an arrow and a const generic argument end at their
    /// body; a `let` whose value holds blocks, a `pub static` and a `type`
    /// at their `;`; a match arm's `=>` closes no generics. Oracle:
    /// specification (the reference's items; the product's literal after
    /// each item is never said).
    #[test]
    fn a_test_s_attribute_reaches_a_value_s_semicolon_and_a_body_s_end() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/a/src/lib.rs",
            "#[cfg(test)]\nconst fn a() -> Duration { Duration::from_secs(1) }\n\
             const B: Duration = Duration::from_secs(2);\n\
             #[cfg(test)]\npub(crate) fn c() -> Foo<{ N }> { d(Duration::from_secs(3)) }\n\
             fn e() { g(Duration::from_secs(4)) }\n\
             fn h() {\n    #[cfg(test)]\n    let i = if j { k } else { l }.max(Duration::from_secs(5));\n    \
             m(Duration::from_secs(6));\n    \
             match n {\n        #[cfg(test)]\n        O => { p(Duration::from_secs(7)) }\n        \
             _ => q(Duration::from_secs(8)),\n    }\n}\n\
             #[cfg(test)]\npub static R: Duration = { t }.max(Duration::from_secs(9));\n\
             #[cfg(test)]\ntype U = V<{ W }>;\nconst X: Duration = Duration::from_secs(10);\n",
        );
        assert_eq!(
            said_of(&tree),
            [
                unlisted("crates/a/src/lib.rs", "2:28", "Duration::from_secs(1)"),
                unlisted("crates/a/src/lib.rs", "5:37", "Duration::from_secs(3)"),
                unlisted("crates/a/src/lib.rs", "9:39", "Duration::from_secs(5)"),
                unlisted("crates/a/src/lib.rs", "13:18", "Duration::from_secs(7)"),
                unlisted("crates/a/src/lib.rs", "18:36", "Duration::from_secs(9)"),
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-547. Technique: property -- any constructor,
        /// any count, written with any spacing rustfmt would take out.
        /// Oracle: round trip -- the literal the rule says is the one its
        /// row is written as, and that row covers it.
        #[test]
        fn a_literal_s_row_is_its_text_as_rustfmt_writes_it(
            constructor in proptest::sample::select(CONSTRUCTORS),
            first in 0_u32..1_000_000,
            second in 1_u32..1_000,
            gap in " {0,3}",
        ) {
            let literal = format!("Duration::{constructor}({first} * {second})");
            let mut tree = Tree::new();
            tree.insert(
                "crates/a/tests/t.rs",
                // A constant, not a function: the property tests' names are
                // read from the text of a `proptest!` block (§7).
                format!("const D: Duration = Duration::{constructor}({gap}{first}{gap}*{gap}{second}{gap});\n"),
            );
            prop_assert_eq!(
                said_of(&tree),
                [unlisted("crates/a/tests/t.rs", "1:21", &literal)]
            );
            tree.insert(
                "ci/test-durations.tsv",
                format!("{HEADER}crates/a/tests/t.rs\t{literal}\tthe subject\n"),
            );
            prop_assert_eq!(said_of(&tree), Vec::<String>::new());
        }

        /// Verifies: REQ-CI-547. Technique: property (any text as a test's
        /// file and as the list). Oracle: invariant -- the rule answers
        /// with findings in the two files, and never panics.
        #[test]
        fn any_test_file_and_list_are_read_without_a_panic(
            code in ".{0,200}",
            list in ".{0,200}",
        ) {
            let mut tree = Tree::new();
            tree.insert("crates/a/tests/t.rs", format!("Duration::from_{code}"));
            tree.insert("ci/test-durations.tsv", format!("{HEADER}{list}"));
            for finding in (RULE.check)(&tree) {
                prop_assert!(
                    ["crates/a/tests/t.rs", "ci/test-durations.tsv"].contains(&finding.path.as_str()),
                    "{}",
                    finding
                );
            }
        }
    }
}
