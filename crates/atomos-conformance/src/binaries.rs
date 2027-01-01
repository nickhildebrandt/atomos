// SPDX-License-Identifier: Apache-2.0

//! §10: a test starts its own crate's binaries by `CARGO_BIN_EXE_<name>`
//! alone (decision 0144, point 2).
//!
//! The test steps run side by side, and a step whose build links a binary
//! anew replaces it under another step's test unseen: the runner sees a
//! crate's own binaries, as cargo names them to its tests, and no binary
//! of the test build's directory -- `target/debug`, coverage's
//! `llvm-cov-continuous` -- that a test names by its path. So no Rust file of
//! the crates names a path there: a string literal -- plain, raw, byte or
//! C, in code or in a macro's tokens, as the compiler reads it -- whose
//! value holds `target/debug/` or `llvm-cov-continuous` is a finding, but in a
//! source `ci/own-binaries.tsv` names with its reason, a source that names
//! such a path for another reason (the planner, which names each stage's
//! build directory and starts nothing from it). The list only shrinks: a
//! row whose source names none any more is a finding. The release build,
//! which the effect stage's acceptance tests start, is no test step's.
//!
//! It ports the shell's `check_own_binaries`, which matched the pattern
//! anywhere in a line of text. It differs where the text is not the code:
//! a comment, a doc comment among them, is prose and no path a program
//! uses, and is not read; a literal that writes the path with escapes is
//! read by its value; a finding is a literal's place, its line and column,
//! where the shell said a line; and an absent list, which the shell read
//! as an empty one, a source that does not lex, and a symbolic link among
//! the sources, which the shell's `grep -r` passed over, are findings.
//!
//! What it cannot see, said: a path assembled at run time -- `concat!`,
//! `format!`, `Path::join` of its parts -- which no reading of a literal
//! can refuse. The construction that makes the wrong state impossible is a
//! testkit locator over `CARGO_BIN_EXE_*` (measurement 0182), the one way a
//! test finds a binary; this rule stands until it does.

use crate::flat::{Delimiter, Group, Literal, Stream, Token};
use crate::listed::Listed;
use crate::syntax::{is_punct, is_rust, lexed, place};
use crate::unsafety::{links, unread};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-BINARIES-1";

/// The list of the sources that name such a path for another reason.
const LIST: &str = "ci/own-binaries.tsv";

/// How a row of the list is written, as a finding of a row without a
/// column says.
const FORM: &str =
    "the path of a source that names a path of the test build's directory, a tab, and why";

/// Where the Rust files held to the rule are.
const SOURCES: &[&str] = &["crates/"];

/// What the rule reads: the sources and the list.
const PLACES: &[&str] = &["crates/", LIST];

/// What a path of the test build's directory holds: the debug profile's
/// directory, and the coverage build's.
const BUILD_DIRECTORIES: [&str; 2] = ["target/debug/", "llvm-cov-continuous"];

/// The list of the cases, its header alone.
const HEADER: (&str, &str) = (LIST, "# Sources that name the test build's directory.\n");

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "no Rust source of the crates names a path of the test build's directory but those \
            ci/own-binaries.tsv names with their reasons, and the list names no other",
    verifies: &["REQ-CI-52"],
    // Measurement 0182 classes this a rule scan, with no construction it
    // can be replaced by today. The positive property it approximates: a
    // test locates its crate's binaries only through `CARGO_BIN_EXE_*`;
    // its positive form, a testkit locator that is the one way to find
    // one, is the testkit's to build (no lane named yet). What it holds
    // here is positive in part: the list of exceptions matched to the
    // sources, both ways.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[LIST],
    },
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a test that starts another crate's binary by its path in the test build's \
                   directory",
            files: &[
                HEADER,
                (
                    "crates/atomos-alpha/tests/a.rs",
                    "const OTHER: &str = \"target/debug/atomos-beta\";\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/a.rs",
                line: 1,
                says: "names a path of the test build's directory, target/debug/,",
            }]),
        },
        Breaker {
            name: "a listed source that names none any more",
            files: &[
                (LIST, "crates/atomos-alpha/tests/a.rs\tonce named one\n"),
                ("crates/atomos-alpha/tests/a.rs", "fn a() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/own-binaries.tsv",
                line: 1,
                says: "which names no path of the test build's directory any more",
            }]),
        },
        Breaker {
            name: "no crates to read",
            files: &[HEADER],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no Rust file to read",
            }]),
        },
        Breaker {
            name: "the coverage build's directory in a raw string in a macro's tokens",
            files: &[
                HEADER,
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "fn f() { run!(r#\"target/llvm-cov-continuous/debug/a\"#); }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "names a path of the test build's directory, llvm-cov-continuous, whose binaries a step built beside this one replaces unseen: a test starts its own crate's",
            }]),
        },
        Breaker {
            name: "the path written with an escape, in a byte string",
            files: &[
                HEADER,
                (
                    "crates/atomos-alpha/tests/a.rs",
                    "const A: &[u8] = b\"target/debug\\x2fatomos-beta\";\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/a.rs",
                line: 1,
                says: "names a path of the test build's directory, target/debug/,",
            }]),
        },
        Breaker {
            name: "a listed source without its reason",
            files: &[
                (LIST, "crates/atomos-alpha/tests/a.rs\n"),
                (
                    "crates/atomos-alpha/tests/a.rs",
                    "const A: &str = \"target/debug/a\";\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/own-binaries.tsv",
                line: 1,
                says: "lists crates/atomos-alpha/tests/a.rs without all of its columns",
            }]),
        },
        Breaker {
            name: "no list",
            files: &[("crates/atomos-alpha/tests/a.rs", "fn a() {}\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/own-binaries.tsv",
                line: 0,
                says: "is no file of the tree, and the rule reads its exceptions there",
            }]),
        },
        Breaker {
            name: "a source that does not lex",
            files: &[
                HEADER,
                ("crates/atomos-alpha/tests/a.rs", "fn a() { \"open }"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/a.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "the path in an array that begins with a word doc, which is no doc comment",
            files: &[
                HEADER,
                (
                    "crates/atomos-alpha/tests/a.rs",
                    "fn f(doc: &str) { cmd.args([doc, \"target/debug/atomos-beta\"]); }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/a.rs",
                line: 1,
                says: "names a path of the test build's directory, target/debug/,",
            }]),
        },
        Breaker {
            name: "a symbolic link to a Rust file",
            files: &[HEADER, ("crates/atomos-alpha/src/lib.rs", "fn a() {}\n")],
            links: &["crates/atomos-alpha/tests/linked.rs"],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/linked.rs",
                line: 0,
                says: "is a symbolic link, which the compiler follows and the rule does not",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a listed source, its own binary by CARGO_BIN_EXE, and the path in comments and \
                   other places",
            files: &[
                (
                    LIST,
                    "# header\ncrates/atomos-alpha/src/plan.rs\tnames each stage's build \
                     directory; starts nothing from it\n",
                ),
                (
                    "crates/atomos-alpha/src/plan.rs",
                    "const COVERAGE: &str = \"target/llvm-cov-continuous\";\n",
                ),
                (
                    "crates/atomos-alpha/tests/a.rs",
                    "// not target/debug/atomos-beta, which another step relinks\n\
                     /// Not `target/debug/atomos-alpha`.\n\
                     const OWN: &str = env!(\"CARGO_BIN_EXE_atomos-alpha\");\n\
                     const RELEASE: &str = \"target/release/atomos\";\n\
                     const C: char = '\"'; const D: &str = \"target/debu\";\n",
                ),
                (
                    "crates/atomos-alpha/data/notes.txt",
                    "target/debug/atomos-beta\n",
                ),
                (
                    "fuzz/targets/read.rs",
                    "const A: &str = \"target/debug/a\";\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the list's header alone",
            files: &[HEADER, ("crates/atomos-alpha/src/lib.rs", "fn a() {}\n")],
            links: &[],
        },
    ]),
};

/// The value of the string literal `literal` -- plain, raw, byte or C --
/// as the compiler reads it, a byte string's and a C string's as UTF-8,
/// lossily; none for a literal of another kind.
fn value<'a>(literal: &Literal<'a>) -> Option<&'a str> {
    literal.text_value().map(|(value, _)| value)
}

/// Whether `group`, after the tokens `before` it, is a doc comment's
/// attribute: `[doc ...]` after a `#`, or after the `#!` of an inner one --
/// an array or a macro's brackets that begin with a word `doc` are code.
fn is_doc(group: &Group<'_>, before: &[Token<'_>]) -> bool {
    let attribute = match before {
        [.., hash, bang] if is_punct(Some(bang), '!') => is_punct(Some(hash), '#'),
        [.., hash] => is_punct(Some(hash), '#'),
        [] => false,
    };
    attribute
        && group.delimiter() == Delimiter::Bracket
        && matches!(group.stream().into_iter().next(), Some(Token::Ident(word)) if word == "doc")
}

/// Every string literal of `tokens`, a file's read flat, whose value names
/// a path of the test build's directory, outside doc comments: its place,
/// and the directory it names.
fn named(tokens: Stream<'_>) -> Vec<((usize, usize), &'static str)> {
    let mut found = Vec::new();
    let mut open = vec![tokens];
    while let Some(stream) = open.pop() {
        let tokens: Vec<Token<'_>> = stream.into_iter().collect();
        for (at, token) in tokens.iter().enumerate() {
            match token {
                Token::Group(group) if !is_doc(group, &tokens[..at]) => {
                    open.push(group.stream());
                }
                Token::Literal(literal) => {
                    let at = place(literal.span());
                    if let Some(text) = value(literal)
                        && let Some(directory) = BUILD_DIRECTORIES
                            .into_iter()
                            .find(|directory| text.contains(directory))
                    {
                        found.push((at, directory));
                    }
                }
                _ => {}
            }
        }
    }
    found
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    if let Some(absent) = Listed::absent(tree, LIST, ID) {
        return vec![absent];
    }
    let (list, mut findings) = Listed::read(tree, LIST, 1, ID, FORM);
    findings.extend(links(tree, SOURCES, ID));
    findings.extend(unread(tree, ID));
    let mut kept = Vec::new();
    for (path, bytes) in tree.under(SOURCES).filter(|(path, _)| is_rust(path)) {
        let tokens = match lexed(path, bytes, ID) {
            Ok((_, tokens)) => tokens,
            Err(unlexed) => {
                findings.push(unlexed);
                continue;
            }
        };
        let found = named(tokens.stream());
        if found.is_empty() {
            continue;
        }
        if list.admits(&[path]) {
            kept.push(vec![path.to_owned()]);
            continue;
        }
        findings.extend(found.into_iter().map(|((line, column), directory)| Finding {
            path: path.to_owned(),
            line,
            column,
            rule: ID,
            message: format!(
                "names a path of the test build's directory, {directory}, whose binaries a step \
                 built beside this one replaces unseen: a test starts its own crate's binaries by \
                 CARGO_BIN_EXE_<name> alone (decision 0144); a source that names such a path for \
                 another reason goes on {LIST} with why"
            ),
        }));
    }
    findings.extend(list.unused(tree, &kept, ID, |key| {
        format!(
            "lists {}, which names no path of the test build's directory any more",
            key[0]
        )
    }));
    findings
}

#[cfg(test)]
mod tests {
    use super::{RULE, named, value};
    use crate::flat::{Token, Tokens};

    /// `text`, lexed and read flat.
    fn read(text: &str) -> Tokens {
        Tokens::lexed(text)
    }

    /// The findings of the breaker `case`, as they are said.
    fn said(case: usize) -> Vec<String> {
        (RULE.check)(&RULE.breakers.all()[case].tree())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Verifies: REQ-CI-52. Technique: partition. Oracle: specification.
    /// A literal is read by its value, whatever its kind; a literal that is
    /// no string has none.
    #[test]
    fn a_literal_is_read_by_its_value() {
        let valued = |text: &str| -> Option<String> {
            let tokens = read(text);
            let Some(Token::Literal(literal)) = tokens.stream().into_iter().next() else {
                panic!("{text} is a literal");
            };
            value(&literal).map(str::to_owned)
        };
        assert_eq!(valued("\"a\\x2fb\""), Some("a/b".to_owned()));
        assert_eq!(valued("r#\"a\"b\"#"), Some("a\"b".to_owned()));
        assert_eq!(valued("b\"a\\xffb\""), Some("a\u{fffd}b".to_owned()));
        assert_eq!(valued("c\"a/b\""), Some("a/b".to_owned()));
        assert_eq!(valued("'a'"), None);
        assert_eq!(valued("3"), None);
    }

    /// Verifies: REQ-CI-52. Technique: partition. Oracle: specification.
    /// The literals of code, of a macro's tokens and of an attribute are
    /// read; a doc comment's, written either way, is not.
    #[test]
    fn literals_are_read_in_code_and_macros_but_not_in_doc_comments() {
        let tokens = read(
            "/// target/debug/a\n#[doc = \"target/debug/b\"]\n\
             #[cfg(feature = \"target/debug/c\")]\nfn f() { m!(\"x\", \"llvm-cov-continuous\"); }",
        );
        let mut found = named(tokens.stream());
        found.sort_unstable();
        assert_eq!(
            found,
            [((3, 17), "target/debug/"), ((4, 18), "llvm-cov-continuous"),]
        );
    }

    /// Verifies: REQ-CI-52. Technique: partition. Oracle: specification.
    /// Each kind of failure is said at its place, as the shell's breakers
    /// said it.
    #[test]
    fn each_failure_is_said_at_its_place() {
        assert_eq!(
            said(0),
            [
                "crates/atomos-alpha/tests/a.rs:1:21: names a path of the test build's \
                 directory, target/debug/, whose binaries a step built beside this one replaces \
                 unseen: a test starts its own crate's binaries by CARGO_BIN_EXE_<name> alone (decision \
                 0144); a source that names such a path for another reason goes on \
                 ci/own-binaries.tsv with why (C-BINARIES-1)"
            ]
        );
        assert_eq!(
            said(1),
            [
                "ci/own-binaries.tsv:1:0: lists crates/atomos-alpha/tests/a.rs, which names no \
                 path of the test build's directory any more: take the row out, the list only \
                 shrinks (C-BINARIES-1)"
            ]
        );
        assert_eq!(
            said(2),
            [
                "crates/:0:0: holds no Rust file to read: nothing to read is no pass \
                 (C-BINARIES-1)"
            ]
        );
        // A listed source without its reason is still excepted: the row's
        // finding alone.
        let unreasoned = said(5);
        assert_eq!(unreasoned.len(), 1);
        assert!(
            unreasoned[0].starts_with(
                "ci/own-binaries.tsv:1:0: lists crates/atomos-alpha/tests/a.rs without"
            ),
            "{unreasoned:?}"
        );
        assert!(said(6)[0].starts_with("ci/own-binaries.tsv:0:0: is no file of the tree"));
        assert!(said(7)[0].starts_with("crates/atomos-alpha/tests/a.rs:0:0: is no Rust"));
        assert!(
            said(9)[0].starts_with("crates/atomos-alpha/tests/linked.rs:0:0: is a symbolic link")
        );
    }

    /// Verifies: REQ-CI-52. Technique: partition. Oracle: specification.
    /// Only a doc comment's attribute is passed over, outer or inner:
    /// brackets that begin with a word `doc` anywhere else -- an array, a
    /// macro's, a stream's first token, after a `!` alone -- are code.
    #[test]
    fn only_a_doc_attribute_is_passed_over() {
        let tokens = read(
            "#![doc = \"target/debug/a\"]\n\
             fn f() { x.args([doc, \"target/debug/b\"]); v![doc, \"llvm-cov-continuous\"]; }\n\
             [doc, \"target/debug/c\"] ! [doc, \"target/debug/d\"]",
        );
        let mut found = named(tokens.stream());
        found.sort_unstable();
        assert_eq!(
            found,
            [
                ((2, 23), "target/debug/"),
                ((2, 51), "llvm-cov-continuous"),
                ((3, 7), "target/debug/"),
                ((3, 33), "target/debug/"),
            ]
        );
    }
}
