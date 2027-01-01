// SPDX-License-Identifier: Apache-2.0

//! §5d rule 5's example: every library crate's root documentation holds an
//! example that runs as a doc test -- a library crate, a crate with a
//! `src/lib.rs` and no `src/main.rs`, whose library is all it is -- so
//! that a caller begins where the crate begins (learned from calloop,
//! which has one on each entry point and runs its guide's examples in its
//! CI; archreview-r27 R27-7).
//!
//! The example is read where rustdoc reads it, in the `//!` of the crate's
//! `src/lib.rs`: a fenced code block that holds a line of code and that
//! rustdoc takes for Rust and runs -- no language, or rustdoc's own words
//! alone (`should_panic`, `edition2024`), or `rust` beside any word -- and
//! not `ignore`, `no_run` or `compile_fail`, which run nothing. A root
//! documentation brought in by `#![doc = include_str!(..)]` is not read
//! (no library has one). The docbuild stage's doc tests then
//! compile and run it; this rule holds that there is one, before anything
//! is built. The libraries that hold none yet are debts of
//! `ci/root-examples.tsv`, each with its last day and the roadmap row whose
//! work ends it, a list that only shrinks (C-LISTS-1 and C-LISTS-2). That
//! the example starts from the type or function a caller starts with is
//! the review's.

use std::collections::{BTreeMap, BTreeSet};

use crate::lists::listed;
use crate::syntax;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The libraries whose root documentation runs no example yet.
const DEBTS: &str = "ci/root-examples.tsv";

/// The words of a fence's information string that rustdoc reads as its
/// own and that leave a block Rust: the language, and how it runs.
const RUSTDOC_WORDS: &[&str] = &["rust", "should_panic", "test_harness", "standalone_crate"];

/// The words that make a Rust block run nothing.
const RUNS_NOTHING: &[&str] = &["ignore", "no_run", "compile_fail"];

/// The rule's id (decision 0279).
const ID: &str = "C-EXAMPLES-1";

/// §5d rule 5's example.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every library crate's root documentation holds an example its doc tests run, or \
            stands as a debt",
    verifies: &[],
    // A property of the inventory of the tests (decision 0279's class T):
    // the examples are run as doc tests, and each library has one.
    class: Class::TestRegistry,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &["crates/", DEBTS],
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a library whose root does not parse",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A library.\npub fn f( {}\n",
                ),
                EMPTY,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read (line 2, column 9",
            }]),
        },
        Breaker {
            name: "a library whose root documentation shows no example",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A library.\npub fn f() {}\n",
                ),
                EMPTY,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "shows in its //! no example its doc tests run",
            }]),
        },
        Breaker {
            name: "a library whose example runs nothing",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A library.\n//!\n//! ```no_run\n//! atomos_a::f();\n//! ```\n\
                     //!\n//! ```ignore\n//! atomos_a::f();\n//! ```\n\
                     //!\n//! ```compile_fail\n//! atomos_a::g();\n//! ```\npub fn f() {}\n",
                ),
                EMPTY,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "shows in its //! no example its doc tests run",
            }]),
        },
        Breaker {
            name: "a library whose only block is no Rust",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A library.\n//!\n//! ```text\n//! f\n//! ```\n//!\n//! ```toml\n\
                     //! a = 1\n//! ```\npub fn f() {}\n",
                ),
                EMPTY,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "shows in its //! no example its doc tests run",
            }]),
        },
        Breaker {
            name: "an example on an item only, none at the root",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A library.\n/// ```\n/// atomos_a::f();\n/// ```\npub fn f() {}\n",
                ),
                EMPTY,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "shows in its //! no example its doc tests run",
            }]),
        },
        Breaker {
            name: "a debt of a library that runs its example",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A library.\n//!\n//! ```\n//! atomos_a::f();\n//! ```\npub fn f() {}\n",
                ),
                (
                    DEBTS,
                    "# kind: exceptions\n# columns:\tcrate\twhy\n\
                     atomos-a\tuntil: 2027-01-31\trow: M0.8\tnone yet\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/root-examples.tsv",
                line: 3,
                says: "names atomos-a, whose root documentation runs its example",
            }]),
        },
        Breaker {
            name: "a debt of no library",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A library.\n//!\n//! ```\n//! atomos_a::f();\n//! ```\npub fn f() {}\n",
                ),
                (
                    DEBTS,
                    "# kind: exceptions\n# columns:\tcrate\twhy\n\
                     atomos-gone\tuntil: 2027-01-31\trow: M0.8\tnone yet\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/root-examples.tsv",
                line: 3,
                says: "names atomos-gone, which is no library of crates/",
            }]),
        },
        Breaker {
            name: "no list of the debts",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "//! A library.\n//!\n//! ```\n//! atomos_a::f();\n//! ```\npub fn f() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/root-examples.tsv",
                line: 0,
                says: "is not there",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "an example of each form rustdoc runs, a program, and a debt",
        files: &[
            (
                "crates/atomos-a/src/lib.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n//! A library.\n//!\n//! ```\n\
                 //! atomos_a::f();\n//! ```\npub fn f() {}\n",
            ),
            (
                "crates/atomos-b/src/lib.rs",
                "//! A library.\n//!\n//! ```rust,edition2024\n//! atomos_b::f();\n//! ```\n\
                 pub fn f() {}\n",
            ),
            (
                "crates/atomos-c/src/lib.rs",
                "//! A library.\n//!\n//! ```should_panic\n//! atomos_c::f();\n//! ```\n\
                 pub fn f() { panic!() }\n",
            ),
            (
                "crates/atomos-d/src/lib.rs",
                "//! A library.\n//!\n//! ~~~\n//! atomos_d::f();\n//! ~~~\npub fn f() {}\n",
            ),
            (
                "crates/atomos-e/src/main.rs",
                "//! A program.\nfn main() {}\n",
            ),
            (
                "crates/atomos-g/src/main.rs",
                "//! A program.\nfn main() {}\n",
            ),
            (
                "crates/atomos-g/src/lib.rs",
                "//! A program's library, shown by its program.\n",
            ),
            (
                "crates/atomos-f/src/lib.rs",
                "//! A library, its example to come.\n",
            ),
            (
                DEBTS,
                "# kind: exceptions\n# columns:\tcrate\twhy\n\
                 atomos-f\tuntil: 2027-01-31\trow: M0.8\tnone yet\n",
            ),
        ],
        links: &[],
    }]),
};

/// The list of debts, without a row.
const EMPTY: (&str, &str) = (DEBTS, "# kind: exceptions\n# columns:\tcrate\twhy\n");

/// Whether the inner documentation `lines` hold a code block rustdoc runs
/// that holds a line of code: an empty block shows a caller nothing.
fn runs_an_example(lines: &[String]) -> bool {
    // The open block's fence and whether rustdoc runs it, and whether it
    // holds a line that is not blank.
    let mut open: Option<(String, bool)> = None;
    let mut filled = false;
    for line in lines {
        let text = line.trim_start();
        let fence: String = text
            .chars()
            .take_while(|each| *each == '`' || *each == '~')
            .collect();
        let first = fence.chars().next();
        let even = fence.chars().all(|each| Some(each) == first);
        let after = text.get(fence.len()..).unwrap_or_default();
        match &open {
            Some((opened, runs)) => {
                if even
                    && fence.len() >= opened.len()
                    && first == opened.chars().next()
                    && after.trim().is_empty()
                {
                    if *runs && filled {
                        return true;
                    }
                    open = None;
                } else {
                    filled |= !text.trim().is_empty();
                }
            }
            None if even && fence.len() >= 3 => {
                open = Some((fence.clone(), runs(after)));
                filled = false;
            }
            None => {}
        }
    }
    // A block left open runs to the documentation's end (CommonMark).
    open.is_some_and(|(_, runs)| runs) && filled
}

/// Whether a fence's information string `info` makes its block Rust that
/// rustdoc runs: rustdoc takes a block for Rust when it names no word
/// rustdoc does not know, or names `rust` beside words it does not know.
fn runs(info: &str) -> bool {
    let words: Vec<&str> = info
        .split(|each: char| each == ',' || each.is_whitespace())
        .filter(|word| !word.is_empty())
        .collect();
    let known = |word: &&str| {
        RUSTDOC_WORDS.contains(word) || RUNS_NOTHING.contains(word) || word.starts_with("edition")
    };
    (words.iter().all(known) || words.contains(&"rust"))
        && !words.iter().any(|word| RUNS_NOTHING.contains(word))
}

/// The lines of the inner documentation of the file at `path`, holding
/// `bytes`; or why it cannot be read.
fn inner_documentation(path: &str, bytes: &[u8]) -> Result<Vec<String>, Finding> {
    let file = syntax::read(path, bytes, ID)?;
    let mut lines = Vec::new();
    for attribute in &file.attrs {
        if let (syn::AttrStyle::Inner(_), syn::Meta::NameValue(pair)) =
            (&attribute.style, &attribute.meta)
            && pair.path.is_ident("doc")
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) = &pair.value
        {
            lines.extend(text.value().lines().map(str::to_owned));
        }
    }
    Ok(lines)
}

/// Every library of `tree` without its example and not a debt, and every
/// debt that is none.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    // Each library without its example, by its name, with its root's path.
    let mut without: BTreeMap<String, String> = BTreeMap::new();
    // Each library by its crate's name, the crate wherever it lies
    // ([`crate::domains::in_crate`]).
    let mut libraries: BTreeSet<String> = BTreeSet::new();
    for (path, bytes) in tree.under(&["crates/"]) {
        let Some(name) = crate::domains::in_crate(path)
            .filter(|krate| krate.within == "src/lib.rs")
            .filter(|krate| {
                tree.file(&format!("{}/src/main.rs", krate.directory))
                    .is_none()
            })
            .map(|krate| krate.folder)
        else {
            continue;
        };
        libraries.insert(name.to_owned());
        match inner_documentation(path, bytes) {
            Ok(lines) if runs_an_example(&lines) => {}
            Ok(_) => {
                without.insert(name.to_owned(), path.to_owned());
            }
            Err(unread) => findings.push(unread),
        }
    }
    let Some(debts) = tree.file(DEBTS) else {
        findings.push(finding(
            DEBTS,
            0,
            "is not there: it lists the libraries whose root documentation runs no example \
             yet, a header alone where every one does"
                .to_owned(),
        ));
        return findings;
    };
    let rows = listed(&String::from_utf8_lossy(debts));
    let owed: BTreeSet<&str> = rows
        .iter()
        .filter_map(|row| row.named.first().map(String::as_str))
        .collect();
    for (row, name) in rows
        .iter()
        .filter_map(|row| row.named.first().map(|name| (row, name)))
    {
        if !libraries.contains(name) {
            findings.push(finding(
                DEBTS,
                row.line,
                format!("names {name}, which is no library of crates/: take the row off"),
            ));
        } else if !without.contains_key(name) {
            findings.push(finding(
                DEBTS,
                row.line,
                format!(
                    "names {name}, whose root documentation runs its example: take the row off"
                ),
            ));
        }
    }
    for path in without
        .iter()
        .filter(|(name, _)| !owed.contains(name.as_str()))
        .map(|(_, path)| path)
    {
        findings.push(finding(
            path,
            0,
            "shows in its //! no example its doc tests run: write one that starts from the type \
             or function a caller starts with, in a fenced block rustdoc runs (\u{a7}5d rule 5)"
                .to_owned(),
        ));
    }
    findings
}

/// A finding of the rule at `line` of `path`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::{runs, runs_an_example};

    /// Verifies: REQ-CI-670. Technique: partition over a fence's
    /// information string, rustdoc's reading of it the oracle (the
    /// rustdoc book, "Documentation tests", attributes).
    #[test]
    fn a_block_runs_where_rustdoc_takes_it_for_rust_and_runs_it() {
        for (info, expected) in [
            ("", true),
            ("rust", true),
            ("rust,should_panic", true),
            ("edition2024", true),
            (" rust , test_harness ", true),
            ("ignore", false),
            ("rust,no_run", false),
            ("compile_fail", false),
            ("text", false),
            // A word rustdoc does not know beside `rust` leaves it Rust.
            ("rust,text", true),
            ("text,no_run", false),
            ("console", false),
        ] {
            assert_eq!(runs(info), expected, "{info:?}");
        }
    }

    /// Verifies: REQ-CI-670. Technique: state-transition over fences --
    /// open, closed by a fence as long or longer of the same character,
    /// and a fence of the other character inside. Oracle: CommonMark's
    /// fenced code blocks.
    #[test]
    fn a_block_is_read_from_its_fence_to_the_fence_that_closes_it() {
        let lines = |text: &str| text.lines().map(str::to_owned).collect::<Vec<_>>();
        assert!(runs_an_example(&lines("```\nf();\n```")));
        assert!(runs_an_example(&lines(" ````\n```text\n````")));
        assert!(!runs_an_example(&lines("```text\n```\nf();\n```")));
        assert!(runs_an_example(&lines("```text\n~~~\n```\n```\nf();\n```")));
        assert!(runs_an_example(&lines("```\nf();\n")));
        assert!(!runs_an_example(&lines("```text\nf();\n")));
        assert!(!runs_an_example(&lines("``\nf();\n``")));
        assert!(!runs_an_example(&lines("`~~\nf();\n`~~")));
        // An empty block, closed or left open, shows nothing.
        assert!(!runs_an_example(&lines("```\n\n```")));
        assert!(!runs_an_example(&lines("```\n```\n```\n")));
    }
}
