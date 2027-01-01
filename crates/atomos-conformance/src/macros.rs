// SPDX-License-Identifier: Apache-2.0

//! §5d rule 46 on macros (the owner's decision of 2026-12-21): a macro is
//! for generated code and for clear repetition alone, never a language of
//! its own inside logic.
//!
//! What the tree can hold of the rule is where macros are, not what they
//! mean: every Rust file under `crates/` and `fuzz/targets/` that defines a
//! `macro_rules!` is a row of `ci/macros.tsv`, which names the file, how
//! many it defines -- met exactly -- and why: `generated:` for code a
//! generator's macro writes, `repetition:` for the same item written for
//! many types or forms, `debt:` for a macro that is neither, kept until it
//! is removed. A new macro is a new row someone reads, a macro gone lowers
//! its row, and the list only shrinks. A crate of procedural macros -- a
//! manifest under `crates/` that sets `proc-macro = true` -- is refused
//! outright: the workspace writes none. Whether a repetition is one, and
//! that no macro is a language of its own, review holds.
//!
//! A definition is read from a file's tokens, as the compiler lexes them,
//! read flat ([`crate::flat`]):
//! `macro_rules`, `!`, a name and a group, at any depth -- inside another
//! macro's body too -- and never in a comment or a literal. It ports
//! `ci/macros.py`, which matched the text with its comments and literals
//! masked by regular expressions, and answers its fixed cases alike; it
//! differs where the Python read less than Cargo does: a manifest's key
//! quoted (`"proc-macro" = true`), dotted (`lib.proc-macro = true`), in
//! `lib`'s inline table or followed by a comment makes a procedural crate
//! as the bare key does, where the Python matched the bare key alone on a
//! line of its own; a file named on two rows is a finding, where the
//! Python kept the second row silently; and a source that does not lex, a
//! symbolic link among the sources, which the compiler follows and the
//! rule does not, and a tree with no Rust of the crates to read are findings,
//! as a list or a file that is no UTF-8 text is.

use std::collections::BTreeMap;

use atomos_tsv::list;

use crate::flat::{Ident, Stream, Token};
use crate::syntax::{is_punct, is_rust, lexed, place};
use crate::unsafety::{links, streams, unread};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-MACROS-1";

/// The list of the files that define macros, from the repository's root.
const LIST: &str = "ci/macros.tsv";

/// Where the Rust files held to the list are.
const SOURCES: &[&str] = &["crates/", "fuzz/targets/"];

/// Where the manifests of the workspace's crates are.
const CRATES: &str = "crates/";

/// What the rule reads: the sources, the crates' manifests among them, and
/// the list.
const PLACES: &[&str] = &["crates/", "fuzz/targets/", LIST];

/// The list's columns, as its header declares them: read by the lists'
/// reader, for a row whose reason is `debt:` carries a debt's columns
/// (C-LISTS-1).
const COLUMNS: [&str; 3] = ["path", "macros", "why"];

/// The kinds of reason a row gives, each its reason's start.
const REASONS: [&str; 3] = ["generated:", "repetition:", "debt:"];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every file that defines macros is a row of ci/macros.tsv, with its count met exactly \
            and its reason, and no crate is one of procedural macros",
    verifies: &["REQ-CI-53"],
    // Positive (decision 0279): the list is a table matched to the tree,
    // each file that defines macros a row and each row a file, count for
    // count. The procedural macros' part is an absence of a rule's breach,
    // which no construction holds yet: cargo-deny bans crates by name, and
    // a workspace crate of procedural macros has a new one.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs", "toml"],
        context: &[LIST],
    },
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a macro on no row",
            files: &[
                (LIST, "# kind: data\n# columns:\tpath\tmacros\twhy\n"),
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "macro_rules! twice {\n    ($x:expr) => {\n        $x + $x\n    };\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "is on no row of ci/macros.tsv",
            }]),
        },
        Breaker {
            name: "a crate of procedural macros",
            files: &[
                (LIST, "# kind: data\n# columns:\tpath\tmacros\twhy\n"),
                (
                    "crates/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[lib]\nproc-macro = true\n",
                ),
                ("crates/atomos-alpha/src/lib.rs", "\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/Cargo.toml",
                line: 5,
                says: "makes a crate of procedural macros",
            }]),
        },
        Breaker {
            name: "no list",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f() {}\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/macros.tsv",
                line: 0,
                says: "is no file of the tree",
            }]),
        },
        Breaker {
            name: "a list whose header declares other columns",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\tcount\twhy\n\
                     crates/atomos-a/src/lib.rs\t1\trepetition: each arity\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "macro_rules! a { () => {} }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/macros.tsv",
                line: 0,
                says: "declares the columns `path count why`, where its reader reads `path macros why`",
            }]),
        },
        Breaker {
            name: "a row whose count is not met",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\tmacros\twhy\n\
                     crates/atomos-a/src/lib.rs\t2\trepetition: each arity\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "macro_rules! a { () => {} }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/macros.tsv",
                line: 3,
                says: "crates/atomos-a/src/lib.rs defines 1 macro(s), and its row says 2: a macro gone lowers the row; a new one is written as functions, or raises it with its reason",
            }]),
        },
        Breaker {
            name: "a row whose file defines no macro",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\tmacros\twhy\n\
                     crates/atomos-a/src/lib.rs\t1\trepetition: each arity\n",
                ),
                ("crates/atomos-a/src/lib.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/macros.tsv",
                line: 3,
                says: "crates/atomos-a/src/lib.rs defines no macro: take its row off the list",
            }]),
        },
        Breaker {
            name: "a row of two fields, and a row whose count is no number",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\tmacros\twhy\n\
                     crates/atomos-a/src/lib.rs\trepetition: each arity\n\
                     crates/atomos-a/src/lib.rs\tone\trepetition: each arity\n",
                ),
                ("crates/atomos-a/src/lib.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/macros.tsv",
                    line: 3,
                    says: "\"crates/atomos-a/src/lib.rs\trepetition: each arity\" is not <file>, a tab, <count>, a tab, <reason>: a row names its file, how many macros it defines and why",
                },
                Expected {
                    path: "ci/macros.tsv",
                    line: 4,
                    says: "\"crates/atomos-a/src/lib.rs\tone\trepetition: each arity\" is not <file>, a tab, <count>, a tab, <reason>: a row names its file, how many macros it defines and why",
                },
            ]),
        },
        Breaker {
            name: "a reason of no kind the rule names",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\tmacros\twhy\n\
                     crates/atomos-a/src/lib.rs\t1\tconvenient\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "macro_rules! a { () => {} }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/macros.tsv",
                line: 3,
                says: "crates/atomos-a/src/lib.rs: its reason starts with none of generated:, repetition:, debt:; say which kind, and why",
            }]),
        },
        Breaker {
            name: "a file on two rows",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\tmacros\twhy\n\
                     crates/atomos-a/src/lib.rs\t1\trepetition: each arity\n\
                     crates/atomos-a/src/lib.rs\t1\trepetition: each arity\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "macro_rules! a { () => {} }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/macros.tsv",
                line: 4,
                says: "crates/atomos-a/src/lib.rs has its row on line 3 already: one row a file",
            }]),
        },
        Breaker {
            name: "a macro on no row in a fuzz target, in another macro's body",
            files: &[
                (LIST, "# kind: data\n# columns:\tpath\tmacros\twhy\n"),
                ("crates/atomos-a/src/lib.rs", "fn f() {}\n"),
                (
                    "fuzz/targets/read.rs",
                    "fuzz_target!(|d: &[u8]| {\n    macro_rules! each { () => {} }\n});\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read.rs",
                line: 2,
                says: "is on no row of ci/macros.tsv",
            }]),
        },
        Breaker {
            name: "crates of procedural macros by a quoted key, a dotted key and an inline table",
            files: &[
                (LIST, "# kind: data\n# columns:\tpath\tmacros\twhy\n"),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[lib]\n\"proc-macro\" = true # its own\n",
                ),
                ("crates/atomos-b/Cargo.toml", "lib.proc-macro = true\n"),
                (
                    "crates/atomos-c/Cargo.toml",
                    "lib = { path = \"src/lib.rs\", proc-macro = true }\n",
                ),
                ("crates/atomos-a/src/lib.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/Cargo.toml",
                    line: 2,
                    says: "makes a crate of procedural macros",
                },
                Expected {
                    path: "crates/atomos-b/Cargo.toml",
                    line: 1,
                    says: "makes a crate of procedural macros",
                },
                Expected {
                    path: "crates/atomos-c/Cargo.toml",
                    line: 1,
                    says: "makes a crate of procedural macros",
                },
            ]),
        },
        Breaker {
            name: "a Rust file that does not lex",
            files: &[
                (LIST, "# kind: data\n# columns:\tpath\tmacros\twhy\n"),
                ("crates/atomos-a/src/lib.rs", "fn f() { \"open }\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a symbolic link to a Rust file",
            files: &[
                (LIST, "# kind: data\n# columns:\tpath\tmacros\twhy\n"),
                ("crates/atomos-a/src/lib.rs", "fn f() {}\n"),
            ],
            links: &["crates/atomos-a/src/linked.rs"],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/linked.rs",
                line: 0,
                says: "is a symbolic link",
            }]),
        },
        Breaker {
            name: "no Rust file of the crates to read",
            files: &[
                (LIST, "# kind: data\n# columns:\tpath\tmacros\twhy\n"),
                ("fuzz/targets/read.rs", "fn main() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no Rust file to read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "every macro on its row, with its count and its reason, a debt with its \
                   last day and its roadmap row (C-LISTS-1)",
            files: &[
                (
                    LIST,
                    "# The files that define macros.\n# kind: data\n\
                     # columns:\tpath\tmacros\twhy\n\n\
                     crates/atomos-a/src/lib.rs\t2\trepetition: each arity\n\
                     fuzz/targets/read.rs\t1\tuntil: 2027-02-28\trow: M0.166\tdebt: to be a \
                     function\n\
                     crates/atomos-a/tests/common/server.rs\t1\tgenerated: the delegations\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "macro_rules! a { () => {} }\nmod m {\n    macro_rules! b ( () => {} );\n}\n",
                ),
                ("fuzz/targets/read.rs", "macro_rules! c [ () => {} ];\n"),
                (
                    "crates/atomos-a/tests/common/server.rs",
                    "m! { macro_rules! d { () => {} } }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a macro a comment, a literal or another name shows, and a crate of no \
                   procedural macros",
            files: &[
                (LIST, "# kind: data\n# columns:\tpath\tmacros\twhy\n"),
                (
                    "crates/atomos-a/src/lib.rs",
                    "// macro_rules! shown { () => {} }\n/* macro_rules! hidden { () => {} } */\n\
                     const S: &str = \"macro_rules! quoted { () => {} }\";\n\
                     fn f() { a.macro_rules_count(); my_macro_rules!(x); }\n\
                     m! { macro_rules! $name { () => {} } }\nmacro_rules! bare;\n",
                ),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\ndescription = \"no proc-macro = true\"\n\n\
                     [lib]\n# proc-macro = true\nproc-macro = false\n",
                ),
                ("crates/atomos-a/data/Cargo.toml.in", "proc-macro = true\n"),
                ("fuzz/targets/Cargo.toml", "[lib]\nproc-macro = true\n"),
                ("examples/a.rs", "macro_rules! elsewhere { () => {} }\n"),
            ],
            links: &[],
        },
    ]),
};

/// Whether `word` is `macro_rules`, as written or as a raw identifier.
fn is_macro_rules(word: &Ident<'_>) -> bool {
    let word = word.as_str();
    word.strip_prefix("r#").unwrap_or(word) == "macro_rules"
}

/// Where each `macro_rules!` that `tokens` define starts, in order: the
/// word, `!`, the macro's name and its group of rules.
fn defined(tokens: Stream<'_>) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    for stream in streams(tokens) {
        for (at, token) in stream.iter().enumerate() {
            if let Token::Ident(word) = token
                && is_macro_rules(word)
                && is_punct(stream.get(at + 1), '!')
                && matches!(stream.get(at + 2), Some(Token::Ident(_)))
                && matches!(stream.get(at + 3), Some(Token::Group(_)))
            {
                found.push(place(word.span()));
            }
        }
    }
    found.sort_unstable();
    found
}

/// Whether `line`, a manifest's, makes its crate one of procedural macros:
/// `proc-macro = true`, the key bare or quoted, under `[lib]` or dotted
/// from `lib`, or in `lib`'s inline table; a comment after it is none of
/// it, nor is a line that is a comment.
fn is_procedural(line: &str) -> bool {
    let code = line.split('#').next().unwrap_or_default();
    let bare: String = code
        .chars()
        .filter(|character| !character.is_whitespace() && !matches!(character, '"' | '\''))
        .collect();
    bare == "proc-macro=true"
        || bare == "lib.proc-macro=true"
        || bare.strip_prefix("lib={").is_some_and(|table| {
            table
                .trim_end_matches('}')
                .split(',')
                .any(|pair| pair == "proc-macro=true")
        })
}

/// Whether `path` is a manifest of a crate of the workspace's.
fn is_manifest(path: &str) -> bool {
    path.starts_with(CRATES) && path.ends_with("/Cargo.toml")
}

/// What the manifest at `path`, of `bytes`, breaks: the line that makes a
/// crate of procedural macros, or that it is no text to read.
fn procedural(path: &str, bytes: &[u8]) -> Option<Finding> {
    let finding = |line: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Some(finding(
            0,
            "is no UTF-8 text the rule can read, and Cargo refuses it too".to_owned(),
        ));
    };
    text.lines().position(is_procedural).map(|index| {
        finding(
            index + 1,
            "makes a crate of procedural macros, and the workspace writes none: write its code \
             as functions, or as a macro_rules! on a row of ci/macros.tsv"
                .to_owned(),
        )
    })
}

/// A row of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Row {
    /// Its line, from one.
    line: usize,
    /// How many macros it says its file defines.
    count: usize,
}

/// A finding of the rule on line `line` of the list.
fn on_the_list(line: usize, message: String) -> Finding {
    Finding {
        path: LIST.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// The list's rows, each by its file, and a finding for each row it cannot
/// take; or the finding that there is no list to read.
fn listed(tree: &Tree) -> Result<(BTreeMap<String, Row>, Vec<Finding>), Finding> {
    let bytes = tree.file(LIST).ok_or_else(|| {
        on_the_list(
            0,
            "is no file of the tree, and every file that defines a macro is held to it: restore \
             the list"
                .to_owned(),
        )
    })?;
    let text = std::str::from_utf8(bytes)
        .map_err(|why| on_the_list(0, format!("is no text the rule can read ({why})")))?;
    let declaration = list::declaration(text, &COLUMNS)
        .map_err(|undeclared| on_the_list(0, atomos_error::said(&undeclared)))?;
    let (read, misread) = list::rows(text, &declaration);
    let mut findings: Vec<Finding> = misread
        .into_iter()
        .map(|(line, _)| on_the_list(line, malformed(text, line)))
        .collect();
    let mut rows = BTreeMap::new();
    for row in read {
        let (line, file, reason) = (row.line, row.first.as_str(), row.why.as_str());
        let count = row.named().nth(1).unwrap_or_default();
        let Some(count) = count
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| count.parse::<usize>().ok())
            .flatten()
        else {
            findings.push(on_the_list(line, malformed(text, line)));
            continue;
        };
        if !REASONS.iter().any(|kind| reason.starts_with(kind)) {
            findings.push(on_the_list(
                line,
                format!(
                    "{file}: its reason starts with none of {}; say which kind, and why",
                    REASONS.join(", ")
                ),
            ));
        }
        if let Some(Row { line: first, .. }) = rows.get(file) {
            findings.push(on_the_list(
                line,
                format!("{file} has its row on line {first} already: one row a file"),
            ));
            continue;
        }
        rows.insert(file.to_owned(), Row { line, count });
    }
    Ok((rows, findings))
}

/// What the row on `line` of the list `text`, which is no row, is told.
fn malformed(text: &str, line: usize) -> String {
    let row = text.lines().nth(line - 1).unwrap_or_default();
    format!(
        "\"{row}\" is not <file>, a tab, <count>, a tab, <reason>: a row names its file, how many \
         macros it defines and why"
    )
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let (rows, mut findings) = match listed(tree) {
        Ok(listed) => listed,
        Err(absent) => return vec![absent],
    };
    findings.extend(links(tree, SOURCES, ID));
    findings.extend(unread(tree, ID));
    // Each Rust file that defines macros, and where each starts.
    let mut found: BTreeMap<&str, Vec<(usize, usize)>> = BTreeMap::new();
    for (path, bytes) in tree.under(SOURCES) {
        if is_manifest(path) {
            findings.extend(procedural(path, bytes));
        } else if is_rust(path) {
            match lexed(path, bytes, ID) {
                Err(unread) => findings.push(unread),
                Ok((_, tokens)) => {
                    let places = defined(tokens.stream());
                    if !places.is_empty() {
                        found.insert(path, places);
                    }
                }
            }
        }
    }
    for (file, Row { line, count }) in rows.iter().filter(|(file, _)| tree.judges(file)) {
        let defines = found.get(file.as_str()).map_or(0, Vec::len);
        if defines == 0 {
            findings.push(on_the_list(
                *line,
                format!("{file} defines no macro: take its row off the list"),
            ));
        } else if defines != *count {
            findings.push(on_the_list(
                *line,
                format!(
                    "{file} defines {defines} macro(s), and its row says {count}: a macro gone \
                     lowers the row; a new one is written as functions, or raises it with its \
                     reason"
                ),
            ));
        }
    }
    for (path, places) in &found {
        if !rows.contains_key(*path) {
            let (line, column) = places[0];
            findings.push(Finding {
                path: (*path).to_owned(),
                line,
                column,
                rule: ID,
                message: format!(
                    "defines {} macro(s) and is on no row of ci/macros.tsv: write it as \
                     functions, or give it a row there -- generated or repetition, and why",
                    places.len()
                ),
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{LIST, RULE, check, defined, is_procedural};
    use crate::Tree;
    use crate::syntax::lexed;

    /// A finding, shortly: its path, line, column and message.
    type Place = (String, usize, usize, String);

    /// Each finding of `files`, in order: its path, line, column and
    /// message.
    fn found(files: &[(&str, &[u8])]) -> Vec<Place> {
        let mut tree = Tree::new();
        for (path, bytes) in files {
            tree.insert(*path, *bytes);
        }
        let mut found: Vec<Place> = check(&tree)
            .into_iter()
            .map(|finding| (finding.path, finding.line, finding.column, finding.message))
            .collect();
        found.sort();
        found
    }

    /// The finding at `path`, `line` and `column` that says `message`.
    fn at(path: &str, line: usize, column: usize, message: &str) -> Place {
        (path.to_owned(), line, column, message.to_owned())
    }

    /// How many macros `source` defines.
    fn count(source: &str) -> usize {
        let (_, tokens) = lexed("a.rs", source.as_bytes(), "\u{a7}0").expect("Rust");
        defined(tokens.stream()).len()
    }

    /// Verifies: REQ-CI-53. Technique: partition. Oracle: specification.
    /// The Python's own fixed cases, each answered as `ci/macros.py`
    /// answered it: what a source defines, and what a manifest makes.
    #[test]
    fn the_python_s_fixed_cases_are_answered_as_it_answered_them() {
        assert_eq!(count("macro_rules! twice { ($e:expr) => { $e * 2 }; }"), 1);
        assert_eq!(
            count("macro_rules! a { () => {} }\nmacro_rules! b ( () => {} );"),
            2
        );
        assert_eq!(count("// macro_rules! shown { () => {} }\nfn f() {}"), 0);
        assert_eq!(count("/* macro_rules! hidden { () => {} } */"), 0);
        assert_eq!(
            count("const S: &str = \"macro_rules! quoted { () => {} }\";"),
            0
        );
        assert_eq!(count("a.macro_rules_count(); my_macro_rules!(x);"), 0);
        let manifest = |text: &str| text.lines().any(is_procedural);
        assert!(manifest("[lib]\nproc-macro = true\n"));
        assert!(!manifest("[lib]\n# proc-macro = true\n"));
        assert!(!manifest("[package]\nname = \"x\"\n"));
    }

    /// Verifies: REQ-CI-53. Technique: partition. Oracle: specification.
    /// A definition is the word, `!`, a name and a group, wherever it
    /// stands -- in a module, a function or another macro's body, a raw
    /// word too -- and the places are said in the file's order.
    #[test]
    fn a_definition_is_counted_wherever_it_stands_and_placed_in_order() {
        let (_, tokens) = lexed(
            "a.rs",
            b"fn f() {\n    macro_rules! inner { () => {} }\n}\nmacro_rules! outer { () => {} }\n\
              m! { r#macro_rules! raw { () => {} } }\n",
            "\u{a7}0",
        )
        .expect("Rust");
        assert_eq!(defined(tokens.stream()), [(2, 5), (4, 1), (5, 6)]);
        // Each part missing: no name, a name's place held by a variable of
        // a macro, no group, no `!`.
        assert_eq!(count("macro_rules! { () => {} }"), 0);
        assert_eq!(count("m! { macro_rules! $name { () => {} } }"), 0);
        assert_eq!(count("macro_rules! bare;"), 0);
        assert_eq!(count("macro_rules bare { () => {} }"), 0);
    }

    /// Verifies: REQ-CI-53. Technique: partition. Oracle: specification
    /// (Cargo's manifest format). The forms a manifest says `proc-macro =
    /// true` in -- the four the Python missed beside the one it read -- and
    /// the near misses that are none.
    #[test]
    fn a_procedural_crate_is_known_by_every_form_of_its_key() {
        for procedural in [
            "proc-macro = true",
            "  proc-macro=true  ",
            "\"proc-macro\" = true",
            "'proc-macro' = true",
            "proc-macro = true # the derives",
            "lib.proc-macro = true",
            "lib = { proc-macro = true }",
            "lib = { path = \"src/lib.rs\", proc-macro = true, doctest = false }",
        ] {
            assert!(is_procedural(procedural), "{procedural}");
        }
        for not in [
            "",
            "# proc-macro = true",
            "proc-macro = false",
            "proc-macro = trueish",
            "description = \"proc-macro = true\"",
            "lib = { proc-macro = false }",
            "bin.proc-macro = true",
            "my-proc-macro = true",
        ] {
            assert!(!is_procedural(not), "{not}");
        }
    }

    /// The finding that `path` defines one macro, first at `line` and
    /// `column`, and is on no row.
    fn unlisted(path: &str, line: usize, column: usize) -> Place {
        at(
            path,
            line,
            column,
            "defines 1 macro(s) and is on no row of ci/macros.tsv: write it as functions, or give \
             it a row there -- generated or repetition, and why",
        )
    }

    /// The finding that the manifest at `path` makes a crate of procedural
    /// macros on `line`.
    fn procedural(path: &str, line: usize) -> Place {
        at(
            path,
            line,
            0,
            "makes a crate of procedural macros, and the workspace writes none: write its code as \
             functions, or as a macro_rules! on a row of ci/macros.tsv",
        )
    }

    /// The finding that `row`, on `line` of the list, is no row.
    fn malformed(line: usize, row: &str) -> Place {
        at(
            LIST,
            line,
            0,
            &format!(
                "\"{row}\" is not <file>, a tab, <count>, a tab, <reason>: a row names its file, \
                 how many macros it defines and why"
            ),
        )
    }

    /// The breakers of the list, each with the findings it is found for.
    fn of_the_list() -> Vec<(&'static str, Vec<Place>)> {
        let row = |line: usize, message: &str| vec![at(LIST, line, 0, message)];
        vec![
            (
                "no list",
                row(
                    0,
                    "is no file of the tree, and every file that defines a macro is held to it: \
                     restore the list",
                ),
            ),
            (
                "a list whose header declares other columns",
                row(
                    0,
                    "declares the columns `path count why`, where its reader reads `path macros \
                     why`",
                ),
            ),
            (
                "a row whose count is not met",
                row(
                    3,
                    "crates/atomos-a/src/lib.rs defines 1 macro(s), and its row says 2: a macro \
                     gone lowers the row; a new one is written as functions, or raises it with \
                     its reason",
                ),
            ),
            (
                "a row whose file defines no macro",
                row(
                    3,
                    "crates/atomos-a/src/lib.rs defines no macro: take its row off the list",
                ),
            ),
            (
                "a row of two fields, and a row whose count is no number",
                vec![
                    malformed(3, "crates/atomos-a/src/lib.rs\trepetition: each arity"),
                    malformed(4, "crates/atomos-a/src/lib.rs\tone\trepetition: each arity"),
                ],
            ),
            (
                "a reason of no kind the rule names",
                row(
                    3,
                    "crates/atomos-a/src/lib.rs: its reason starts with none of generated:, \
                     repetition:, debt:; say which kind, and why",
                ),
            ),
            (
                "a file on two rows",
                row(
                    4,
                    "crates/atomos-a/src/lib.rs has its row on line 3 already: one row a file",
                ),
            ),
        ]
    }

    /// The breakers of the sources and the manifests, each with the
    /// findings it is found for.
    fn of_the_sources() -> Vec<(&'static str, Vec<Place>)> {
        let whole = |path: &str, message: &str| vec![at(path, 0, 0, message)];
        vec![
            (
                "a macro on no row",
                vec![unlisted("crates/atomos-alpha/src/lib.rs", 1, 1)],
            ),
            (
                "a crate of procedural macros",
                vec![procedural("crates/atomos-alpha/Cargo.toml", 5)],
            ),
            (
                "a macro on no row in a fuzz target, in another macro's body",
                vec![unlisted("fuzz/targets/read.rs", 2, 5)],
            ),
            (
                "crates of procedural macros by a quoted key, a dotted key and an inline table",
                vec![
                    procedural("crates/atomos-a/Cargo.toml", 2),
                    procedural("crates/atomos-b/Cargo.toml", 1),
                    procedural("crates/atomos-c/Cargo.toml", 1),
                ],
            ),
            (
                "a Rust file that does not lex",
                whole(
                    "crates/atomos-a/src/lib.rs",
                    "is no Rust the rule can read (line 1, column 10: cannot parse string into \
                     token stream; the compiler refuses it too)",
                ),
            ),
            (
                "a symbolic link to a Rust file",
                whole(
                    "crates/atomos-a/src/linked.rs",
                    "is a symbolic link, which the compiler follows and the rule does not: what \
                     it points at would be compiled unread; write the file itself",
                ),
            ),
            (
                "no Rust file of the crates to read",
                whole(
                    "crates/",
                    "holds no Rust file to read: nothing to read is no pass",
                ),
            ),
        ]
    }

    /// Verifies: REQ-CI-53. Technique: partition. Oracle: specification
    /// (§5d rule 46, and the legacy check's wording).
    /// Each breaker is found for what it breaks, where it breaks it: one
    /// finding a kind of breach the list, the sources and the manifests
    /// can hold.
    #[test]
    fn each_breaker_is_found_for_what_it_breaks_where_it_breaks_it() {
        let expected: Vec<(&str, Vec<Place>)> =
            of_the_list().into_iter().chain(of_the_sources()).collect();
        assert_eq!(expected.len(), RULE.breakers.all().len());
        for (name, findings) in &expected {
            let breaker = RULE
                .breakers
                .all()
                .iter()
                .find(|breaker| breaker.name == *name)
                .expect("a breaker of the name");
            let mut found: Vec<Place> = check(&breaker.tree())
                .into_iter()
                .map(|finding| (finding.path, finding.line, finding.column, finding.message))
                .collect();
            found.sort();
            assert_eq!(found, *findings, "{name}");
        }
    }

    /// Verifies: REQ-CI-53. Technique: boundary. Oracle: specification
    /// (D8, and the Python's reading of the list).
    /// A list or a manifest that is no text is a finding, never a pass; a
    /// blank row, a row of blanks and a comment's row are skipped, as the
    /// lists' reader skips them; a row with an empty column is none, and a
    /// count past what a number holds is no count.
    #[test]
    fn what_cannot_be_read_is_a_finding_and_the_list_s_rows_are_read_at_their_bounds() {
        let lib: &[u8] = b"macro_rules! a { () => {} }\n";
        assert_eq!(
            found(&[(LIST, &[0xff]), ("crates/atomos-a/src/lib.rs", lib)]),
            [at(
                LIST,
                0,
                0,
                "is no text the rule can read (invalid utf-8 sequence of 1 bytes from index 0)"
            )]
        );
        assert_eq!(
            found(&[
                (
                    LIST,
                    b"# kind: data\n# columns:\tpath\tmacros\twhy\n\
                      crates/atomos-a/src/lib.rs\t1\trepetition: a\n"
                ),
                ("crates/atomos-a/src/lib.rs", lib),
                ("crates/atomos-a/Cargo.toml", &[0xff]),
            ]),
            [at(
                "crates/atomos-a/Cargo.toml",
                0,
                0,
                "is no UTF-8 text the rule can read, and Cargo refuses it too"
            )]
        );
        let list = "# kind: data\n# columns:\tpath\tmacros\twhy\n# a comment\n\n\
                    crates/atomos-a/src/lib.rs\t1\tdebt: to go\r\n   \n\
                    crates/atomos-b/src/lib.rs\t99999999999999999999999\trepetition: a\n\
                    crates/atomos-c/src/lib.rs\t\trepetition: a\n";
        assert_eq!(
            found(&[(LIST, list.as_bytes()), ("crates/atomos-a/src/lib.rs", lib)]),
            [
                at(
                    LIST,
                    7,
                    0,
                    "\"crates/atomos-b/src/lib.rs\t99999999999999999999999\trepetition: a\" is \
                     not <file>, a tab, <count>, a tab, <reason>: a row names its file, how many \
                     macros it defines and why"
                ),
                at(
                    LIST,
                    8,
                    0,
                    "\"crates/atomos-c/src/lib.rs\t\trepetition: a\" is not <file>, a tab, \
                     <count>, a tab, <reason>: a row names its file, how many macros it defines \
                     and why"
                ),
            ]
        );
    }
}
