// SPDX-License-Identifier: Apache-2.0

//! C-GENERATED-1 (§7): a file a program writes says so, and the registry
//! of generated files names it -- the one in exactly the files of the
//! other.
//!
//! Class P, positive: two declarations of one set held equal. A generated
//! file carries the mark `@generated` in a comment of its first five lines,
//! as Cargo marks `Cargo.lock`, rustfmt's `format_generated_files` and
//! GitHub's Linguist read it; `ci/generated.tsv` names every generated file
//! with the command that writes it and what it is written from. The rule
//! fails a marked file no row names, a row whose file carries no mark, a
//! row of nothing, a file two rows name, and a row that says neither what
//! holds the file to its source nor, as a debt, until when it may not be.
//!
//! What holds a file to its source follows from its generator: what `cargo
//! xtask build generated <GENERATOR>` writes, that generator's own comparison,
//! run by its program's test in stage 2; what a test writes under
//! `ATOMOS_BLESS=1` -- `cargo xtask build golden [--ignored] --package
//! <CRATE> --test <TEST> [--only <TEST>]`, the command that runs it so --
//! that test, which fails where the file differs. `cargo xtask build generated`
//! with no name runs every one of them but those written from outside the
//! tree: a file written from an upstream's data, a package or the network
//! -- by a test or not -- names its check in `held:`, or is a debt
//! (`until:`, `row:`).
//!
//! A row's columns, tab-separated: the path, a file or a directory ending
//! in `/` every file of which is generated; the generator; the inputs; the
//! optional `part:`, a file generated in part, which part -- its mark on
//! the line that part begins with, wherever that is; `unmarked:`, a format
//! that holds no comment, and why; `held:`; `derived:`; the debt's `until:`,
//! a day `YYYY-MM-DD`, and `row:`, the roadmap's row that ends it; and last,
//! why the file is generated.
//!
//! `derived:` marks a file derived where a tree is put together -- by
//! `cargo xtask build derived`, a fold's last step, and the landing queue's on
//! each candidate once it is built -- and says why its derivation needs no
//! reader: a file no person reads as a statement, written from the tree's
//! own files alone, whose stale copy is sound. Such a file is held by its
//! derivation, which the `deps` stage checks (decision 0252, amended
//! 2026-12-28). Its generator is one of [`DERIVATIONS`], the commands
//! `cargo xtask build derived` runs: a test's file is a reviewed expectation, and
//! a page a change of meaning alters is read by its reviewer, so neither
//! is derived. A test named as the generator is one the tree
//! holds. The registry is a list of `ci/` and read as every list is: its
//! rows' form, a debt's day and the roadmap row that ends it are the
//! lists' rule's, C-LISTS-1, and a row out of its form is its finding and
//! no row here.
//!
//! A table of data a published source defines (§5d rule 7, learned from
//! Microsoft Edit, which generates its Unicode tables from the Unicode
//! Character Database) names that source in its row, `source:` with the
//! release it is read from -- `source: Unicode 18.0.0` -- and names the
//! release beside the table too, in the file's first lines, where its mark
//! is: a table whose source moves on says which it is of. That the check
//! its row names in `held:` compares every row with the source, never a
//! sample, is the review's.
//!
//! A fuzz target's seed is read for no mark: it is a reader's input, byte
//! for byte, and a copy of a `Cargo.lock` among them is marked as Cargo
//! marks one.
//!
//! Verifies: STD-STRUCT-15, STD-UNI-05.

use std::collections::BTreeMap;

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id.
const ID: &str = "C-GENERATED-1";

/// The registry.
pub const REGISTRY: &str = "ci/generated.tsv";

/// The mark.
const MARK: &[u8] = b"@generated";

/// How many lines from its start a whole file's mark is looked for in.
const MARKED_WITHIN: usize = 5;

/// The commands of the generators whose comparison is a test's.
const HELD_BY_GENERATE: &str = "cargo xtask build generated ";

/// The command that runs a test that writes a file under `ATOMOS_BLESS=1`.
const HELD_BY_TEST: &str = "cargo xtask build golden ";

/// The generators of the files derived where a tree is put together, the
/// commands `cargo xtask build derived` runs: the only generators a `derived:`
/// row may name.
pub const DERIVATIONS: &[&str] = &["cargo xtask build features"];

/// Where seeds are, read for no mark.
const SEEDS: &str = "fuzz/corpus/";

/// The places the rule reads: everywhere a file of the repository is
/// generated into, the seeds among them.
const PLACES: &[&str] = &[
    "Cargo.lock",
    "ci/",
    "crates/",
    "docs/",
    "engine/",
    "fuzz/Cargo.lock",
    "fuzz/corpus/",
    "manual/",
    "packaging/",
    "site/",
];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every file marked @generated is a row of ci/generated.tsv and every row's file is \
            marked, held to its source or a debt",
    verifies: &[],
    // It holds two declarations of one set equal: the files marked
    // generated and the registry's rows.
    class: Class::Positive,
    reach: Reach::Tree,
    places: PLACES,
    set: Set::Lint,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a marked file no row names",
            files: &[
                (
                    REGISTRY,
                    "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n",
                ),
                (
                    "docs/table.md",
                    "<!-- @generated by `cargo xtask build generated table` -->\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/table.md",
                line: 0,
                says: "is marked @generated, and no row of ci/generated.tsv names it",
            }]),
        },
        Breaker {
            name: "a row whose file is not marked",
            files: &[
                (
                    REGISTRY,
                    "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n\
                     docs/table.md\tcargo xtask build generated table\tci/table.tsv\tthe table\n",
                ),
                ("docs/table.md", "# Written by hand\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/table.md",
                line: 0,
                says: "carries no @generated in its first five lines",
            }]),
        },
        Breaker {
            name: "a row of nothing the tree holds",
            files: &[(
                REGISTRY,
                "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n\
                 crates/gone/src/generated/\tcargo xtask build generated gone\tgone.xml\tthe code\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/generated.tsv",
                line: 3,
                says: "which the tree does not hold: take the row out",
            }]),
        },
        Breaker {
            name: "a file of an outside generator that nothing holds and no debt admits",
            files: &[
                (
                    REGISTRY,
                    "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n\
                     ci/table.rs\tpython3 -I ci/table.py\tTable.txt\tthe table\n",
                ),
                ("ci/table.rs", "// @generated by ci/table.py\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/generated.tsv",
                line: 3,
                says: "nothing holds it to its source",
            }]),
        },
        Breaker {
            name: "a file two rows name",
            files: &[
                (
                    REGISTRY,
                    "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n\
                     site/\tcargo xtask build generated site\tsite.yaml\tthe site\n\
                     site/a.lock\tcargo xtask build generated lock\tsite.yaml\tthe lock\n",
                ),
                ("site/a.lock", "# @generated\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/generated.tsv",
                line: 4,
                says: "which line 3 names already",
            }]),
        },
        Breaker {
            name: "an unmarked row whose file is marked, and a part with no mark",
            files: &[
                (
                    REGISTRY,
                    "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n\
                     crates/a/data/a.bin\tcargo xtask build generated a\ta.ui\tunmarked: binary\tthe a\n\
                     docs/b.md\tcargo xtask build generated b\tci/b.tsv\tpart: tail\tthe b\n",
                ),
                ("crates/a/data/a.bin", "# @generated\n"),
                ("docs/b.md", "# Written by hand, and nothing after\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/a/data/a.bin",
                    line: 0,
                    says: "its row says its format holds no mark",
                },
                Expected {
                    path: "docs/b.md",
                    line: 0,
                    says: "carries no @generated line where its generated part begins",
                },
            ]),
        },
        Breaker {
            name: "a test that is not there, and a package that is not",
            files: &[
                (
                    REGISTRY,
                    "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n\
                     crates/a/po/LINGUAS\tcargo xtask build golden --package a --test translation\tcrates/a/po/\tthe list\n\
                     crates/a/po/a.pot\tcargo xtask build golden --package b --test lib\tcrates/a/\tthe template\n\
                     crates/a/po/b.pot\tcargo xtask build golden --package c --test lib\tcrates/c/\tthe template\n",
                ),
                ("crates/a/Cargo.toml", "[package]\n"),
                ("crates/c/Cargo.toml", "[package]\n"),
                ("crates/a/po/b.pot", "# @generated\n"),
                ("crates/a/tests/translations.rs", "// the test\n"),
                ("crates/a/po/LINGUAS", "# @generated\n"),
                ("crates/a/po/a.pot", "# @generated\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/generated.tsv",
                    line: 3,
                    says: "crates/a/po/LINGUAS",
                },
                Expected {
                    path: "ci/generated.tsv",
                    line: 4,
                    says: "crates/a/po/a.pot",
                },
                Expected {
                    path: "ci/generated.tsv",
                    line: 5,
                    says: "crates/a/po/b.pot",
                },
            ]),
        },
        Breaker {
            name: "a published source without its release, and a table that names not its release",
            files: &[
                (
                    REGISTRY,
                    "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[source:]\t[held:]\twhy\n\
                     crates/a/data/one.tsv\tcargo xtask build golden --package a --test lib\tT.txt\tsource: Unicode\tthe table\n\
                     crates/a/data/two.tsv\tcargo xtask build golden --package a --test lib\tT.txt\tsource: Unicode 18.0.0's T.txt\tthe table\n",
                ),
                ("crates/a/Cargo.toml", "[package]\n"),
                ("crates/a/src/lib.rs", "//! The a.\n"),
                (
                    "crates/a/data/one.tsv",
                    "# @generated from Unicode's T.txt\n",
                ),
                (
                    "crates/a/data/two.tsv",
                    "# @generated from Unicode 17.0.0's T.txt\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/generated.tsv",
                    line: 3,
                    says: "crates/a/data/one.tsv",
                },
                Expected {
                    path: "crates/a/data/two.tsv",
                    line: 0,
                    says: "is a table of Unicode 18.0.0's T.txt and names not its release 18.0.0 in its first 30",
                },
            ]),
        },
        Breaker {
            name: "a derived row whose generator `cargo xtask build derived` does not run",
            files: &[
                (
                    REGISTRY,
                    "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[derived:]\twhy\n\
                     crates/a/po/LINGUAS\tcargo xtask build golden --package a --test translations\tcrates/a/po/\tderived: a list\tthe list\n",
                ),
                ("crates/a/Cargo.toml", "[package]\n"),
                ("crates/a/tests/translations.rs", "// the test\n"),
                ("crates/a/po/LINGUAS", "# @generated\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/generated.tsv",
                line: 3,
                says: "crates/a/po/LINGUAS: `derived:` marks a file derived where a tree is put together, and `cargo xtask build derived` runs no `cargo xtask build golden --package a --test translations`: it runs",
            }]),
        },
        Breaker {
            name: "the registry missing",
            files: &[("docs/a.md", "# A\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/generated.tsv",
                line: 0,
                says: "the registry of generated files is not in the tree",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "every kind of row, each file marked where its format can be",
        files: &[
            (
                REGISTRY,
                "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[source:]\t[part:]\t[unmarked:]\t[held:]\t[derived:]\twhy\n\
                 \n\
                 crates/a/data/unicode.tsv\tcargo xtask build golden --package a --test lib\tU.txt\tsource: Unicode 18.0.0's U.txt\tthe table\n\
                 crates/w/src/generated/\tcargo xtask build generated wayland\tcrates/w/protocols/\tthe code\n\
                 docs/r.md\tcargo xtask build generated requirements\tcrates/c/src/r.rs\tpart: tail\tthe table\n\
                 crates/a/po/LINGUAS\tcargo xtask build golden --package a --test translations\tcrates/a/po/\tthe list\n\
                 fuzz/corpus/read_a/seed\tcargo xtask build golden --ignored --package a --test seeds --only the_seeds\tcrates/a/src/\tunmarked: bytes for a reader\tthe seed\n\
                 crates/a/data/table\tcargo xtask build golden --package a --test lib\tcrates/a/src/\tthe table\n\
                 Cargo.lock\tcargo update\tCargo.toml\theld: cargo's --locked\tthe lock\n\
                 crates/e/data/resolved.tsv\tcargo xtask build features\tCargo.lock\tderived: cargo's resolution, read by build scripts alone\tthe features\n\
                 ci/t.rs\tpython3 -I ci/t.py\tT.txt\tuntil: 2028-02-29\trow: M0.1\tthe table\n\
                 crates/h/src/lib.rs\tpython3 -I ci/h.py\tH.txt\tpart: the table\tuntil: 2027-03-31\trow: M0.1\tthe h\n",
            ),
            ("crates/a/Cargo.toml", "[package]\n"),
            ("crates/a/tests/translations.rs", "// the test\n"),
            ("crates/a/tests/seeds/main.rs", "// the test\n"),
            ("crates/a/src/lib.rs", "//! The a.\n"),
            ("crates/a/data/table", "# @generated by the unit tests\n"),
            (
                "crates/a/data/unicode.tsv",
                "# SPDX-License-Identifier: Unicode-3.0\n# @generated by the unit tests from \
                 Unicode 18.0.0's U.txt\n",
            ),
            (
                "crates/w/src/generated/mod.rs",
                "// SPDX-License-Identifier: Apache-2.0\n//\n// @generated by `cargo xtask build generated wayland`\n",
            ),
            ("crates/w/src/generated/one.rs", "// @generated\n"),
            (
                "docs/r.md",
                "# Requirements\n\nprose\n\nmore\n\nmore\n\n<!-- @generated: the rest -->\n| a |\n",
            ),
            ("crates/a/po/LINGUAS", "# SPDX\n# @generated\nde\n"),
            ("fuzz/corpus/read_a/seed", "\u{0}\u{1}"),
            (
                "fuzz/corpus/read_lock/copy",
                "# This file is automatically @generated by Cargo.\n",
            ),
            (
                "Cargo.lock",
                "# This file is automatically @generated by Cargo.\n",
            ),
            (
                "crates/e/data/resolved.tsv",
                "# @generated by `cargo xtask build features`\n",
            ),
            ("ci/t.rs", "// @generated by ci/t.py\n"),
            (
                "crates/h/src/lib.rs",
                "//! Written\n//! by hand\n//! up to\n//! its table,\n//! the mark\n// @generated: below\n",
            ),
            (
                "crates/i/src/lib.rs",
                "//! Mentions\n//! the mark\n//! nowhere\n//! near\n//! the top;\n// @generated\n",
            ),
        ],
        links: &[],
    }]),
};

/// A row of the registry, read.
#[derive(Debug)]
struct Row {
    /// Its line, from one.
    line: usize,
    /// The path: a file, or a directory ending in `/`.
    path: String,
    /// The command that writes it.
    generator: String,
    /// Its keyed columns, by key.
    keys: BTreeMap<String, String>,
    /// Whether it is a debt: its last day and the roadmap row that ends it.
    debt: bool,
}

impl Row {
    /// Whether `file` is this row's.
    fn names(&self, file: &str) -> bool {
        if self.path.ends_with('/') {
            file.starts_with(&self.path)
        } else {
            file == self.path
        }
    }
}

/// The rule over the tree.
fn check(tree: &Tree) -> Vec<Finding> {
    findings(tree)
}

/// Every place that breaks the rule.
fn findings(tree: &Tree) -> Vec<Finding> {
    let finding = |path: &str, line: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    let Some((_, registry)) = tree.under(&[REGISTRY]).next() else {
        return vec![finding(
            REGISTRY,
            0,
            "the registry of generated files is not in the tree: every file a program writes \
             is a row of it"
                .to_owned(),
        )];
    };
    let text = String::from_utf8_lossy(registry);
    let rows = read(&text);
    let mut findings = Vec::new();
    let files: Vec<(&str, &[u8])> = tree
        .under(PLACES)
        .filter(|(path, _)| *path != REGISTRY)
        .collect();
    let mut named: BTreeMap<&str, usize> = BTreeMap::new();
    let directories = crate::manifests::crate_directories(tree);
    for row in &rows {
        let mine: Vec<&(&str, &[u8])> = files.iter().filter(|(path, _)| row.names(path)).collect();
        if mine.is_empty() {
            findings.push(finding(
                REGISTRY,
                row.line,
                format!(
                    "names {}, which the tree does not hold: take the row out with the file",
                    row.path
                ),
            ));
        }
        for (path, bytes) in mine {
            if let Some(first) = named.insert(path, row.line) {
                findings.push(finding(
                    REGISTRY,
                    row.line,
                    format!("names {path}, which line {first} names already: one row a file"),
                ));
            }
            findings.extend(marking(row, bytes).map(|message| finding(path, 0, message)));
        }
        if let Some(missing) = test_missing(tree, &directories, &row.generator) {
            findings.push(finding(
                REGISTRY,
                row.line,
                format!(
                    "{}: `{}` names a test the tree does not hold, {missing}: name the test that \
                     writes it",
                    row.path, row.generator
                ),
            ));
        }
        if let Some(source) = row.keys.get("source") {
            findings.extend(
                published(row, source, &files)
                    .into_iter()
                    .map(|(path, line, message)| finding(&path, line, message)),
            );
        }
        findings.extend(
            unheld(row)
                .into_iter()
                .map(|message| finding(REGISTRY, row.line, message)),
        );
    }
    for (path, bytes) in &files {
        if !path.starts_with(SEEDS) && marked(bytes) && !named.contains_key(path) {
            findings.push(finding(
                path,
                0,
                format!(
                    "is marked @generated, and no row of {REGISTRY} names it: add its row -- the \
                     command that writes it, what from, why -- or take the mark off"
                ),
            ));
        }
    }
    findings
}

/// What says how a row's file is held to its source, where nothing does or
/// its `derived:` names a derivation `cargo xtask build derived` does not run.
fn unheld(row: &Row) -> Vec<String> {
    let mut said = Vec::new();
    let derived = row.keys.contains_key("derived");
    if derived && !DERIVATIONS.contains(&row.generator.as_str()) {
        said.push(format!(
            "{}: `derived:` marks a file derived where a tree is put together, and `cargo xtask \
             build derived` runs no `{}`: it runs {} -- a test's file is a reviewed expectation, and \
             stays one its change writes",
            row.path,
            row.generator,
            DERIVATIONS.join(", ")
        ));
    }
    if !(row.generator.starts_with(HELD_BY_GENERATE)
        || row.generator.starts_with(HELD_BY_TEST)
        || row.keys.contains_key("held")
        || derived
        || row.debt)
    {
        said.push(format!(
            "{}: nothing holds it to its source -- name the check in `held:`, its derivation in \
             `derived:`, or admit it as a debt, `until:` and `row:`",
            row.path
        ));
    }
    said
}

/// The lines a table may name its source's release in: those of its mark
/// and the documentation about it.
const BESIDE: usize = 30;

/// What is wrong with the row `row`, whose table a published `source`
/// defines, and with its files of `files`: a source named without its
/// release, and a file that names not every release beside its table --
/// each where it is said, the registry's line or the file.
fn published(row: &Row, source: &str, files: &[(&str, &[u8])]) -> Vec<(String, usize, String)> {
    let releases = releases_of(source);
    if releases.is_empty() {
        return vec![(
            REGISTRY.to_owned(),
            row.line,
            format!(
                "{}: `source: {source}` names no release of its source: name the one the table \
                 is read from, `source: Unicode 18.0.0`",
                row.path
            ),
        )];
    }
    let mut wrong = Vec::new();
    for (path, bytes) in files.iter().filter(|(path, _)| row.names(path)) {
        let beside: Vec<String> = bytes
            .split(|byte| *byte == b'\n')
            .take(BESIDE)
            .map(|line| String::from_utf8_lossy(line).into_owned())
            .collect();
        for release in &releases {
            if !beside.iter().any(|line| names_release(line, release)) {
                wrong.push((
                    (*path).to_owned(),
                    0,
                    format!(
                        "is a table of {source} and names not its release {release} in its first \
                         {BESIDE} lines: its generator writes it beside the table"
                    ),
                ));
            }
        }
    }
    wrong
}

/// The releases a source names: each word that holds a digit, without
/// the possessive or the punctuation after it -- `18.0.0` of `Unicode
/// 18.0.0's CaseFolding.txt`, `3.13.5` and `15.1.0` of `Python 3.13.5's
/// Unicode 15.1.0 tables`.
fn releases_of(source: &str) -> Vec<&str> {
    source
        .split_whitespace()
        .filter(|word| word.bytes().any(|byte| byte.is_ascii_digit()))
        .map(|word| {
            word.strip_suffix("'s")
                .unwrap_or(word)
                .trim_end_matches(|each: char| !each.is_ascii_alphanumeric())
        })
        .collect()
}

/// Whether `line` names `release` as a word of its own: `2.84` in `GLib
/// 2.84's`, never in `2.841` or `12.84`.
fn names_release(line: &str, release: &str) -> bool {
    line.match_indices(release).any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let mut after = line[at + release.len()..].chars();
        let next = after.next();
        let past = after.next();
        let joined = |each: Option<char>| each.is_some_and(|each| each.is_ascii_alphanumeric());
        !(joined(before)
            || before == Some('.')
            || joined(next)
            || (next == Some('.') && joined(past)))
    })
}

/// What of the test `generator` names the tree does not hold, where it
/// is `cargo xtask build golden [--ignored] --package <CRATE> --test
/// <TEST> [--only <TEST>]`: its package's manifest, of the crates'
/// `directories` by their packages' names, or the test's source --
/// `src/lib.rs` for `lib`, the unit tests. The command line is read here
/// only for its package and its test, as this crate links no reader of the
/// driver's tree: `--package` and `--test` by their whole names, each with
/// its value in the next word or after `=`, the last given counting; the
/// driver's tree reads the whole command line where `cargo xtask build
/// generated` runs it.
fn test_missing(
    tree: &Tree,
    directories: &BTreeMap<&str, &str>,
    generator: &str,
) -> Option<String> {
    let words: Vec<&str> = generator
        .strip_prefix(HELD_BY_TEST)?
        .split_whitespace()
        .collect();
    let package = valued(&words, "--package").unwrap_or_default();
    let Some(directory) = directories.get(package) else {
        return Some(format!("the manifest of package {package}"));
    };
    let test = valued(&words, "--test").unwrap_or_default();
    let sources = if test == "lib" {
        vec![format!("{directory}/src/lib.rs")]
    } else {
        vec![
            format!("{directory}/tests/{test}.rs"),
            format!("{directory}/tests/{test}/main.rs"),
        ]
    };
    (!sources.iter().any(|source| holds(tree, source))).then(|| sources[0].clone())
}

/// The value of the last flag `long` among `words`: the word after it, or
/// what follows its `=`.
fn valued<'a>(words: &[&'a str], long: &str) -> Option<&'a str> {
    words.iter().enumerate().rev().find_map(|(at, word)| {
        if *word == long {
            words.get(at + 1).copied()
        } else {
            word.strip_prefix(long)?.strip_prefix('=')
        }
    })
}

/// Whether the tree holds the file `path`.
fn holds(tree: &Tree, path: &str) -> bool {
    tree.under(&[path]).any(|(found, _)| found == path)
}

/// What is wrong with the mark of `bytes`, a file `row` names.
fn marking(row: &Row, bytes: &[u8]) -> Option<String> {
    if row.keys.contains_key("unmarked") {
        return marked(bytes).then(|| {
            "is marked @generated, and its row says its format holds no mark: take \
             `unmarked:` off the row"
                .to_owned()
        });
    }
    let part = row.keys.contains_key("part");
    let found = if part {
        bytes.split(|byte| *byte == b'\n').any(has_mark)
    } else {
        marked(bytes)
    };
    (!found).then(|| {
        format!(
            "is generated by `{}` and carries no @generated {}: its generator writes the mark",
            row.generator,
            if part {
                "line where its generated part begins"
            } else {
                "in its first five lines"
            }
        )
    })
}

/// Whether `bytes` carry the mark in their first five lines.
fn marked(bytes: &[u8]) -> bool {
    bytes
        .split(|byte| *byte == b'\n')
        .take(MARKED_WITHIN)
        .any(has_mark)
}

/// Whether `line` holds the mark.
fn has_mark(line: &[u8]) -> bool {
    crate::syntax::holds(line, MARK)
}

/// The files the lists' rule over the change, C-LISTS-2, reads of every
/// commit to prove a debt of the registry paid ([`paid`]), as pathspecs:
/// the translations the desktop kit writes, the files whose debt (roadmap
/// M0.173) is paid so far. A row of any other file is proven paid by
/// nothing, and its debt made data stays a widening.
pub(crate) const PAID_PLACES: [&str; 2] =
    [":(glob)crates/*/po/*.pot", ":(glob)crates/*/po/LINGUAS"];

/// Whether the row at `line` of the registry `text` admits no breach in
/// `tree`: it says no `unmarked:` and is no debt, and every file of `tree`
/// it names -- one at least -- carries the mark as this rule reads it. The
/// lists' rule over the change, C-LISTS-2, takes this as its proof that a
/// debt of the registry is paid rather than made data (the coordinator,
/// 2026-12-27): a proof read from the tree, which no text of a row can
/// claim.
pub(crate) fn paid(tree: &Tree, text: &str, line: usize) -> bool {
    let Some(row) = read(text).into_iter().find(|row| row.line == line) else {
        return false;
    };
    if row.debt || row.keys.contains_key("unmarked") {
        return false;
    }
    let mut files = tree
        .under(PLACES)
        .filter(|(path, _)| *path != REGISTRY && row.names(path))
        .peekable();
    files.peek().is_some() && files.all(|(_, bytes)| marking(&row, bytes).is_none())
}

/// What of the file `path`, whose text is `text`, a person writes, by the
/// registry `registry`: all of it where no row names it; nothing where a row
/// names it whole; and where a row names it in part (`part:`), the lines
/// before the one its mark is on -- the rules that hold what a person
/// wrote read that part, and the generator's test the rest.
pub(crate) fn hand_written<'a>(registry: &str, path: &str, text: &'a str) -> &'a str {
    match read(registry).into_iter().find(|row| row.names(path)) {
        None => text,
        Some(row) if row.keys.contains_key("part") => {
            let mut begins = 0;
            for line in text.split_inclusive('\n') {
                if has_mark(line.as_bytes()) {
                    return &text[..begins];
                }
                begins += line.len();
            }
            text
        }
        Some(_) => "",
    }
}

/// A row of the registry, as the driver's `cargo xtask build generated` reads it:
/// the path it names and the command that writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    /// The path: a file, or a directory ending in `/`.
    pub path: String,
    /// The command that writes it.
    pub generator: String,
    /// Whether it names what holds it, `held:`: written from outside the
    /// tree, and held by a check of its own.
    pub held: bool,
    /// Whether it is derived where a tree is put together, `derived:`: by
    /// one of [`DERIVATIONS`].
    pub derived: bool,
}

/// Every row of the registry `text` that is in form, in its order: the
/// rule's reading of the registry, and the driver's. A row out of form is
/// the lists' rule's finding, C-LISTS-1, and no row here.
#[must_use]
pub fn registered(text: &str) -> Vec<Registered> {
    read(text)
        .into_iter()
        .map(|row| Registered {
            held: row.keys.contains_key("held"),
            derived: row.keys.contains_key("derived"),
            path: row.path,
            generator: row.generator,
        })
        .collect()
}

/// The rows of the registry `text` in form, in their order, read as every
/// list of `ci/` is ([`crate::lists`]): a row out of its form, or one of a
/// declaration of fewer columns than a path and its generator, is no row.
fn read(text: &str) -> Vec<Row> {
    crate::lists::listed(text)
        .into_iter()
        .filter_map(|listed| {
            let [path, generator, ..] = listed.named.as_slice() else {
                return None;
            };
            Some(Row {
                line: listed.line,
                path: path.clone(),
                generator: generator.clone(),
                keys: listed
                    .keyed
                    .iter()
                    .filter_map(|column| column.split_once(':'))
                    .map(|(key, value)| (key.to_owned(), value.trim().to_owned()))
                    .collect(),
                debt: listed.debt,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        REGISTRY, RULE, Registered, findings, marked, names_release, paid, read, registered,
        releases_of, valued,
    };
    use crate::Tree;

    /// Verifies: C-GENERATED-1. Technique: partition over a source's
    /// releases -- none, one, two -- and boundary over a release's edges in
    /// the line that names it. Oracle: specification (§5d rule 7: the
    /// table names the release it is read from).
    #[test]
    fn every_release_a_source_names_is_named_by_its_table_as_a_word() {
        assert_eq!(releases_of("Unicode's T.txt"), Vec::<&str>::new());
        assert_eq!(releases_of("Unicode 18.0.0's T.txt"), ["18.0.0"]);
        assert_eq!(
            releases_of("Python 3.13.5's Unicode 15.1.0 tables"),
            ["3.13.5", "15.1.0"]
        );
        assert_eq!(releases_of("GLib 2.84, by hand"), ["2.84"]);
        for (line, named) in [
            ("//! from GLib 2.84's g_unichar_type", true),
            ("//! from GLib 2.84.", true),
            ("(2.84)", true),
            ("//! from GLib 2.841", false),
            ("//! from GLib 12.84", false),
            ("//! from GLib 2.84.1", false),
            ("//! from GLib 1.2.84", false),
            ("//! from GLib 2.84a", false),
        ] {
            assert_eq!(names_release(line, "2.84"), named, "{line}");
        }
    }

    /// Verifies: C-GENERATED-1. Technique: partition (the value in the
    /// next word, after `=`, given twice, absent, the flag last with no
    /// value, a longer flag it begins). Oracle: specification (`getopt_long`'s
    /// two forms of a long option's argument, the last given counting).
    #[test]
    fn a_test_s_package_and_target_are_read_from_its_command_line() {
        let words = |line: &'static str| -> Vec<&'static str> { line.split(' ').collect() };
        let line = words("--ignored --package a --test=oracle the_table");
        assert_eq!(valued(&line, "--package"), Some("a"));
        assert_eq!(valued(&line, "--test"), Some("oracle"));
        let twice = words("--package a --package=b --test");
        assert_eq!(valued(&twice, "--package"), Some("b"));
        assert_eq!(valued(&twice, "--test"), None);
        assert_eq!(valued(&words("--packages a"), "--package"), None);
        assert_eq!(valued(&words("--package-name=a"), "--package"), None);
    }

    /// Each kind of finding, said for what it is (partition: one breaker
    /// a kind).
    #[test]
    fn every_kind_of_finding_says_what_to_do() {
        let said: Vec<Vec<String>> = RULE
            .breakers
            .all()
            .iter()
            .map(|breaker| {
                findings(&breaker.tree())
                    .iter()
                    .map(ToString::to_string)
                    .collect()
            })
            .collect();
        assert_eq!(
            said,
            [
                vec![
                    "docs/table.md:0:0: is marked @generated, and no row of ci/generated.tsv \
                      names it: add its row -- the command that writes it, what from, why -- or \
                      take the mark off (C-GENERATED-1)"
                ],
                vec![
                    "docs/table.md:0:0: is generated by `cargo xtask build generated table` and \
                      carries no @generated in its first five lines: its generator writes the \
                      mark (C-GENERATED-1)"
                ],
                vec![
                    "ci/generated.tsv:3:0: names crates/gone/src/generated/, which the tree \
                      does not hold: take the row out with the file (C-GENERATED-1)"
                ],
                vec![
                    "ci/generated.tsv:3:0: ci/table.rs: nothing holds it to its source -- name \
                      the check in `held:`, its derivation in `derived:`, or admit it as a \
                      debt, `until:` and `row:` (C-GENERATED-1)"
                ],
                vec![
                    "ci/generated.tsv:4:0: names site/a.lock, which line 3 names already: one \
                      row a file (C-GENERATED-1)"
                ],
                vec![
                    "crates/a/data/a.bin:0:0: is marked @generated, and its row says its format \
                     holds no mark: take `unmarked:` off the row (C-GENERATED-1)",
                    "docs/b.md:0:0: is generated by `cargo xtask build generated b` and carries no \
                     @generated line where its generated part begins: its generator writes the \
                     mark (C-GENERATED-1)",
                ],
                vec![
                    "ci/generated.tsv:3:0: crates/a/po/LINGUAS: `cargo xtask build golden \
                     --package a --test translation` names a test the tree does not hold, \
                     crates/a/tests/translation.rs: name the test that writes it (C-GENERATED-1)",
                    "ci/generated.tsv:4:0: crates/a/po/a.pot: `cargo xtask build golden \
                     --package b --test lib` names a test the tree does not hold, the manifest \
                     of package b: name the test that writes it (C-GENERATED-1)",
                    "ci/generated.tsv:5:0: crates/a/po/b.pot: `cargo xtask build golden \
                     --package c --test lib` names a test the tree does not hold, \
                     crates/c/src/lib.rs: name the test that writes it (C-GENERATED-1)",
                ],
                vec![
                    "ci/generated.tsv:3:0: crates/a/data/one.tsv: `source: Unicode` names no \
                     release of its source: name the one the table is read from, `source: \
                     Unicode 18.0.0` (C-GENERATED-1)",
                    "crates/a/data/two.tsv:0:0: is a table of Unicode 18.0.0's T.txt and names \
                     not its release 18.0.0 in its first 30 lines: its generator writes it \
                     beside the table (C-GENERATED-1)",
                ],
                vec![
                    "ci/generated.tsv:3:0: crates/a/po/LINGUAS: `derived:` marks a file derived \
                     where a tree is put together, and `cargo xtask build derived` runs no `cargo xtask \
                     build golden --package a --test translations`: it runs cargo xtask build features -- a test's \
                     file is a reviewed expectation, and stays one its change writes \
                     (C-GENERATED-1)"
                ],
                vec![
                    "ci/generated.tsv:0:0: the registry of generated files is not in the \
                      tree: every file a program writes is a row of it (C-GENERATED-1)"
                ],
            ]
        );
    }

    /// The rows are read as every list's are (partition: rows in form,
    /// keyed and a debt; a row out of its form; a declaration of fewer
    /// columns than a path and its generator; no declaration): what the
    /// lists' rule finds is no row here.
    #[test]
    fn a_row_is_read_as_the_lists_read_it() {
        let text = "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\t[derived:]\twhy\n\
                    # a comment\n\n\
                    x\ty\tz\twhy\n\
                    a\tb\n\
                    v\tw\tu\theld: it\twhy\n\
                    q\tr\ts\tuntil: 2027-01-31\trow: M0.1\twhy\n\
                    d\te\tf\tderived: pure\twhy\n";
        let rows = read(text);
        assert_eq!(
            rows.iter()
                .map(|row| (row.line, row.debt, row.keys.len()))
                .collect::<Vec<_>>(),
            [(5, false, 0), (7, false, 1), (8, true, 0), (9, false, 1)]
        );
        // The driver's reading: the rows in form alone, in their order.
        let row = |path: &str, generator: &str, held, derived| Registered {
            path: path.to_owned(),
            generator: generator.to_owned(),
            held,
            derived,
        };
        assert_eq!(
            registered(text),
            [
                row("x", "y", false, false),
                row("v", "w", true, false),
                row("q", "r", false, false),
                row("d", "e", false, true)
            ]
        );
        assert_eq!(
            registered("# kind: data\n# columns:\tpath\twhy\nx\twhy\n"),
            []
        );
        assert_eq!(registered("x\ty\tz\twhy\n"), []);
    }

    /// Verifies: C-LISTS-2. The proof that a debt of the registry is paid.
    /// Technique: partition over the row asked -- a line no row stands
    /// on, a row still a debt, one that says `unmarked:`, one whose file
    /// lacks the mark, and one whose file carries it. Oracle:
    /// specification (`paid`'s contract: no `unmarked:`, no debt, and
    /// every file it names marked, one at least).
    #[test]
    fn a_row_is_paid_only_where_it_admits_nothing_and_its_file_is_marked() {
        let text = "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[unmarked:]\twhy\n\
                    crates/a/po/LINGUAS\tcargo xtask build golden --package a --test translations\tcrates/a/po/\tevery language\n\
                    crates/b/po/LINGUAS\tcargo xtask build golden --package b --test translations\tcrates/b/po/\t\
                    until: 2027-01-31\trow: M0.8\tevery language\n\
                    crates/c/po/LINGUAS\tcargo xtask build golden --package c --test translations\tcrates/c/po/\t\
                    unmarked: its writer marks it not yet\tevery language\n\
                    crates/d/po/LINGUAS\tcargo xtask build golden --package d --test translations\tcrates/d/po/\tevery language\n";
        let mut tree = Tree::new();
        for name in ["a", "b", "c"] {
            tree.insert(
                format!("crates/{name}/po/LINGUAS"),
                format!("# @generated by `cargo xtask build golden --package {name} --test translations`\nde\n"),
            );
        }
        tree.insert("crates/d/po/LINGUAS", "de\n");
        assert!(!paid(&tree, text, 1), "a line no row stands on");
        assert!(
            paid(&tree, text, 3),
            "a row admitting nothing, its file marked"
        );
        assert!(!paid(&tree, text, 4), "a row still a debt");
        assert!(!paid(&tree, text, 5), "a row that says unmarked:");
        assert!(!paid(&tree, text, 6), "a row whose file lacks the mark");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// The mark is found in the first five lines and nowhere after
        /// them (boundary: the fifth line and the sixth).
        #[test]
        fn the_mark_counts_in_the_first_five_lines_alone(
            before in 0_usize..10,
            noise in "[a-z ]{0,20}",
        ) {
            let text = format!("{}{noise}@generated{noise}\n", "x\n".repeat(before));
            prop_assert_eq!(marked(text.as_bytes()), before < 5);
        }

        /// Metamorphic: a marked file is a finding until a row names it,
        /// and a row's directory names every file beneath it.
        #[test]
        fn a_row_makes_its_marked_files_pass(names in proptest::collection::btree_set("[a-z]{1,8}", 1..6)) {
            let mut tree = Tree::new();
            tree.insert(REGISTRY, "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n");
            for name in &names {
                tree.insert(format!("crates/g/src/generated/{name}.rs"), "// @generated\n");
            }
            prop_assert_eq!(findings(&tree).len(), names.len());
            tree.insert(
                REGISTRY,
                "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n\
                 crates/g/src/generated/\tcargo xtask build generated g\tg.xml\tthe code\n",
            );
            prop_assert_eq!(findings(&tree), vec![]);
        }
    }
}
