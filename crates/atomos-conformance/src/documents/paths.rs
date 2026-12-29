// SPDX-License-Identifier: Apache-2.0

//! §8 (C-DOCS-5): a path of the repository a hand-written page names is one
//! the tree holds.
//!
//! A page names a file as code -- `crates/atomos-ci/src/lib.rs` -- far more
//! often than it links one, and a file renamed or taken away leaves the
//! name standing where no link check looks: the reader goes to a file that
//! is not there, or, worse, trusts a rule that cites it. So every
//! hand-written page -- the root's (`README.md`, `CONTRIBUTING.md`), the
//! brain's under `docs/` but its records, the fuzz targets' and a crate's
//! README -- is read as `CommonMark` reads it, by the crate's one reader of
//! pages, and each word of its inline code, and of each line a shell runs
//! in a block fenced `sh`, `bash` or `shell` (a `console` block's lines
//! after its prompt `$ `), that is a path of the repository is held to the
//! tree: a file of it, a symbolic link, or a directory some file is in.
//!
//! **What is a path of the repository.** A word whose first part is a
//! directory of the tree's root -- `ci/`, `crates/`, `docs/` -- with a
//! slash after it: such a word names the repository by its own form, and
//! what a page names outside it mostly begins otherwise (a machine's
//! `/etc/...`, an upstream's `src/...`). Where an upstream's path does
//! begin so, the page names the upstream in the possessive before it --
//! Mesa's `docs/release-maintainers-keys.asc` -- and the span is that
//! upstream's, not read, where the upstream is one of the rule's closed
//! list ([`UPSTREAMS`]): any other possessive -- the commit's, the
//! candidate's, the diagrams' -- names a path of this tree and is held.
//! Words quoted in a block quote are another's as they wrote them, and not
//! read either.
//! Before it is held, what a reader takes off a path is taken off: the
//! brackets and quotes around it, a sentence's punctuation after it, a
//! `./` before it, a line or a span of lines after a colon
//! (`ci/legacy.sh:1883`), an item after `::`, an anchor after `#`. A word
//! that stands for paths rather than naming one -- with a placeholder, a
//! wildcard, a variable, an ellipsis, a scheme's `://` -- names none, and
//! so does one beneath a directory the root's `.gitignore` names (a
//! build's `target/`, the fuzzer's `fuzz/out/`), which is what a build
//! writes and never the repository's.
//!
//! **A crate's own paths.** A path from a crate's root -- `src/lib.rs`,
//! `tests/readme.rs` -- names that crate's file where the page says which
//! crate: in that crate's README, and after the crate's name in the
//! possessive (atomos-cli's `tests/readme.rs`); there it is held to the
//! crate's directory. Anywhere else such a path names no file of its own
//! (CONTRIBUTING's `src/raw/` of every crate, an upstream's `src/main.c`),
//! and is not read.
//!
//! **What is not read.** The records -- the decisions, the measurements,
//! the plans and the questions -- say what was so when they were written,
//! and keep it. A page or a page's part that `ci/generated.tsv` names is
//! its generator's, held to it by the generator's test: a page generated
//! in part is read up to the line its mark is on. In the specification, a
//! requirement whose status says it is superseded, or in force but not met
//! until a roadmap row, names what was or what is to be: its row is not
//! read.

use std::collections::{BTreeMap, BTreeSet};

use super::links::existing;
use super::read;
use crate::generated;
use crate::markdown::cells;
use crate::syntax;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-DOCS-5";

/// The records, which keep what they said when they were written.
const RECORDS: &[&str] = &[
    "docs/decisions/",
    "docs/measurements/",
    "docs/planning/",
    "docs/QUESTIONS.md",
];

/// The specification, whose rows say whether what they name is in force.
const SPECIFICATION: &str = "docs/specification/";

/// The fences of the blocks whose every line a shell runs.
const SCRIPTS: &[&str] = &["sh", "bash", "shell"];

/// The fence of a transcript, whose lines a shell runs after their prompt.
const TRANSCRIPT: &str = "console";

/// A transcript's prompt.
const PROMPT: &str = "$ ";

/// The root's list of what Git leaves out: the directories it names from
/// the root are what a build writes.
const IGNORED: &str = ".gitignore";

/// What stands for paths rather than naming one: a placeholder, a
/// wildcard, a variable, a choice.
const STANDS_FOR: &[char] = &['<', '>', '$', '*', '{', '}', '[', ']', '|', '?', '~', '@'];

/// The upstreams a page names in the possessive before a path of their own
/// tree that begins as one of this tree's does: a closed list, so that no
/// other possessive -- `the commit's` -- lets a path of the repository go
/// unread.
const UPSTREAMS: &[&str] = &["Mesa", "cargo-fuzz"];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}8",
    holds: "every path of the repository a hand-written page names in its code is one the tree holds",
    // The pages' names matched to the tree they name.
    class: Class::Positive,
    spellings: &[
        crate::Spelling {
            text: "fuzz",
            unreached: Some(crate::classes::CARGO),
        },
        crate::Spelling {
            text: "superseded",
            unreached: Some(crate::classes::PAGE),
        },
    ],
    set: Set::Docs,
    reach: Reach::Tree,
    places: &[""],
    reads: Reads::Text,
    check,
    breakers: &[
        Case {
            name: "a page that names a file taken away",
            files: &[
                ("docs/a.md", "See `ci/gone.sh`, which held it.\n"),
                ("ci/run.sh", ""),
            ],
            links: &[],
        },
        Case {
            name: "a page that names a file moved, at a line",
            files: &[
                (
                    "CONTRIBUTING.md",
                    "# C\n\nThe rule is in `crates/a/src/rule.rs:12`.\n",
                ),
                ("crates/a/src/rule/mod.rs", ""),
            ],
            links: &[],
        },
        Case {
            name: "a script's line that runs a file taken away",
            files: &[
                ("README.md", "```sh\nsudo bash ./ci/nowhere.sh --yes\n```\n"),
                ("ci/run.sh", ""),
            ],
            links: &[],
        },
        Case {
            name: "a crate's file named after the crate, which it does not hold",
            files: &[
                ("docs/a.md", "atomos-a's `tests/gone.rs` holds it.\n"),
                ("crates/atomos-a/tests/here.rs", ""),
            ],
            links: &[],
        },
        Case {
            name: "a path a possessive not an upstream's names, renamed since",
            files: &[
                (
                    "docs/a.md",
                    "It reads the commit's `crates/atomos-epoch/data/resolved.tsv`.\n",
                ),
                ("crates/atomos-epoch/data/resolved-features.tsv", ""),
            ],
            links: &[],
        },
        Case {
            name: "a requirement in force that names a list taken away",
            files: &[
                (
                    "docs/specification/ci.md",
                    "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                     | --- | --- | --- | --- | --- | --- | --- |\n\
                     | REQ-CI-1 | It reads `ci/gone.tsv`. | M0.1 | in force | q | major | test |\n",
                ),
                ("ci/here.tsv", ""),
            ],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "files, directories and links of the tree, as a reader writes them",
            files: &[
                (
                    "docs/a.md",
                    "`ci/run.sh`, (`ci/run.sh:3-9`), `\"crates/a/\"`, `./ci/`, `ci/run.sh#top`, \
                     `crates/a/src/lib.rs::item`, `ci/link`, `fuzz/target/x`.\n\n\
                     ```console\n$ ci/run.sh\nci/printed-not-run\n```\n\n\
                     ```yaml\nfile: ci/a-machine-s-own\n```\n",
                ),
                ("ci/run.sh", ""),
                ("crates/a/src/lib.rs", ""),
                // A crate's README names its own `examples/`, which the
                // root has too.
                (
                    "crates/a/README.md",
                    "`examples/x.rs`, `src/lib.rs`, `ci/run.sh`\n",
                ),
                ("crates/a/examples/x.rs", ""),
                ("examples/office/atomos.project.yaml", ""),
                // `fuzz/` a directory of the root, so that its build's
                // `fuzz/target/` passes for the `.gitignore` alone.
                ("fuzz/Cargo.toml", ""),
                (".gitignore", "/target/\n/fuzz/target/\n*.profraw\n"),
                // Possessives of this tree's paths, which are held.
                (
                    "CONTRIBUTING.md",
                    "The diagrams' `manual/theme/diagrams.css`, the candidate's \
                     `ci/budgets.tsv`, the commit's \
                     `crates/atomos-epoch/data/resolved-features.tsv`, the merge base's \
                     `docs/QUESTIONS.md`.\n",
                ),
                ("manual/theme/diagrams.css", ""),
                ("ci/budgets.tsv", ""),
                ("crates/atomos-epoch/data/resolved-features.tsv", ""),
                ("docs/QUESTIONS.md", ""),
            ],
            links: &["ci/link"],
        },
        Case {
            name: "words that stand for paths, name none of the repository's, are another's or are records",
            files: &[
                (
                    "docs/a.md",
                    "`ci/<name>.sh`, `ci/*.tsv`, `ci/$X`, `ci/...`, `https://x/ci/a`, `/ci/a`, \
                     `src/raw/`, `../ci/a`, `nowhere/a`, `ci`; Mesa's `ci/keys.asc`, \
                     `cargo-fuzz`'s `ci/fuzz_targets`.\n\n> Q-1, word for word: `ci/gone.tsv` \
                     only shrinks.\n",
                ),
                ("docs/decisions/0001-a.md", "`ci/gone.sh`\n"),
                ("docs/QUESTIONS.md", "`ci/gone.sh`\n"),
                ("ci/run.sh", ""),
            ],
            links: &[],
        },
        Case {
            name: "a generated page and a page's generated part",
            files: &[
                (
                    "ci/generated.tsv",
                    "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n\
                     docs/whole.md\tcargo xtask build generated whole\tci/run.sh\tthe page\n\
                     docs/tail.md\tcargo xtask build generated tail\tci/run.sh\tpart: tail\tthe tail\n",
                ),
                ("docs/whole.md", "<!-- @generated -->\n`ci/gone.sh`\n"),
                (
                    "docs/tail.md",
                    "`ci/run.sh`\n<!-- @generated from here -->\n`ci/gone.sh`\n",
                ),
                ("ci/run.sh", ""),
            ],
            links: &[],
        },
        Case {
            name: "a crate's own paths, in its README and after its name",
            files: &[
                ("crates/atomos-a/README.md", "`src/lib.rs` and `tests/`\n"),
                ("crates/atomos-a/src/lib.rs", ""),
                ("crates/atomos-a/tests/a.rs", ""),
                (
                    "docs/a.md",
                    "atomos-a's `tests/a.rs`, `atomos-a`'s `src/lib.rs`, atomos-b's `src/gone.rs`\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a requirement superseded, and one not met until a row, naming what is gone",
            files: &[
                (
                    "docs/specification/ci.md",
                    "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                     | --- | --- | --- | --- | --- | --- | --- |\n\
                     | REQ-CI-1 | It reads `ci/gone.tsv`. | M0.1 | superseded by M0.2, REQ-CI-2 | q | major | test |\n\
                     | REQ-CI-2 | It reads `ci/next.tsv`. | M0.2 | in force; not met until M0.3 | q | major | test |\n",
                ),
                ("ci/here.tsv", ""),
            ],
            links: &[],
        },
    ],
};

/// Whether the page at `path` is one a person writes whole or in part:
/// a page of the root, the fuzz targets' README, a crate's README, or a
/// page of the brain but its records.
fn hand_written(path: &str) -> bool {
    if !syntax::has_extension(path, "md") {
        return false;
    }
    let parts: Vec<&str> = path.split('/').collect();
    match parts.as_slice() {
        [_] | ["fuzz", "README.md"] => true,
        ["docs", ..] => !RECORDS.iter().any(|record| path.starts_with(record)),
        _ => own_crate(path).is_some(),
    }
}

/// The crate whose README `page` is, if it is one, flat or in its place
/// ([`crate::domains::in_crate`]): its folder, its package's name.
fn own_crate(page: &str) -> Option<&str> {
    crate::domains::in_crate(page)
        .filter(|krate| krate.within == "README.md")
        .map(|krate| krate.folder)
}

/// The crate the text before a span names in the possessive, where it
/// ends so: `atomos-a's `, `` `atomos-a`'s ``, `atomos-modules' `.
fn possessor(before: &str) -> Option<&str> {
    let trimmed = before.trim_end();
    let owner = trimmed
        .strip_suffix("'s")
        .or_else(|| trimmed.strip_suffix('\''))?;
    let owner = owner.strip_suffix('`').unwrap_or(owner);
    let begins = owner
        .char_indices()
        .rev()
        .find(|&(_, letter)| !(letter.is_ascii_alphanumeric() || letter == '-' || letter == '`'))
        .map_or(0, |(at, letter)| at + letter.len_utf8());
    let name = owner[begins..].trim_start_matches('`');
    (!name.is_empty()).then_some(name)
}

/// The path a word of code names as a reader takes it, or nothing where it
/// stands for paths or names none: what is around it and after it taken
/// off.
fn named(word: &str) -> Option<&str> {
    // Read before what is after it is taken off: `ci/...` is no `ci/`.
    if word.contains("://") || word.contains("...") {
        return None;
    }
    let word = word
        .trim_start_matches(['(', '"', '\'', '`'])
        .trim_end_matches(['(', ')', '"', '\'', '`', '.', ',', ';', ':']);
    let word = word.strip_prefix("./").unwrap_or(word);
    if word.contains(STANDS_FOR) {
        return None;
    }
    let word = word.split_once("::").map_or(word, |(path, _)| path);
    let word = word.split_once('#').map_or(word, |(path, _)| path);
    // A line, a span of lines or a column after the last part's colon.
    let last = word.rfind('/').map_or(0, |at| at + 1);
    let word = match word[last..].find(':') {
        Some(at) => &word[..last + at],
        None => word,
    };
    (word.contains('/') && !word.starts_with('/')).then_some(word)
}

/// The words of code a shell runs in `code`, a fenced block, each with its
/// line from the block's first: every line of a script, a transcript's
/// lines after their prompt, nothing of another.
fn run<'a>(code: &'a str, fence: &str) -> Vec<(usize, &'a str)> {
    code.lines()
        .enumerate()
        .filter_map(|(offset, line)| {
            if SCRIPTS.contains(&fence) {
                Some((offset, line))
            } else if fence == TRANSCRIPT {
                line.trim_start()
                    .strip_prefix(PROMPT)
                    .map(|command| (offset, command))
            } else {
                None
            }
        })
        .flat_map(|(offset, line)| {
            line.split(|letter: char| {
                letter.is_whitespace() || matches!(letter, '=' | ';' | '(' | ')' | '&')
            })
            .filter(|word| !word.is_empty())
            .map(move |word| (offset, word))
        })
        .collect()
}

/// The directories the root's `.gitignore` names from the root, each with
/// its slash: what a build writes.
fn built(tree: &Tree) -> Vec<String> {
    let text = tree
        .file(IGNORED)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .unwrap_or_default();
    text.lines()
        .filter_map(|line| line.trim().strip_prefix('/'))
        .filter(|directory| directory.ends_with('/'))
        .map(str::to_owned)
        .collect()
}

/// Whether the specification's row on `line` names what was or what is to
/// be: its status says superseded, or in force but not met until a row.
fn not_in_force(line: &str) -> bool {
    let row = cells(line);
    row.first().is_some_and(|id| id.starts_with("REQ-"))
        && row.get(3).is_some_and(|status| {
            status.starts_with("superseded") || status.contains("not met until")
        })
}

/// What the rule knows of the tree it holds a page to.
struct Known<'a> {
    /// Every path of it: its files, its links and their directories.
    existing: BTreeSet<&'a str>,
    /// The first parts of the paths of its root's directories.
    roots: BTreeSet<&'a str>,
    /// Each crate's directory by its folder's name, flat or in its place
    /// ([`crate::domains::directories`]).
    crates: BTreeMap<&'a str, &'a str>,
    /// What a build writes.
    built: Vec<String>,
}

impl Known<'_> {
    /// Whether `path` begins with a directory of the tree's root.
    fn is_root(&self, path: &str) -> bool {
        self.roots
            .contains(path.split('/').next().unwrap_or_default())
    }

    /// The directory of the tree's crate `name`, flat or in its place;
    /// none where the tree has no such crate.
    fn crate_directory(&self, name: &str) -> Option<&str> {
        self.crates.get(name).copied()
    }

    /// Whether `path`, named on a page, is wrong: a path of the repository,
    /// beneath nothing a build writes, that the tree does not hold.
    fn wrong(&self, path: &str) -> bool {
        self.is_root(path)
            && !self
                .built
                .iter()
                .any(|directory| format!("{path}/").starts_with(directory.as_str()))
            && !self.existing.contains(path.trim_end_matches('/'))
    }
}

/// The rule's check.
fn check(tree: &Tree) -> Vec<Finding> {
    let existing = existing(tree);
    let roots = existing
        .iter()
        .filter_map(|path| path.split_once('/').map(|(root, _)| root))
        .collect();
    let known = Known {
        existing,
        roots,
        crates: crate::domains::directories(tree),
        built: built(tree),
    };
    let registry = tree
        .file(generated::REGISTRY)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .unwrap_or_default();
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(&[""]) {
        if !hand_written(path) {
            continue;
        }
        // A page that is not UTF-8 is the links rule's finding (C-DOCS-6).
        let Ok(text) = std::str::from_utf8(bytes) else {
            continue;
        };
        let text = generated::hand_written(registry, path, text);
        findings.extend(page_findings(&known, path, text));
    }
    findings
}

/// What is wrong with the hand-written page `text` at `path`: each path of
/// the repository its code names that the tree does not hold.
fn page_findings(known: &Known<'_>, path: &str, text: &str) -> Vec<Finding> {
    let page = read(text);
    let lines: Vec<&str> = text.lines().collect();
    let specification = path.starts_with(SPECIFICATION);
    let mut findings = Vec::new();
    for code in page.code.iter().filter(|code| !code.quoted) {
        let first = page.line(code.start);
        let (words, owner) = if let Some(fence) = code.fence.as_deref() {
            (run(&code.text, fence), None)
        } else {
            let owner = possessor(&text[..code.start]);
            // An upstream's path, as the page says it is: not this tree's.
            if owner.is_some_and(|owner| UPSTREAMS.contains(&owner)) {
                continue;
            }
            (
                code.text.split_whitespace().map(|word| (0, word)).collect(),
                owner.filter(|owner| known.crate_directory(owner).is_some()),
            )
        };
        let owner = owner.or_else(|| own_crate(path));
        for (offset, word) in words {
            let line = first + offset;
            if specification && lines.get(line - 1).copied().is_some_and(not_in_force) {
                continue;
            }
            let Some(name) = named(word) else {
                continue;
            };
            // A crate's path first, where the page is the crate's: its
            // `examples/` before the root's.
            let own = owner
                .and_then(|owner| known.crate_directory(owner))
                .map(|directory| format!("{directory}/{name}"));
            let (held, of) = match (owner, own) {
                (Some(owner), Some(own)) if !known.is_root(name) || !known.wrong(&own) => {
                    (own, format!(" of {owner}"))
                }
                _ => (name.to_owned(), String::new()),
            };
            if known.wrong(&held) {
                findings.push(Finding {
                    path: path.to_owned(),
                    line,
                    column: 0,
                    rule: ID,
                    message: format!(
                        "names `{name}`{of}, which the tree does not hold: a page names a file \
                         of the repository as it is -- correct the path, or name what took the \
                         file's place"
                    ),
                });
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{RULE, named, possessor, run};
    use crate::Tree;

    /// What the rule says of `tree`.
    fn said(tree: &Tree) -> Vec<String> {
        (RULE.check)(tree)
            .iter()
            .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
            .collect()
    }

    /// The rule's message for `name`, `of` a crate or none.
    fn names(place: &str, name: &str, of: &str) -> String {
        format!(
            "{place} names `{name}`{of}, which the tree does not hold: a page names a file of \
             the repository as it is -- correct the path, or name what took the file's place"
        )
    }

    /// Verifies: REQ-DOCS-274. Technique: decision-table. Oracle: specification.
    #[test]
    fn every_breaker_is_found_at_the_line_that_names_the_path() {
        let found: Vec<Vec<String>> = RULE
            .breakers
            .iter()
            .map(|case| said(&case.tree()))
            .collect();
        assert_eq!(
            found,
            [
                vec![names("docs/a.md:1", "ci/gone.sh", "")],
                vec![names("CONTRIBUTING.md:3", "crates/a/src/rule.rs", "")],
                vec![names("README.md:2", "ci/nowhere.sh", "")],
                vec![names("docs/a.md:1", "tests/gone.rs", " of atomos-a")],
                vec![names(
                    "docs/a.md:1",
                    "crates/atomos-epoch/data/resolved.tsv",
                    "",
                )],
                vec![names("docs/specification/ci.md:3", "ci/gone.tsv", "")],
            ]
        );
    }

    /// Verifies: REQ-DOCS-274. Technique: partition over where a crate
    /// lies: flat, in a domain and in a component. Oracle: specification
    /// and the domains' layout (roadmap M3.82) -- a crate's own paths, in
    /// its README and after its name, are held to the crate wherever it
    /// lies: those it holds pass, one it does not hold is found, in its
    /// README and on another page.
    #[test]
    fn a_crate_s_own_paths_are_held_to_it_flat_or_in_its_place() {
        let passer = RULE
            .passers
            .iter()
            .find(|case| case.name.starts_with("a crate's own paths"))
            .expect("the case of a crate's own paths");
        for place in crate::domains::CASE_PLACES {
            let laid = |path: &str| crate::domains::laid(place, path);
            let mut tree = Tree::new();
            for (path, text) in passer.files {
                tree.insert(laid(path), text.as_bytes());
            }
            assert_eq!(said(&tree), Vec::<String>::new(), "{place}");
            let readme = laid("crates/atomos-a/README.md");
            tree.insert(readme.as_str(), "`src/gone.rs`\n".as_bytes());
            tree.insert("docs/b.md", "atomos-a's `tests/gone.rs`\n".as_bytes());
            assert_eq!(
                said(&tree),
                [
                    names(&format!("{readme}:1"), "src/gone.rs", " of atomos-a"),
                    names("docs/b.md:1", "tests/gone.rs", " of atomos-a"),
                ],
                "{place}"
            );
        }
    }

    /// Verifies: REQ-DOCS-274. Technique: partition. Oracle: specification.
    #[test]
    fn a_word_is_read_as_the_path_a_reader_takes_it_for() {
        // Partition: what is around a path, after it and in it.
        let cases = [
            ("ci/a.sh", Some("ci/a.sh")),
            ("(ci/a.sh),", Some("ci/a.sh")),
            ("\"ci/a.sh\".", Some("ci/a.sh")),
            ("./ci/a.sh", Some("ci/a.sh")),
            ("ci/a.sh:12", Some("ci/a.sh")),
            ("ci/a.sh:12-19:3", Some("ci/a.sh")),
            ("ci/a.rs::item::deeper", Some("ci/a.rs")),
            ("ci/a.md#anchor", Some("ci/a.md")),
            ("ci/", Some("ci/")),
            ("ci", None),
            ("/etc/ci/a", None),
            ("https://example.org/ci/a", None),
            ("ci/<name>", None),
            ("ci/*.tsv", None),
            ("ci/$NAME", None),
            ("ci/...", None),
            ("ci/a@v263", None),
            ("~/ci/a", None),
        ];
        for (word, path) in cases {
            assert_eq!(named(word), path, "{word}");
        }
    }

    /// Verifies: REQ-DOCS-274. Technique: partition. Oracle: specification.
    #[test]
    fn the_crate_before_a_span_is_the_one_it_names_in_the_possessive() {
        assert_eq!(possessor("atomos-cli's "), Some("atomos-cli"));
        assert_eq!(possessor("held by `atomos-cli`'s "), Some("atomos-cli"));
        assert_eq!(possessor("atomos-modules' "), Some("atomos-modules"));
        assert_eq!(possessor("(atomos-a's"), Some("atomos-a"));
        assert_eq!(possessor("the test in "), None);
        assert_eq!(possessor("'s "), None);
        assert_eq!(possessor("\u{a1}atomos-a's "), Some("atomos-a"));
    }

    /// Verifies: REQ-DOCS-274. Technique: partition. Oracle: specification.
    #[test]
    fn a_block_s_words_are_those_a_shell_runs() {
        assert_eq!(
            run("a ci/x=ci/y; (b)\n# ci/c\n", "sh"),
            [
                (0, "a"),
                (0, "ci/x"),
                (0, "ci/y"),
                (0, "b"),
                (1, "#"),
                (1, "ci/c")
            ]
        );
        assert_eq!(
            run("$ a ci/x\nci/out\n  $ b\n", "console"),
            [(0, "a"), (0, "ci/x"), (2, "b")]
        );
        assert_eq!(run("ci/x\n", "yaml"), Vec::<(usize, &str)>::new());
        assert_eq!(run("ci/x\n", ""), Vec::<(usize, &str)>::new());
    }

    /// Verifies: REQ-DOCS-274. Technique: partition. Oracle: specification.
    #[test]
    fn a_page_that_is_not_utf_8_is_left_to_the_links_rule() {
        let mut tree = Tree::new();
        tree.insert("docs/latin.md", b"`ci/gone.sh` caf\xe9\n".to_vec());
        tree.insert("docs/b.md", "`ci/gone.sh`\n");
        tree.insert("ci/run.sh", "");
        assert_eq!(said(&tree), [names("docs/b.md:1", "ci/gone.sh", "")]);
    }

    /// Verifies: REQ-DOCS-274. Technique: partition. Oracle: specification.
    #[test]
    fn a_page_generated_in_part_without_its_mark_is_read_whole() {
        let mut tree = Tree::new();
        tree.insert(
            "ci/generated.tsv",
            "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n\
             docs/tail.md\tcargo xtask build generated tail\tci/run.sh\tpart: tail\tthe tail\n",
        );
        tree.insert("docs/tail.md", "`ci/run.sh`\n\n`ci/gone.sh`\n");
        tree.insert("ci/run.sh", "");
        assert_eq!(said(&tree), [names("docs/tail.md:3", "ci/gone.sh", "")]);
    }
}
