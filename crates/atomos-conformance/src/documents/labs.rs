// SPDX-License-Identifier: Apache-2.0

//! §8 and §13 (C-DOCS-9): a measurement record is reproduced from the tree
//! -- its lab lies beside it, and the places it names are the
//! repository's or the machine's it measured.
//!
//! A record is worth its numbers only as far as a reader can make them
//! again (`docs/measurements/README.md`, "Reproduced from the tree"). So
//! every record, and every page and script of a lab beside one, is read
//! line by line, whatever the line is -- prose, code, a quote -- and
//! holds the README's rule in its two halves:
//!
//! - **What it names of its lab is there.** A word that names a path
//!   beneath `docs/measurements/`, or one from the folder the records lie
//!   in -- `0191-the-bench-s-baseline/runs.tsv`, its first part the name
//!   of a record the folder holds, as a page `<name>.md` or as a folder
//!   `<name>/` holding its `method.md` -- is a file or a directory of the
//!   tree, read as a reader takes a path ([`super::paths::named`]). A path
//!   from the root's other directories (`crates/...`) is not read: a
//!   record keeps what it said at the commit it names, as C-DOCS-5 reads
//!   no record either, and such a path is held at that commit by the
//!   record's commit line (roadmap M0.829), not against today's tree.
//! - **It names no other lab.** The places a record's commands ran in are
//!   the repository's, beside it, and the machine's it measured; the lab
//!   it names outside the repository takes exactly two forms, and the
//!   rule refuses each where a word begins with it: a home folder -- `~/`,
//!   a login's `~name/`, `/home/`, `/root/` -- and a tool the project's
//!   build machines are driven by from outside the repository, by its
//!   name ([`TOOLS`]). A path on the machine measured -- `/etc/...`,
//!   `/proc/<pid>/root/dev`, `$XDG_CACHE_HOME/...` -- begins otherwise, or
//!   continues a path, and is what was measured.
//!
//! The second half is a refusal of spellings, kept by §7a rule 17 as the
//! other half of a positive requirement (REQ-DOCS-278): what a record's
//! commands ran in is stated -- the repository's lab beside it, the
//! machine it measured -- and the two forms are the places outside the
//! repository the records named where the rule came (the census of the
//! brief measurementlabs), so that no record names one again where the
//! stated places would do.
//!
//! **What cannot be brought.** A record whose lab is gone, or whose input
//! was a person's, says so in one paragraph of its own that opens with
//! [`NOT_REPRODUCIBLE`] and says what and why after it: that paragraph
//! alone may name where the lab was, and a record has one such paragraph
//! at most, in its own page: `<name>.md`, or a record kept as a folder
//! alone, its `method.md`. A page or a script of a lab opens none, and is
//! read whole. A program that ran a lab and that the repository does not
//! hold, such as the host program that booted a lab's QEMU guest, is also
//! said in one sentence where the record names that lab.
//!
//! **What is not read.** The folder's index, `README.md`, which states the
//! rule; and the files of a lab that are neither a page nor a script --
//! an input or an output as it was written, kept byte for byte.

use std::collections::HashSet;

use super::links::existing;
use super::paths::named;
use crate::syntax;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-DOCS-9";

/// The records' folder, each lab a folder of a record's name in it.
const RECORDS: &str = "docs/measurements/";

/// The folder's index, which states the rule and is no record.
const INDEX: &str = "docs/measurements/README.md";

/// The extensions of what the rule reads: a record's or a lab's page, and
/// a lab's scripts.
const READ: &[&str] = &["md", "sh", "py"];

/// The opening of the one paragraph that says what cannot be reproduced.
const NOT_REPRODUCIBLE: &str = "**Not reproducible:**";

/// The tools that drive the project's build machines from outside the
/// repository: a record writes the command such a tool ran instead.
const TOOLS: &[&str] = &["vm-qemu.sh", "vm-run.sh", "vm-gate.sh", "gate-record.sh"];

/// The home folders a path names from the root.
const HOMES: &[&str] = &["/home/", "/root/"];

/// The characters before a word that open it: white space, quotes,
/// brackets, emphasis and the separators of a shell's words and of a list.
const OPENERS: &[char] = &[
    '`', '\'', '"', '(', '[', '{', '=', ':', ',', ';', '|', '<', '>', '*', '_',
];

/// The characters of a tool's name, which no character of the same kind
/// may stand before or after.
fn of_a_name(letter: char) -> bool {
    letter.is_ascii_alphanumeric() || matches!(letter, '-' | '_' | '.')
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}8",
    holds: "every measurement record is reproduced from the tree: what it names of its lab is \
            there, and no lab outside the repository",
    // The records' words matched to the tree that holds their labs.
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    places: &[RECORDS],
    reads: Reads::Text,
    check,
    breakers: &[
        Case {
            name: "a record whose command runs in a home folder",
            files: &[(
                "docs/measurements/0001-a.md",
                "# 0001\n\n```sh\nbash ~/tcc/lab/run.sh\n```\n",
            )],
            links: &[],
        },
        Case {
            name: "a record that names a tool driving the build machines",
            files: &[(
                "docs/measurements/0001-a.md",
                "# 0001\n\nRun through `vm-qemu.sh <tree> -- -p atomos-cli`.\n",
            )],
            links: &[],
        },
        Case {
            name: "a lab's script that reads a person's home from the root",
            files: &[
                ("docs/measurements/0001-a.md", "# 0001\n"),
                (
                    "docs/measurements/0001-a/run.sh",
                    "#!/bin/sh\n# SPDX-License-Identifier: Apache-2.0\ncat /home/a/input\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a record that names a file of its lab the tree does not hold",
            files: &[
                (
                    "docs/measurements/0001-a.md",
                    "# 0001\n\nThe runs are in `0001-a/runs.tsv`.\n",
                ),
                ("docs/measurements/0001-a/readings.tsv", ""),
            ],
            links: &[],
        },
        Case {
            name: "a record that says twice what it cannot reproduce",
            files: &[(
                "docs/measurements/0001-a.md",
                "# 0001\n\n**Not reproducible:** the lab is gone.\n\n\
                 **Not reproducible:** the input is a person's.\n",
            )],
            links: &[],
        },
        Case {
            name: "a record whose line on what cannot be reproduced says nothing",
            files: &[(
                "docs/measurements/0001-a.md",
                "# 0001\n\n**Not reproducible:**\n",
            )],
            links: &[],
        },
        Case {
            name: "a lab's page that says what its record cannot reproduce",
            files: &[
                ("docs/measurements/0001-a.md", "# 0001\n"),
                (
                    "docs/measurements/0001-a/method.md",
                    "# The method\n\n**Not reproducible:** the input is a person's.\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a record kept as a folder that names a file of it the tree does not hold",
            files: &[(
                "docs/measurements/0001-a/method.md",
                "# 0001\n\nThe build's log is `0001-a/build.log`.\n",
            )],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "a record whose lab lies beside it, run from the root",
            files: &[
                (
                    "docs/measurements/0001-a.md",
                    "# 0001\n\n```sh\nbash docs/measurements/0001-a/run.sh\n```\n\n\
                     The runs are in `0001-a/runs.tsv` and [the readings](0001-a/readings.tsv).\n",
                ),
                (
                    "docs/measurements/0001-a/run.sh",
                    "#!/bin/sh\n# SPDX-License-Identifier: Apache-2.0\n\
                     cd \"$(git rev-parse --show-toplevel)\" || exit\n",
                ),
                ("docs/measurements/0001-a/runs.tsv", "~/tcc/as/written\n"),
                ("docs/measurements/0001-a/readings.tsv", ""),
            ],
            links: &[],
        },
        Case {
            name: "a record naming paths of the machine it measured",
            files: &[(
                "docs/measurements/0001-a.md",
                "# 0001\n\nIt read `/etc/os-release`, `/tmp/.X11-unix/X0`, \
                 `/proc/<pid>/root/dev`, `$at/root/usr`, `$XDG_CACHE_HOME/fontconfig` and \
                 `$HOME/.cargo/env`; `my-vm-run.sh` is no tool of ours, ~5 s.\n",
            )],
            links: &[],
        },
        Case {
            name: "a record that says in its one paragraph why it cannot be reproduced",
            files: &[(
                "docs/measurements/0001-a.md",
                "# 0001\n\n**Not reproducible:** its lab, `~/tcc/lab/`,\nwas not kept.\n",
            )],
            links: &[],
        },
        Case {
            name: "a record kept as a folder, which says in its method why it cannot be reproduced",
            files: &[
                (
                    "docs/measurements/0001-a/method.md",
                    "# 0001\n\nThe runs are in `0001-a/runs.tsv`.\n\n\
                     **Not reproducible:** its lab, `~/tcc/lab/`, was not kept.\n",
                ),
                ("docs/measurements/0001-a/runs.tsv", ""),
            ],
            links: &[],
        },
        Case {
            name: "the index, which states the rule, and a page outside the records",
            files: &[
                (
                    "docs/measurements/README.md",
                    "No home folder -- `~/`, `/home/` -- and no `vm-run.sh`.\n",
                ),
                ("docs/a.md", "`~/tcc/lab/run.sh`, `vm-run.sh`\n"),
            ],
            links: &[],
        },
    ],
};

/// Whether the file at `path` is one the rule reads: a record, or a page
/// or a script of a lab beside one.
fn read_by_the_rule(path: &str) -> bool {
    path.starts_with(RECORDS)
        && path != INDEX
        && READ
            .iter()
            .any(|extension| syntax::has_extension(path, extension))
}

/// Whether a word begins at `at` of `line`: at the line's start, after
/// white space, or after a character that opens a word -- but for a `>`
/// that closes a placeholder of the path before it, `/proc/<pid>/root/`.
fn begins_a_word(line: &str, at: usize) -> bool {
    let before = &line[..at];
    match before.chars().next_back() {
        None => true,
        Some('>') => {
            let word = before
                .rsplit(char::is_whitespace)
                .next()
                .unwrap_or_default();
            !word.contains('<')
        }
        Some(letter) => letter.is_whitespace() || OPENERS.contains(&letter),
    }
}

/// The home folder a word of `line` begins with at `at`, if one does:
/// `~/`, a login's `~name/`, `/home/` or `/root/`.
fn home_at(line: &str, at: usize) -> Option<&str> {
    let rest = &line[at..];
    if let Some(after) = rest.strip_prefix('~') {
        let login = after
            .find(|letter: char| {
                !(letter.is_ascii_lowercase()
                    || letter.is_ascii_digit()
                    || matches!(letter, '_' | '-'))
            })
            .unwrap_or(after.len());
        let named_login = after[..login]
            .chars()
            .next()
            .is_none_or(|first| first.is_ascii_lowercase() || first == '_');
        return (named_login && after[login..].starts_with('/')).then(|| &rest[..=login + 1]);
    }
    HOMES
        .iter()
        .find(|home| rest.starts_with(**home))
        .map(|home| &rest[..home.len()])
}

/// The homes and the tools `line` names, each as it is written, in the
/// order they stand.
fn outside(line: &str) -> Vec<&str> {
    let mut named = Vec::new();
    for (at, _) in line.char_indices() {
        if begins_a_word(line, at)
            && let Some(home) = home_at(line, at)
        {
            named.push(home);
        }
        let rest = &line[at..];
        let Some(tool) = TOOLS.iter().find(|tool| rest.starts_with(**tool)) else {
            continue;
        };
        let apart_before = line[..at]
            .chars()
            .next_back()
            .is_none_or(|letter| !of_a_name(letter));
        let after = rest[tool.len()..].chars().next();
        let apart_after = after.is_none_or(|letter| letter == '.' || !of_a_name(letter));
        if apart_before && apart_after {
            named.push(tool);
        }
    }
    named
}

/// The path of the tree a word of a record names in its labs, from the
/// root: one beneath the records' folder, or one from it whose first part
/// is the name of one of its `records`, `0191-the-bench-s-baseline/runs.tsv`.
fn of_a_lab(word: &str, records: &HashSet<&str>) -> Option<String> {
    let path = named(word)?;
    if path.starts_with(RECORDS) {
        return Some(path.to_owned());
    }
    let (first, _) = path.split_once('/')?;
    records.contains(first).then(|| format!("{RECORDS}{path}"))
}

/// Whether `line` begins a block of its own, which ends the paragraph
/// before it: a fence, a heading, a quote, a list's item, a table's row.
fn begins_a_block(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("```")
        || line.starts_with("~~~")
        || line.starts_with('#')
        || line.starts_with('>')
        || line.starts_with('|')
        || ["- ", "* ", "+ "].iter().any(|item| line.starts_with(item))
        || line.split_once(". ").is_some_and(|(number, _)| {
            !number.is_empty() && number.chars().all(|digit| digit.is_ascii_digit())
        })
}

/// The words of `line` a reader takes apart: at white space, and at the
/// quotes, brackets and separators around a path in prose and in a shell.
fn words(line: &str) -> impl Iterator<Item = &str> {
    line.split(|letter: char| {
        letter.is_whitespace()
            || matches!(letter, '`' | '(' | ')' | '[' | ']' | '=' | ';' | '|' | '&')
    })
    .filter(|word| !word.is_empty())
}

/// The records of `tree`, by name, and the page each is said in: a record
/// is a page `<name>.md` of the records' folder, or a folder `<name>/` of
/// it that holds a `method.md`; that `method.md` is the record's own page
/// where no `<name>.md` lies beside it, and else a page of its lab.
fn records_of(tree: &Tree) -> (HashSet<&str>, HashSet<String>) {
    let mut pages = HashSet::new();
    let mut folders = Vec::new();
    for (path, _) in tree.under(&[RECORDS]) {
        let Some(rest) = path.strip_prefix(RECORDS).filter(|_| path != INDEX) else {
            continue;
        };
        if let Some(name) = rest.strip_suffix(".md").filter(|name| !name.contains('/')) {
            pages.insert(name);
        } else if let Some(name) = rest
            .strip_suffix("/method.md")
            .filter(|name| !name.contains('/'))
        {
            folders.push(name);
        }
    }
    let mut own: HashSet<String> = pages
        .iter()
        .map(|name| format!("{RECORDS}{name}.md"))
        .collect();
    own.extend(
        folders
            .iter()
            .filter(|name| !pages.contains(**name))
            .map(|name| format!("{RECORDS}{name}/method.md")),
    );
    pages.extend(folders);
    (pages, own)
}

/// The rule's check.
fn check(tree: &Tree) -> Vec<Finding> {
    let existing = existing(tree);
    let (records, own) = records_of(tree);
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(&[RECORDS]) {
        if !read_by_the_rule(path) {
            continue;
        }
        // A page that is not UTF-8 is the links rule's finding (C-DOCS-6).
        let Ok(text) = std::str::from_utf8(bytes) else {
            continue;
        };
        findings.extend(record_findings(
            &existing,
            &records,
            own.contains(path),
            path,
            text,
        ));
    }
    findings
}

/// What is wrong with the record or lab file `text` at `path`, the
/// record's own page where `own_page`.
fn record_findings(
    existing: &HashSet<&str>,
    records: &HashSet<&str>,
    own_page: bool,
    path: &str,
    text: &str,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let finding = |line: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    // The paragraph that says what cannot be reproduced: the line it opens
    // on, whether it says anything, and whether a line is in it.
    let mut said: Option<usize> = None;
    let mut says = false;
    let mut open = false;
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if line.trim().is_empty() {
            open = false;
            continue;
        }
        if begins_a_block(line) {
            open = false;
        }
        let opens = line.trim_start().strip_prefix(NOT_REPRODUCIBLE);
        if opens.is_some() && !own_page {
            // A lab's page or script says nothing in the record's stead:
            // the line is read as every other line of it is.
            findings.push(finding(
                number,
                format!(
                    "opens {NOT_REPRODUCIBLE} in a page or a script of a lab: a record says \
                     what it cannot reproduce, and why, in its own page"
                ),
            ));
        }
        if let Some(why) = opens
            && own_page
        {
            if said.is_some() {
                findings.push(finding(
                    number,
                    format!(
                        "a second paragraph opening {NOT_REPRODUCIBLE}: a record says all it \
                         cannot reproduce, and why, in one"
                    ),
                ));
            } else {
                said = Some(number);
                says = !why.trim().is_empty();
            }
            open = true;
            continue;
        }
        if open {
            says = true;
            continue;
        }
        for name in outside(line) {
            let message = if TOOLS.contains(&name) {
                format!(
                    "names `{name}`, a tool that drives the build machines from outside the \
                     repository: write the command it ran, as docs/measurements/README.md's \
                     \"Running a record's commands\" says"
                )
            } else {
                format!(
                    "names `{name}`, a home folder, as a place of its lab: bring the lab beside \
                     the record, in a folder of the record's name, or say in its one \
                     {NOT_REPRODUCIBLE} paragraph why it cannot be (docs/measurements/README.md)"
                )
            };
            findings.push(finding(number, message));
        }
        for held in words(line).filter_map(|word| of_a_lab(word, records)) {
            if !existing.contains(held.trim_end_matches('/')) {
                findings.push(finding(
                    number,
                    format!(
                        "names `{held}`, which the tree does not hold: a record names its lab \
                         as it lies beside it"
                    ),
                ));
            }
        }
    }
    if let Some(line) = said.filter(|_| !says) {
        findings.push(finding(
            line,
            format!(
                "{NOT_REPRODUCIBLE} says nothing after it: say what cannot be reproduced, and why"
            ),
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{RULE, begins_a_block, of_a_lab, outside, records_of};
    use crate::Tree;

    /// What the rule says of `tree`, each finding at its place.
    fn said(tree: &Tree) -> Vec<String> {
        (RULE.check)(tree)
            .iter()
            .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
            .collect()
    }

    /// The rule's message for the home folder `home` at `place`.
    fn home(place: &str, home: &str) -> String {
        format!(
            "{place} names `{home}`, a home folder, as a place of its lab: bring the lab beside \
             the record, in a folder of the record's name, or say in its one \
             **Not reproducible:** paragraph why it cannot be (docs/measurements/README.md)"
        )
    }

    /// The rule's message for the tool `tool` at `place`.
    fn tool(place: &str, tool: &str) -> String {
        format!(
            "{place} names `{tool}`, a tool that drives the build machines from outside the \
             repository: write the command it ran, as docs/measurements/README.md's \
             \"Running a record's commands\" says"
        )
    }

    /// The rule's message for the path `path` at `place`, which the tree
    /// does not hold.
    fn missing(place: &str, path: &str) -> String {
        format!(
            "{place} names `{path}`, which the tree does not hold: a record names its lab as it \
             lies beside it"
        )
    }

    /// The rule's message for a lab's file at `place` that opens the
    /// record's paragraph on what cannot be reproduced.
    fn in_a_lab(place: &str) -> String {
        format!(
            "{place} opens **Not reproducible:** in a page or a script of a lab: a record says \
             what it cannot reproduce, and why, in its own page"
        )
    }

    /// Verifies: REQ-DOCS-278. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_is_a_page_or_a_folder_holding_its_method() {
        // Partition: a page alone, a folder alone, both, a folder deeper,
        // a lab without a record, and the index.
        let mut tree = Tree::new();
        for path in [
            "docs/measurements/README.md",
            "docs/measurements/0001-a.md",
            "docs/measurements/0002-b/method.md",
            "docs/measurements/0003-c.md",
            "docs/measurements/0003-c/method.md",
            "docs/measurements/0004-d/e/method.md",
            "docs/measurements/0005-e/run.sh",
        ] {
            tree.insert(path, "# x\n");
        }
        let (records, own) = records_of(&tree);
        assert_eq!(records, HashSet::from(["0001-a", "0002-b", "0003-c"]));
        assert_eq!(
            own,
            HashSet::from([
                "docs/measurements/0001-a.md".to_owned(),
                "docs/measurements/0002-b/method.md".to_owned(),
                "docs/measurements/0003-c.md".to_owned(),
            ])
        );
    }

    /// Verifies: REQ-DOCS-278. Technique: partition. Oracle: specification.
    #[test]
    fn a_lab_s_page_or_script_opens_no_paragraph_and_is_read_whole() {
        // Partition: the record's own page, a lab's page beside it, a lab's
        // script, and a record kept as a folder beside a lab's page.
        let mut tree = Tree::new();
        tree.insert(
            "docs/measurements/0001-a.md",
            "# 0001\n\n**Not reproducible:** its lab, `~/tcc/x/`, is gone.\n",
        );
        tree.insert(
            "docs/measurements/0001-a/method.md",
            "**Not reproducible:** `~/tcc/y/` by `vm-run.sh`,\nand `/root/z`.\n",
        );
        tree.insert(
            "docs/measurements/0001-a/run.py",
            "  **Not reproducible:** the input.\n",
        );
        tree.insert(
            "docs/measurements/0002-b/method.md",
            "# 0002\n\n**Not reproducible:** its lab, `~/tcc/w/`, is gone.\n",
        );
        assert_eq!(
            said(&tree),
            [
                in_a_lab("docs/measurements/0001-a/method.md:1"),
                home("docs/measurements/0001-a/method.md:1", "~/"),
                tool("docs/measurements/0001-a/method.md:1", "vm-run.sh"),
                home("docs/measurements/0001-a/method.md:2", "/root/"),
                in_a_lab("docs/measurements/0001-a/run.py:1"),
            ]
        );
    }

    /// Verifies: REQ-DOCS-278. Technique: decision-table. Oracle: specification.
    #[test]
    fn every_breaker_is_found_at_the_line_that_breaks_the_rule() {
        let found: Vec<Vec<String>> = RULE
            .breakers
            .iter()
            .map(|case| said(&case.tree()))
            .collect();
        assert_eq!(
            found,
            [
                vec![home("docs/measurements/0001-a.md:4", "~/")],
                vec![tool("docs/measurements/0001-a.md:3", "vm-qemu.sh")],
                vec![home("docs/measurements/0001-a/run.sh:3", "/home/")],
                vec![missing(
                    "docs/measurements/0001-a.md:3",
                    "docs/measurements/0001-a/runs.tsv"
                )],
                vec![
                    "docs/measurements/0001-a.md:5 a second paragraph opening \
                     **Not reproducible:**: a record says all it cannot reproduce, and why, in one"
                        .to_owned()
                ],
                vec![
                    "docs/measurements/0001-a.md:3 **Not reproducible:** says nothing after it: \
                     say what cannot be reproduced, and why"
                        .to_owned()
                ],
                vec![in_a_lab("docs/measurements/0001-a/method.md:3")],
                vec![missing(
                    "docs/measurements/0001-a/method.md:3",
                    "docs/measurements/0001-a/build.log"
                )],
            ]
        );
    }

    /// Verifies: REQ-DOCS-278. Technique: decision-table. Oracle: specification.
    #[test]
    fn every_passer_is_passed() {
        for case in RULE.passers {
            assert_eq!(said(&case.tree()), Vec::<String>::new(), "{}", case.name);
        }
    }

    /// Verifies: REQ-DOCS-278. Technique: partition. Oracle: specification.
    #[test]
    fn a_home_folder_is_named_where_a_word_begins_with_it() {
        // Partition: where the form stands, and which form it is.
        let cases: [(&str, &[&str]); 18] = [
            ("~/tcc/x", &["~/"]),
            ("~ada/.config", &["~ada/"]),
            ("~_svc/x", &["~_svc/"]),
            ("`/home/a`, (/root/b)", &["/home/", "/root/"]),
            ("HOME=/root/x PATH=a:/home/b", &["/root/", "/home/"]),
            ("cmd >/root/out 2>~/err", &["/root/", "~/"]),
            (
                "'~/a' \"~/b\" [~/c] {~/d} ,~/e ;~/f |~/g <~/h",
                &["~/", "~/", "~/", "~/", "~/", "~/", "~/", "~/"],
            ),
            ("/proc/<pid>/root/dev", &[]),
            ("$at/root/usr and x/home/y", &[]),
            ("file:///home/a and https://h/root/", &[]),
            ("~5 s, ~ /, ~~~, ~Ada/x, ~1/x", &[]),
            ("/homeless/x /rooted/y", &[]),
            ("$HOME/.cargo/env $XDG_CACHE_HOME/a", &[]),
            ("~", &[]),
            ("~ada", &[]),
            ("\u{a0}~/x", &["~/"]),
            ("**~/x** and _/home/a_", &["~/", "/home/"]),
            ("a_/root/b", &["/root/"]),
        ];
        for (line, homes) in cases {
            assert_eq!(outside(line), homes, "{line}");
        }
    }

    /// Verifies: REQ-DOCS-278. Technique: partition. Oracle: specification.
    #[test]
    fn a_tool_is_named_by_its_whole_name_alone() {
        let cases: [(&str, &[&str]); 8] = [
            ("vm-run.sh", &["vm-run.sh"]),
            ("a/vm-gate.sh -- x", &["vm-gate.sh"]),
            ("`gate-record.sh`'s run.", &["gate-record.sh"]),
            ("vm-qemu.sh. Then vm-run.sh,", &["vm-qemu.sh", "vm-run.sh"]),
            ("my-vm-run.sh x_vm-qemu.sh .vm-gate.sh", &[]),
            ("vm-run.sh2 vm-run.sh-old vm-run.shx vm-run.sh_a", &[]),
            ("vm-run.sh.bak", &["vm-run.sh"]),
            ("vm-run and gate-record", &[]),
        ];
        for (line, tools) in cases {
            assert_eq!(outside(line), tools, "{line}");
        }
    }

    /// Verifies: REQ-DOCS-278. Technique: partition. Oracle: specification.
    #[test]
    fn a_lab_s_path_is_read_beneath_the_records_or_from_a_record_s_name() {
        let records = HashSet::from(["0001-a", "0191-the-bench-s-baseline", "0215-x86-64-v2"]);
        let cases = [
            (
                "docs/measurements/0001-a/run.sh",
                Some("docs/measurements/0001-a/run.sh"),
            ),
            (
                "docs/measurements/0002-gone/x",
                Some("docs/measurements/0002-gone/x"),
            ),
            (
                "0191-the-bench-s-baseline/runs.tsv",
                Some("docs/measurements/0191-the-bench-s-baseline/runs.tsv"),
            ),
            ("(0001-a/x.tsv).", Some("docs/measurements/0001-a/x.tsv")),
            ("./0001-a/", Some("docs/measurements/0001-a/")),
            ("0001-a/x.tsv:12", Some("docs/measurements/0001-a/x.tsv")),
            (
                "0215-x86-64-v2/a",
                Some("docs/measurements/0215-x86-64-v2/a"),
            ),
            ("0001-a.md", None),
            ("0001-b/x", None),
            ("1024-bit/2048-bit", None),
            ("2026-12-24/25", None),
            ("0001-a/<run>.log", None),
            ("crates/a/src/lib.rs", None),
            ("/docs/measurements/x", None),
            ("docs/measurements/0001-a/...", None),
        ];
        for (word, path) in cases {
            assert_eq!(of_a_lab(word, &records).as_deref(), path, "{word}");
        }
    }

    /// Verifies: REQ-DOCS-278. Technique: partition. Oracle: specification.
    #[test]
    fn a_paragraph_ends_at_a_blank_line_or_where_a_block_begins() {
        for line in [
            "```sh",
            "~~~",
            "## Raw numbers",
            "> quoted",
            "| a | b |",
            "- an item",
            "* an item",
            "+ an item",
            "12. an item",
            "  ```",
        ] {
            assert!(begins_a_block(line), "{line}");
        }
        for line in [
            "**Not reproducible:** x",
            "text",
            "-- a dash",
            "12.5 s later",
            ". x",
            "1 2. x",
        ] {
            assert!(!begins_a_block(line), "{line}");
        }
    }

    /// Verifies: REQ-DOCS-278. Technique: partition. Oracle: specification.
    #[test]
    fn only_records_and_their_labs_pages_and_scripts_are_read() {
        let mut tree = Tree::new();
        for path in [
            "docs/measurements/README.md",
            "docs/measurements/0001-a/runs.tsv",
            "docs/measurements/0001-a/output.txt",
            "docs/measurements/0001-a/tool.rs",
            "docs/a.md",
        ] {
            tree.insert(path, "~/tcc/lab vm-run.sh\n");
        }
        tree.insert("docs/measurements/0001-a.md", "# 0001\n\n/root/x\n");
        tree.insert("docs/measurements/0001-a/method.md", "vm-gate.sh\n");
        tree.insert("docs/measurements/0001-a/lab.py", "open('/home/a')\n");
        tree.insert("docs/measurements/0002-b.md", b"~/x caf\xe9\n".to_vec());
        assert_eq!(
            said(&tree),
            [
                home("docs/measurements/0001-a.md:3", "/root/"),
                home("docs/measurements/0001-a/lab.py:1", "/home/"),
                tool("docs/measurements/0001-a/method.md:1", "vm-gate.sh"),
            ]
        );
    }

    /// Verifies: REQ-DOCS-278. Technique: partition. Oracle: specification.
    #[test]
    fn the_paragraph_on_what_cannot_be_reproduced_alone_may_name_the_lab() {
        let mut tree = Tree::new();
        tree.insert(
            "docs/measurements/0001-a.md",
            "# 0001\n\n  **Not reproducible:** its lab, `~/tcc/x/` by `vm-run.sh`, is gone,\n\
             and its `0001-a/runs.tsv` with it, `/home/a/y` too.\n\n\
             Its log was `~/tcc/x/run.log`.\n",
        );
        tree.insert(
            "docs/measurements/0002-b.md",
            "# 0002\n\n**Not reproducible:** its lab is gone.\n```sh\nvm-run.sh x\n```\n",
        );
        assert_eq!(
            said(&tree),
            [
                home("docs/measurements/0001-a.md:6", "~/"),
                tool("docs/measurements/0002-b.md:5", "vm-run.sh"),
            ]
        );
    }
}
