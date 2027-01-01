// SPDX-License-Identifier: Apache-2.0

//! The page a person reads, `docs/standards.md`: every standard with the
//! rules that hold it, and every rule of every book with the checks that
//! hold it and their classes, or why review holds it -- generated from the
//! registry (decision 0279, section 1), never kept by hand.
//!
//! The page names where a rule stands by its book and the heading above it,
//! never by a line, so that a change to a book's text changes the page only
//! where it changes a rule, a heading or a check. It never says more is
//! held than is: a rule a check holds in part is said with what review
//! holds beside it, and counted apart. It ends with the review checklist:
//! every rule review holds, alone or beside a check, with what a reviewer
//! judges at intake (decision 0279, question 12.6 (a); no language model is
//! a gate).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::books::{self, BOOKS, Defined, Place};
use super::contract::covered;
use super::holders::{self, Check, Holder};
use super::tables::{self, Holding, State};
use crate::Tree;
use crate::documents::anchor;

/// Where the page lies.
pub const PAGE: &str = "docs/standards.md";

/// What the page says first: what it is, and where to write a change.
const OPENING: &str = "# The standards, the rules and their checks

This page is generated from the registry of decision 0279: the standards of
`ci/rules/standards.tsv`, the rules of every book with their ids beside them,
and the checks that say in their own definitions which rules they hold. A
change is written there -- a rule in its book, a check in its definition, a
review's reason in `ci/rules/reviews.tsv` -- and the page is generated again:
`ATOMOS_BLESS=1 cargo test -p atomos-conformance --test repository`.
";

/// `text` as a table's cell: on one line, its bars escaped.
fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

/// The headings of each book of `tree`: for each line of a heading, its
/// text.
fn headings(tree: &Tree) -> BTreeMap<&'static str, Vec<(usize, String)>> {
    BOOKS
        .iter()
        .filter_map(|book| {
            let text = String::from_utf8_lossy(tree.file(book.path)?).into_owned();
            let mut fenced = false;
            let found = text
                .lines()
                .enumerate()
                .filter_map(|(index, line)| {
                    if line.starts_with("```") {
                        fenced = !fenced;
                    }
                    let heading = line.trim_start_matches('#');
                    (!fenced && line.starts_with('#') && heading.starts_with(' '))
                        .then(|| (index + 1, heading.trim().to_owned()))
                })
                .collect();
            Some((book.path, found))
        })
        .collect()
}

/// A link from the page to the heading above `place`, named by its text;
/// the book alone where no heading stands above it.
fn link(place: &Place, headings: &BTreeMap<&'static str, Vec<(usize, String)>>) -> String {
    // The page lies in `docs/`: a book beside it by its path from there,
    // CONTRIBUTING above it.
    let target = place
        .path
        .strip_prefix("docs/")
        .map_or_else(|| format!("../{}", place.path), str::to_owned);
    let above = headings
        .get(place.path)
        .and_then(|found| found.iter().rev().find(|(line, _)| *line <= place.line));
    match above {
        Some((_, heading)) => format!(
            "[{}]({target}#{})",
            cell(&heading.replace('`', "")),
            anchor(heading)
        ),
        None => format!("[{}]({target})", place.path),
    }
}

/// How the page names a check and its class.
fn named(holder: &Holder) -> String {
    let class = holder
        .class
        .map_or_else(|| "debt".to_owned(), |class| class.letter().to_string());
    match &holder.check {
        Check::Rule(id) => format!("rule {id} ({class})"),
        Check::Declared => format!("job at `{}` ({class})", holder.path),
        Check::Test(name) => format!("test `{name}` in `{}`", holder.path),
        Check::Setting => format!("`{}` ({class})", holder.path),
        Check::Legacy(name) => format!("`{name}` of the shell ({class})"),
    }
}

/// Why review holds a rule, and whether it holds it beside a check that
/// holds the rest.
struct Reviewed {
    /// Why review holds it.
    why: String,
    /// Whether a check holds the rest.
    partly: bool,
}

/// The page of `tree`'s registry.
#[must_use]
pub fn page(tree: &Tree) -> String {
    let defined = books::defined(tree);
    let mut unread = Vec::new();
    let mut unnamed = Vec::new();
    let holders = holders::read(tree, "C-RULES-2", &mut unread, &mut unnamed);
    let mut held: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for holder in &holders {
        if defined.ids.contains_key(&holder.id) {
            held.entry(holder.id.as_str())
                .or_default()
                .push(named(holder));
        }
    }
    for checks in held.values_mut() {
        checks.sort();
        checks.dedup();
    }
    let rows = tables::reviews(tree);
    let reviews: BTreeMap<String, Reviewed> = covered(&rows, &defined)
        .0
        .into_iter()
        .filter_map(|(id, line)| {
            let review = rows.iter().find(|review| review.line == line)?;
            Some((
                id,
                Reviewed {
                    why: review.why.clone(),
                    partly: review.partly,
                },
            ))
        })
        .collect();
    let headings = headings(tree);
    let mut page = String::from(OPENING);
    let (standards, _) = tables::standards(tree);
    numbers(&mut page, &defined, &held, &reviews, &standards);
    let _ = write!(
        page,
        "\n## The standards\n\n| Standard | State | Statement | Held by |\n| --- | --- | --- | --- |\n"
    );
    for standard in &standards {
        let state = match &standard.state {
            State::Recorded => "recorded".to_owned(),
            State::Replaced(by) => format!("to be replaced: {by}"),
            State::Unconfirmed => "unconfirmed".to_owned(),
            State::Withdrawn(why) => format!("withdrawn: {why}"),
        };
        let holding = match &standard.holding {
            Holding::Rules(rules) => rules.join(", "),
            Holding::Review(why) => format!("review: {why}"),
        };
        let _ = writeln!(
            page,
            "| {} | {} | {} | {} |",
            standard.id,
            cell(&state),
            cell(&standard.statement),
            cell(&holding)
        );
    }
    for book in BOOKS.iter().filter(|book| book.path != books::STANDARDS) {
        let rules: Vec<(&str, &Place)> = defined.of(book.path).collect();
        if rules.is_empty() {
            continue;
        }
        let _ = write!(
            page,
            "\n## The rules of `{}`\n\n| Rule | Where | Held by |\n| --- | --- | --- |\n",
            book.path
        );
        let mut ordered = rules;
        ordered.sort_by_key(|(_, place)| place.line);
        for (id, place) in ordered {
            let review = reviews.get(id);
            let holding = match (held.get(id), review) {
                (Some(checks), Some(review)) if review.partly => {
                    format!("{}; in part -- review: {}", checks.join("; "), review.why)
                }
                (Some(checks), _) => checks.join("; "),
                (None, Some(review)) => format!("review: {}", review.why),
                (None, None) => "nothing".to_owned(),
            };
            let _ = writeln!(
                page,
                "| {id} | {} | {} |",
                link(place, &headings),
                cell(&holding)
            );
        }
    }
    checklist(&mut page, &defined, &held, &reviews);
    page
}

/// The review checklist: book by book, in each book's order, every rule
/// review holds -- alone, or beside a check that holds the rest -- with
/// what the reviewer judges.
fn checklist(
    page: &mut String,
    defined: &Defined,
    held: &BTreeMap<&str, Vec<String>>,
    reviews: &BTreeMap<String, Reviewed>,
) {
    let _ = write!(
        page,
        "\n## The review checklist\n\nWhat review holds, rule by rule: a reviewer judges each \
         rule a change touches against its line at intake (decision 0279, question 12.6 (a)); \
         no language model is a gate. A rule a check holds in part is judged for the part its \
         reason names.\n"
    );
    for book in BOOKS.iter().filter(|book| book.path != books::STANDARDS) {
        let mut ordered: Vec<(&str, &Place, &Reviewed)> = defined
            .of(book.path)
            .filter_map(|(id, place)| Some((id, place, reviews.get(id)?)))
            .collect();
        if ordered.is_empty() {
            continue;
        }
        ordered.sort_by_key(|(_, place, _)| place.line);
        let _ = write!(page, "\n### `{}`\n\n", book.path);
        for (id, _, review) in ordered {
            let part = if review.partly && held.contains_key(id) {
                "in part: "
            } else {
                ""
            };
            let _ = writeln!(page, "- [ ] {id} -- {part}{}", cell(&review.why));
        }
    }
}

/// The page's figures: the standards by their state, the rules by their
/// book and by what holds them -- a rule a check holds in part counted
/// apart from one a check holds whole.
fn numbers(
    page: &mut String,
    defined: &Defined,
    held: &BTreeMap<&str, Vec<String>>,
    reviews: &BTreeMap<String, Reviewed>,
    standards: &[tables::Standard],
) {
    let count = |state: fn(&State) -> bool| {
        standards
            .iter()
            .filter(|standard| state(&standard.state))
            .count()
    };
    let _ = write!(
        page,
        "\n## In numbers\n\n| | Count |\n| --- | ---: |\n| Standards recorded | {} |\n\
         | Standards to be replaced | {} |\n| Standards unconfirmed | {} |\n\
         | Standards withdrawn | {} |\n",
        count(|state| *state == State::Recorded),
        count(|state| matches!(state, State::Replaced(_))),
        count(|state| *state == State::Unconfirmed),
        count(|state| matches!(state, State::Withdrawn(_)))
    );
    let mut checked = 0;
    let mut partly = 0;
    let mut reviewed = 0;
    for book in BOOKS.iter().filter(|book| book.path != books::STANDARDS) {
        let ids: Vec<&str> = defined.of(book.path).map(|(id, _)| id).collect();
        for id in &ids {
            let review = reviews.get(*id);
            match (held.contains_key(id), review) {
                (true, Some(review)) if review.partly => partly += 1,
                (true, _) => checked += 1,
                (false, Some(_)) => reviewed += 1,
                (false, None) => {}
            }
        }
        let _ = writeln!(page, "| Rules of `{}` | {} |", book.path, ids.len());
    }
    let _ = writeln!(page, "| Rules held by a check | {checked} |");
    let _ = writeln!(
        page,
        "| Rules held by a check in part, the rest by review | {partly} |"
    );
    let _ = writeln!(page, "| Rules held by review alone | {reviewed} |");
}

#[cfg(test)]
mod tests {
    use super::{PAGE, page};
    use crate::Tree;

    /// Verifies: REQ-CI-592. Technique: scenario -- a registry of a
    /// standard, a rule held by a test, one by a test in part and review
    /// beside it, one by review, one by nothing, a rule of a book with a
    /// heading and one without. Oracle: specification (decision 0279,
    /// section 1: the page says each standard, its rules, their checks and
    /// classes; question 12.6 (a): a review checklist; the coordinator's
    /// ruling of 2026-12-27 on the review's findings 5 and 7: a page never
    /// says more is held than is, and the checklist is a section of it).
    #[test]
    fn the_page_says_each_standard_and_each_rule_with_what_holds_it_and_what_review_judges() {
        let mut tree = Tree::new();
        for (path, text) in [
            (
                "CONTRIBUTING.md",
                "# Contributing\n\n## \u{a7}5 The `workspace`\n\nA (C-OURS-1). B (C-OURS-2). C \
                 (C-OURS-3). D (C-OURS-4).\n```\n# no heading\n```\n",
            ),
            ("docs/api/standard.md", "| API-001 | MUST | a \\| b |\n"),
            (
                "crates/a/tests/a.rs",
                "/// Verifies: C-OURS-1, C-OURS-4.\n#[test]\nfn holds_it() {}\n",
            ),
            (
                "ci/rules/reviews.tsv",
                "# kind: data\n# columns:\trule\twhy\nC-OURS-2\tjudgement\nAPI-001..API-001\t\
                 until M3.38\nC-NONE-1\tno rule\nC-OURS-4\tin part: the rest\n",
            ),
            (
                "ci/rules/standards.tsv",
                "# kind: data\n# columns:\tid\tarea\tstate\trules\tstatement\twhy\n\
                 STD-SEC-01\tSEC\trecorded\tC-OURS-1\tOne | two.\tQ-1\n\
                 STD-SEC-02\tSEC\tunconfirmed\treview: said\tThree.\towner 2026-12-01\n\
                 STD-SEC-03\tSEC\twithdrawn: STD-SEC-01\treview: gone\tFour.\tQ-2\n\
                 STD-SEC-04\tSEC\tto be replaced: a library\tC-OURS-1\tFive.\tQ-3\n",
            ),
        ] {
            tree.insert(path, text.as_bytes());
        }
        let page = page(&tree);
        assert!(page.starts_with("# The standards, the rules and their checks\n"));
        for line in [
            "| Standards recorded | 1 |",
            "| Standards to be replaced | 1 |",
            "| Standards unconfirmed | 1 |",
            "| Standards withdrawn | 1 |",
            "| Rules of `CONTRIBUTING.md` | 4 |",
            "| Rules of `docs/api/standard.md` | 1 |",
            "| Rules held by a check | 1 |",
            "| Rules held by a check in part, the rest by review | 1 |",
            "| Rules held by review alone | 2 |",
            "| STD-SEC-01 | recorded | One \\| two. | C-OURS-1 |",
            "| STD-SEC-02 | unconfirmed | Three. | review: said |",
            "| STD-SEC-03 | withdrawn: STD-SEC-01 | Four. | review: gone |",
            "| STD-SEC-04 | to be replaced: a library | Five. | C-OURS-1 |",
            "| C-OURS-1 | [\u{a7}5 The workspace](../CONTRIBUTING.md#5-the-workspace) | test \
             `holds_it` in `crates/a/tests/a.rs` |",
            "| C-OURS-2 | [\u{a7}5 The workspace](../CONTRIBUTING.md#5-the-workspace) | review: \
             judgement |",
            "| C-OURS-3 | [\u{a7}5 The workspace](../CONTRIBUTING.md#5-the-workspace) | nothing |",
            "| C-OURS-4 | [\u{a7}5 The workspace](../CONTRIBUTING.md#5-the-workspace) | test \
             `holds_it` in `crates/a/tests/a.rs`; in part -- review: the rest |",
            "| API-001 | [docs/api/standard.md](api/standard.md) | review: until M3.38 |",
            "## The review checklist",
            "### `CONTRIBUTING.md`",
            "- [ ] C-OURS-2 -- judgement",
            "- [ ] C-OURS-4 -- in part: the rest",
            "### `docs/api/standard.md`",
            "- [ ] API-001 -- until M3.38",
        ] {
            assert!(page.lines().any(|said| said == line), "{line}\n{page}");
        }
        // A rule a check holds whole, or nothing holds, is no item of the
        // checklist; the checklist follows the rules.
        assert!(!page.contains("- [ ] C-OURS-1"), "{page}");
        assert!(!page.contains("- [ ] C-OURS-3"), "{page}");
        assert!(page.find("## The review checklist") > page.find("| API-001 |"));
        assert_eq!(PAGE, "docs/standards.md");
    }
}
