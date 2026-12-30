// SPDX-License-Identifier: Apache-2.0

//! The page of the dependency tables, `docs/dependencies.md`: written from
//! the locks, the judgements and the licences Cargo's metadata says, byte
//! for byte the same for the same inputs, so that stage 2 holds the page to
//! what `cargo xtask build generated dependencies` writes.

use std::fmt::Write as _;

use super::direct::Kind;
use super::judgements::{Judgement, Recommendation};
use crate::cargo_lock::Resolved;

/// The page.
pub(super) const PAGE: &str = "docs/dependencies.md";

/// How many crates of ours a row names before it counts the rest.
const NAMED_USERS: usize = 6;

/// A row of a table: a direct dependency, what the lock says of it, and
/// its judgement where it has one.
#[derive(Debug, Clone)]
pub(super) struct Line<'a> {
    /// The dependency.
    pub(super) name: &'a str,
    /// Each crate of ours that declares it, with the kinds.
    pub(super) users: Vec<(&'a str, Vec<Kind>)>,
    /// What its lock says of it, where the lock holds it.
    pub(super) resolved: Option<&'a Resolved>,
    /// The licences its manifests declare at the versions it resolves to,
    /// as Cargo's metadata reads them.
    pub(super) licence: String,
    /// Its judgement, where the list has one.
    pub(super) judgement: Option<&'a Judgement>,
    /// The decision records its judgement cites, each with its file's name
    /// under `docs/decisions/` where the tree holds it.
    pub(super) records: Vec<(&'a str, Option<&'a str>)>,
}

/// A cell's text: a bar escaped, so that it stays in its cell.
fn cell(text: &str) -> String {
    text.replace('|', "\\|")
}

/// The crates of ours that use it, each without the `atomos-` all share,
/// marked where it is a development or a build dependency alone.
fn users(line: &Line<'_>) -> String {
    let said: Vec<String> = line
        .users
        .iter()
        .map(|(user, kinds)| {
            let short = user.strip_prefix("atomos-").unwrap_or(user);
            if kinds.contains(&Kind::Normal) {
                short.to_owned()
            } else if kinds.contains(&Kind::Build) {
                format!("{short} (build)")
            } else {
                format!("{short} (dev)")
            }
        })
        .collect();
    if said.len() > NAMED_USERS {
        format!(
            "{}, and {} more",
            said[..NAMED_USERS].join(", "),
            said.len() - NAMED_USERS
        )
    } else {
        said.join(", ")
    }
}

/// The decision records a judgement cites, each linked where the tree
/// holds it.
fn records(line: &Line<'_>) -> String {
    line.records
        .iter()
        .map(|(number, file)| match file {
            Some(file) => format!("[{number}](decisions/{file})"),
            None => (*number).to_owned(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The table of `lines`, its header first.
fn table(lines: &[Line<'_>]) -> String {
    let mut text = String::from(
        "| Dependency | Version | Licence | Used by | Unique | Transitive | What for | Why this \
         one | Alternative | Cost to drop | Maintainer health | Pain | Recommendation | Decision \
         |\n| --- | --- | --- | --- | --: | --: | --- | --- | --- | --- | --- | --: | --- | --- |\n",
    );
    for line in lines {
        let (version, unique, transitive) = line.resolved.map_or_else(
            || ("-".to_owned(), "-".to_owned(), "-".to_owned()),
            |resolved| {
                (
                    resolved
                        .versions
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", "),
                    resolved.unique.to_string(),
                    resolved.transitive.to_string(),
                )
            },
        );
        let judged = |field: fn(&Judgement) -> String| {
            line.judgement
                .map_or_else(|| "(not judged)".to_owned(), |judged| cell(&field(judged)))
        };
        let recommendation = line.judgement.map_or_else(
            || "(not judged)".to_owned(),
            |judged| {
                Recommendation::read(&judged.recommendation)
                    .map_or_else(|_| cell(&judged.recommendation), |read| read.to_string())
            },
        );
        let _ = writeln!(
            text,
            "| `{}` | {version} | {} | {} | {unique} | {transitive} | {} | {} | {} | {} | {} | {} | {recommendation} | {} |",
            line.name,
            cell(&line.licence),
            cell(&users(line)),
            judged(|judged| judged.what.clone()),
            judged(|judged| judged.why.clone()),
            judged(|judged| judged.alternative.clone()),
            judged(|judged| judged.cost.clone()),
            judged(|judged| judged.health.clone()),
            judged(|judged| judged.pain.clone()),
            records(line),
        );
    }
    text
}

/// The order of a table: the most pain first, then what it brings alone,
/// then by name.
fn ordered(mut lines: Vec<Line<'_>>) -> Vec<Line<'_>> {
    lines.sort_by(|one, other| {
        let pain = |line: &Line<'_>| line.judgement.and_then(Judgement::pain).unwrap_or(0);
        let unique = |line: &Line<'_>| line.resolved.map_or(0, |resolved| resolved.unique);
        pain(other)
            .cmp(&pain(one))
            .then(unique(other).cmp(&unique(one)))
            .then(one.name.cmp(other.name))
    });
    lines
}

/// The page of the two tables: `linked`, the dependencies a member links,
/// and `development`, the rest.
pub(super) fn page(linked: Vec<Line<'_>>, development: Vec<Line<'_>>) -> String {
    let (linked, development) = (ordered(linked), ordered(development));
    let mut text = String::from(
        "<!-- @generated by `cargo xtask build generated dependencies` from Cargo.lock, \
         fuzz/Cargo.lock, \
         the manifests, ci/dependencies.tsv and the licences cargo metadata reads: change the \
         list, never this page -->\n\n\
         # The dependency tables\n\n\
         Every crate atomos depends on directly -- from a crate of the workspace or from the fuzz \
         targets -- in one of two tables (the owner, 2026-12-20; roadmap M3.101): what a member \
         of the workspace links, and what serves development alone. What the locks and Cargo's \
         metadata say is counted here, never written by hand; what a person judged is the row of \
         `ci/dependencies.tsv` this page is written from. The `deps` stage's rule C-DEPS-1 \
         (CONTRIBUTING §4) holds every direct dependency to its row and every row to the lock and \
         to a record in force; stage 2 holds this page to what `cargo xtask build generated \
         dependencies` writes.\n\n\
         - **Version**: what the lock resolves the edges of our crates to.\n\
         - **Licence**: the licence its manifest declares at that version, as `cargo metadata` \
         reads it.\n\
         - **Used by**: the crates of ours that declare it, without the `atomos-` they share -- \
         `fuzz` the fuzz targets; `(dev)` and `(build)` where a crate declares it for its tests or \
         its build script alone.\n\
         - **Unique**: the packages of the lock that would leave its graph were every edge of ours \
         to it cut -- it among them, unless another crate brings it too. The lock holds every \
         platform's packages and every feature's.\n\
         - **Transitive**: every package of the lock it depends on, directly or not.\n\
         - **Pain**: one, no burden, to five, act now.\n\n\
         A dependency's `unsafe` is not counted yet (roadmap M3.271), and its size is no column: \
         it depends on the features a build turns on and says little of a crate alone (the \
         coordinator, 2026-12-24).\n\n",
    );
    let _ = write!(
        text,
        "## Linked by a member ({})\n\n\
         What a member of the workspace declares in its `[dependencies]`, and so links. Which \
         members ship is not said here: that needs each crate's role (roadmap M3.270).\n\n{}\n",
        linked.len(),
        table(&linked)
    );
    let _ = write!(
        text,
        "## For development alone ({})\n\n\
         What only tests, build scripts and the fuzz targets depend on: in no crate's own \
         code.\n\n{}",
        development.len(),
        table(&development)
    );
    text
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::super::direct::Kind;
    use super::super::judgements::Judgement;
    use super::{Line, page};
    use crate::cargo_lock::Resolved;

    /// A judgement of `name` at `pain`.
    fn judged(name: &str, pain: &str, recommendation: &str) -> Judgement {
        Judgement {
            line: 1,
            name: name.to_owned(),
            judged: "1".to_owned(),
            decisions: vec!["0001".to_owned()],
            what: "does | things".to_owned(),
            alternative: "another".to_owned(),
            cost: "a day".to_owned(),
            health: "one owner".to_owned(),
            pain: pain.to_owned(),
            recommendation: recommendation.to_owned(),
            why: "the best".to_owned(),
            debt: false,
            granted: None,
        }
    }

    /// Verifies: REQ-DEP-19. Technique: partition (a row with and without
    /// its judgement and its lock's figures; a cell with a bar; more users
    /// than a row names). Oracle: specification -- the page's columns and
    /// order as M3.101 asks them: the most pain first.
    #[test]
    fn the_page_orders_each_table_by_pain_and_escapes_its_cells() {
        let resolved = Resolved {
            versions: BTreeSet::from(["1.2.3".to_owned()]),
            unique: 4,
            transitive: 9,
        };
        let (low, high) = (judged("low", "1", "keep"), judged("high", "4", "watch"));
        let users: Vec<(&str, Vec<Kind>)> = vec![
            ("atomos-a", vec![Kind::Normal]),
            ("atomos-b", vec![Kind::Development]),
            ("atomos-c", vec![Kind::Build]),
            ("atomos-d", vec![Kind::Normal]),
            ("atomos-e", vec![Kind::Normal]),
            ("atomos-f", vec![Kind::Normal]),
            ("atomos-g", vec![Kind::Normal]),
        ];
        let line = |name, judgement| Line {
            name,
            users: users.clone(),
            resolved: Some(&resolved),
            licence: "MIT OR Apache-2.0".to_owned(),
            judgement,
            records: vec![("0001", Some("0001-a.md")), ("0002", None)],
        };
        let written = page(
            vec![line("low", Some(&low)), line("high", Some(&high))],
            vec![Line {
                name: "unjudged",
                users: vec![("atomos-fuzz", vec![Kind::Normal])],
                resolved: None,
                licence: "-".to_owned(),
                judgement: None,
                records: Vec::new(),
            }],
        );
        assert!(written.starts_with("<!-- @generated"));
        let high_at = written.find("| `high` |").expect("high's row");
        let low_at = written.find("| `low` |").expect("low's row");
        assert!(high_at < low_at, "the most pain first");
        assert!(written.contains(
            "| `high` | 1.2.3 | MIT OR Apache-2.0 | a, b (dev), c (build), d, e, f, and 1 more | 4 | 9 | does \\| things | the best | another | a day | one owner | 4 | watch | [0001](decisions/0001-a.md), 0002 |"
        ));
        assert!(written.contains("| `unjudged` | - | - | fuzz | - | - | (not judged) |"));
        assert!(written.contains("## Linked by a member (2)\n"));
        assert!(written.contains("## For development alone (1)\n"));
    }
}
