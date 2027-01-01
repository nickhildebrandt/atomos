// SPDX-License-Identifier: Apache-2.0

//! The page of the dependency tables, `docs/dependencies.md`: written from
//! the locks, the judgements and the licences Cargo's metadata says, byte
//! for byte the same for the same inputs, so that the `deps` stage's graph
//! job holds the page, in stage 1, to what `cargo xtask build generated
//! dependencies` writes; and read back by its rows ([`differences`]), so
//! that a page that is not what its sources write is said row by row, each
//! cell with the source it is written from.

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

/// What a column of the tables is written from: where a page that is not
/// what its sources write is mended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The manifests of the workspace's members and of the fuzz targets:
    /// which dependencies there are, in which table, and who declares them.
    Manifests,
    /// The locks, `Cargo.lock` and `fuzz/Cargo.lock`: the versions and the
    /// packages counted.
    Locks,
    /// The licences `cargo metadata` reads from the locked packages'
    /// manifests.
    Licences,
    /// The judgements of `ci/dependencies.tsv`.
    List,
    /// The records `ci/dependencies.tsv` cites, linked where
    /// `docs/decisions/` holds them.
    Records,
    /// The writer's own text, and the counts of the tables' rows.
    Writer,
}

impl std::fmt::Display for Source {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Manifests => "the manifests",
            Self::Locks => "Cargo.lock and fuzz/Cargo.lock",
            Self::Licences => "the licences cargo metadata reads",
            Self::List => "ci/dependencies.tsv",
            Self::Records => "ci/dependencies.tsv and docs/decisions/",
            Self::Writer => "the writer's text and the tables' counts",
        })
    }
}

/// A column of the tables: its heading, whether its figures align right,
/// and what it is written from.
struct Column {
    /// Its heading.
    heading: &'static str,
    /// Whether it holds a count, aligned right.
    count: bool,
    /// What its cells are written from.
    source: Source,
}

/// The columns of both tables, in their order: the header is written from
/// them, and a row of a page read back by them ([`differences`]).
const COLUMNS: [Column; 14] = [
    Column {
        heading: "Dependency",
        count: false,
        source: Source::Manifests,
    },
    Column {
        heading: "Version",
        count: false,
        source: Source::Locks,
    },
    Column {
        heading: "Licence",
        count: false,
        source: Source::Licences,
    },
    Column {
        heading: "Used by",
        count: false,
        source: Source::Manifests,
    },
    Column {
        heading: "Unique",
        count: true,
        source: Source::Locks,
    },
    Column {
        heading: "Transitive",
        count: true,
        source: Source::Locks,
    },
    Column {
        heading: "What for",
        count: false,
        source: Source::List,
    },
    Column {
        heading: "Why this one",
        count: false,
        source: Source::List,
    },
    Column {
        heading: "Alternative",
        count: false,
        source: Source::List,
    },
    Column {
        heading: "Cost to drop",
        count: false,
        source: Source::List,
    },
    Column {
        heading: "Maintainer health",
        count: false,
        source: Source::List,
    },
    Column {
        heading: "Pain",
        count: true,
        source: Source::List,
    },
    Column {
        heading: "Recommendation",
        count: false,
        source: Source::List,
    },
    Column {
        heading: "Decision",
        count: false,
        source: Source::Records,
    },
];

/// The table of `lines`, its header first.
fn table(lines: &[Line<'_>]) -> String {
    let headings: Vec<&str> = COLUMNS.iter().map(|column| column.heading).collect();
    let rules: Vec<&str> = COLUMNS
        .iter()
        .map(|column| if column.count { "--:" } else { "---" })
        .collect();
    let mut text = format!("| {} |\n| {} |\n", headings.join(" | "), rules.join(" | "));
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
         to a record in force, and its graph job holds this page to what `cargo xtask build generated \
         dependencies` writes from them and the licences Cargo resolves from the same locks.\n\n\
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
        "## {LINKED} ({})\n\n\
         What a member of the workspace declares in its `[dependencies]`, and so links. Which \
         members ship is not said here: that needs each crate's role (roadmap M3.270).\n\n{}\n",
        linked.len(),
        table(&linked)
    );
    let _ = write!(
        text,
        "## {DEVELOPMENT} ({})\n\n\
         What only tests, build scripts and the fuzz targets depend on: in no crate's own \
         code.\n\n{}",
        development.len(),
        table(&development)
    );
    text
}

/// The heading of the first table, before its count.
const LINKED: &str = "Linked by a member";

/// The heading of the second table, before its count.
const DEVELOPMENT: &str = "For development alone";

/// One way a page differs from the page its sources write ([`differences`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Difference {
    /// A row both pages hold, with cells that are not the same.
    Row {
        /// The table's heading, before its count.
        table: String,
        /// The dependency.
        name: String,
        /// Each cell that differs.
        cells: Vec<Cell>,
    },
    /// A row the written page has and the held one has not.
    Added {
        /// The table's heading, before its count.
        table: String,
        /// The dependency.
        name: String,
    },
    /// A row the held page has and the written one has not.
    Removed {
        /// The table's heading, before its count.
        table: String,
        /// The dependency.
        name: String,
    },
    /// The rows of a table, each the same, in another order: the first
    /// place where the two orders part.
    Order {
        /// The table's heading, before its count.
        table: String,
        /// The dependency the held page has there.
        held: String,
        /// The dependency the written page has there.
        written: String,
    },
    /// Lines that end in a carriage return and a line feed where the
    /// writer ends them in a line feed alone, and nothing else different.
    LineEnds,
    /// The first line of the text around the rows that differs: each
    /// page's line there, by its number from one, none past its end.
    Text {
        /// The held page's line.
        held: Option<(usize, String)>,
        /// The written page's line.
        written: Option<(usize, String)>,
    },
}

/// A cell of a row both pages hold that differs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    /// The column's heading.
    pub column: &'static str,
    /// What the column is written from.
    pub source: Source,
    /// The held page's cell.
    pub held: String,
    /// The written page's cell.
    pub written: String,
}

impl std::fmt::Display for Difference {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Row { table, name, cells } => {
                let said: Vec<String> = cells
                    .iter()
                    .map(|cell| {
                        format!(
                            "{} held `{}`, written `{}`, from {}",
                            cell.column, cell.held, cell.written, cell.source
                        )
                    })
                    .collect();
                write!(formatter, "`{name}` ({table}): {}", said.join("; "))
            }
            Self::Added { table, name } => write!(
                formatter,
                "`{name}` ({table}): a row written that the page does not hold, from {}",
                Source::Manifests
            ),
            Self::Removed { table, name } => write!(
                formatter,
                "`{name}` ({table}): a row the page holds that is not written, from {}",
                Source::Manifests
            ),
            Self::Order {
                table,
                held,
                written,
            } => write!(
                formatter,
                "{table}: the rows' order: `{held}` held where `{written}` is written, from the \
                 Pain of {} and the Unique of {}",
                Source::List,
                Source::Locks
            ),
            Self::LineEnds => write!(
                formatter,
                "its lines end in CR LF where the writer ends them in LF, from {}",
                Source::Writer
            ),
            Self::Text { held, written } => {
                let side = |line: &Option<(usize, String)>| {
                    line.as_ref().map_or_else(
                        || "past its end".to_owned(),
                        |(number, text)| format!("line {number} `{text}`"),
                    )
                };
                write!(
                    formatter,
                    "held {}, written {}, from {}",
                    side(held),
                    side(written),
                    Source::Writer
                )
            }
        }
    }
}

/// A page read back: its rows by table, and the text around them.
#[derive(Debug, Default)]
struct Read<'a> {
    /// Each row: its table's heading, its dependency and its cells.
    rows: Vec<(&'a str, &'a str, Vec<&'a str>)>,
    /// Every other line, by its number from one.
    text: Vec<(usize, &'a str)>,
}

/// The table a heading line opens, before its count.
fn heading(line: &str) -> Option<&str> {
    let heading = line.strip_prefix("## ")?;
    Some(heading.split_once(" (").map_or(heading, |(name, _)| name))
}

/// `page` read back by the form [`page`] writes: a line that opens with a
/// cell of a dependency's name is a row of the table the heading above it
/// opened, its cells split where a bar is not escaped; every other line is
/// text.
fn read(page: &str) -> Read<'_> {
    let mut read = Read::default();
    let mut table = "";
    for (number, line) in page.split('\n').enumerate() {
        if let Some(opened) = heading(line) {
            table = opened;
        }
        let row = line
            .strip_prefix("| `")
            .and_then(|row| row.strip_suffix(" |"))
            .and_then(|row| row.split_once("` | "));
        match row {
            Some((name, rest)) => {
                read.rows.push((
                    table,
                    name,
                    std::iter::once(name).chain(rest.split(" | ")).collect(),
                ));
            }
            None => read.text.push((number + 1, line)),
        }
    }
    read
}

/// How `held`, a page as a tree holds it, differs from `written`, the page
/// its sources write now: each row both hold with the cells that differ,
/// named by their column and what it is written from; each row one holds
/// alone; where each table's rows part in their order; and the first line
/// of the text around them that differs -- in that order, the rows in the
/// held page's order and the added ones in the written page's. Empty
/// exactly where the two are the same, byte for byte.
#[must_use]
pub fn differences(held: &str, written: &str) -> Vec<Difference> {
    if held == written {
        return Vec::new();
    }
    if held.replace("\r\n", "\n") == written {
        return vec![Difference::LineEnds];
    }
    let (old, new) = (read(held), read(written));
    let mut found = Vec::new();
    let find = |rows: &[(&str, &str, Vec<&str>)], table: &str, name: &str| {
        rows.iter()
            .position(|(at, named, _)| *at == table && *named == name)
    };
    for (table, name, cells) in &old.rows {
        let Some(at) = find(&new.rows, table, name) else {
            found.push(Difference::Removed {
                table: (*table).to_owned(),
                name: (*name).to_owned(),
            });
            continue;
        };
        let other_cells = &new.rows[at].2;
        // Every cell either row has: one past the last column is the
        // writer's text, as a row of another form is.
        let differing: Vec<Cell> = (0..cells.len().max(other_cells.len()))
            .filter_map(|index| {
                let (one, other) = (cells.get(index), other_cells.get(index));
                let (column, source) = COLUMNS
                    .get(index)
                    .map_or(("(past the last column)", Source::Writer), |column| {
                        (column.heading, column.source)
                    });
                (one != other).then(|| Cell {
                    column,
                    source,
                    held: one.copied().unwrap_or_default().to_owned(),
                    written: other.copied().unwrap_or_default().to_owned(),
                })
            })
            .collect();
        if !differing.is_empty() {
            found.push(Difference::Row {
                table: (*table).to_owned(),
                name: (*name).to_owned(),
                cells: differing,
            });
        }
    }
    for (table, name, _) in &new.rows {
        if find(&old.rows, table, name).is_none() {
            found.push(Difference::Added {
                table: (*table).to_owned(),
                name: (*name).to_owned(),
            });
        }
    }
    for table in [LINKED, DEVELOPMENT] {
        let order = |page: &Read<'_>, other: &Read<'_>| -> Vec<String> {
            page.rows
                .iter()
                .filter(|(at, name, _)| *at == table && find(&other.rows, at, name).is_some())
                .map(|(_, name, _)| (*name).to_owned())
                .collect()
        };
        let (one, other) = (order(&old, &new), order(&new, &old));
        if let Some((held, written)) = one
            .into_iter()
            .zip(other)
            .find(|(held, written)| held != written)
        {
            found.push(Difference::Order {
                table: table.to_owned(),
                held,
                written,
            });
        }
    }
    let line =
        |side: Option<&(usize, &str)>| side.map(|(number, text)| (*number, (*text).to_owned()));
    let first = (0..old.text.len().max(new.text.len()))
        .find(|&index| old.text.get(index).map(|at| at.1) != new.text.get(index).map(|at| at.1));
    if let Some(index) = first {
        found.push(Difference::Text {
            held: line(old.text.get(index)),
            written: line(new.text.get(index)),
        });
    }
    if found.is_empty() {
        // The rows and the text the same, and the pages not: rows read
        // into another table, or a row twice. The first line that differs.
        let (old, new): (Vec<&str>, Vec<&str>) =
            (held.split('\n').collect(), written.split('\n').collect());
        let index = (0..old.len().max(new.len()))
            .find(|&index| old.get(index) != new.get(index))
            .unwrap_or_default();
        found.push(Difference::Text {
            held: old.get(index).map(|text| (index + 1, (*text).to_owned())),
            written: new.get(index).map(|text| (index + 1, (*text).to_owned())),
        });
    }
    found
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::super::direct::Kind;
    use super::super::judgements::Judgement;
    use super::{Cell, DEVELOPMENT, Difference, LINKED, Line, Source, differences, page};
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

    /// The lines of `rows`, each a dependency by its name, its licence and
    /// its pain, declared by one crate, every other cell alike.
    fn lines<'a>(
        rows: &[(&'a str, &str, &str)],
        resolved: &'a Resolved,
        judgements: &'a [Judgement],
    ) -> Vec<Line<'a>> {
        rows.iter()
            .map(|(name, licence, _)| Line {
                name,
                users: vec![("atomos-a", vec![Kind::Normal])],
                resolved: Some(resolved),
                licence: (*licence).to_owned(),
                judgement: judgements.iter().find(|judged| judged.name == *name),
                records: Vec::new(),
            })
            .collect()
    }

    /// The page of the tables `linked` and `development`, as [`lines`]
    /// makes their rows.
    fn tables(linked: &[(&str, &str, &str)], development: &[(&str, &str, &str)]) -> String {
        let resolved = Resolved {
            versions: BTreeSet::from(["1.0.0".to_owned()]),
            unique: 1,
            transitive: 2,
        };
        let judgements: Vec<Judgement> = linked
            .iter()
            .chain(development)
            .map(|(name, _, pain)| judged(name, pain, "keep"))
            .collect();
        page(
            lines(linked, &resolved, &judgements),
            lines(development, &resolved, &judgements),
        )
    }

    /// Verifies: REQ-DEP-19, STD-STRUCT-15. Technique: boundary value (one
    /// row changed in one cell, one added, one removed, the rest alike).
    /// Oracle: specification -- each difference named by its row, its
    /// table, its column and the source the column is written from, as
    /// the brief of dependencypage asks a red to name its cause.
    #[test]
    fn a_row_changed_one_added_and_one_removed_are_each_named_with_their_source() {
        let held = tables(
            &[("a", "MIT", "1"), ("b", "MIT", "1")],
            &[("c", "MIT", "1")],
        );
        let written = tables(
            &[("a", "Apache-2.0", "1"), ("d", "MIT", "1")],
            &[("c", "MIT", "1")],
        );
        let found = differences(&held, &written);
        assert_eq!(
            found,
            [
                Difference::Row {
                    table: LINKED.to_owned(),
                    name: "a".to_owned(),
                    cells: vec![Cell {
                        column: "Licence",
                        source: Source::Licences,
                        held: "MIT".to_owned(),
                        written: "Apache-2.0".to_owned(),
                    }],
                },
                Difference::Removed {
                    table: LINKED.to_owned(),
                    name: "b".to_owned(),
                },
                Difference::Added {
                    table: LINKED.to_owned(),
                    name: "d".to_owned(),
                },
            ]
        );
        let said: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "`a` (Linked by a member): Licence held `MIT`, written `Apache-2.0`, from the \
                 licences cargo metadata reads",
                "`b` (Linked by a member): a row the page holds that is not written, from the \
                 manifests",
                "`d` (Linked by a member): a row written that the page does not hold, from the \
                 manifests",
            ]
        );
        assert_eq!(differences(&written, &written), Vec::new());
    }

    /// Verifies: REQ-DEP-19. Technique: partition (a judgement's pain
    /// changed, which moves its row; a row more, which moves a count; a
    /// row moved from one table to the other). Oracle: specification --
    /// the page's order is by pain, its headings count their rows.
    #[test]
    fn a_moved_row_and_a_changed_count_are_named_where_they_part() {
        let held = tables(&[("a", "MIT", "1"), ("b", "MIT", "1")], &[]);
        let written = tables(
            &[("a", "MIT", "1"), ("b", "MIT", "4"), ("e", "MIT", "1")],
            &[],
        );
        let said: Vec<String> = differences(&held, &written)
            .iter()
            .map(ToString::to_string)
            .collect();
        let heading = held
            .split('\n')
            .position(|line| line.starts_with("## Linked"))
            .map(|index| index + 1)
            .expect("the first table's heading");
        assert_eq!(
            said,
            [
                "`b` (Linked by a member): Pain held `1`, written `4`, from ci/dependencies.tsv"
                    .to_owned(),
                "`e` (Linked by a member): a row written that the page does not hold, from the \
                 manifests"
                    .to_owned(),
                "Linked by a member: the rows' order: `a` held where `b` is written, from the \
                 Pain of ci/dependencies.tsv and the Unique of Cargo.lock and fuzz/Cargo.lock"
                    .to_owned(),
                format!(
                    "held line {heading} `## Linked by a member (2)`, written line {heading} `## \
                     Linked by a member (3)`, from the writer's text and the tables' counts"
                ),
            ]
        );
        let moved = differences(&held, &tables(&[("a", "MIT", "1")], &[("b", "MIT", "1")]));
        assert!(moved.contains(&Difference::Removed {
            table: LINKED.to_owned(),
            name: "b".to_owned(),
        }));
        assert!(moved.contains(&Difference::Added {
            table: DEVELOPMENT.to_owned(),
            name: "b".to_owned(),
        }));
    }

    /// Verifies: REQ-DEP-19. Technique: error guessing (a row written twice,
    /// which no key tells apart; lines ended in CR LF; a row with a cell
    /// past the last column; a page that ends without its last line's end).
    /// Oracle: specification -- whatever differs is said, at the first line
    /// where the pages part, or by what alone differs.
    #[test]
    fn what_no_row_and_no_text_tells_apart_is_said_at_its_first_line() {
        let row = "| `a` | 1 |";
        let twice = differences(&format!("x\n{row}\n"), &format!("x\n{row}\n{row}\n"));
        assert_eq!(
            twice,
            [Difference::Text {
                held: Some((3, String::new())),
                written: Some((3, row.to_owned())),
            }]
        );
        assert_eq!(
            twice[0].to_string(),
            "held line 3 ``, written line 3 `| `a` | 1 |`, from the writer's text and the tables' \
             counts"
        );
        let crlf = differences("x\r\n| `a` | 1 |\r\n", "x\n| `a` | 1 |\n");
        assert_eq!(crlf, [Difference::LineEnds]);
        assert_eq!(
            crlf[0].to_string(),
            "its lines end in CR LF where the writer ends them in LF, from the writer's text and \
             the tables' counts"
        );
        let wider = "| `a` | 1 | MIT | a | 1 | 1 | w | w | w | w | w | 1 | keep |  | more |";
        let narrow = "| `a` | 1 | MIT | a | 1 | 1 | w | w | w | w | w | 1 | keep |  |";
        assert_eq!(
            differences(&format!("{wider}\n"), &format!("{narrow}\n")),
            [Difference::Row {
                table: String::new(),
                name: "a".to_owned(),
                cells: vec![Cell {
                    column: "(past the last column)",
                    source: Source::Writer,
                    held: "more".to_owned(),
                    written: String::new(),
                }],
            }]
        );
        let unended = differences("x\n", "x");
        assert_eq!(
            unended,
            [Difference::Text {
                held: Some((2, String::new())),
                written: None,
            }]
        );
        assert!(unended[0].to_string().contains("written past its end"));
    }

    /// Verifies: REQ-DEP-19. Technique: partition, one class a source.
    /// Oracle: specification -- each column's source said by the files a
    /// person mends: the manifests, the locks, the licences, the list, the
    /// records, the writer.
    #[test]
    fn each_source_is_said_by_what_a_person_mends() {
        let said: Vec<String> = [
            Source::Manifests,
            Source::Locks,
            Source::Licences,
            Source::List,
            Source::Records,
            Source::Writer,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "the manifests",
                "Cargo.lock and fuzz/Cargo.lock",
                "the licences cargo metadata reads",
                "ci/dependencies.tsv",
                "ci/dependencies.tsv and docs/decisions/",
                "the writer's text and the tables' counts",
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DEP-19, STD-STRUCT-15. Technique: property over
        /// pages of rows, headings and text lines in any order. Oracle:
        /// invariant -- a page and its writing differ in nothing exactly
        /// where they are the same, byte for byte, so that a red always
        /// names a cause and a page held never names one.
        #[test]
        fn two_pages_differ_in_something_exactly_where_their_bytes_differ(
            held in proptest::collection::vec(0..6_usize, 0..8),
            written in proptest::collection::vec(0..6_usize, 0..8),
        ) {
            const LINES: [&str; 6] = [
                "## Linked by a member (1)",
                "## For development alone (1)",
                "| `a` | 1 | MIT |",
                "| `a` | 2 | MIT |",
                "| `b` | 1 | MIT |",
                "text",
            ];
            let page = |picked: &[usize]| -> String {
                picked.iter().map(|&index| [LINES[index], "\n"].concat()).collect()
            };
            let (held, written) = (page(&held), page(&written));
            prop_assert_eq!(differences(&held, &written).is_empty(), held == written);
        }

        /// Verifies: REQ-DEP-19, STD-STRUCT-15. Technique: property over the
        /// tables' rows and their licences. Oracle: invariant -- the tables
        /// written from one set of rows and licences are the same, byte for
        /// byte, whatever order the rows come in.
        #[test]
        fn the_tables_are_one_whatever_order_their_rows_come_in(
            rows in proptest::collection::btree_map(
                "[a-z]{1,6}",
                ("(MIT|Apache-2.0|BSD-3-Clause)", "[1-5]", any::<bool>()),
                0..12,
            ),
        ) {
            let pick = |linked: bool, reversed: bool| -> Vec<(&str, &str, &str)> {
                let mut picked: Vec<(&str, &str, &str)> = rows
                    .iter()
                    .filter(|(_, (_, _, at))| *at == linked)
                    .map(|(name, (licence, pain, _))| {
                        (name.as_str(), licence.as_str(), pain.as_str())
                    })
                    .collect();
                if reversed {
                    picked.reverse();
                }
                picked
            };
            let once = tables(&pick(true, false), &pick(false, false));
            let again = tables(&pick(true, true), &pick(false, true));
            prop_assert_eq!(once, again);
        }
    }
}
