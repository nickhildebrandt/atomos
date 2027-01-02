// SPDX-License-Identifier: Apache-2.0

//! The surviving mutants and the roadmap rows that close them (decision
//! 0259 section 6; roadmap M0.10; archreview-r41 R41-3 and the
//! coordinator's ruling on it: "the rows present at the base only leave; a
//! row new to the table is a find that enters with its carrier row and its
//! day").
//!
//! `ci/mutants-survived.tsv`, which `cargo xtask __continuous import` writes
//! alone, holds a row per file and mutation that no test told from the
//! code; `ci/mutants-carriers.tsv` names, for each crate and integrity
//! level of its rows (§7a rule 10, the level the specification's README
//! records by path, [`crate::specification::Levels`]), the roadmap row
//! whose work closes them -- written once a crate and level, as a carrier is
//! a fact of both and never of one row.
//!
//! - C-LISTS-1 holds each tree to it ([`held`]): every crate and level the
//!   survivors hold has its carrier, an open row of the roadmap -- neither
//!   built (90 % or more) nor closed by the roadmap's mark --, every
//!   carrier carries survivors, every survivor's file has a level, and
//!   no row entered on a day still to come. A
//!   carrier marked built while its survivors stand is refused, which is
//!   what makes the rows fall.
//! - C-LISTS-2 holds each step against the tree before it ([`put_back`]):
//!   no row the tree before lacked comes back seen before its newest day.
//!   A row leaves for good; a survivor found again enters as the import's
//!   find, seen on the day it enters -- never a day still to come, which
//!   C-LISTS-1 refuses. A row written by hand with that day reads as a find
//!   all the same: the import is the table's one writer, and the rule holds
//!   what the table says of its days, not who wrote it.

use std::collections::{BTreeMap, BTreeSet};

use atomos_tsv::declaration::{Column, WHY, declared};
use atomos_tsv::list::rows;

use super::{BASE_ID, ROWS_ID, finding};
use crate::specification::{Level, Levels};
use crate::{Change, Day, Finding, Tree};

/// The survivors' table.
pub(crate) const SURVIVORS: &str = "ci/mutants-survived.tsv";

/// The carriers of the survivors, a row a crate and level.
pub(crate) const CARRIERS: &str = "ci/mutants-carriers.tsv";

/// The text of the file at `path` of `tree`, where it holds it.
fn text(tree: &Tree, path: &str) -> Option<String> {
    tree.under(&[path])
        .find(|(found, _)| *found == path)
        .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
}

/// The package a survivor's file is of: its crate's folder, or the path's
/// first part where it is in no crate.
fn package(path: &str) -> String {
    crate::domains::in_crate(path).map_or_else(
        || path.split('/').next().unwrap_or_default().to_owned(),
        |krate| krate.folder.to_owned(),
    )
}

/// A row of the survivors' table, as these rules read it.
struct Survivor {
    /// Its line.
    line: usize,
    /// Its file.
    path: String,
    /// Its mutation.
    mutation: String,
    /// The day it entered, where it reads as a day.
    seen: Option<Day>,
}

/// The cells of the named columns `names` in every row of the list `text`,
/// each row with its line, read as C-LISTS-1 reads a list a program writes
/// -- no reason asked -- and in the order of `names`; none where its
/// declaration does not read or names one of them not.
fn cells<const N: usize>(text: &str, names: [&str; N]) -> Vec<(usize, [String; N])> {
    let Ok(declaration) = declared(text, true) else {
        return Vec::new();
    };
    let heads: Vec<&String> = declaration
        .columns
        .iter()
        .filter_map(|column| match column {
            Column::Named(column) if column != WHY => Some(column),
            _ => None,
        })
        .collect();
    let Some(at) = names
        .iter()
        .map(|name| heads.iter().position(|head| *head == name))
        .collect::<Option<Vec<usize>>>()
    else {
        return Vec::new();
    };
    rows(text, &declaration)
        .0
        .into_iter()
        .filter_map(|row| {
            let columns: Vec<&str> = row.named().collect();
            let mut found = std::array::from_fn(|_| String::new());
            for (cell, index) in found.iter_mut().zip(&at) {
                (*columns.get(*index)?).clone_into(cell);
            }
            Some((row.line, found))
        })
        .collect()
}

/// The rows of the survivors' table `text`, as C-LISTS-1 reads it.
fn survivors(text: &str) -> Vec<Survivor> {
    cells(text, ["path", "mutation", "seen"])
        .into_iter()
        .map(|(line, [path, mutation, seen])| Survivor {
            line,
            path,
            mutation,
            seen: Day::written(&seen),
        })
        .collect()
}

/// A row of the carriers' list: its line and the roadmap row it names.
type Carrier = (usize, String);

/// The carriers' list `text`, by crate and level word; and the findings of
/// a level that is none and of a crate and level carried twice.
fn carriers(text: &str) -> (BTreeMap<(String, String), Carrier>, Vec<Finding>) {
    let mut by_crate = BTreeMap::new();
    let mut findings = Vec::new();
    for (line, [package, level, carrier]) in cells(text, ["crate", "level", "carrier"]) {
        if Level::read(&level).is_none() {
            findings.push(finding(
                ROWS_ID,
                CARRIERS,
                line,
                format!("names the level {level}, which is none of critical, major and minor"),
            ));
        } else if by_crate
            .insert((package.clone(), level.clone()), (line, carrier))
            .is_some()
        {
            findings.push(finding(
                ROWS_ID,
                CARRIERS,
                line,
                format!("names a second carrier of {package} at level {level}: keep one row"),
            ));
        }
    }
    (by_crate, findings)
}

/// What C-LISTS-1 finds of the survivors and their carriers in `tree`:
/// `wrong` says what is wrong with a roadmap row that ends a subject, as a
/// debt's row is judged. Nothing where the tree has no survivors' table.
pub(super) fn held(
    tree: &Tree,
    today: Day,
    wrong: &dyn Fn(&str, &str) -> Option<String>,
) -> Vec<Finding> {
    let Some(survived) = text(tree, SURVIVORS) else {
        return Vec::new();
    };
    let levels = Levels::read(tree);
    let (carrying, mut findings) = carriers(&text(tree, CARRIERS).unwrap_or_default());
    // Each crate and level the survivors hold: how many, and the first.
    let mut held: BTreeMap<(String, String), (usize, usize)> = BTreeMap::new();
    for row in survivors(&survived) {
        if let Some(seen) = row.seen.filter(|seen| *seen > today) {
            findings.push(finding(
                ROWS_ID,
                SURVIVORS,
                row.line,
                format!(
                    "says `{}` in {} entered on {seen}, a day still to come: a row enters on \
                     the day of the import that found it",
                    row.mutation, row.path
                ),
            ));
        }
        let Some(level) = levels.of(&row.path) else {
            findings.push(finding(
                ROWS_ID,
                SURVIVORS,
                row.line,
                format!(
                    "names {}, which no row of the specification's table of levels holds: its \
                     level decides the row that carries it",
                    row.path
                ),
            ));
            continue;
        };
        held.entry((package(&row.path), level.word().to_owned()))
            .or_insert((0, row.line))
            .0 += 1;
    }
    for ((package, level), (count, first)) in &held {
        let subject = format!("the {count} survivor(s) of {package} at level {level}");
        match carrying.get(&(package.clone(), level.clone())) {
            None => findings.push(finding(
                ROWS_ID,
                SURVIVORS,
                *first,
                format!(
                    "holds {subject}, and {CARRIERS} names no roadmap row that carries them: claim \
                     the row whose work closes them and write it there, a tab between: \
                     {package}, {level}, the row, why"
                ),
            )),
            Some((line, carrier)) => findings
                .extend(wrong(&subject, carrier).map(|why| finding(ROWS_ID, CARRIERS, *line, why))),
        }
    }
    for ((package, level), (line, carrier)) in &carrying {
        if !held.contains_key(&(package.clone(), level.clone())) {
            findings.push(finding(
                ROWS_ID,
                CARRIERS,
                *line,
                format!(
                    "names {carrier} the carrier of {package}'s survivors at level {level}, and \
                     {SURVIVORS} holds none: take the row off"
                ),
            ));
        }
    }
    findings
}

/// What C-LISTS-2 finds of the step `change`'s survivors against the tree
/// before it: each row the tree before lacked that comes back seen before
/// its newest day, or with no day -- a row put back, which no import
/// writes. Row by row, so that no row of the base goes for another put
/// back in its place; a row's file is one wherever its crate lies, so that
/// the repository's move, which changes every row's path, puts none back
/// ([`crate::domains::flat`], roadmap M3.82).
pub(super) fn put_back(change: &Change<'_>) -> Vec<Finding> {
    let (Some(before), Some(now)) = (text(change.before, SURVIVORS), text(change.tree, SURVIVORS))
    else {
        return Vec::new();
    };
    let before = survivors(&before);
    let Some(newest) = before.iter().filter_map(|row| row.seen).max() else {
        return Vec::new();
    };
    let key = |row: &Survivor| {
        let path = crate::domains::flat(&row.path).unwrap_or_else(|| row.path.clone());
        (path, row.mutation.clone())
    };
    let keys: BTreeSet<(String, String)> = before.iter().map(key).collect();
    survivors(&now)
        .into_iter()
        .filter(|row| !keys.contains(&key(row)) && row.seen.is_none_or(|seen| seen < newest))
        .map(|row| {
            finding(
                BASE_ID,
                SURVIVORS,
                row.line,
                format!(
                    "puts back `{}` in {}, a row the tree before lacked, seen before its \
                     newest day, {newest} -- a row of the base only leaves, and a survivor found \
                     again enters as the import's find, seen on the day it enters (cargo xtask \
                     __continuous import)",
                    row.mutation, row.path
                ),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{CARRIERS, SURVIVORS, held, package, put_back, survivors};
    use crate::change::Change;
    use crate::{Day, Tree};

    /// The files of the property's tables, each with its crate and level as
    /// the README of [`tree`] levels it.
    const FILES: [(&str, &str, &str); 4] = [
        ("crates/a/src/k.rs", "a", "critical"),
        ("crates/a/src/x.rs", "a", "major"),
        ("crates/b/src/y.rs", "b", "major"),
        ("crates/b/src/z.rs", "b", "minor"),
    ];

    /// The day the cases are judged on: the survivors' rows' own.
    fn today() -> Day {
        Day::written("2026-12-31").expect("a day")
    }

    /// A tree of the table of levels, the survivors of `rows` (each an
    /// index into [`FILES`] and a mutation's number) and the carriers of
    /// `carried` (each an index into [`FILES`], its crate and level).
    fn tree(rows: &[(usize, u8)], carried: &[usize]) -> Tree {
        let mut tree = Tree::new();
        tree.insert(
            "docs/specification/README.md",
            "| Path | Level | Requirements | Why |\n|---|---|---|---|\n\
             | crates/a/ | major | case | case |\n| crates/a/src/k.rs | critical | case | case |\n\
             | crates/b/ | major | case | case |\n| crates/b/src/z.rs | minor | case | case |\n",
        );
        let mut survived = "# kind: exceptions\n\
                            # columns:\tpath\tmutation\tmutants\tat\tseen\trevision\n"
            .to_owned();
        for (file, number) in rows {
            writeln!(
                survived,
                "{}\treplace {number} with 0 in f\t1\t1:1\t2026-12-31\td2e9486d",
                FILES[*file].0
            )
            .expect("written");
        }
        tree.insert(SURVIVORS, survived);
        let mut carriers = "# kind: data\n# columns:\tcrate\tlevel\tcarrier\twhy\n".to_owned();
        for file in carried {
            writeln!(
                carriers,
                "{}\t{}\tM0.8\tcase",
                FILES[*file].1, FILES[*file].2
            )
            .expect("written");
        }
        tree.insert(CARRIERS, carriers);
        tree
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: CONTRIBUTING §10 (C-LISTS-1, the survivors' carriers).
        /// Technique: property over generated tables of survivors and
        /// carriers. Oracle: the rule's statement -- a tree passes exactly
        /// where the crates and levels carried, each once by an open row,
        /// are the crates and levels the survivors hold.
        #[test]
        fn the_carriers_pass_exactly_where_they_are_the_survivors_crates_and_levels(
            rows in proptest::collection::vec((0_usize..4, any::<u8>()), 0..12),
            carried in proptest::collection::vec(0_usize..4, 0..6),
            built in any::<bool>(),
        ) {
            // A carrier's row built, as `Records::row_wrong` says it, or open.
            let wrong = |_: &str, carrier: &str| built.then(|| format!("outlived {carrier}"));
            let found = held(&tree(&rows, &carried), today(), &wrong);
            let held_by: BTreeSet<(&str, &str)> = rows
                .iter()
                .map(|(file, _)| (FILES[*file].1, FILES[*file].2))
                .collect();
            let carriers: Vec<(&str, &str)> = carried
                .iter()
                .map(|file| (FILES[*file].1, FILES[*file].2))
                .collect();
            let once: BTreeSet<(&str, &str)> = carriers.iter().copied().collect();
            let exact = once.len() == carriers.len() && once == held_by;
            prop_assert_eq!(found.is_empty(), exact && (!built || held_by.is_empty()), "{:?}", found);
        }
    }

    /// Verifies: CONTRIBUTING §10 (C-LISTS-1, the survivors' carriers).
    /// Technique: equivalence partitioning of a survivor's file -- in a
    /// crate, after the move under its place, in none. Oracle: the crate a
    /// path is of is its folder, `in_crate`'s reading; outside every crate,
    /// the path's first part.
    #[test]
    fn a_survivor_counts_to_its_crate_s_folder_or_to_its_first_part() {
        assert_eq!(package("crates/atomos-vault/src/lib.rs"), "atomos-vault");
        assert_eq!(package("fuzz/targets/read_x.rs"), "fuzz");
        assert_eq!(package(""), "");
    }

    /// Verifies: CONTRIBUTING §10 (C-LISTS-2, a row put back). Technique:
    /// boundary of the day a row entered -- a day, and a cell that is none,
    /// which no find of the import writes. Oracle: a row without a day reads
    /// with none, so that the step's rule takes it for no find.
    #[test]
    fn a_row_without_a_day_reads_with_none() {
        let read = survivors(
            "# kind: exceptions\n# columns:\tpath\tmutation\tmutants\tat\tseen\trevision\n\
             crates/a/src/x.rs\tdelete ! in f\t1\t1:1\t2026-12-31\td2e9486d\n\
             crates/a/src/x.rs\tdelete - in f\t1\t1:1\tsoon\td2e9486d\n",
        );
        let seen: Vec<Option<String>> = read
            .iter()
            .map(|row| row.seen.map(|day| day.to_string()))
            .collect();
        assert_eq!(seen, [Some("2026-12-31".to_owned()), None]);
        assert_eq!(read[1].line, 4);
    }

    /// Verifies: CONTRIBUTING §10 (C-LISTS-1 and C-LISTS-2, the survivors'
    /// rows). Technique: equivalence classes of a table that is no list of
    /// survivors -- no declaration; a declaration without the `mutation`
    /// column -- beside one that is. Oracle: the lists' rules read a list
    /// by its declaration: one that does not declare the columns they read
    /// holds no row of theirs.
    #[test]
    fn a_table_without_its_declaration_or_a_column_holds_no_row() {
        let row = "crates/a/src/x.rs\tdelete ! in f\t1\t1:1\t2026-12-31\td2e9486d\n";
        assert!(survivors(row).is_empty());
        assert!(
            survivors(
                "# kind: exceptions\n# columns:\tpath\tmutants\tat\tseen\trevision\n\
                 crates/a/src/x.rs\t1\t1:1\t2026-12-31\td2e9486d\n"
            )
            .is_empty()
        );
        let declared = format!(
            "# kind: exceptions\n# columns:\tpath\tmutation\tmutants\tat\tseen\trevision\n{row}"
        );
        assert_eq!(survivors(&declared).len(), 1);
    }

    /// Verifies: CONTRIBUTING §10 (C-LISTS-2, a row put back). Technique:
    /// decision table of the tree before -- its rows of no day, then one of
    /// a day -- under a step that adds a row seen before that day. Oracle:
    /// the rule's statement -- a row the tree before lacked is put back
    /// where it is seen before the tree before's newest day; a tree before
    /// with no day has no newest day, and nothing is put back before it.
    #[test]
    fn a_row_is_put_back_only_before_a_newest_day_of_the_tree_before() {
        let table = |row: &str| {
            format!(
                "# kind: exceptions\n# columns:\tpath\tmutation\tmutants\tat\tseen\trevision\n{row}"
            )
        };
        let judged = |seen: &str| {
            let mut before = Tree::new();
            before.insert(
                SURVIVORS,
                table(&format!(
                    "crates/a/src/x.rs\tdelete ! in f\t1\t1:1\t{seen}\td2e9486d\n"
                )),
            );
            let mut now = Tree::new();
            now.insert(
                SURVIVORS,
                table("crates/a/src/x.rs\tdelete - in f\t1\t1:1\t2026-01-01\td2e9486d\n"),
            );
            let change = Change {
                before: &before,
                parent: &before,
                tree: &now,
                grants: &before,
                earlier: &[&before],
                today: today(),
            };
            put_back(&change).len()
        };
        assert_eq!(judged("soon"), 0);
        assert_eq!(judged("2026-12-31"), 1);
    }

    /// Verifies: CONTRIBUTING §10 (C-LISTS-2, a row put back). Technique:
    /// partition of where a row's crate lies after a step: the same crate
    /// in its place, another crate of that place, another file. Oracle: the
    /// domains' layout (roadmap M3.82) -- a crate moved to its place keeps
    /// its rows, and puts none back.
    #[test]
    fn a_row_of_a_crate_moved_to_its_place_is_not_put_back() {
        let tree = |path: &str, mutations: &[&str]| {
            let mut text =
                "# kind: exceptions\n# columns:\tpath\tmutation\tmutants\tat\tseen\trevision\n"
                    .to_owned();
            for (mutation, seen) in mutations.iter().zip(["2026-12-01", "2026-12-31"]) {
                writeln!(text, "{path}\t{mutation}\t1\t1:1\t{seen}\td2e9486d").expect("written");
            }
            let mut tree = Tree::new();
            tree.insert(SURVIVORS, text);
            tree
        };
        let rows = ["delete ! in f", "delete - in f"];
        let before = tree("crates/atomos-alpha/src/x.rs", &rows);
        for (path, found) in [
            ("crates/foundation/atomos-alpha/src/x.rs", 0),
            ("crates/foundation/atomos-beta/src/x.rs", 1),
            ("crates/foundation/atomos-alpha/src/y.rs", 1),
        ] {
            let now = tree(path, &rows);
            let change = Change {
                before: &before,
                parent: &before,
                tree: &now,
                grants: &before,
                earlier: &[&before],
                today: today(),
            };
            assert_eq!(put_back(&change).len(), found, "{path}");
        }
    }
}
