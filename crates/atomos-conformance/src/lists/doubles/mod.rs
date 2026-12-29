// SPDX-License-Identifier: Apache-2.0

//! The doubles that stood on develop when the one-technology rule came
//! (C-LISTS-4, CONTRIBUTING §10; the owner's grant of the doubles, Q-715,
//! D-20261226-2249; the coordinator's ruling of 2026-12-28 03:56, "nothing
//! newly doubled is laid, not even dated", in the form of his rulings of
//! 2026-12-30 on coretech-r71 and coretech-r72).
//!
//! Q-715 is a standing grant of `ci/dependencies.tsv` and `ci/owners.tsv`
//! (`STANDING` in [`super`]): C-LISTS-2 lets a row added under it stand,
//! and its day move, up to the grant's last day; of
//! `ci/technology-dependents.tsv`, a list this rule does not read, it moves
//! the day of the five cells of `glib-unix` alone, which `STANDING` names.
//! What the owner granted is the doubles that stood: the set, [`LIST`],
//! holds them, a row each, taken once from the two lists at the commit the
//! ruling named, [`TAKEN`]. This rule holds the two lists and the set to
//! each other, both ways:
//!
//! - a row that cites Q-715 stands only where its key -- its kind and item,
//!   as the owner table keys its rows; a crate's by the crate's name -- is a
//!   row of the set, and a row of the owner table grants no owner beyond
//!   its key's ceiling, the set's [`CEILING`] column;
//! - a key of the set stands only while its list holds a row of it that
//!   cites Q-715: the set's row goes with its double's, and is never stale.
//!
//! The set is a list of exceptions, held by C-LISTS-1 and C-LISTS-2 as
//! every other: a row added, a day moved later, a row tied to another
//! roadmap row, and a ceiling widened ([`super::NARROWING`]) stand only by
//! the owner's grant on the change's base -- it only shrinks. Its rows are
//! never paired as renamed (`UNRENAMED` in [`super`]): a key renamed is a
//! row added, so that no double stands in for another under a gone one's
//! debt.

mod cases;

use std::collections::{BTreeMap, BTreeSet};

use atomos_tsv::list;

use super::{DOUBLES, finding, named_in};
use crate::owners::{self, Kind};
use crate::{ChangeRule, Class, Finding, LastTree, dependencies};

/// The rule's id.
const ID: &str = "C-LISTS-4";

/// The set of the doubles that stood.
pub(crate) const LIST: &str = "ci/doubles.tsv";

/// The set's keyed column that holds a key's ceiling: the owners its row
/// of the owner table granted when the set was taken, the most it may grant.
pub(crate) const CEILING: &str = "owners";

/// The set's columns, as its header declares them.
const COLUMNS: [&str; 4] = ["kind", "item", "[owners:]", "why"];

/// The commit the set was taken at, which the coordinator's ruling named.
const TAKEN: &str = "791a8dd49cb";

/// The ruling the findings cite.
const RULING: &str =
    "the coordinator's ruling of 2026-12-28 03:56 under the owner's D-20261226-2249";

/// The rule.
pub(crate) const HELD: ChangeRule = ChangeRule {
    id: ID,
    paragraph: "\u{a7}10",
    holds: "a row of ci/dependencies.tsv or ci/owners.tsv that cites the grant of the doubles, \
            Q-715, is a double that stood: its key, kind and item, is a row of ci/doubles.tsv, \
            and a row of the owner table grants no owner beyond its key's; and every key of \
            ci/doubles.tsv has its row that cites Q-715",
    class: Class::Positive,
    spellings: &[crate::Spelling {
        text: "rs",
        unreached: Some(crate::classes::CARGO),
    }],
    places: &[LIST, dependencies::LIST, owners::TABLE],
    compared: None,
    held: Some(held),
    breakers: cases::BREAKERS,
    passers: cases::PASSERS,
};

/// A double's key: its kind and its item, as the owner table keys a row.
type Key = (Kind, String);

/// A row of the set: its line and its ceiling.
struct Stood {
    /// Its line in the set, from one.
    line: usize,
    /// The owners its row of the owner table may grant at most; none for a
    /// row that names none.
    ceiling: BTreeSet<String>,
}

/// A row of one of the two lists that cites the grant of the doubles.
struct Cited {
    /// The list.
    list: &'static str,
    /// Its line in the list, from one.
    line: usize,
    /// The owners it grants: the files of a row of the owner table, none
    /// for a crate, whose list names no users.
    owners: Vec<String>,
}

/// The list a double of `kind` is a row of: a crate's
/// `ci/dependencies.tsv`, every other kind's the owner table.
fn list_of(kind: Kind) -> &'static str {
    if kind == Kind::Crate {
        dependencies::LIST
    } else {
        owners::TABLE
    }
}

/// A key said: `the crate hex`.
fn said((kind, item): &Key) -> String {
    format!("the {} {item}", kind.word())
}

/// Every place of the change's last tree that breaks [`HELD`]; neither the
/// base nor the day is asked.
fn held(last: &LastTree<'_>) -> Vec<Finding> {
    let tree = last.tree;
    let text = |path: &str| {
        tree.file(path)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
    };
    let mut findings = Vec::new();
    let set = text(LIST).map_or_else(BTreeMap::new, |set| stood(&set, &mut findings));
    let cited = cited(
        text(dependencies::LIST).as_deref(),
        text(owners::TABLE).as_deref(),
    );
    for (key, row) in &cited {
        let Some(stood) = set.get(key) else {
            findings.push(finding(
                ID,
                row.list,
                row.line,
                format!(
                    "{} cites the grant of the doubles, {DOUBLES}, and is no double that stood on \
                     develop when the one-technology rule came: {LIST}, the set of them taken at \
                     {TAKEN}, has no row of it -- nothing newly doubled is laid, not even dated \
                     ({RULING}): end the double, or a row of the set is the owner's to grant",
                    said(key)
                ),
            ));
            continue;
        };
        let beyond: Vec<&str> = row
            .owners
            .iter()
            .filter(|owner| !stood.ceiling.contains(*owner))
            .map(String::as_str)
            .collect();
        if !beyond.is_empty() {
            findings.push(finding(
                ID,
                row.list,
                row.line,
                format!(
                    "{} grants {}, beyond the owners its row of {LIST} stood with at {TAKEN}: a \
                     double reaches no further than it stood ({RULING}) -- take them off the row",
                    said(key),
                    beyond.join(", ")
                ),
            ));
        }
    }
    for (key, stood) in &set {
        if !cited.contains_key(key) {
            findings.push(finding(
                ID,
                LIST,
                stood.line,
                format!(
                    "{} stands in the set, and {} holds no row of it that cites {DOUBLES}: the \
                     set shrinks with its doubles -- take its row out with the double's",
                    said(key),
                    list_of(key.0)
                ),
            ));
        }
    }
    findings
}

/// The rows of the set `text`, by their keys, read by the lists' reader;
/// each row that is no double's key of its form a finding in `findings`.
/// A line that is no row of the set's columns is C-LISTS-1's to say.
fn stood(text: &str, findings: &mut Vec<Finding>) -> BTreeMap<Key, Stood> {
    let declaration = match list::declaration(text, &COLUMNS) {
        Ok(declaration) => declaration,
        Err(undeclared) => {
            findings.push(finding(
                ID,
                LIST,
                0,
                format!(
                    "{}: the set is read by its own columns, as its header declares them",
                    atomos_error::said(&undeclared)
                ),
            ));
            return BTreeMap::new();
        }
    };
    let mut set = BTreeMap::new();
    for row in list::rows(text, &declaration).0 {
        // Two named columns, as the declaration read holds every row to.
        let (word, item) = row
            .subject
            .split_once('\t')
            .unwrap_or((row.subject.as_str(), ""));
        let Some(kind) = Kind::read(word) else {
            findings.push(finding(
                ID,
                LIST,
                row.line,
                format!(
                    "names the kind \"{word}\", which is none of crate, a row of {}, and method, \
                     type and macro, rows of {}",
                    dependencies::LIST,
                    owners::TABLE
                ),
            ));
            continue;
        };
        let ceiling = named_in(&row.keyed, CEILING);
        if kind == Kind::Crate && !ceiling.is_empty() {
            findings.push(finding(
                ID,
                LIST,
                row.line,
                format!(
                    "gives the crate {item} `{CEILING}:`: {} names no users of a crate, whose \
                     fence is its crate row of {} -- take the column off",
                    dependencies::LIST,
                    owners::TABLE
                ),
            ));
        }
        let key = (kind, item.to_owned());
        if set.contains_key(&key) {
            findings.push(finding(
                ID,
                LIST,
                row.line,
                format!("is a second row of {}: one row a double", said(&key)),
            ));
            continue;
        }
        set.insert(
            key,
            Stood {
                line: row.line,
                ceiling,
            },
        );
    }
    set
}

/// Every row of the two lists that cites the grant of the doubles, by its
/// key, each list read by its own rule's reader: `ci/dependencies.tsv`'s by
/// C-DEPS-1's, the owner table by C-OWNERS-1's -- a list not there, or not
/// of its form, cites none.
fn cited(dependencies_list: Option<&str>, owner_table: Option<&str>) -> BTreeMap<Key, Cited> {
    let crates = dependencies_list
        .map_or_else(Vec::new, |text| dependencies::granted(text, DOUBLES))
        .into_iter()
        .map(|(line, name)| {
            (
                (Kind::Crate, name),
                Cited {
                    list: dependencies::LIST,
                    line,
                    owners: Vec::new(),
                },
            )
        });
    let others = owner_table
        .map_or_else(Vec::new, |text| owners::read(text).0.rows)
        .into_iter()
        .filter(|row| {
            row.debt
                .as_ref()
                .is_some_and(|debt| debt.granted.as_deref() == Some(DOUBLES))
        })
        .map(|row| {
            (
                (row.kind, row.item),
                Cited {
                    list: owners::TABLE,
                    line: row.line,
                    owners: row.owners,
                },
            )
        });
    crates.chain(others).collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{CEILING, HELD, LIST};
    use crate::lists::named_in;
    use crate::{Day, LastTree, Tree, dependencies, owners};

    /// Verifies: C-LISTS-4, REQ-CI-6212. Technique: specification-based, over the
    /// repository's own lists. Oracle: specification (the coordinator's
    /// ruling of 2026-12-30 on coretech-r71 batch 1): every row of
    /// ci/dependencies.tsv and ci/owners.tsv that cites Q-715 is a key of
    /// the set within its ceiling, and every key of the set has its row --
    /// and the set holds none but the doubles that stood at 791a8dd49cb, so
    /// that a key taken out with its double passes.
    #[test]
    fn the_repository_s_doubles_are_the_set_s_and_the_set_holds_no_other() {
        let read = |path: &str| std::fs::read_to_string(path).expect("the repository's list read");
        let set = read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/doubles.tsv"));
        let mut tree = Tree::new();
        tree.insert(LIST, set.as_str());
        tree.insert(
            dependencies::LIST,
            read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../ci/dependencies.tsv"
            )),
        );
        tree.insert(
            owners::TABLE,
            read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/owners.tsv")),
        );
        let held = HELD.held.expect("the rule holds the tree");
        let last = LastTree {
            tree: &tree,
            base: &tree,
            based: &BTreeSet::new(),
            today: Day::from_unix_days(0),
        };
        assert_eq!(held(&last), []);
        // The doubles that stood at 791a8dd49cb: the set holds none other,
        // and may hold fewer as each leaves with its remover.
        let stood = [
            ("crate", "bzip2"),
            ("crate", "ciborium"),
            ("crate", "glib-unix"),
            ("crate", "hex"),
            ("crate", "tracing-subscriber"),
            ("type", "atomos_ci::flakes::conditions::Draw"),
        ];
        let listed = crate::lists::listed(&set);
        let beyond: Vec<(&str, &str)> = listed
            .iter()
            .filter_map(|row| Some((row.named.first()?.as_str(), row.named.get(1)?.as_str())))
            .filter(|key| !stood.contains(key))
            .collect();
        assert_eq!(beyond, []);
    }

    /// Verifies: C-LISTS-4, REQ-CI-6212. Technique: equivalence partitioning over the
    /// ways a keyed column says a ceiling: comma-separated, spaced, empty,
    /// another key, none. Oracle: specification (CONTRIBUTING §10, a keyed
    /// column written `key: value`).
    #[test]
    fn a_ceiling_is_the_owners_its_keyed_column_names() {
        let read = |keyed: &[&str]| -> BTreeSet<String> {
            named_in(
                &keyed
                    .iter()
                    .map(|column| (*column).to_owned())
                    .collect::<Vec<_>>(),
                CEILING,
            )
        };
        assert_eq!(
            read(&["owners: a.rs,b.rs"]),
            BTreeSet::from(["a.rs".to_owned(), "b.rs".to_owned()])
        );
        assert_eq!(
            read(&["sites: 1", "owners :a.rs, b.rs"]),
            BTreeSet::from(["a.rs".to_owned(), "b.rs".to_owned()])
        );
        assert_eq!(read(&["owners: "]), BTreeSet::new());
        assert_eq!(read(&["sites: 1"]), BTreeSet::new());
        assert_eq!(read(&[]), BTreeSet::new());
    }
}
