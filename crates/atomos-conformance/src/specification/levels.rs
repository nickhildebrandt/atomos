// SPDX-License-Identifier: Apache-2.0

//! §7a.10: every module has an integrity level, recorded by path.
//!
//! Class P (positive, decision 0279): the rule states what the README's
//! table of levels is -- whole over the crates, and module by module where
//! code is critical -- and a table is that or a finding.
//!
//! The README's table `Path | Level | Requirements | Why` gives a level to
//! each path of code: a file, or a directory ending in `/`, under `crates/`
//! or `ci/`; the longest path that holds a file decides its level. A module
//! takes the highest level of the requirements its code implements
//! (decision 0259 section 6), so:
//!
//! - every crate has its own row, `crates/<crate>/`, at `major` or `minor`:
//!   a crate is never critical as a whole because one module of it is;
//! - a critical row names a module, never a crate or its `src/`;
//! - a module's row is at the level of each requirement in force it names,
//!   or higher;
//! - in a crate that has critical code -- a critical row, or a row naming a
//!   critical requirement in force -- every file and directory directly
//!   under `src/` but a test's kept cases has a row of its own, so that no
//!   module of such a crate is levelled by default;
//! - every row names the records its level rests on, each held by the
//!   repository, and why.

use std::collections::{BTreeMap, BTreeSet};

use super::{Cell, Index, PLACES, README, Reference, references, tables, text};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-SPEC-3";

/// The header of the table of levels.
pub(crate) const HEADER: [&str; 4] = ["Path", "Level", "Requirements", "Why"];

/// The crate a path of code is in, by its directory with its slash:
/// `crates/<crate>/`, or `crates/<place>/<crate>/` after the move
/// ([`crate::domains::in_crate`]); none for a directory's path without its
/// slash.
fn crate_of(path: &str) -> Option<&str> {
    path.get(..=crate::domains::in_crate(path)?.directory.len())
}

/// Every crate of the tree, by its directory, with each file and directory
/// directly under its `src/`.
fn crates(tree: &Tree) -> BTreeMap<String, BTreeSet<String>> {
    let mut crates: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (path, _) in tree.under(&["crates/"]) {
        let Some(root) = crate_of(path) else { continue };
        let rest = &path[root.len()..];
        if rest == "Cargo.toml" {
            crates.entry(root.to_owned()).or_default();
        } else if let Some(below) = rest.strip_prefix("src/") {
            // A test's kept cases beside its module are the test's, no
            // module (§5d rule 51).
            if below.ends_with(&format!(".{}", crate::properties::EXTENSION)) {
                continue;
            }
            let child = match below.find('/') {
                Some(end) => format!("{root}src/{}", &below[..=end]),
                None => format!("{root}src/{below}"),
            };
            crates.entry(root.to_owned()).or_default().insert(child);
        }
    }
    crates.retain(|root, _| tree.holds(&format!("{root}Cargo.toml")));
    crates
}

/// An integrity level (section 7a rule 10; decision 0259 section 6),
/// the lowest first: the depth rule 11 holds a module's tests to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// Cosmetic, or for developers alone.
    Minor,
    /// A function a person or an operator relies on fails, visibly and
    /// recoverably; or input from outside the trust boundary is read.
    Major,
    /// A failure breaches a machine's or its secrets' confidentiality,
    /// integrity or authenticity, loses or silently corrupts persistent
    /// data, leaves a machine unbootable or unrecoverable, accepts or ships
    /// an artefact other than the one signed, or lets a gate pass that
    /// should fail.
    Critical,
}

impl Level {
    /// The level a cell's word names: `critical`, `major` or `minor`, the
    /// words of `pages::LEVELS`; none for any other.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        match word {
            "critical" => Some(Self::Critical),
            "major" => Some(Self::Major),
            "minor" => Some(Self::Minor),
            _ => None,
        }
    }

    /// Its word, as a cell writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Major => "major",
            Self::Minor => "minor",
        }
    }
}

/// The table of levels, read: each row's path and level -- what a program
/// that holds code to its level's depth asks (the coverage's regions,
/// roadmap M0.132; the mutants' thresholds, M0.133). A row whose path or
/// level does not read is no row of it; rule 10 (`C-SPEC-3`) says it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Levels {
    /// Each row's level, by its path: a file, or a directory ending in `/`.
    by_path: BTreeMap<String, Level>,
}

impl Levels {
    /// The file that holds the table: the specification's README.
    pub const PATH: &str = README;

    /// The table of levels of the README `tree` holds -- its first table of
    /// that header, the one rule 10 judges; none where it holds no README or
    /// no such table.
    #[must_use]
    pub fn read(tree: &Tree) -> Self {
        let mut by_path = BTreeMap::new();
        let Some(readme) = text(tree, README) else {
            return Self { by_path };
        };
        if let Some(table) = tables(&readme).into_iter().find(|table| table.is(&HEADER)) {
            for row in &table.rows {
                if let [path, level, ..] = row.cells[..]
                    && let Some(level) = Level::read(level.text)
                    && !path.text.is_empty()
                {
                    by_path.insert(path.text.to_owned(), level);
                }
            }
        }
        Self { by_path }
    }

    /// Whether it levels nothing: no README, no table, or no row that
    /// reads.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_path.is_empty()
    }

    /// The level of the file at `path`, from the root: its own row's, or
    /// that of the longest directory's row that holds it (section 7a
    /// rule 10); none where no row holds it.
    #[must_use]
    pub fn of(&self, path: &str) -> Option<Level> {
        self.row(path).map(|(_, level)| level)
    }

    /// The row that decides the level of the file at `path`, from the
    /// root, and its level: its own, or the longest directory's that holds
    /// it -- the module whose depth the file is held to; none where no row
    /// holds it.
    #[must_use]
    pub fn row(&self, path: &str) -> Option<(&str, Level)> {
        let at = |key: &str| {
            self.by_path
                .get_key_value(key)
                .map(|(row, level)| (row.as_str(), *level))
        };
        at(path).or_else(|| {
            path.rmatch_indices('/')
                .find_map(|(end, _)| at(&path[..=end]))
        })
    }
}

/// The rank of `level`: critical above major above minor, and a word of no
/// level below them all.
pub(crate) fn rank(level: &str) -> usize {
    Level::read(level).map_or(0, |level| level as usize + 1)
}

/// The requirement in force of the highest level among those `cell` names,
/// with that level, from `levels`, each in-force requirement's level.
fn highest<'l>(cell: &str, levels: &'l BTreeMap<String, String>) -> Option<(String, &'l str)> {
    references(cell)
        .into_iter()
        .filter_map(|reference| match reference {
            Reference::Requirement(id) => {
                let level = levels.get(&id)?;
                Some((id, level.as_str()))
            }
            _ => None,
        })
        .max_by_key(|(_, level)| rank(level))
}

/// What breaks rule 10 in one row's cells, by column.
fn cells(
    path: &Cell<'_>,
    level: &Cell<'_>,
    requirements: &Cell<'_>,
    why: &Cell<'_>,
    tree: &Tree,
    index: &Index<'_>,
    levels: &BTreeMap<String, String>,
) -> Vec<(usize, String)> {
    let mut wrong = Vec::new();
    if !(path.text.starts_with("crates/") || path.text.starts_with("ci/")) || !tree.holds(path.text)
    {
        wrong.push((
            path.column,
            format!(
                "'{}' is no path of code the tree holds: a file, or a directory ending in `/`, \
                 under crates/ or ci/",
                path.text
            ),
        ));
    }
    if !super::pages::LEVELS.contains(&level.text) {
        wrong.push((
            level.column,
            format!("'{}' is no level: critical, major or minor", level.text),
        ));
    }
    let whole = crate_of(path.text)
        .is_some_and(|root| path.text == root || path.text == format!("{root}src/"));
    if level.text == "critical" && whole {
        wrong.push((
            level.column,
            format!(
                "levels {} critical as a whole: name its critical modules one by one",
                path.text
            ),
        ));
    }
    if let Some(said) = index.unresolved(requirements.text) {
        wrong.push((requirements.column, format!("the requirements cell {said}")));
    }
    if let Some((id, above)) = highest(requirements.text, levels)
        .filter(|(_, above)| !whole && rank(above) > rank(level.text))
    {
        wrong.push((
            level.column,
            format!(
                "levels {} {} below {id}, a {above} requirement its code implements",
                path.text, level.text
            ),
        ));
    }
    if why.text.is_empty() {
        wrong.push((why.column, "says no why".to_owned()));
    }
    wrong
}

/// Every place in the table of levels that breaks rule 10.
fn check(tree: &Tree) -> Vec<Finding> {
    let found = |line: usize, column: usize, message: String| Finding {
        path: README.to_owned(),
        line,
        column,
        rule: ID,
        message,
    };
    let Some(readme) = text(tree, README) else {
        return crates(tree)
            .into_keys()
            .next()
            .map(|root| {
                found(
                    0,
                    0,
                    format!(
                        "is the book's README, which levels every crate, and the tree holds {root}"
                    ),
                )
            })
            .into_iter()
            .collect();
    };
    let all = tables(&readme);
    let Some(table) = all.iter().find(|table| table.is(&HEADER)) else {
        return vec![found(
            0,
            0,
            format!("holds no table of levels: | {} |", HEADER.join(" | ")),
        )];
    };
    let book = super::requirements(tree);
    let in_force: BTreeMap<String, String> = book
        .iter()
        .filter(|requirement| requirement.in_force)
        .map(|requirement| (requirement.id.clone(), requirement.level.clone()))
        .collect();
    let index = Index::new(
        tree,
        book.into_iter().map(|requirement| requirement.id).collect(),
    );
    let mut findings = Vec::new();
    let mut levels: BTreeMap<&str, usize> = BTreeMap::new();
    let mut critical: BTreeSet<&str> = BTreeSet::new();
    for row in &table.rows {
        let [path, level, requirements, why] = row.cells[..] else {
            findings.push(found(
                row.line,
                1,
                format!("has {} cells, not 4", row.cells.len()),
            ));
            continue;
        };
        for (column, message) in cells(&path, &level, &requirements, &why, tree, &index, &in_force)
        {
            findings.push(found(row.line, column, message));
        }
        let implements = highest(requirements.text, &in_force).map(|(_, level)| level);
        if level.text == "critical" || implements == Some("critical") {
            critical.extend(crate_of(path.text));
        }
        if let Some(earlier) = levels.insert(path.text, row.line) {
            findings.push(found(
                row.line,
                path.column,
                format!("{} has a row on line {earlier} already", path.text),
            ));
        }
    }
    for (root, children) in crates(tree) {
        if !levels.contains_key(root.as_str()) {
            findings.push(found(
                table.header.line,
                1,
                format!("levels no {root}: give the crate its row, major or minor"),
            ));
        }
        if critical.contains(root.as_str()) {
            for child in children
                .iter()
                .filter(|child| !levels.contains_key(child.as_str()))
            {
                findings.push(found(
                    table.header.line,
                    1,
                    format!("levels no {child}, a module of {root}, which holds critical code: give it its own row"),
                ));
            }
        }
    }
    findings
}

/// A README with a table of levels of `rows`, over a tree of two crates.
macro_rules! case {
    ($name:expr, $rows:expr) => {
        Case {
            name: $name,
            files: &[
                ("CONTRIBUTING.md", super::pages::RULEBOOK),
                (
                    "docs/specification/README.md",
                    concat!(
                        "# The specification\n\n| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n",
                        $rows
                    ),
                ),
                ("docs/decisions/0019-the-vault-sealed-whole.md", "# 0019\n"),
                ("docs/QUESTIONS.md", "| Q-115 | the vault at boot |\n"),
                (
                    "docs/specification/vault.md",
                    "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                     | --- | --- | --- | --- | --- | --- | --- |\n\
                     | REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115 | in force | security | critical | test: partition |\n",
                ),
                ("crates/atomos-vault/Cargo.toml", ""),
                ("crates/atomos-vault/src/lib.rs", ""),
                ("crates/atomos-vault/src/seal.rs", ""),
                ("crates/atomos-vault/src/seal.proptest-regressions", "cc 0\n"),
                ("crates/atomos-vault/src/wire/mod.rs", ""),
                ("crates/atomos-vault/tests/sealed.rs", ""),
                ("crates/atomos-tui/Cargo.toml", ""),
                ("crates/atomos-tui/src/lib.rs", ""),
                ("ci/legacy.sh", ""),
            ],
            links: &[],
        }
    };
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "§7a.10",
    holds: "every crate, and every module of a crate with critical code, has its level by path",
    class: Class::Positive,
    spellings: &[crate::Spelling {
        text: "minor",
        unreached: Some(crate::classes::PAGE),
    }],
    set: Set::Lint,
    // Every crate and module has its level by path: an absence over the
    // tree, read against the specification's table.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: &[
        case!(
            "a crate with no row",
            "| crates/atomos-vault/ | major | Q-115 | the vault |\n"
        ),
        case!(
            "a crate critical as a whole",
            concat!(
                "| crates/atomos-vault/ | critical | Q-115 | the vault |\n",
                "| crates/atomos-vault/src/lib.rs | major | Q-115 | x |\n",
                "| crates/atomos-vault/src/seal.rs | major | Q-115 | x |\n",
                "| crates/atomos-vault/src/wire/ | major | Q-115 | x |\n",
                "| crates/atomos-tui/ | minor | Q-115 | x |\n",
            )
        ),
        case!(
            "a crate's src critical as a whole",
            concat!(
                "| crates/atomos-vault/ | major | Q-115 | x |\n",
                "| crates/atomos-vault/src/ | critical | Q-115 | x |\n",
                "| crates/atomos-vault/src/lib.rs | major | Q-115 | x |\n",
                "| crates/atomos-vault/src/seal.rs | major | Q-115 | x |\n",
                "| crates/atomos-vault/src/wire/ | major | Q-115 | x |\n",
                "| crates/atomos-tui/ | minor | Q-115 | x |\n",
            )
        ),
        case!(
            "a module of a crate with critical code levelled by default",
            "| crates/atomos-vault/ | major | Q-115 | x |\n| crates/atomos-vault/src/seal.rs | critical | Q-115 | x |\n| crates/atomos-vault/src/lib.rs | major | Q-115 | x |\n| crates/atomos-tui/ | minor | Q-115 | x |\n"
        ),
        case!(
            "a module of a crate whose critical requirement only the crate's row names, levelled by default",
            "| crates/atomos-vault/ | major | REQ-VAULT-1 | x |\n| crates/atomos-tui/ | minor | Q-115 | x |\n"
        ),
        case!(
            "a module below a requirement its code implements",
            concat!(
                "| crates/atomos-vault/ | major | Q-115 | x |\n",
                "| crates/atomos-vault/src/lib.rs | major | Q-115 | x |\n",
                "| crates/atomos-vault/src/seal.rs | major | REQ-VAULT-1 | x |\n",
                "| crates/atomos-vault/src/wire/ | major | Q-115 | x |\n",
                "| crates/atomos-tui/ | minor | Q-115 | x |\n",
            )
        ),
        case!(
            "a path the tree does not hold",
            "| crates/atomos-vault/ | major | Q-115 | x |\n| crates/atomos-tui/ | minor | Q-115 | x |\n| crates/atomos-vault/src/gone.rs | major | Q-115 | x |\n"
        ),
        case!(
            "a path outside the code",
            "| crates/atomos-vault/ | major | Q-115 | x |\n| crates/atomos-tui/ | minor | Q-115 | x |\n| docs/ | minor | Q-115 | x |\n"
        ),
        case!(
            "a level of no name",
            "| crates/atomos-vault/ | high | Q-115 | x |\n| crates/atomos-tui/ | minor | Q-115 | x |\n"
        ),
        case!(
            "a record not held",
            "| crates/atomos-vault/ | major | Q-999 | x |\n| crates/atomos-tui/ | minor | Q-115 | x |\n"
        ),
        case!(
            "a row of no why",
            "| crates/atomos-vault/ | major | Q-115 | |\n| crates/atomos-tui/ | minor | Q-115 | x |\n"
        ),
        case!(
            "a path twice",
            "| crates/atomos-vault/ | major | Q-115 | x |\n| crates/atomos-tui/ | minor | Q-115 | x |\n| crates/atomos-tui/ | minor | Q-115 | x |\n"
        ),
        case!(
            "a row of two cells",
            "| crates/atomos-vault/ | major | Q-115 | x |\n| crates/atomos-tui/ | minor | Q-115 | x |\n| crates/atomos-tui/src/lib.rs | minor |\n"
        ),
        Case {
            name: "a tree of crates and no README to level them",
            files: &[
                ("crates/atomos-vault/Cargo.toml", ""),
                ("crates/atomos-vault/src/lib.rs", ""),
            ],
            links: &[],
        },
        Case {
            name: "a README with no table of levels",
            files: &[("docs/specification/README.md", "# The specification\n")],
            links: &[],
        },
    ],
    passers: &[case!(
        "every crate levelled, and each module of the crate with critical code",
        concat!(
            "| crates/atomos-vault/ | major | [0019](../decisions/0019-the-vault-sealed-whole.md) | the vault's commands |\n",
            "| crates/atomos-vault/src/lib.rs | major | Q-115 | the crate's surface |\n",
            "| crates/atomos-vault/src/seal.rs | critical | REQ-VAULT-1 | the seal decides whether a changed vault opens |\n",
            "| crates/atomos-vault/src/wire/ | critical | Q-115 | the wire format of the sealed vault |\n",
            "| crates/atomos-vault/src/wire/mod.rs | critical | Q-115 | its reader |\n",
            "| crates/atomos-tui/ | minor | Q-115 | screens |\n",
            "| ci/ | critical | Q-115 | the shell checks, their breakers their depth |\n",
        )
    )],
};

#[cfg(test)]
mod tests {
    use super::{Level, Levels, README};
    use crate::Tree;

    /// Verifies: CONTRIBUTING §7a rule 10 (the table of levels, read).
    /// Technique: equivalence classes of the README -- none; one with no
    /// table of levels; a table whose rows are a level of no name, a row of
    /// no path, and a row that reads. Oracle: the rule's statement -- only
    /// a row of a path and a level's name levels anything.
    #[test]
    fn only_a_row_of_a_path_and_a_named_level_levels_anything() {
        assert_eq!(Levels::read(&Tree::new()), Levels::default());
        let mut tree = Tree::new();
        tree.insert(README, "# The specification\n");
        assert_eq!(Levels::read(&tree), Levels::default());
        tree.insert(
            README,
            "| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
             | crates/a/ | high | case | case |\n\
             |  | critical | case | case |\n\
             | crates/b/ | major | case | case |\n",
        );
        let levels = Levels::read(&tree);
        assert_eq!(levels.of("crates/a/src/x.rs"), None);
        assert_eq!(levels.of(""), None);
        assert_eq!(levels.of("crates/b/src/y.rs"), Some(Level::Major));
    }
}
