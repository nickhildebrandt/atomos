// SPDX-License-Identifier: Apache-2.0

//! C-DEPS-1 (§4): the dependency tables (the owner, 2026-12-20; roadmap
//! M3.101) -- every direct dependency of the workspace and of the fuzz
//! targets judged once, and the page of the two tables written from the
//! locks, the judgements and the licences Cargo's metadata says.
//!
//! Class P, positive: the rows of `ci/dependencies.tsv` are held equal to
//! the direct dependencies the manifests declare, each row to the lock and
//! to the records it cites. What a lock can say -- the version, the crates
//! of ours that use it, what it brings alone and what is beneath it -- is
//! counted onto the page, never written by hand, so no count goes stale.
//! What a person judges is the row: the version judged, the decision
//! records that decide it, the four fields of a decision's paragraph --
//! what it does, why this one, the alternative, the cost to drop it -- its
//! maintainers' health, its pain and what to do. A row judged at another
//! version than the lock's, a record cited that does not name the crate, no
//! record in force among those cited, a pain outside one to five and a
//! standing "remove" are each a finding.
//!
//! The rule reads the index, as the `deps` stage's rules do: the manifests
//! and `Cargo.lock` as Cargo reads them, nothing compiled, nothing fetched.
//! The page needs the licences, which only Cargo's metadata says: `cargo
//! xtask generate dependencies` writes it ([`page`]), and stage 2 holds it
//! to that writing, as every generated file of `ci/generated.tsv` is.
//!
//! Verifies: STD-DEP-08, STD-DEP-09.

mod cases;
mod direct;
mod judgements;
mod page;

use std::collections::{BTreeMap, BTreeSet};

use self::direct::Direct;
use self::judgements::{DECLARED, Judgement, LIST, Recommendation};
use self::page::Line;
use crate::cargo_lock::{self, Graph, Resolved};
use crate::lists::BUILT_SHARE;
use crate::manifests::{self, names};
use crate::records::in_force;
use crate::{Class, Finding, Reach, Rule, Set, Tree};

/// The rule's id.
const ID: &str = "C-DEPS-1";

/// The page `cargo xtask generate dependencies` writes.
pub const PAGE: &str = page::PAGE;

/// The licence each package declares, by its name and its version, as
/// Cargo's metadata reads its manifest: the page's licence column.
pub type Licences = BTreeMap<(String, String), String>;

/// The decisions' directory.
const DECISIONS: &str = "docs/decisions/";

/// The roadmap, whose rows carry an update or a replacement.
const ROADMAP: &str = atomos_roadmap::PATH;

/// The places the rule reads.
const PLACES: &[&str] = &[
    manifests::ROOT,
    direct::LOCK,
    "crates/",
    direct::FUZZ,
    direct::FUZZ_LOCK,
    LIST,
    DECISIONS,
    ROADMAP,
];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}4",
    holds: "every direct dependency has its judgement in ci/dependencies.tsv and every row a \
            direct dependency, judged at the version the lock resolves, decided by a record in \
            force that names it, with a pain of one to five and no standing removal",
    // Two declarations of one set held equal, each row to the lock and the
    // records (decision 0279's class P).
    class: Class::Positive,
    spellings: &[crate::Spelling {
        text: "workspace",
        unreached: Some(crate::classes::CARGO),
    }],
    set: Set::Deps,
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: cases::BREAKERS,
    passers: cases::PASSERS,
};

/// A finding of the rule at `line` of `path`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// A decision record: its file's name under `docs/decisions/` and its
/// text, by its number.
type Records = BTreeMap<String, (String, String)>;

/// What the rule and the page read of a tree.
#[derive(Debug)]
struct Read {
    /// The direct dependencies.
    direct: Vec<Direct>,
    /// The fuzz targets' package name.
    fuzz: String,
    /// What each direct dependency resolves to, where its lock holds it.
    resolved: BTreeMap<String, Resolved>,
    /// The judgements, in the list's order; none where it is not there.
    judgements: Vec<Judgement>,
    /// The decision records.
    records: Records,
}

/// What keeps the tables from being read.
#[derive(Debug)]
enum Unread {
    /// The rule's own findings: the workspace's lock is not there, or a
    /// lock is none Cargo writes.
    Ours(Vec<Finding>),
    /// The root manifest that names the members is no TOML: §5's finding,
    /// said by the generator, which cannot write without it, and not by
    /// the rule, so one cause is said once.
    Root(Finding),
}

impl Unread {
    /// What it says.
    fn findings(self) -> Vec<Finding> {
        match self {
            Self::Ours(found) => found,
            Self::Root(found) => vec![found],
        }
    }
}

/// The lock at `path` as a graph: empty where the tree has none, a
/// finding where the workspace's reader of a lock refuses it.
fn graph_of(tree: &Tree, path: &str) -> Result<Graph, Finding> {
    match Graph::of(tree, path) {
        None => Ok(Graph::default()),
        Some(Ok(graph)) => Ok(graph),
        Some(Err((line, message))) => Err(finding(
            path,
            line,
            format!("{message}, and the dependency tables count from it"),
        )),
    }
}

/// What the rule reads of `tree`.
///
/// # Errors
///
/// The workspace's lock is not there, or Cargo writes no such lock; the root
/// manifest that names the members is no TOML.
fn read(tree: &Tree) -> Result<Read, Unread> {
    if tree.file(direct::LOCK).is_none() {
        return Err(Unread::Ours(vec![finding(
            direct::LOCK,
            0,
            "Cargo.lock is not there, and the dependency tables count from it: a check with \
             nothing to read holds nothing (§10)"
                .to_owned(),
        )]));
    }
    let (workspace, fuzz_graph) = match (
        graph_of(tree, direct::LOCK),
        graph_of(tree, direct::FUZZ_LOCK),
    ) {
        (Ok(workspace), Ok(fuzz)) => (workspace, fuzz),
        (workspace, fuzz) => {
            return Err(Unread::Ours(
                [workspace.err(), fuzz.err()]
                    .into_iter()
                    .flatten()
                    .collect(),
            ));
        }
    };
    let Some((direct, fuzz)) = direct::direct(tree) else {
        return Err(Unread::Root(finding(
            manifests::ROOT,
            0,
            "Cargo.toml is no TOML, and the dependency tables read the members it names".to_owned(),
        )));
    };
    let resolved = direct
        .iter()
        .filter_map(|dependency| {
            let lock = if dependency.of_the_workspace(&fuzz) {
                &workspace
            } else {
                &fuzz_graph
            };
            lock.resolved(&dependency.name)
                .map(|resolved| (dependency.name.clone(), resolved))
        })
        .collect();
    let judgements = tree
        .file(LIST)
        .map_or_default(|bytes| judgements::read(&String::from_utf8_lossy(bytes)));
    // Two records of one number are C-DOCS's to say; the first by its
    // file's name is the one cited, whatever order the tree is read in.
    let mut records = Records::new();
    for (path, bytes) in tree.under(&[DECISIONS]) {
        let Some((number, file)) = path.strip_prefix(DECISIONS).and_then(|file| {
            let number = file.split_once('-')?.0;
            (number.len() == 4 && number.bytes().all(|byte| byte.is_ascii_digit()))
                .then_some((number, file))
        }) else {
            continue;
        };
        // The tree is read in its paths' order: the first file of a number
        // is kept.
        records
            .entry(number.to_owned())
            .or_insert_with(|| (file.to_owned(), String::from_utf8_lossy(bytes).into_owned()));
    }
    Ok(Read {
        direct,
        fuzz,
        resolved,
        judgements,
        records,
    })
}

/// The page of `read`.
fn written(read: &Read, licences: &Licences) -> String {
    let judged: BTreeMap<&str, &Judgement> = read
        .judgements
        .iter()
        .map(|judgement| (judgement.name.as_str(), judgement))
        .collect();
    let (mut linked, mut development) = (Vec::new(), Vec::new());
    for dependency in &read.direct {
        let judgement = judged.get(dependency.name.as_str()).copied();
        let line = Line {
            name: &dependency.name,
            users: dependency
                .users
                .iter()
                .map(|(user, kinds)| (user.as_str(), kinds.iter().copied().collect()))
                .collect(),
            resolved: read.resolved.get(&dependency.name),
            licence: licence(
                &dependency.name,
                read.resolved.get(&dependency.name),
                licences,
            ),
            judgement,
            records: judgement.map_or_else(Vec::new, |judgement| {
                judgement
                    .decisions
                    .iter()
                    .map(|number| {
                        (
                            number.as_str(),
                            read.records.get(number).map(|(file, _)| file.as_str()),
                        )
                    })
                    .collect()
            }),
        };
        if dependency.linked(&read.fuzz) {
            linked.push(line);
        } else {
            development.push(line);
        }
    }
    page::page(linked, development)
}

/// The places the members of the root manifest `root` sit at, each as
/// `[workspace] members` writes it: a `*` in one stands for any one
/// directory's name ([`matches_segment`]). What the rule reads the members
/// by, so that a writer that reads a working tree reads the same
/// manifests. None where `root` is no TOML.
#[must_use]
pub fn member_patterns(root: &str) -> Option<Vec<String>> {
    let root: toml::Table = root.parse().ok()?;
    Some(
        root.get("workspace")
            .and_then(|workspace| workspace.get("members"))
            .and_then(toml::Value::as_array)
            .map_or_else(Vec::new, |members| {
                members
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            }),
    )
}

/// Whether the directory's name `name` is one the segment `pattern` of a
/// member's place names, as the rule expands `[workspace] members`.
#[must_use]
pub fn matches_segment(pattern: &str, name: &str) -> bool {
    manifests::matches(pattern, name)
}

/// The licences `name` declares at the versions it resolves to, each once:
/// `-` where the lock holds it not, `(not declared)` where its metadata
/// says none.
fn licence(name: &str, resolved: Option<&Resolved>, licences: &Licences) -> String {
    let Some(resolved) = resolved else {
        return "-".to_owned();
    };
    let said: BTreeSet<&str> = resolved
        .versions
        .iter()
        .map(|version| {
            licences
                .get(&(name.to_owned(), version.clone()))
                .map_or("(not declared)", String::as_str)
        })
        .collect();
    said.into_iter().collect::<Vec<_>>().join("; ")
}

/// The page of the dependency tables, `docs/dependencies.md`, as the
/// locks, the manifests and the judgements of `tree` and `licences` write
/// it: what `cargo xtask generate dependencies` writes, and what stage 2
/// holds the page to. A dependency without a judgement is written as not
/// judged.
///
/// # Errors
///
/// What keeps it from being written: the workspace's lock is not there, a
/// lock or the root manifest is no TOML -- each a finding.
pub fn page(tree: &Tree, licences: &Licences) -> Result<String, Vec<Finding>> {
    read(tree)
        .map(|read| written(&read, licences))
        .map_err(Unread::findings)
}

/// The findings of one judgement against the dependency it judges.
fn judged(
    judgement: &Judgement,
    resolved: Option<&Resolved>,
    records: Option<&Records>,
    rows: &BTreeMap<String, Option<String>>,
) -> Vec<Finding> {
    let mut found = Vec::new();
    let at = |message: String| finding(LIST, judgement.line, message);
    let name = &judgement.name;
    for version in resolved
        .into_iter()
        .flat_map(|resolved| resolved.versions.iter())
    {
        let key = cargo_lock::compatible(version).unwrap_or_else(|| version.clone());
        if key != judgement.judged {
            found.push(at(format!(
                "{name} is judged at {} and the lock resolves {version}: judge it again at the \
                 version it is, and write {key}",
                judgement.judged
            )));
        }
    }
    if judgement.pain().is_none() {
        found.push(at(format!(
            "{name}'s pain is `{}`: one, no burden, to five, act now",
            judgement.pain
        )));
    }
    match Recommendation::read(&judgement.recommendation) {
        Err(unrecommended) => {
            found.push(at(format!("{name} {}", atomos_error::said(&unrecommended))));
        }
        Ok(recommendation) => {
            if let Some(row) = recommendation.row() {
                match rows
                    .get(row)
                    .map(|done| done.as_deref().unwrap_or_default().parse::<u32>())
                {
                    None => found.push(at(format!(
                        "{name}'s recommendation names {row}, which the roadmap does not hold: \
                         name the row that carries the work"
                    ))),
                    Some(Ok(share)) if share >= BUILT_SHARE => found.push(at(format!(
                        "{name}'s recommendation names {row}, which is built ({share} %): the \
                         work is done -- judge it again as it now stands, or name the row that \
                         still carries it"
                    ))),
                    Some(_) => {}
                }
            }
        }
    }
    let (mut decided, cited) = (false, found.len());
    for number in records.map_or(&[][..], |_| judgement.decisions.as_slice()) {
        match records.and_then(|records| records.get(number)) {
            None => found.push(at(format!(
                "{name} cites the decision `{number}`, which docs/decisions/ does not hold: cite \
                 a record by its four digits"
            ))),
            Some((file, text)) if !names(text, name) => found.push(at(format!(
                "{name} cites docs/decisions/{file}, which does not name it: cite the record whose \
                 paragraph decides it -- what it does, why this one, the alternative, the cost to \
                 drop it"
            ))),
            Some((_, text)) => decided |= in_force(text),
        }
    }
    // A proposed record decides nothing (the coordinator, 2026-12-24): a
    // row no record in force decides is a debt until one does.
    if records.is_some() && !decided && !judgement.debt && found.len() == cited {
        found.push(at(format!(
            "{name} is decided by no record in force -- each it cites is proposed, superseded \
             or withdrawn: cite an accepted record whose paragraph decides it, or carry the row \
             as a debt (until:, row:) until one does"
        )));
    }
    found
}

/// C-DEPS-1: every place of `tree` that breaks it.
fn check(tree: &Tree) -> Vec<Finding> {
    let read = match read(tree) {
        Ok(read) => read,
        Err(Unread::Ours(found)) => return found,
        Err(Unread::Root(_)) => return Vec::new(),
    };
    let Some(list) = tree.file(LIST).map(String::from_utf8_lossy) else {
        return vec![finding(
            LIST,
            0,
            "ci/dependencies.tsv is not there, and every direct dependency is judged in it \
             (roadmap M3.101)"
                .to_owned(),
        )];
    };
    if !judgements::declares(&list) {
        return vec![finding(
            LIST,
            0,
            format!(
                "ci/dependencies.tsv does not declare the columns the dependency tables read: \
                 write `{}`",
                DECLARED.replace('\t', "<tab>")
            ),
        )];
    }
    rowed(tree, &read, &list)
}

/// The findings of the list `list`'s rows against the direct dependencies
/// of `read`.
fn rowed(tree: &Tree, read: &Read, list: &str) -> Vec<Finding> {
    let mut found = Vec::new();
    // Without any record, the one cause is said once, for the list.
    let records = if read.records.is_empty() {
        if !read.judgements.is_empty() {
            found.push(finding(
                DECISIONS,
                0,
                "docs/decisions/ holds no record, and every judgement cites the records that \
                 decide it"
                    .to_owned(),
            ));
        }
        None
    } else {
        Some(&read.records)
    };
    let rows = tree
        .file(ROADMAP)
        .map_or_default(|bytes| atomos_roadmap::done(&String::from_utf8_lossy(bytes)));
    let direct: BTreeMap<&str, &Direct> = read
        .direct
        .iter()
        .map(|dependency| (dependency.name.as_str(), dependency))
        .collect();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for judgement in &read.judgements {
        let name = judgement.name.as_str();
        if !seen.insert(name) {
            found.push(finding(
                LIST,
                judgement.line,
                format!("{name} is judged twice: keep one row"),
            ));
        }
        if direct.contains_key(name) {
            found.extend(judged(judgement, read.resolved.get(name), records, &rows));
        } else {
            found.push(finding(
                LIST,
                judgement.line,
                format!(
                    "{name} is judged, and no crate of the workspace and not the fuzz targets \
                     depend on it: take its row out with the dependency"
                ),
            ));
        }
    }
    let named = judgements::named(list);
    for dependency in &read.direct {
        if !named.contains(dependency.name.as_str()) {
            let users: Vec<&str> = dependency.users.keys().map(String::as_str).collect();
            found.push(finding(
                LIST,
                0,
                format!(
                    "{}, a direct dependency of {}, has no row: judge it -- the version, the \
                     deciding record, what it does, why this one, the alternative, the cost to \
                     drop it, its health, its pain and what to do (CONTRIBUTING §4)",
                    dependency.name,
                    users.join(", ")
                ),
            ));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::cases::WRITTEN;
    use super::cases::{BREAKERS, PASSERS};
    use super::judgements::Judgement;
    use super::{Licences, check, judged, page};
    use crate::Tree;
    use crate::cargo_lock::Resolved;

    /// Verifies: REQ-DEP-20. Technique: boundary (a version of no
    /// `major.minor.patch` shape in a lock). Oracle: specification -- a
    /// judgement holds only where it names the version the lock resolves;
    /// one Cargo cannot count compatibility for is compared as written.
    #[test]
    fn a_version_of_no_semver_shape_is_compared_as_it_is_written() {
        let judgement = Judgement {
            line: 3,
            name: "x".to_owned(),
            judged: "1".to_owned(),
            decisions: vec!["0001".to_owned()],
            what: "w".to_owned(),
            alternative: "a".to_owned(),
            cost: "c".to_owned(),
            health: "h".to_owned(),
            pain: "1".to_owned(),
            recommendation: "keep".to_owned(),
            why: "y".to_owned(),
            debt: false,
        };
        let resolved = |version: &str| Resolved {
            versions: BTreeSet::from([version.to_owned()]),
            unique: 1,
            transitive: 0,
        };
        // Decided by a record in force, so the version is the one cause.
        let records = BTreeMap::from([(
            "0001".to_owned(),
            (
                "0001-x.md".to_owned(),
                "# 0001 -- x\n\n**Date:** 2026-12-24 \u{b7} **Status:** accepted\n".to_owned(),
            ),
        )]);
        let found = judged(
            &judgement,
            Some(&resolved("1.x")),
            Some(&records),
            &BTreeMap::new(),
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].line, 3);
        assert!(
            found[0].message.contains("and the lock resolves 1.x"),
            "{found:?}"
        );
        assert!(found[0].message.ends_with("write 1.x"), "{found:?}");
        let held = judged(
            &judgement,
            Some(&resolved("1.9.0")),
            Some(&records),
            &BTreeMap::new(),
        );
        assert_eq!(held, Vec::new());
    }

    /// Verifies: REQ-DEP-19, REQ-DEP-20. Technique: exhaustive over the
    /// rule's failure kinds, by fault injection. Oracle: specification --
    /// each breaker is found once for the condition it names, at the line
    /// the condition is.
    #[test]
    fn each_breaker_is_found_for_the_condition_it_names() {
        let expected: &[(&str, &[&str])] = &[
            ("a direct dependency without a row", &["has no row"]),
            ("a row of no dependency", &["is judged, and no crate"]),
            ("a dependency judged twice", &["is judged twice"]),
            (
                "a judgement of another version than the lock's",
                &["is judged at 1 and the lock resolves 2.0.1"],
            ),
            ("a standing removal", &["is judged `remove`"]),
            ("a pain outside one to five", &["pain is `6`"]),
            (
                "a recommendation of no form",
                &["recommends `replace soon`"],
            ),
            (
                "a row of work the roadmap does not hold",
                &["names M9.99, which the roadmap does not hold"],
            ),
            (
                "a record that does not name the crate, and one not there",
                &["which does not name it", "`0099`, which docs/decisions/"],
            ),
            ("no list", &["ci/dependencies.tsv is not there"]),
            ("no lock", &["Cargo.lock is not there"]),
            ("a lock Cargo does not write", &["is no lock Cargo writes"]),
            ("a list of other columns", &["does not declare the columns"]),
            (
                "a recommendation whose row is built",
                &["names M1.1, which is built (90 %)"],
            ),
            ("no decision record", &["docs/decisions/ holds no record"]),
            (
                "a row no record in force decides",
                &["is decided by no record in force"],
            ),
        ];
        assert_eq!(BREAKERS.len(), expected.len(), "a breaker each");
        for (breaker, (name, said)) in BREAKERS.iter().zip(expected) {
            assert_eq!(breaker.name, *name);
            let found = check(&breaker.tree());
            assert_eq!(found.len(), said.len(), "{name}: {found:?}");
            for (finding, said) in found.iter().zip(*said) {
                assert!(finding.message.contains(said), "{name}: {finding:?}");
            }
        }
        for passer in PASSERS {
            assert_eq!(check(&passer.tree()), Vec::new(), "{}", passer.name);
        }
    }

    /// Verifies: REQ-DEP-19. Technique: partition (a dependency whose
    /// licence the metadata says, and one it says none of). Oracle:
    /// specification -- the page M3.101 asks, each table's rows from the
    /// lock and the list, each licence from the metadata.
    #[test]
    fn the_page_is_written_from_the_lock_the_list_and_the_licences() {
        let tree = PASSERS[0].tree();
        let licences = Licences::from([(
            ("x".to_owned(), "2.0.1".to_owned()),
            "MIT OR Apache-2.0".to_owned(),
        )]);
        let written = page(&tree, &licences).expect("a page");
        assert_eq!(written, WRITTEN);
    }

    /// Verifies: REQ-DEP-19, REQ-DEP-20. Technique: boundary (two records
    /// of one number; a dependency the lock does not hold; a tree with no
    /// dependency, no row and no record). Oracle: specification -- the first
    /// record by its file's name is the one cited, a dependency the lock
    /// does not hold has no version and no licence, and with nothing to
    /// judge no record is asked for.
    #[test]
    fn edges_of_the_records_the_lock_and_an_empty_list() {
        let passed = PASSERS[0].tree();
        let mut tree = Tree::new();
        for (path, bytes) in passed.under(&[""]) {
            tree.insert(path, bytes);
        }
        tree.insert("docs/decisions/0001-z-later.md", "# 0001 -- z\n");
        tree.insert(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\n\n[dependencies]\nx = { workspace = true }\n\
             unlocked = \"1\"\n",
        );
        let written = page(&tree, &Licences::new()).expect("a page");
        assert!(
            written.contains("| [0001](decisions/0001-x.md) |"),
            "{written}"
        );
        assert!(
            written.contains("| `unlocked` | - | - | a | - | - |"),
            "{written}"
        );
        let mut empty = Tree::new();
        for (path, text) in [
            ("Cargo.toml", "[workspace]\nmembers = []\n"),
            ("Cargo.lock", "version = 4\n"),
            (
                super::LIST,
                "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\t\
                 health\tpain\trecommendation\twhy\n",
            ),
        ] {
            empty.insert(path, text);
        }
        assert_eq!(check(&empty), Vec::new());
    }

    /// Verifies: REQ-DEP-19. Technique: fault injection (the
    /// root manifest no TOML; a row out of the list's form). Oracle:
    /// specification -- one cause, one finding: each is another rule's
    /// (§5's, C-LISTS-1's), so this rule says nothing, and the generator,
    /// which cannot write without the root manifest, says why.
    #[test]
    fn another_rule_s_cause_is_said_by_that_rule_alone() {
        let passed = PASSERS[0].tree();
        let with = |path: &str, text: &str| {
            let mut tree = Tree::new();
            for (place, bytes) in passed.under(&[""]) {
                tree.insert(place, bytes);
            }
            tree.insert(path, text.as_bytes());
            tree
        };
        let unrooted = with("Cargo.toml", "[workspace\n");
        assert_eq!(check(&unrooted), Vec::new());
        let unread = page(&unrooted, &Licences::new()).expect_err("no page");
        assert_eq!(unread.len(), 1);
        assert!(
            unread[0].message.starts_with("Cargo.toml is no TOML"),
            "{unread:?}"
        );
        let list = String::from_utf8_lossy(passed.file(super::LIST).expect("a list"))
            .replace("x\t2\t0001\treads x\t", "x\t2\t0001\t");
        assert_eq!(check(&with(super::LIST, &list)), Vec::new());
    }
}
