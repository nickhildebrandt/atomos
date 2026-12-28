// SPDX-License-Identifier: Apache-2.0

//! C-ORIGIN-1 (§5d rule 47): every crate declares what it is -- `own`,
//! `adopted`, `ported`, `studied` or `generated` -- once, in its manifest,
//! and what is kept of another's code is held to that declaration.
//!
//! Class P, positive: three records of one origin held equal. The manifest's
//! `[package.metadata.atomos.origin]` is the declaration, read by one typed
//! reader, `atomos-cargo`'s (`atomos_cargo::origin::read`), the workspace's
//! one reader of a manifest; a crate of any kind but `own` has an
//! `ATTRIBUTION.md` whose head, the one template's table, names the same upstreams with the
//! same source, version, followed version and licence; an adopted crate's
//! file list names every file of its `src/` -- against the upstream file it
//! follows, or as atomos's own -- and, over every crate that adopts one
//! upstream, the upstream files listed are exactly those
//! `ci/adopted/<upstream>.sha256` keeps, no file listed by two crates. What
//! of an upstream was not taken is said too, and why: its units at the
//! version followed -- of a crate the files and directories of its `src/`,
//! of another project those its code is cut from, each by its path from the
//! upstream's root, as `ci/adopted/<upstream>.units` records them so that
//! the rule reads no network -- are each either followed, holding a kept
//! file, or in one adopting crate's `## Not taken`, never both. A crate that
//! declares nothing, an upstream declared two ways, a file of `src/` in no
//! line, a unit neither followed nor said not taken, a kept file or a unit
//! outside its upstream's root, and a record of `ci/adopted/` of no adopted
//! upstream are each a finding: the record agrees with itself both ways,
//! from the crates to the kept files and back.
//!
//! What adopted code follows is a fact of its manifests alone: [`adoptions`]
//! derives the register the CI's driver judges the advisories of and the
//! watch reads (decision 0125 §6, as amended on 2026-12-24); no list is kept
//! beside the manifests.
//!
//! Verifies: REQ-CI-634, REQ-CI-635, REQ-CI-636.

mod attribution;
mod cases;
pub mod sums;
pub mod units;

use std::collections::{BTreeMap, BTreeSet};

use atomos_cargo::origin::{Kind, Origin, TABLE, Upstream};

use crate::manifests::crate_manifests;
use crate::{Class, Finding, Reach, Rule, Set, Tree};

/// The rule's id.
const ID: &str = "C-ORIGIN-1";

/// Where the upstream files adopted code follows are kept, a `.sha256` an
/// upstream, beside the upstream's units, a `.units`.
pub const KEPT: &str = "ci/adopted/";

/// The places the rule reads.
const PLACES: &[&str] = &["crates/", KEPT];

/// The register's reader as a program was built from it, each file by its
/// path in the workspace: this module ([`adoptions`]), the declaration's
/// reader in `atomos-cargo` with the TOML statements it reads by, and the records of kept files and of units the driver reads
/// with it. A program that derives the register holds them, so that it can
/// say whether a checkout's reader is the one it was built from
/// (`atomos_ci::schedule::CODE`); the rule's own parts -- the attribution,
/// the cases, the tree it walks -- derive nothing of the register.
pub const SOURCES: [(&str, &[u8]); 5] = [
    (
        "crates/atomos-conformance/src/origin/mod.rs",
        include_bytes!("mod.rs"),
    ),
    atomos_cargo::origin::SOURCES[0],
    atomos_cargo::origin::SOURCES[1],
    (
        "crates/atomos-conformance/src/origin/sums.rs",
        include_bytes!("sums.rs"),
    ),
    (
        "crates/atomos-conformance/src/origin/units.rs",
        include_bytes!("units.rs"),
    ),
];

/// An upstream an adopted crate follows, as the crate's manifest declares
/// it: a row of the register derived from the manifests.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Adoption {
    /// The adopting crate's directory, from the repository's root:
    /// `crates/atomos-syscall`.
    pub directory: String,
    /// The upstream.
    pub upstream: Upstream,
}

/// Why the register could not be derived from the manifests: a manifest
/// whose origin could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the origin {manifest} declares could not be read")]
pub struct Error {
    /// The manifest.
    pub manifest: String,
    /// Why.
    #[source]
    pub error: atomos_cargo::origin::Error,
}

/// The register of adopted code: every upstream every adopted crate of
/// `manifests` -- each a member manifest's path from the repository's root,
/// `crates/<crate>/Cargo.toml`, and its text -- declares, by directory and
/// in the order the manifest declares them.
///
/// # Errors
///
/// [`Error`]: a manifest whose origin cannot be read, a manifest that is
/// no TOML among them.
pub fn adoptions<'a>(
    manifests: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<Vec<Adoption>, Error> {
    let mut register = Vec::new();
    for (manifest, text) in manifests {
        let origin = atomos_cargo::origin::read(text).map_err(|error| Error {
            manifest: manifest.to_owned(),
            error,
        })?;
        if origin.kind() == Kind::Adopted {
            let directory = manifest.strip_suffix("/Cargo.toml").unwrap_or(manifest);
            register.extend(origin.upstreams().iter().map(|upstream| Adoption {
                directory: directory.to_owned(),
                upstream: upstream.clone(),
            }));
        }
    }
    register.sort();
    Ok(register)
}

/// A finding of the rule at `path`, line `line`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// The line of `manifest`'s text that opens the origin's table, or nought.
fn declared_on(tree: &Tree, manifest: &str) -> usize {
    tree.file(manifest)
        .map(String::from_utf8_lossy)
        .and_then(|text| {
            text.lines()
                .position(|line| {
                    line.split('#').next().unwrap_or_default().trim() == format!("[{TABLE}]")
                })
                .map(|index| index + 1)
        })
        .unwrap_or(0)
}

/// The head row the manifest's `upstream` asks for, cell by cell.
fn head_row(upstream: &Upstream) -> Vec<String> {
    vec![
        upstream.name().to_owned(),
        upstream.source().to_string(),
        upstream.version().to_owned(),
        upstream
            .follows()
            .unwrap_or(attribution::NOTHING_FOLLOWED)
            .to_owned(),
        upstream.licence().to_owned(),
    ]
}

/// The parts of its upstreams one adopted crate names -- the files it
/// follows, or the units it did not take: by upstream, each path with the
/// line of `ATTRIBUTION.md` it is on.
type Parts = BTreeMap<String, BTreeMap<String, usize>>;

/// An adopted crate's record, as the cross-crate checks read it.
struct Adopted<'a> {
    /// Its manifest.
    manifest: &'a str,
    /// Its `ATTRIBUTION.md`.
    attribution: String,
    /// Its upstreams.
    upstreams: Vec<Upstream>,
    /// The upstream files it lists.
    listed: Parts,
    /// The units of its upstreams it says it did not take.
    untaken: Parts,
}

/// C-ORIGIN-1 over `tree`.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let mut adopted = Vec::new();
    let mut ported = Vec::new();
    for manifest in crate_manifests(tree) {
        let text = tree.file(manifest).map_or_default(String::from_utf8_lossy);
        let origin = match atomos_cargo::origin::read(&text) {
            Ok(origin) => origin,
            // A manifest the workspace's TOML statements cannot place is
            // §5's finding where it is no TOML, and else refused by the
            // cache epochs, which read every member's with the same
            // statements (`atomos_epoch::workspace`).
            Err(atomos_cargo::origin::Error::Toml(_)) => continue,
            Err(error) => {
                found.push(finding(
                    manifest,
                    declared_on(tree, manifest),
                    atomos_error::said(&error),
                ));
                continue;
            }
        };
        if origin.kind() == Kind::Own {
            continue;
        }
        if origin.kind() == Kind::Ported {
            held_description(tree, manifest, &origin, &mut found);
            ported.push((manifest, origin.upstreams().to_vec()));
        }
        let directory = manifest.strip_suffix("/Cargo.toml").unwrap_or(manifest);
        let path = format!("{directory}/ATTRIBUTION.md");
        let Some(text) = tree.file(&path).map(String::from_utf8_lossy) else {
            if origin.kind() == Kind::Adopted {
                adopted.push(Adopted {
                    manifest,
                    attribution: path.clone(),
                    upstreams: origin.upstreams().to_vec(),
                    listed: Parts::new(),
                    untaken: Parts::new(),
                });
            }
            found.push(finding(
                manifest,
                declared_on(tree, manifest),
                format!(
                    "{path} is missing: {} code says where it comes from, its head the upstreams \
                     this manifest declares",
                    origin.kind()
                ),
            ));
            continue;
        };
        let read = attribution::template(&text);
        held_head(&path, &origin, &read, &mut found);
        if origin.kind() == Kind::Adopted {
            let listed = held_files(tree, directory, &path, &origin, &read, &mut found);
            let untaken = held_untaken(&path, &origin, &read, &mut found);
            adopted.push(Adopted {
                manifest,
                attribution: path,
                upstreams: origin.upstreams().to_vec(),
                listed,
                untaken,
            });
        }
    }
    held_kept(tree, &adopted, &mut found);
    held_families(tree, &ported, &mut found);
    found
}

/// The description of the ported crate `manifest`, held to say no release
/// of an upstream `origin` declares: the point a port follows is its
/// declaration's alone (§5d rule 47), so that no second copy of it -- "GNOME
/// Weather 50.0's days" beside a commit followed -- is left behind when the
/// point moves. A release is said where an upstream's title stands before a
/// digit.
fn held_description(tree: &Tree, manifest: &str, origin: &Origin, found: &mut Vec<Finding>) {
    let read = crate::manifests::toml_of(tree, manifest, ID).ok();
    let Some(description) = read
        .as_ref()
        .and_then(|table| table.get("package")?.get("description")?.as_str())
    else {
        return;
    };
    for title in origin.upstreams().iter().filter_map(Upstream::title) {
        let said = description.match_indices(title).any(|(at, _)| {
            let after = &description.as_bytes()[at + title.len()..];
            matches!(after, [b' ', digit, ..] if digit.is_ascii_digit())
        });
        if said {
            found.push(finding(
                manifest,
                0,
                format!(
                    "the description says a release of {title}: the point a port follows is its \
                     declaration's alone, never a second copy that stays behind when it moves"
                ),
            ));
        }
    }
}

/// The titles of every ported upstream, `ported`, held together with their
/// families (§5d rule 47): a title that begins with the name of a family
/// some port declares -- "GNOME Weather" -- is that family's app, and its
/// upstream declares that family.
fn held_families(tree: &Tree, ported: &[(&str, Vec<Upstream>)], found: &mut Vec<Finding>) {
    let families: BTreeSet<&str> = ported
        .iter()
        .flat_map(|(_, upstreams)| upstreams.iter().filter_map(Upstream::family))
        .collect();
    for (manifest, upstreams) in ported {
        for upstream in upstreams {
            let first = upstream
                .title()
                .and_then(|title| title.split_once(' '))
                .map(|(first, _)| first);
            if let Some(first) = first
                && families.contains(first)
                && upstream.family() != Some(first)
            {
                found.push(finding(
                    manifest,
                    declared_on(tree, manifest),
                    format!(
                        "{}'s title begins with the family {first}, which it does not declare: \
                         a title that begins with a family's name is that family's app, and \
                         says it as its family",
                        upstream.name()
                    ),
                ));
            }
        }
    }
}

/// The head of the `ATTRIBUTION.md` at `path`, `read`, held to `origin`.
fn held_head(
    path: &str,
    origin: &Origin,
    read: &attribution::Attribution,
    found: &mut Vec<Finding>,
) {
    let wanted: Vec<Vec<String>> = origin.upstreams().iter().map(head_row).collect();
    let said = |row: &[String]| row.join(" | ");
    let Some(head) = &read.head else {
        let (line, why) = read.columns.as_ref().map_or_else(
            || (0, "has no table".to_owned()),
            |(columns, line)| (*line, format!("has the columns {}", said(columns))),
        );
        found.push(finding(
            path,
            line,
            format!(
                "{why}, not the head of the template, | {} |, whose rows are the manifest's \
                 upstreams: {}",
                attribution::COLUMNS.join(" | "),
                wanted
                    .iter()
                    .map(|row| format!("| {} |", said(row)))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
        ));
        return;
    };
    for (index, row) in head.iter().enumerate() {
        match wanted.get(index) {
            Some(wanted) if row.cells == *wanted => {}
            Some(wanted) => found.push(finding(
                path,
                row.line,
                format!(
                    "the head says | {} |, the manifest's upstream {} | {} |",
                    said(&row.cells),
                    index + 1,
                    said(wanted)
                ),
            )),
            None => found.push(finding(
                path,
                row.line,
                format!(
                    "the head says | {} |, which the manifest declares no upstream of",
                    said(&row.cells)
                ),
            )),
        }
    }
    for wanted in wanted.iter().skip(head.len()) {
        found.push(finding(
            path,
            0,
            format!(
                "the head lacks the manifest's upstream | {} |",
                said(wanted)
            ),
        ));
    }
}

/// The file list of the adopted crate at `directory`, `read` from its
/// `ATTRIBUTION.md` at `path`, held to the crate's `src/` and to `origin`'s
/// upstreams: what it lists of each upstream.
fn held_files(
    tree: &Tree,
    directory: &str,
    path: &str,
    origin: &Origin,
    read: &attribution::Attribution,
    found: &mut Vec<Finding>,
) -> Parts {
    let mut listed = Parts::new();
    for (line, why) in &read.malformed {
        found.push(finding(path, *line, why.clone()));
    }
    let Some(files) = &read.files else {
        found.push(finding(
            path,
            0,
            format!(
                "has no `## {}`: adopted code lists every file of its src/, against the upstream \
                 file it follows or as {}",
                attribution::FILES,
                attribution::OWN
            ),
        ));
        return listed;
    };
    let source = format!("{directory}/src/");
    let sources: BTreeSet<String> = tree
        .under(&[source.as_str()])
        .map(|(file, _)| file[directory.len() + 1..].to_owned())
        .collect();
    let mut followed = BTreeSet::new();
    let mut own = BTreeMap::new();
    for line in files {
        if !sources.contains(&line.file) {
            found.push(finding(
                path,
                line.line,
                format!(
                    "names {}, which is no file of {directory}'s src/",
                    line.file
                ),
            ));
        }
        match &line.upstream {
            None => {
                own.insert(line.file.clone(), line.line);
            }
            Some((name, upstream_path)) => {
                if origin
                    .upstreams()
                    .iter()
                    .all(|upstream| upstream.name() != name)
                {
                    found.push(finding(
                        path,
                        line.line,
                        format!("names {name}, which is no upstream the manifest declares"),
                    ));
                }
                followed.insert(line.file.clone());
                listed
                    .entry(name.clone())
                    .or_default()
                    .entry(upstream_path.clone())
                    .or_insert(line.line);
            }
        }
    }
    for (file, line) in own.iter().filter(|(file, _)| followed.contains(*file)) {
        found.push(finding(
            path,
            *line,
            format!(
                "names {file} as {} and as following an upstream file",
                attribution::OWN
            ),
        ));
    }
    for file in sources
        .iter()
        .filter(|file| !followed.contains(*file) && !own.contains_key(*file))
    {
        found.push(finding(
            path,
            0,
            format!(
                "lists no line of {directory}/{file}: name the upstream file it follows, or {} if \
                 no line of it was translated",
                attribution::OWN
            ),
        ));
    }
    listed
}

/// What the adopted crate's `ATTRIBUTION.md` at `path`, `read`, says it did
/// not take, each of an upstream of `origin`: by upstream, each unit with
/// its line.
fn held_untaken(
    path: &str,
    origin: &Origin,
    read: &attribution::Attribution,
    found: &mut Vec<Finding>,
) -> Parts {
    let mut untaken = Parts::new();
    for line in &read.not_taken {
        if origin
            .upstreams()
            .iter()
            .all(|upstream| upstream.name() != line.upstream)
        {
            found.push(finding(
                path,
                line.line,
                format!(
                    "says {} was not taken, which is no upstream the manifest declares",
                    line.upstream
                ),
            ));
        }
        untaken
            .entry(line.upstream.clone())
            .or_default()
            .entry(line.unit.clone())
            .or_insert(line.line);
    }
    untaken
}

/// What the crates that adopt one upstream say of it, by the upstream's
/// path: the `ATTRIBUTION.md` and its line.
type Said<'a> = BTreeMap<&'a str, (&'a str, usize)>;

/// The paths of `upstream` that `said`, by `crate_`'s `ATTRIBUTION.md`, are
/// added to `of`; a path another crate said already is a finding, `what` it
/// was said as.
fn said_once<'a>(
    crate_: &'a Adopted<'a>,
    upstream: &str,
    said: Option<&'a BTreeMap<String, usize>>,
    of: &mut Said<'a>,
    what: &str,
    found: &mut Vec<Finding>,
) {
    for (path, line) in said.into_iter().flatten() {
        if let Some((other, _)) = of.get(path.as_str()) {
            found.push(finding(
                &crate_.attribution,
                *line,
                format!(
                    "lists {upstream}:{path}{what}, which {other} lists too: each part of an \
                     upstream is said by one crate"
                ),
            ));
        } else {
            of.insert(path, (&crate_.attribution, *line));
        }
    }
}

/// The kept upstream files of `ci/adopted/`, held to what the adopted
/// crates declare and list: one declaration an upstream, its `.sha256`
/// there, the files every crate that adopts it lists exactly those it
/// keeps, none listed twice; its `.units` there, each unit followed or said
/// not taken by one crate; and no record of no adopted upstream.
fn held_kept(tree: &Tree, adopted: &[Adopted<'_>], found: &mut Vec<Finding>) {
    let mut first: BTreeMap<&str, (&Upstream, &str)> = BTreeMap::new();
    let mut lists: BTreeMap<&str, Said<'_>> = BTreeMap::new();
    let mut untaken: BTreeMap<&str, Said<'_>> = BTreeMap::new();
    for crate_ in adopted {
        for upstream in &crate_.upstreams {
            match first.get(upstream.name()) {
                Some((declared, by)) if *declared != upstream => found.push(finding(
                    crate_.manifest,
                    0,
                    format!(
                        "declares {upstream}, which {by} declares as {declared}: one upstream, one \
                         declaration"
                    ),
                )),
                Some(_) => {}
                None => {
                    first.insert(upstream.name(), (upstream, crate_.manifest));
                }
            }
            said_once(
                crate_,
                upstream.name(),
                crate_.listed.get(upstream.name()),
                lists.entry(upstream.name()).or_default(),
                "",
                found,
            );
            said_once(
                crate_,
                upstream.name(),
                crate_.untaken.get(upstream.name()),
                untaken.entry(upstream.name()).or_default(),
                " as not taken",
                found,
            );
        }
    }
    for (name, (_, manifest)) in &first {
        let listed = lists.remove(name).unwrap_or_default();
        let kept = held_sums(tree, name, manifest, &listed, found);
        held_units(
            tree,
            name,
            manifest,
            kept.as_ref(),
            &untaken.remove(name).unwrap_or_default(),
            found,
        );
    }
    held_orphans(tree, &first, found);
}

/// The files of upstream `name` that `ci/adopted/<name>.sha256` keeps, held
/// to those the adopting crates list, `listed`: each kept file listed, each
/// listed file kept. `None` where the record is missing or out of its form,
/// each a finding. `manifest` declares the upstream.
fn held_sums(
    tree: &Tree,
    name: &str,
    manifest: &str,
    listed: &Said<'_>,
    found: &mut Vec<Finding>,
) -> Option<BTreeMap<String, sums::Kept>> {
    let sums = format!("{KEPT}{name}.sha256");
    let Some(text) = tree.file(&sums).map(String::from_utf8_lossy) else {
        found.push(finding(
            manifest,
            declared_on(tree, manifest),
            format!("{sums} is missing: the SHA-256 of every file of {name} the code follows"),
        ));
        return None;
    };
    let kept = match sums::read(&text) {
        Ok(kept) => kept,
        Err(error) => {
            found.push(finding(&sums, error.line(), atomos_error::said(&error)));
            return None;
        }
    };
    for (file, sums::Kept { line, .. }) in kept
        .iter()
        .filter(|(file, _)| !listed.contains_key(file.as_str()))
    {
        found.push(finding(
            &sums,
            *line,
            format!("keeps {name}'s {file}, which no adopting crate's ATTRIBUTION.md lists"),
        ));
    }
    for (file, (attribution, line)) in listed.iter().filter(|(file, _)| !kept.contains_key(**file))
    {
        found.push(finding(
            attribution,
            *line,
            format!("lists {name}:{file}, which {sums} does not keep"),
        ));
    }
    Some(kept)
}

/// The units of upstream `name`, as `ci/adopted/<name>.units` records them,
/// held to the files `kept` of it and the units the adopting crates say were
/// `untaken`: every kept file in a unit, every unit followed -- holding a
/// kept file -- or not taken, never both. `manifest` declares the upstream.
fn held_units(
    tree: &Tree,
    name: &str,
    manifest: &str,
    kept: Option<&BTreeMap<String, sums::Kept>>,
    untaken: &Said<'_>,
    found: &mut Vec<Finding>,
) {
    let path = format!("{KEPT}{name}.units");
    let Some(text) = tree.file(&path).map(String::from_utf8_lossy) else {
        found.push(finding(
            manifest,
            declared_on(tree, manifest),
            format!(
                "{path} is missing: every unit of {name} at the version followed, a file or a \
                 directory ending in /, by its path from {name}'s root, one a line -- of a crate \
                 its src/, of another project what the code is cut from"
            ),
        ));
        return;
    };
    let units = match units::read(&text) {
        Ok(units) => units,
        Err(error) => {
            found.push(finding(&path, error.line(), atomos_error::said(&error)));
            return;
        }
    };
    // What is followed is known only from kept files that could be read.
    let Some(kept) = kept else {
        return;
    };
    let mut followed = BTreeSet::new();
    for (file, sums::Kept { line, .. }) in kept {
        match units::holding(&units, file) {
            Some(unit) => {
                followed.insert(unit);
            }
            None => found.push(finding(
                &format!("{KEPT}{name}.sha256"),
                *line,
                format!("keeps {name}'s {file}, which no line of {path} holds"),
            )),
        }
    }
    for (unit, (attribution, line)) in untaken {
        let why = if !units.contains_key(*unit) {
            format!("which is no unit of {path}")
        } else if followed.contains(unit) {
            format!("which holds a file {KEPT}{name}.sha256 keeps")
        } else {
            continue;
        };
        found.push(finding(
            attribution,
            *line,
            format!("lists {name}:{unit} as not taken, {why}"),
        ));
    }
    for (unit, line) in units.iter().filter(|(unit, _)| {
        !followed.contains(unit.as_str()) && !untaken.contains_key(unit.as_str())
    }) {
        found.push(finding(
            &path,
            *line,
            format!(
                "{name}'s {unit} is neither followed nor listed as not taken: an adopted crate says \
                 what of its upstream it did not take, and why, under `## {}`",
                attribution::NOT_TAKEN
            ),
        ));
    }
}

/// Every `.sha256` of [`KEPT`] that keeps the files of no upstream an
/// adopted crate declares, `declared` those upstreams.
fn held_orphans<T>(tree: &Tree, declared: &BTreeMap<&str, T>, found: &mut Vec<Finding>) {
    for (path, _) in tree.under(&[KEPT]) {
        let adopted = path
            .strip_prefix(KEPT)
            .and_then(|file| {
                file.strip_suffix(".sha256")
                    .or_else(|| file.strip_suffix(".units"))
            })
            .is_some_and(|name| declared.contains_key(name));
        if !adopted {
            found.push(finding(
                path,
                0,
                format!(
                    "is no upstream's record: {KEPT} holds a <upstream>.sha256 and a \
                     <upstream>.units for each upstream an adopted crate's manifest declares"
                ),
            ));
        }
    }
}

/// C-ORIGIN-1's rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}5d rule 47",
    holds: "every crate declares its origin in its manifest; a ported crate's description says \
            no release of its upstream, and a title that begins with a family's name declares \
            that family; a crate of any kind but own has an \
            ATTRIBUTION.md whose head is the manifest's upstreams; an adopted crate lists every \
            file of its src/, and the upstream files listed are those ci/adopted/ keeps, each \
            listed once; every unit of an upstream, a path beneath its root, is followed or said \
            not taken, and why",
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: cases::BREAKERS,
    passers: cases::PASSERS,
};

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use atomos_cargo::origin::{self, Kind};
    use proptest::prelude::*;

    use super::{Adoption, Error, adoptions};

    /// A member manifest of `kind` with the upstreams `names`, each a
    /// crates.io release with the fields its kind takes: a checksum for
    /// adopted code alone, a version followed for adopted and ported code
    /// alone, a title and the programs installed for ported code alone.
    fn manifest(kind: Kind, names: &[String]) -> String {
        let mut text = format!(
            "[package]\nname = \"a\"\n\n[package.metadata.atomos.origin]\nkind = \"{}\"\n",
            kind.word()
        );
        let checksum = if kind == Kind::Adopted {
            format!("checksum = \"{}\"\n", "a".repeat(64))
        } else {
            String::new()
        };
        let follows = if kind.follows_upstream() {
            "follows = \"1.0.1\"\n"
        } else {
            ""
        };
        let names_given = if kind == Kind::Ported {
            "binaries = []\ntitle = \"A\"\n"
        } else {
            ""
        };
        for name in names {
            write!(
                text,
                "\n[[package.metadata.atomos.origin.upstream]]\n{names_given}{checksum}{follows}licence = \"MIT\"\nname = \"{name}\"\nsource = \"crates.io\"\nversion = \"1.0.0\"\n"
            )
            .expect("written to a string");
        }
        text
    }

    /// Verifies: REQ-CI-636. Technique: partition. Oracle: specification
    /// (a manifest that declares nothing derives no register).
    #[test]
    fn a_manifest_without_its_declaration_derives_no_register() {
        let absent = adoptions([("crates/a/Cargo.toml", "[package]\nname = \"a\"\n")])
            .expect_err("no declaration");
        assert_eq!(
            absent,
            Error {
                manifest: "crates/a/Cargo.toml".to_owned(),
                error: origin::Error::Absent,
            }
        );
        assert!(
            atomos_error::said(&absent).starts_with(
                "the origin crates/a/Cargo.toml declares could not be read: declares no \
                 [package.metadata.atomos.origin]"
            ),
            "{}",
            atomos_error::said(&absent)
        );
        assert!(matches!(
            adoptions([("crates/a/Cargo.toml", "[package\n")]),
            Err(Error { manifest, error: origin::Error::Toml(error) }) if manifest == "crates/a/Cargo.toml" && error.line == 1
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-636 (the register derived from the
        /// manifests). Technique: property over generated workspaces.
        /// Oracle: invariant (the register is exactly the adopted crates'
        /// declared upstreams, each once, by directory; no other kind adds
        /// a row).
        #[test]
        fn the_register_is_the_adopted_crates_declared_upstreams(
            crates in proptest::collection::vec(
                (0..5_usize, proptest::collection::btree_set("[a-z]{1,6}", 1..4)),
                0..8,
            )
        ) {
            let written: Vec<(String, String)> = crates
                .iter()
                .enumerate()
                .map(|(index, (kind, names))| {
                    let kind = Kind::ALL[*kind];
                    let names: Vec<String> = if kind == Kind::Own { Vec::new() } else { names.iter().cloned().collect() };
                    (format!("crates/c{index}/Cargo.toml"), manifest(kind, &names))
                })
                .collect();
            let register = adoptions(written.iter().map(|(path, text)| (path.as_str(), text.as_str())))
                .expect("every manifest declares");
            let mut wanted: Vec<(String, String)> = crates
                .iter()
                .enumerate()
                .filter(|(_, (kind, _))| Kind::ALL[*kind] == Kind::Adopted)
                .flat_map(|(index, (_, names))| names.iter().map(move |name| (format!("crates/c{index}"), name.clone())))
                .collect();
            wanted.sort();
            let derived: Vec<(String, String)> = register
                .iter()
                .map(|Adoption { directory, upstream }| (directory.clone(), upstream.name().to_owned()))
                .collect();
            prop_assert_eq!(derived, wanted);
            let checksum = "a".repeat(64);
            for Adoption { upstream, .. } in &register {
                prop_assert_eq!(
                    (upstream.version(), upstream.follows(), upstream.licence(), upstream.checksum()),
                    ("1.0.0", Some("1.0.1"), "MIT", Some(checksum.as_str()))
                );
            }
        }
    }
}
