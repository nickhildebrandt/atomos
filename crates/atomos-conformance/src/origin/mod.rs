// SPDX-License-Identifier: Apache-2.0

//! C-ORIGIN-1 (§5d rule 47): every crate declares what it is -- `own`,
//! `adopted`, `ported`, `studied` or `generated` -- once, in its manifest,
//! and what is kept of another's code is held to that declaration.
//!
//! Class P, positive: three records of one origin held equal. The manifest's
//! `[package.metadata.atomos.origin]` is the declaration, read by one typed
//! reader ([`declaration::read`]); a crate of any kind but `own` has an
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
//! file, or in one adopting crate's `## Not taken`, never both. A ported
//! crate's file list names every file of its `src/` too, and the crates of
//! one app -- one `domain` of their manifests -- that port one upstream
//! follow it at one point, as the watch reads it (desktop rule R19.3). Each
//! file of a ported or studied crate's `src/` opens its documentation with
//! its origin (the module `header`): of a ported crate the one its file list's lines
//! derive, of a studied crate atomos's own or upstream files of an upstream
//! the manifest declares. A crate that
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
pub mod declaration;
mod header;
pub mod sums;
pub mod units;

use std::collections::{BTreeMap, BTreeSet};

use crate::manifests::crate_manifests;
use crate::{Class, Finding, Reach, Rule, Set, Tree};
use declaration::{Kind, Origin, TABLE, Upstream};

/// The rule's id.
const ID: &str = "C-ORIGIN-1";

/// Where the upstream files adopted code follows are kept, a `.sha256` an
/// upstream, beside the upstream's units, a `.units`.
pub const KEPT: &str = "ci/adopted/";

/// The places the rule reads.
const PLACES: &[&str] = &["crates/", KEPT];

/// The register's reader as a program was built from it, each file by its
/// path in the workspace: this module ([`adoptions`]), the declaration's
/// grammar and the records of kept files and of units the driver reads
/// with it. A program that derives the register holds them, so that it can
/// say whether a checkout's reader is the one it was built from
/// (`atomos_ci::schedule::CODE`); the rule's own parts -- the attribution,
/// the cases, the tree it walks -- derive nothing of the register.
pub const SOURCES: [(&str, &[u8]); 4] = [
    (
        "crates/atomos-conformance/src/origin/mod.rs",
        include_bytes!("mod.rs"),
    ),
    (
        "crates/atomos-conformance/src/origin/declaration.rs",
        include_bytes!("declaration.rs"),
    ),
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
    pub error: declaration::Error,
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
        let origin = declaration::read(text).map_err(|error| Error {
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

/// The upstream files the `ATTRIBUTION.md` `text` lists of the upstream
/// `name` in its `## Files`, each once, in the list's order: what a port
/// follows of it, whose upstream changes the watch reads (desktop rule
/// R19.3). None where the record has no list.
#[must_use]
pub fn followed_files(text: &str, name: &str) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    for line in attribution::template(text).files.into_iter().flatten() {
        if let Some((upstream, path)) = line.upstream
            && upstream == name
            && !paths.contains(&path)
        {
            paths.push(path);
        }
    }
    paths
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

/// The `domain` the manifest `text` declares in `[package.metadata.atomos]`:
/// the app or part of the system its crate belongs to.
fn domain_of(text: &str) -> Option<String> {
    let table: toml::Table = text.parse().ok()?;
    table
        .get("package")?
        .get("metadata")?
        .get("atomos")?
        .get("domain")?
        .as_str()
        .map(str::to_owned)
}

/// A ported crate's point of an upstream, as one app's crates are held to
/// one: the crate's domain and the upstream's name, and the point followed
/// with the manifest that declares it.
type Points<'a> = BTreeMap<(String, String), Vec<(String, &'a str)>>;

/// C-ORIGIN-1 over `tree`.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let mut adopted = Vec::new();
    let mut points: Points<'_> = BTreeMap::new();
    for manifest in crate_manifests(tree) {
        let text = tree.file(manifest).map_or_default(String::from_utf8_lossy);
        let origin = match declaration::read(&text) {
            Ok(origin) => origin,
            // A manifest that is no TOML is §5's one finding.
            Err(declaration::Error::Toml { .. }) => continue,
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
        if origin.kind() == Kind::Ported {
            held_files(tree, directory, &path, &origin, &read, &mut found);
            let listed = read.files.iter().flatten().map(|line| {
                (
                    line.upstream
                        .as_ref()
                        .map(|(name, upstream_path)| (name.as_str(), upstream_path.as_str())),
                    line.file.as_str(),
                )
            });
            held_origins(
                tree,
                directory,
                &origin,
                Some(&header::origins(listed)),
                &mut found,
            );
            if let Some(domain) = tree
                .file(manifest)
                .and_then(|bytes| domain_of(&String::from_utf8_lossy(bytes)))
            {
                for upstream in origin.upstreams() {
                    points
                        .entry((domain.clone(), upstream.name().to_owned()))
                        .or_default()
                        .push((
                            upstream.follows().unwrap_or(upstream.version()).to_owned(),
                            manifest,
                        ));
                }
            }
        }
        if origin.kind() == Kind::Studied {
            held_origins(tree, directory, &origin, None, &mut found);
        }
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
    held_points(tree, &points, &mut found);
    found
}

/// Each Rust file of the `src/` of the crate at `directory`, of `origin`,
/// held to the origin it is to state first: of a ported crate the one
/// `derived` from its file list, by file; of a studied crate, `None`, its
/// own or upstream files of a declared upstream.
fn held_origins(
    tree: &Tree,
    directory: &str,
    origin: &Origin,
    derived: Option<&BTreeMap<String, Option<header::Origin>>>,
    found: &mut Vec<Finding>,
) {
    let declared: Vec<&str> = origin.upstreams().iter().map(Upstream::name).collect();
    let source = format!("{directory}/src/");
    for (path, bytes) in tree.under(&[source.as_str()]) {
        if !std::path::Path::new(path)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("rs"))
        {
            continue;
        }
        let text = String::from_utf8_lossy(bytes);
        let opening = header::paragraph(&text);
        let stated = opening
            .as_ref()
            .and_then(|(said, _)| header::stated(said, &declared));
        let line = opening.as_ref().map_or(0, |(_, line)| *line);
        let said = opening
            .as_ref()
            .map_or("nothing", |(said, _)| said.as_str());
        match derived {
            Some(derived) => {
                // A file the list does not name is the list's finding.
                let Some(wanted) = derived.get(&path[directory.len() + 1..]) else {
                    continue;
                };
                let holds = match (&stated, wanted) {
                    (Some(header::Stated::Own), None) => true,
                    (Some(header::Stated::Follows(stated)), Some(wanted)) => stated == wanted,
                    _ => false,
                };
                if !holds {
                    found.push(finding(
                        path,
                        line,
                        format!(
                            "its documentation opens with {said:?}, not the origin the lines of \
                             `## {}` naming it derive: {:?} (\u{a7}5d rule 47)",
                            attribution::FILES,
                            header::derived(wanted.as_ref())
                        ),
                    ));
                }
            }
            None if stated.is_none() => found.push(finding(
                path,
                line,
                format!(
                    "its documentation opens with {said:?}, not its origin: {:?}, or ``Follows \
                     `<upstream>`: `<path>`; <what atomos changed>.`` of an upstream the manifest \
                     declares ({}) (\u{a7}5d rule 47)",
                    header::OWN,
                    declared.join(", ")
                ),
            )),
            None => {}
        }
    }
}

/// The points `points` holds of each ported upstream, one app's crates --
/// one domain -- held to one point: every crate that follows another than
/// the first named is a finding at its manifest.
fn held_points(tree: &Tree, points: &Points<'_>, found: &mut Vec<Finding>) {
    for ((domain, name), followed) in points {
        // Each crate after the first, beside the first.
        let first = followed.iter().take(1).cycle();
        for ((first, by), (point, manifest)) in first.zip(followed.iter().skip(1)) {
            if point != first {
                found.push(finding(
                    manifest,
                    declared_on(tree, manifest),
                    format!(
                        "follows {name} at {point}, and {by} of the same app ({domain}) at \
                         {first}: an app's crates follow each upstream at one point"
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
                "has no `## {}`: {} code lists every file of its src/, against the upstream file \
                 it follows or as {}",
                attribution::FILES,
                origin.kind(),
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
    holds: "every crate declares its origin in its manifest; a crate of any kind but own has an \
            ATTRIBUTION.md whose head is the manifest's upstreams; an adopted or ported crate lists \
            every file of its src/, and the upstream files an adopted one lists are those \
            ci/adopted/ keeps, each listed once; every unit of an adopted upstream, a path \
            beneath its root, is followed or said not taken, and why; one app's ported crates \
            follow an upstream at one point; each file of a ported or studied crate's src/ opens \
            with its origin, a ported one's as its file list derives it",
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

    use proptest::prelude::*;

    use super::{Adoption, Error, adoptions, declaration, followed_files};
    use declaration::Kind;

    /// Verifies: REQ-DEP-279.
    /// Technique: partition -- the lines of a record's `## Files`: an
    /// upstream file of the upstream asked, of another upstream, a file of
    /// atomos's own, and one upstream file that two files follow; a record
    /// with no list. Oracle: specification (rule 47's file list).
    #[test]
    fn the_files_a_port_follows_are_read_from_its_record_each_once() {
        let record = "# Attribution\n\n## Files\n\n\
                      - `app:src/window.c` -> `src/lib.rs` -- the window\n\
                      - `lib:src/list.c` -> `src/lib.rs` -- a list\n\
                      - own -> `src/tests.rs`\n\
                      - `app:src/window.c` -> `src/window.rs` -- its frame\n\
                      - `app:src/agent.c` -> `src/agent.rs` -- the agent\n";
        assert_eq!(
            followed_files(record, "app"),
            ["src/window.c", "src/agent.c"]
        );
        assert_eq!(followed_files("# Attribution\n", "app"), [] as [String; 0]);
    }

    /// A member manifest of `kind` with the upstreams `names`, each a
    /// crates.io release with the fields its kind takes: a checksum for
    /// adopted code alone, a version followed for adopted and ported code
    /// alone.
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
        for name in names {
            write!(
                text,
                "\n[[package.metadata.atomos.origin.upstream]]\n{checksum}{follows}licence = \"MIT\"\nname = \"{name}\"\nsource = \"crates.io\"\nversion = \"1.0.0\"\n"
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
                error: declaration::Error::Absent,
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
            Err(Error { manifest, error: declaration::Error::Toml { line: 1 } }) if manifest == "crates/a/Cargo.toml"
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
