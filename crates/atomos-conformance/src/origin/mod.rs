// SPDX-License-Identifier: Apache-2.0

//! C-ORIGIN-1 (§5d rule 47): every crate declares what it is -- `own`,
//! `adopted`, `ported`, `studied` or `generated` -- once, in its manifest,
//! and what is kept of another's code is held to that declaration.
//!
//! Class P, positive: three records of one origin held equal. The manifest's
//! `[package.metadata.atomos.origin]` is the declaration, read by the
//! workspace's one typed reader of it ([`atomos_cargo_workspace::origin`]);
//! a crate of any kind but `own` has an `ATTRIBUTION.md` whose head, the
//! one template's table, names the same upstreams with the same source,
//! version, followed version and licence; an adopted crate's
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
//! its origin (`header`): of a ported crate the one its file list's lines
//! derive, as an adopted crate's file does, of a studied crate atomos's own
//! or upstream files of an upstream the manifest declares. A crate that
//! declares nothing, an upstream declared two ways, a file of `src/` in no
//! line, a unit neither followed nor said not taken, a kept file or a unit
//! outside its upstream's root, and a record of `ci/adopted/` of no adopted
//! upstream are each a finding: the record agrees with itself both ways,
//! from the crates to the kept files and back.
//!
//! An adopted crate's record is read whole, in the one closed template
//! (`attribution`): its sections of their names, in their order, each line
//! of a section of lines in its form (`lines`) -- every file's relation to
//! the upstream file it follows stated; a ported crate's file list is read
//! in it too. An adopted crate's is held to the crate (`record`): each
//! change taken names the crate's files, each citation of an upstream's
//! change in its comments resolves to one (`citations`), each upstream
//! test's line and each name's line names what the crate declares
//! ([`items`]), and each Rust file of its `src/` opens its documentation
//! with the origin its lines derive (`header`), as a ported crate's does.
//! The upstream's side of a name is read where the upstream is at hand, by
//! the upstream watch.
//!
//! What adopted code follows is a fact of its manifests alone: [`adoptions`]
//! derives the register the CI's driver judges the advisories of and the
//! watch reads (decision 0125 §6, as amended on 2026-12-24); no list is kept
//! beside the manifests.
//!
//! Verifies: REQ-CI-634, REQ-CI-635, REQ-CI-636.

mod attribution;
mod cases;
mod citations;
mod header;
pub mod items;
mod lines;
mod record;
pub mod sums;
pub mod units;

use std::collections::{BTreeMap, BTreeSet};

use atomos_cargo_workspace::origin::{self, Kind, Origin, TABLE, Upstream};

use crate::manifests::crate_manifests;
use crate::{Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id.
const ID: &str = "C-ORIGIN-1";

/// Where the upstream files adopted code follows are kept, a `.sha256` an
/// upstream, beside the upstream's units, a `.units`.
pub const KEPT: &str = "ci/adopted/";

/// The places the rule reads.
const PLACES: &[&str] = &["crates/", KEPT];

/// The register's reader as a program was built from it, each file by its
/// path in the workspace: this module ([`adoptions`]) and the records of
/// kept files and of units the driver reads with it, beside the
/// declaration's reader, which hands over its own
/// ([`atomos_cargo_workspace::origin::SOURCES`]). A program that derives
/// the register holds them, so that it can say whether a checkout's reader
/// is the one it was built from (`atomos_ci::schedule::CODE`); the rule's
/// own parts -- the attribution, the cases, the tree it walks -- derive
/// nothing of the register.
pub const SOURCES: [(&str, &[u8]); 3] = [
    (
        "crates/atomos-conformance/src/origin/mod.rs",
        include_bytes!("mod.rs"),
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

/// What adopted or ported crates' records map of one upstream: each of its
/// files to the crates' files that follow it, and each name a crate changed
/// or kept -- what the upstream watch names in a work item of a release
/// that changes a file followed, and holds the names to at the version
/// followed, and of a port the files whose changes it reads.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mapped {
    /// Each upstream file, by its path from the upstream's root, and the
    /// crates' files that follow it, each from the repository's root.
    pub files: BTreeMap<String, Vec<String>>,
    /// Each name of an upstream file a record maps.
    pub names: Vec<Named>,
}

/// A name of an upstream file a record maps: the file's path, the
/// upstream's item, and the crate's file, from the repository's root, and
/// item it became -- `None` where the name is kept.
pub type Named = (String, String, Option<(String, String)>);

impl Mapped {
    /// The crates' files, each from the repository's root, that follow the
    /// upstream file at `path`: those a line maps it to, or, where a line
    /// maps a directory above it as upstream's bytes, the file at its place
    /// below the directory that line maps it to.
    #[must_use]
    pub fn follows(&self, path: &str) -> Vec<String> {
        if let Some(files) = self.files.get(path) {
            return files.clone();
        }
        self.files
            .iter()
            .filter(|(directory, _)| {
                directory.ends_with('/') && path.starts_with(directory.as_str())
            })
            .max_by_key(|(directory, _)| directory.len())
            .map_or_default(|(directory, files)| {
                files
                    .iter()
                    .map(|file| format!("{file}{}", &path[directory.len()..]))
                    .collect()
            })
    }

    /// What the `ATTRIBUTION.md` `text` of the adopted or ported crate at
    /// `directory` (`crates/atomos-syscall`) maps of `upstream`, added to
    /// what is mapped already; a line out of its form maps nothing, being
    /// C-ORIGIN-1's finding.
    pub fn add(&mut self, directory: &str, text: &str, upstream: &str) {
        let read = attribution::template(text);
        for listed in read.files.iter().flatten() {
            if let Some(followed) = listed
                .followed
                .as_ref()
                .filter(|followed| followed.upstream == upstream)
            {
                let files = self.files.entry(followed.path.clone()).or_default();
                let file = format!("{directory}/{}", listed.file);
                if !files.contains(&file) {
                    files.push(file);
                }
            }
        }
        for named in read.names.iter().filter(|named| named.upstream == upstream) {
            self.names.push((
                named.path.clone(),
                named.item.clone(),
                named
                    .became
                    .as_ref()
                    .map(|(file, item)| (format!("{directory}/{file}"), item.clone())),
            ));
        }
    }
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
    pub error: origin::Error,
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
        let origin = origin::read(text).map_err(|error| Error {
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
    /// The upstream files it cut its own from where another crate lists
    /// them: the upstream, its path, the crate that lists it, and the line.
    cut: Vec<(String, String, String, usize)>,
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

/// Each upstream of `upstreams`, as the ported crate of `manifest` in the
/// app `domain` follows it, added to `points`.
fn pointed<'a>(points: &mut Points<'a>, domain: &str, manifest: &'a str, upstreams: &[Upstream]) {
    for upstream in upstreams {
        points
            .entry((domain.to_owned(), upstream.name().to_owned()))
            .or_default()
            .push((
                upstream.follows().unwrap_or(upstream.version()).to_owned(),
                manifest,
            ));
    }
}

/// C-ORIGIN-1 over `tree`.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let mut adopted = Vec::new();
    let mut points: Points<'_> = BTreeMap::new();
    for manifest in crate_manifests(tree) {
        let text = tree.file(manifest).map_or_default(String::from_utf8_lossy);
        let domain = domain_of(&text);
        let origin = match origin::read(&text) {
            Ok(origin) => origin,
            // A manifest that is no TOML is §5's one finding.
            Err(origin::Error::Toml(_)) => continue,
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
                    cut: Vec::new(),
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
        let declared: Vec<&str> = origin.upstreams().iter().map(Upstream::name).collect();
        if origin.kind() == Kind::Ported {
            held_files(tree, directory, &path, &origin, &read, &mut found);
            record::held_headers(
                tree,
                &record::Crate {
                    directory,
                    path: &path,
                    read: &read,
                    declared: declared.clone(),
                },
                &mut found,
            );
            if let Some(domain) = domain {
                pointed(&mut points, &domain, manifest, origin.upstreams());
            }
        }
        if origin.kind() == Kind::Studied {
            record::held_studied_headers(tree, directory, &declared, &mut found);
        }
        if origin.kind() == Kind::Adopted {
            for (line, why) in attribution::out_of_template(&read, origin.kind()) {
                found.push(finding(&path, line, why));
            }
            let (listed, cut) = held_files(tree, directory, &path, &origin, &read, &mut found);
            let untaken = held_untaken(&path, &origin, &read, &mut found);
            record::held(
                tree,
                &record::Crate {
                    directory,
                    path: &path,
                    read: &read,
                    declared,
                },
                &mut found,
            );
            adopted.push(Adopted {
                manifest,
                attribution: path,
                upstreams: origin.upstreams().to_vec(),
                listed,
                untaken,
                cut,
            });
        }
    }
    held_kept(tree, &adopted, &mut found);
    held_points(tree, &points, &mut found);
    found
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

/// The upstream files an adopted crate cut its own from where another crate
/// lists them: each upstream, path, listing crate and line.
type Cut = Vec<(String, String, String, usize)>;

/// The file list of the adopted crate at `directory`, `read` from its
/// `ATTRIBUTION.md` at `path`, held to the crate's `src/` and to `origin`'s
/// upstreams: what it lists of each upstream, and what it cut from files
/// another crate lists.
fn held_files(
    tree: &Tree,
    directory: &str,
    path: &str,
    origin: &Origin,
    read: &attribution::Attribution,
    found: &mut Vec<Finding>,
) -> (Parts, Cut) {
    let mut listed = Parts::new();
    let mut cut = Cut::new();
    found.extend(
        read.malformed
            .iter()
            .map(|(line, why)| finding(path, *line, why.clone())),
    );
    let Some(files) = &read.files else {
        found.push(no_files(path, origin.kind()));
        return (listed, cut);
    };
    let source = format!("{directory}/src/");
    let sources: BTreeSet<String> = tree
        .under(&[source.as_str()])
        .map(|(file, _)| file[directory.len() + 1..].to_owned())
        .collect();
    let mut followed = BTreeSet::new();
    let mut own = BTreeMap::new();
    let named: BTreeSet<&str> = files.iter().map(|line| line.file.as_str()).collect();
    // The list is total over src/, and a line may name any file of the
    // crate's directory (rule 47): an adopted program's data and its tests
    // beside its sources follow their upstream files too.
    for line in files {
        let below = line.identical().map_or_else(Vec::new, |digest| {
            held_identical(tree, directory, path, line, digest, &named, found)
        });
        if line.file.ends_with('/') {
            held_directory(path, origin, line, below, &mut listed, &mut followed, found);
            continue;
        }
        if !sources.contains(&line.file)
            && tree.file(&format!("{directory}/{}", line.file)).is_none()
        {
            found.push(finding(
                path,
                line.line,
                format!("names {}, which is no file of {directory}", line.file),
            ));
        }
        match &line.followed {
            None => {
                own.insert(line.file.clone(), line.line);
            }
            Some(lines::Followed {
                upstream: name,
                path: upstream_path,
                listed_by,
            }) => {
                if !declares(origin, name) {
                    found.push(finding(
                        path,
                        line.line,
                        format!("names {name}, which is no upstream the manifest declares"),
                    ));
                }
                followed.insert(line.file.clone());
                match listed_by {
                    Some(by) => {
                        cut.push((name.clone(), upstream_path.clone(), by.clone(), line.line));
                    }
                    None => {
                        listed
                            .entry(name.clone())
                            .or_default()
                            .entry(upstream_path.clone())
                            .or_insert(line.line);
                    }
                }
            }
        }
    }
    for (file, line) in own.iter().filter(|(file, _)| followed.contains(*file)) {
        found.push(finding(
            path,
            *line,
            format!(
                "names {file} as {} and as following an upstream file",
                lines::OWN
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
                lines::OWN
            ),
        ));
    }
    (listed, cut)
}

/// The finding of the record at `path` that has no `## Files`.
fn no_files(path: &str, kind: Kind) -> Finding {
    finding(
        path,
        0,
        format!(
            "has no `## {}`: {kind} code lists every file of its src/, against the upstream file \
             it follows or as {}",
            attribution::Heading::Files.word(),
            lines::OWN
        ),
    )
}

/// Whether `origin` declares the upstream `name`.
fn declares(origin: &Origin, name: &str) -> bool {
    origin
        .upstreams()
        .iter()
        .any(|upstream| upstream.name() == name)
}

/// A line of the record at `path` that lists a directory, `line`: held to
/// list it as upstream's bytes against an upstream directory of an upstream
/// `origin` declares, the files `below` it -- each from the crate's
/// directory -- listed in `listed` at their places below that upstream
/// directory and counted as `followed`.
fn held_directory(
    path: &str,
    origin: &Origin,
    line: &lines::Listed,
    below: Vec<String>,
    listed: &mut Parts,
    followed: &mut BTreeSet<String>,
    found: &mut Vec<Finding>,
) {
    match (&line.followed, line.identical()) {
        (
            Some(lines::Followed {
                upstream: name,
                path: upstream_path,
                listed_by: None,
            }),
            Some(_),
        ) => {
            if !declares(origin, name) {
                found.push(finding(
                    path,
                    line.line,
                    format!("names {name}, which is no upstream the manifest declares"),
                ));
            }
            for file in below {
                let kept = format!("{upstream_path}{}", &file[line.file.len()..]);
                listed
                    .entry(name.clone())
                    .or_default()
                    .entry(kept)
                    .or_insert(line.line);
                followed.insert(file);
            }
        }
        _ => found.push(finding(
            path,
            line.line,
            format!(
                "names the directory {}, which a line lists only as upstream's bytes, \
                 `unchanged, digest <SHA-256>`, against an upstream directory it lists \
                 itself",
                line.file
            ),
        )),
    }
}

/// The files of the crate at `directory` that `line`, a line of its record
/// at `path` that lists upstream's bytes, names -- its file, or every file
/// below its directory that no other line names, `named` the files the
/// record's lines name -- each from the crate's directory, held to the
/// line: a file line and its upstream path, or a directory line and its
/// upstream directory, and the digest the line says, `digest`, the one
/// content digest of a tree ([`atomos_tree_digest`]) of the files, each by
/// its path below the directory and its bytes, read as `0644`, a
/// directory's own as `0755`: a file of them that changed, came or went is
/// a finding.
fn held_identical(
    tree: &Tree,
    directory: &str,
    path: &str,
    line: &lines::Listed,
    digest: &str,
    named: &BTreeSet<&str>,
    found: &mut Vec<Finding>,
) -> Vec<String> {
    use atomos_tree_digest::{Body, Entry, Tree as Digested};
    let whole = line.file.ends_with('/');
    let shaped = line
        .followed
        .as_ref()
        .is_some_and(|followed| followed.path.ends_with('/') == whole);
    if !shaped {
        found.push(finding(
            path,
            line.line,
            format!(
                "lists {} as upstream's bytes against no upstream {} of its kind: a file \
                 follows a file, a directory a directory, by one line",
                line.file,
                if whole { "directory" } else { "file" }
            ),
        ));
        return Vec::new();
    }
    let place = format!("{directory}/{}", line.file);
    let mut below = Vec::new();
    let digested = if whole {
        let mut digested = Digested::new(Entry::new(Body::Directory, 0o755));
        for (file, bytes) in tree.under(&[place.as_str()]) {
            let from_crate = &file[directory.len() + 1..];
            let deeper = named.iter().any(|other| {
                *other != line.file
                    && (*other == from_crate
                        || (other.ends_with('/')
                            && other.len() > line.file.len()
                            && from_crate.starts_with(*other)))
            });
            if !deeper {
                digested.insert(&file[place.len()..], Entry::new(Body::bytes(bytes), 0o644));
                below.push(from_crate.to_owned());
            }
        }
        digested
    } else {
        match tree.file(&place) {
            Some(bytes) => {
                below.push(line.file.clone());
                Digested::new(Entry::new(Body::bytes(bytes), 0o644))
            }
            // A file that is not there is the file list's own finding.
            None => return below,
        }
    };
    if below.is_empty() {
        found.push(finding(
            path,
            line.line,
            format!("names {}, which holds no file of {directory}", line.file),
        ));
        return below;
    }
    let held = atomos_hexadecimal::encode(digested.digest());
    if held != digest {
        found.push(finding(
            path,
            line.line,
            format!(
                "says {} is upstream's bytes by the digest {digest}, but its files digest to \
                 {held}: a file changed, came or went -- a changed one takes a line of its own, \
                 and the digest is written anew only once the files are upstream's again",
                line.file
            ),
        ));
    }
    below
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
    // Each adopted crate's `ATTRIBUTION.md` by its folder's name, the last
    // part of its manifest's directory, flat or in its place as the crates'
    // manifests were found: the listing a cut names by its crate.
    let attributions: BTreeMap<&str, &str> = adopted
        .iter()
        .filter_map(|crate_| {
            let directory = crate_.manifest.strip_suffix("/Cargo.toml")?;
            let folder = directory.rsplit('/').next()?;
            Some((folder, crate_.attribution.as_str()))
        })
        .collect();
    for crate_ in adopted {
        for (upstream, path, by, line) in &crate_.cut {
            let listing = attributions.get(by.as_str());
            let listed = lists
                .get(upstream.as_str())
                .and_then(|listed| listed.get(path.as_str()))
                .is_some_and(|(attribution, _)| Some(attribution) == listing);
            if !listed {
                found.push(finding(
                    &crate_.attribution,
                    *line,
                    format!(
                        "cuts a file from {upstream}:{path} as listed by {by}, whose \
                         ATTRIBUTION.md lists no such line"
                    ),
                ));
            }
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
                attribution::Heading::NotTaken.word()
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
            ATTRIBUTION.md whose head is the manifest's upstreams; an adopted crate's is the one \
            closed template, its sections in their order and each line in its form, lists every \
            file of its src/ with its relation to the upstream file it follows, and the upstream \
            files listed are those ci/adopted/ keeps, each listed once; every unit of an \
            upstream, a path beneath its root, is followed or said not taken, and why; each \
            change taken, upstream test and name it records names what the crate has, each \
            citation of an upstream's change in its comments resolves to one, and each file of \
            its src/ states the origin its lines derive; a ported crate lists every file of its \
            src/ too, each stating the origin its lines derive, and one app's ported crates \
            follow an upstream at one point; each file of a studied crate's src/ states its \
            origin",
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: cases::BREAKERS,
    passers: cases::PASSERS,
};

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use atomos_cargo_workspace::origin::{self, Kind};
    use proptest::prelude::*;

    use super::{Adoption, Error, Mapped, adoptions};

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

    /// Verifies: REQ-CI-635 (what a record maps for the upstream watch).
    /// Technique: partition, two crates' records of one upstream, a line
    /// of another's and a pair of files listed twice. Oracle: specification
    /// (each upstream file to every file that follows it, each once; each
    /// name with what it became).
    #[test]
    fn the_records_map_each_upstream_file_and_name_of_one_upstream() {
        let mut mapped = Mapped::default();
        mapped.add(
            "crates/atomos-a",
            "## Names\n\n- `up:src/a.rs` `Old` -> `src/a.rs` `New`\n- `up:src/a.rs` `keep` -- kept: a wire format\n- `other:src/x.rs` `x` -> `src/a.rs` `y`\n\n## Files\n\n- `up:src/a.rs` -> `src/a.rs` -- unchanged but for names\n- `up:src/a.rs` -> `src/a.rs` -- unchanged but for format\n- `up:src/a.rs` -> `src/b.rs` -- a part: the rest\n- `other:src/x.rs` -> `src/a.rs` -- unchanged but for format\n- own -> `src/lib.rs`\n",
            "up",
        );
        mapped.add(
            "crates/atomos-b",
            "## Files\n\n- `up:src/b.rs` -> `src/lib.rs` -- unchanged but for names\n- `up:src/a.rs` (listed by atomos-a) -> `src/lib.rs` -- cut: the rest\n",
            "up",
        );
        assert_eq!(
            mapped,
            Mapped {
                files: [
                    (
                        "src/a.rs".to_owned(),
                        vec![
                            "crates/atomos-a/src/a.rs".to_owned(),
                            "crates/atomos-a/src/b.rs".to_owned(),
                            "crates/atomos-b/src/lib.rs".to_owned()
                        ]
                    ),
                    (
                        "src/b.rs".to_owned(),
                        vec!["crates/atomos-b/src/lib.rs".to_owned()]
                    ),
                ]
                .into(),
                names: vec![
                    (
                        "src/a.rs".to_owned(),
                        "Old".to_owned(),
                        Some(("crates/atomos-a/src/a.rs".to_owned(), "New".to_owned()))
                    ),
                    ("src/a.rs".to_owned(), "keep".to_owned(), None),
                ],
            }
        );
    }

    /// Verifies: REQ-CI-635 (a directory of upstream's bytes, mapped for
    /// the upstream watch). Technique: partition, a file a line maps, one
    /// below a directory line, one below a deeper directory line, and one
    /// no line reaches. Oracle: specification (the file at its place below
    /// the nearest directory that maps it).
    #[test]
    fn a_file_below_a_directory_of_upstream_s_bytes_follows_at_its_place() {
        let digest = "5a".repeat(32);
        let mut mapped = Mapped::default();
        mapped.add(
            "crates/atomos-a",
            &format!(
                "## Files\n\n- `up:share/` -> `share/` -- unchanged, digest `{digest}`\n- `up:share/deep/` -> `data/deep/` -- unchanged, digest `{digest}`\n- `up:share/a.p` -> `share/a.p` -- one word: the system's\n"
            ),
            "up",
        );
        assert_eq!(mapped.follows("share/a.p"), ["crates/atomos-a/share/a.p"]);
        assert_eq!(
            mapped.follows("share/b/c.p"),
            ["crates/atomos-a/share/b/c.p"]
        );
        assert_eq!(
            mapped.follows("share/deep/d.p"),
            ["crates/atomos-a/data/deep/d.p"]
        );
        assert_eq!(mapped.follows("src/e.rs"), Vec::<String>::new());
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
            Err(Error { manifest, error: origin::Error::Toml(refused) })
                if manifest == "crates/a/Cargo.toml" && refused.line() == 1
        ));
    }

    /// The workspace's own records of every kind but `own`, each its
    /// crate's manifest and `ATTRIBUTION.md`: an adopted crates.io upstream
    /// (rustix), an adopted Git upstream judged by a crates.io release
    /// (`minijinja`), a port of one upstream and one of two, a studied crate
    /// and a generated one.
    const RECORDS: [(&str, &str, &str); 6] = [
        (
            "atomos-syscall",
            include_str!("../../../atomos-syscall/Cargo.toml"),
            include_str!("../../../atomos-syscall/ATTRIBUTION.md"),
        ),
        (
            "atomos-jinja",
            include_str!("../../../atomos-jinja/Cargo.toml"),
            include_str!("../../../atomos-jinja/ATTRIBUTION.md"),
        ),
        (
            "atomos-calculator",
            include_str!("../../../atomos-calculator/Cargo.toml"),
            include_str!("../../../atomos-calculator/ATTRIBUTION.md"),
        ),
        (
            "atomos-shell",
            include_str!("../../../atomos-shell/Cargo.toml"),
            include_str!("../../../atomos-shell/ATTRIBUTION.md"),
        ),
        (
            "atomos-yaml",
            include_str!("../../../atomos-yaml/Cargo.toml"),
            include_str!("../../../atomos-yaml/ATTRIBUTION.md"),
        ),
        (
            "atomos-wayland-protocols",
            include_str!("../../../atomos-wayland-protocols/Cargo.toml"),
            include_str!("../../../atomos-wayland-protocols/ATTRIBUTION.md"),
        ),
    ];

    /// Verifies: REQ-CI-634, REQ-CI-635 (one reader of the declaration,
    /// one closed template of the record). Technique: scenario, the
    /// workspace's own records, one or more of each kind but `own` the
    /// workspace holds. Oracle: specification -- each record is read whole
    /// as C-ORIGIN-1 holds it: its declaration by the one reader, and the
    /// head of its `ATTRIBUTION.md` the declaration's upstreams, field by
    /// field, in the manifest's order; an adopted crate's record in the
    /// whole template besides -- every section in order, every line of a
    /// section of lines in its form, none silent, no date. The sections of
    /// a ported, studied or generated record are not in the template yet,
    /// nor held (roadmap M3.341, "Left").
    #[test]
    fn a_record_of_each_kind_the_workspace_holds_is_read_whole() {
        let mut kinds = std::collections::BTreeSet::new();
        for (name, manifest, attribution) in RECORDS {
            let declared = origin::read(manifest).expect(name);
            let read = super::attribution::template(attribution);
            assert_eq!(read.columns, None, "{name}");
            if declared.kind() == Kind::Adopted {
                assert_eq!(
                    super::attribution::out_of_template(&read, declared.kind()),
                    [],
                    "{name}"
                );
                assert_eq!(
                    (&read.unsaid, &read.malformed, &read.dated),
                    (&Vec::new(), &Vec::new(), &Vec::new()),
                    "{name}"
                );
            }
            assert_eq!(
                read.head
                    .unwrap_or_default()
                    .into_iter()
                    .map(|row| row.cells)
                    .collect::<Vec<_>>(),
                declared
                    .upstreams()
                    .iter()
                    .map(super::head_row)
                    .collect::<Vec<_>>(),
                "{name}"
            );
            kinds.insert(declared.kind());
        }
        assert_eq!(
            kinds,
            std::collections::BTreeSet::from([
                Kind::Adopted,
                Kind::Ported,
                Kind::Studied,
                Kind::Generated
            ])
        );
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

    /// Verifies: REQ-CI-635. Technique: partition over where the crates
    /// lie: flat, in a domain and in a component. Oracle: specification
    /// and the domains' layout (roadmap M3.82) -- a file cut from one
    /// another crate lists is held to that crate's `ATTRIBUTION.md`
    /// wherever the crates lie: listed there it passes; a file that crate
    /// does not list, and one listed by no crate, are found.
    #[test]
    fn a_cut_is_held_to_the_listing_crate_flat_or_in_its_place() {
        let cut = &super::RULE.passers[1];
        let unlisted = super::RULE
            .breakers
            .iter()
            .find(|case| case.name == "a file cut from one another crate does not list")
            .expect("the case of a cut another crate does not list");
        for place in crate::domains::CASE_PLACES {
            let laid = |case: &crate::Case| {
                let mut tree = crate::Tree::new();
                for (path, text) in case.files {
                    tree.insert(crate::domains::laid(place, path), text.as_bytes());
                }
                tree
            };
            assert_eq!((super::RULE.check)(&laid(cut)), [], "{place}");
            let attribution = crate::domains::laid(place, "crates/atomos-v/ATTRIBUTION.md");
            let cuts = |found: &[crate::Finding], path: &str, by: &str| {
                found.iter().any(|finding| {
                    finding.path == attribution
                        && finding.message
                            == format!(
                                "cuts a file from smithay:{path} as listed by {by}, whose \
                                 ATTRIBUTION.md lists no such line"
                            )
                })
            };
            let found = (super::RULE.check)(&laid(unlisted));
            assert!(
                cuts(&found, "src/wayland/socket.rs", "atomos-x"),
                "{place}: {found:#?}"
            );
            // The listing crate there, in its place, and the file one it
            // does not list.
            let mut other = laid(cut);
            let text = String::from_utf8_lossy(other.file(&attribution).expect("its record"))
                .replace(
                    "smithay:src/wayland/socket.rs",
                    "smithay:src/wayland/other.rs",
                );
            other.insert(attribution.as_str(), text.into_bytes());
            let found = (super::RULE.check)(&other);
            assert!(
                cuts(&found, "src/wayland/other.rs", "atomos-w"),
                "{place}: {found:#?}"
            );
        }
    }
}
