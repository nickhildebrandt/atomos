// SPDX-License-Identifier: Apache-2.0

//! What an upstream's newer releases and commits ask of the code that
//! follows it: each read against the one before it, the files followed
//! and every file beside them that no list names, and the intake's rule
//! asked when it is due (roadmap M24.9; decision 0125 §6, changed
//! 2026-12-22).
//!
//! An upstream is read by its kind, as the manifest declares it:
//!
//! - **a crates.io release** ([`Source::CratesIo`]): the releases after the
//!   one followed that crates.io's index lists, each `.crate` held to its
//!   checksum, and for a file followed from the repository beside the
//!   crate (`../`, s3s's generator), that repository at the commit the
//!   release was packaged from;
//! - **a Git tag** ([`Source::Git`], a version that is no commit): the
//!   repository's tags read as versions after the one followed;
//! - **a Git commit** (a version of 40 hexadecimal digits): the commits
//!   after it on the default branch that change a file followed, or whose
//!   subject names the upstream as its project writes one (`hayro-syntax:
//!   ...`), read as one step from the commit followed to the newest of
//!   them.
//!
//! At the version followed, the records are held to the upstream both
//! ways: each file `ci/adopted/<upstream>.sha256` keeps is the upstream's,
//! byte for byte, and each unit `ci/adopted/<upstream>.units` records is
//! there; and of an upstream that is a crate, each file of its `src/` is
//! beneath a unit recorded -- kept, or said not taken -- for a file in
//! neither list is upstream code no record accounts for. (A unit holding a
//! kept file may hold files not kept: the standard's unit is a module, kept
//! in part or said not taken whole.)
//! A generated crate's upstream keeps no files: a newer release of it is a
//! work item to generate the crate from it. Where a repository answers from
//! another place than the one declared, the move is a work item of its own.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_conformance::origin::declaration::{Kind, Source};
use atomos_intake::rule::{Cadence, Finding, Intake, Line, Release, due};
use atomos_intake::version::{self, Depth, Version};
use jiff::civil::Date;
use serde::Deserialize;

use super::feeds::{Entry, is_commit};
use super::items::{Found, Key, Urgency};
use super::upstreams::{File, Files, Unread, Upstreams};

/// The longest piece of a changed line an item quotes.
const QUOTED: usize = 120;

/// How many subjects of commits an item names.
const SUBJECTS: usize = 5;

/// An upstream the watch reads, and the crates that follow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watched {
    /// The directories of the crates that follow it, joined by ` and `.
    pub directory: String,
    /// What the crates' code is.
    pub kind: Kind,
    /// Its name.
    pub name: String,
    /// Where it is published.
    pub source: Source,
    /// The release or commit followed: for generated code, the one it was
    /// generated from.
    pub follows: String,
    /// The SHA-256 of the `.crate` followed, a crates.io release's.
    pub checksum: Option<String>,
    /// The files kept of it, by path, and each one's SHA-256.
    pub kept: BTreeMap<String, String>,
    /// Its units at the version followed.
    pub units: Vec<String>,
    /// Of generated code, the commands `ci/generated.tsv` names for the
    /// crates' files: what generates them anew.
    pub generators: Vec<String>,
}

impl Watched {
    /// What its items are addressed by, of `release`.
    fn key(&self, release: &str) -> Key {
        Key::new(&self.directory, &self.name, release)
    }

    /// Its source as the watch names it in the days it was read.
    #[must_use]
    pub fn source_name(&self) -> String {
        match &self.source {
            Source::CratesIo => format!("crates.io {}", self.name),
            Source::Git(url) => format!("git {url}"),
        }
    }

    /// The units it follows: those holding a kept file.
    fn followed_units(&self) -> Vec<String> {
        self.units
            .iter()
            .filter(|unit| {
                self.kept.keys().any(|path| {
                    *path == **unit || (unit.ends_with('/') && path.starts_with(unit.as_str()))
                })
            })
            .cloned()
            .collect()
    }

    /// Whether the upstream file `path` is one the crate follows: kept, or
    /// beneath a unit it follows.
    fn follows_file(&self, path: &str, followed: &[String]) -> bool {
        self.kept.contains_key(path)
            || followed
                .iter()
                .any(|unit| unit.ends_with('/') && path.starts_with(unit.as_str()))
    }
}

/// What a survey found: the items, and whether the upstream's source was
/// read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Surveyed {
    /// What it asks.
    pub found: Vec<Found>,
    /// Why its source could not be read, where it could not.
    pub unread: Option<Unread>,
}

/// Evidence that a release fixes something of security: the line that
/// says it. Severe by the watch's own predicate, the finding's (rule 2 of
/// the intake): a changed line of code the crate follows that speaks of
/// security, or a changed safety comment, is a fix nobody may have filed
/// an advisory for (measurement 0178).
struct Evidence;

impl Finding for Evidence {
    fn id(&self) -> &'static str {
        "a changed line that speaks of security"
    }

    fn urgent(&self) -> bool {
        true
    }
}

/// When a release published on `published` is due for the line that
/// follows `follows`, as of `today`, with or without `evidence`: the
/// intake's rule, a project whose fixes ship in its next release (Rust's
/// crates, libwayland, hayro: `series`). Where the rule passes it over, as
/// no update, none.
#[must_use]
pub fn due_of(
    follows: &Version,
    release: &Version,
    published: Date,
    evidence: bool,
    today: Date,
) -> Option<Date> {
    let line = Line {
        cadence: Cadence::Series,
        pinned: follows.clone(),
        depth: Depth::TWO,
        odd_minors: false,
        ceiling: None,
    };
    let release = Release {
        version: release.clone(),
        published,
        series_opened: published,
    };
    let fixes: &[&dyn Finding] = if evidence { &[&Evidence] } else { &[] };
    match due(&line, &release, fixes, today) {
        Intake::Take { due, .. } => Some(due),
        Intake::Hold { until } => Some(until),
        Intake::Passed(_) | Intake::Ceiling { .. } | Intake::Person(_) => None,
    }
}

/// Whether a Git tag read as `version` is of a development series: a
/// pre-release, or a third number of 90 or more -- the numbering of
/// freedesktop.org's projects, libwayland's `1.26.90` its 1.27's alpha and
/// `1.26.91`, `1.26.92` its beta and candidate.
#[must_use]
pub fn tag_in_development(version: &Version) -> bool {
    version.is_development(false) || version.number(2) >= 90
}

/// `text` read as an upstream's release: a leading `v` set aside, as tags
/// write one (`v1.0`).
#[must_use]
pub fn release_of(text: &str) -> Option<Version> {
    version::read(text.strip_prefix('v').unwrap_or(text)).ok()
}

/// The tag `tag` of the upstream `upstream` read as its release: as
/// [`release_of`] reads one, the upstream's name and a hyphen set aside
/// first where the tag begins with them, as libwacom names its tags
/// (`libwacom-2.20.1`).
#[must_use]
pub fn release_of_tag(upstream: &str, tag: &str) -> Option<Version> {
    release_of(
        tag.strip_prefix(upstream)
            .and_then(|rest| rest.strip_prefix('-'))
            .unwrap_or(tag),
    )
}

/// What `watched`'s upstream asks, read through `upstreams` on `today`.
pub fn survey(watched: &Watched, upstreams: &dyn Upstreams, today: Date) -> Surveyed {
    let read = match (&watched.source, watched.kind) {
        (Source::Git(url), Kind::Generated) => generated(watched, url, upstreams, today),
        (Source::CratesIo, _) => crate_releases(watched, upstreams, today),
        (Source::Git(url), _) if is_commit(&watched.follows) => {
            commits(watched, url, upstreams, today)
        }
        (Source::Git(url), _) => tags(watched, url, upstreams, today),
    };
    match read {
        Ok(found) => Surveyed {
            found,
            unread: None,
        },
        Err((found, unread)) => Surveyed {
            found,
            unread: Some(unread),
        },
    }
}

/// Why an upstream followed at what reads as no version is not read: no
/// release can be held to it.
fn unversioned(watched: &Watched) -> Unread {
    Unread::new(
        watched.source_name(),
        format!(
            "{} follows {} {}, which reads as no version",
            watched.directory, watched.name, watched.follows
        ),
    )
}

/// What a survey that stopped returns: what it found before, and why it
/// stopped.
type Stopped = (Vec<Found>, Unread);

/// An item due today that says what is wrong with what the crate follows.
fn urgent_now(watched: &Watched, problems: &[String], today: Date) -> Found {
    Found {
        key: watched.key(&watched.follows),
        urgency: Urgency::Urgent,
        due: today,
        what: format!(
            "{} follows {} {}, and {}: read why, take over what matters, and record a release that \
             stands (the crate's manifest and ci/adopted/{}.sha256)",
            watched.directory,
            watched.name,
            watched.follows,
            problems.join("; and "),
            watched.name
        ),
    }
}

/// Whether the upstream file `path` is beneath `unit`: the file itself, or
/// a directory ending in `/` above it.
fn beneath(path: &str, unit: &str) -> bool {
    path == unit || (unit.ends_with('/') && path.starts_with(unit))
}

/// What is wrong with the records of `watched`, held to `files`, the
/// upstream's at the version followed: each kept file not as it is there,
/// each unit with no file there, and of a crate -- its `Cargo.toml` at the
/// root -- each file of its `src/` beneath no unit.
fn unlike_followed(watched: &Watched, files: &Files) -> Vec<String> {
    let mut problems = Vec::new();
    let unlike: Vec<&str> = watched
        .kept
        .iter()
        .filter(|(path, digest)| files.get(path.as_str()).map(|file| &file.digest) != Some(digest))
        .map(|(path, _)| path.as_str())
        .collect();
    if !unlike.is_empty() {
        problems.push(format!(
            "ci/adopted/{}.sha256 holds {} file(s) not as {} has them ({}), so {} was recorded \
             without being read",
            watched.name,
            unlike.len(),
            watched.follows,
            unlike.join(", "),
            watched.follows
        ));
    }
    // A unit beside the crate is read only as far as its kept files are.
    let absent: Vec<&str> = watched
        .units
        .iter()
        .filter(|unit| !unit.starts_with("../"))
        .filter(|unit| !files.keys().any(|path| beneath(path, unit)))
        .map(String::as_str)
        .collect();
    if !absent.is_empty() {
        problems.push(format!(
            "ci/adopted/{}.units records {} unit(s) {} does not have ({})",
            watched.name,
            absent.len(),
            watched.follows,
            absent.join(", ")
        ));
    }
    // Of the crate wherever it lies in its repository: at the root, or
    // one of a workspace (hayro's `hayro-syntax/`), found by its manifest.
    for place in crate_places(watched) {
        if !is_crate_at(files, &place, &watched.name) {
            continue;
        }
        let source = format!("{place}src/");
        let unaccounted: Vec<&str> = files
            .keys()
            .filter(|path| path.starts_with(&source))
            .filter(|path| !watched.units.iter().any(|unit| beneath(path, unit)))
            .map(String::as_str)
            .collect();
        if !unaccounted.is_empty() {
            problems.push(format!(
                "{} has {} file(s) of its {source} beneath no unit, in neither list ({}): record \
                 each one's unit in ci/adopted/{}.units, and keep its files in \
                 ci/adopted/{}.sha256 and the crate's ATTRIBUTION.md or say the unit not taken \
                 there",
                watched.follows,
                unaccounted.len(),
                unaccounted.join(", "),
                watched.name,
                watched.name
            ));
        }
    }
    problems
}

/// Where in its upstream's tree the crate `watched` follows may lie: the
/// part of each unit and kept file before its `src/` -- the root for a
/// crate at it, `hayro-syntax/` for one of a workspace. A file beside a
/// crates.io release (`../`) is of no crate followed; the root of a
/// crates.io release is its crate's.
fn crate_places(watched: &Watched) -> BTreeSet<String> {
    let released = matches!(watched.source, Source::CratesIo).then(String::new);
    watched
        .units
        .iter()
        .chain(watched.kept.keys())
        .filter(|path| !path.starts_with("../"))
        .filter_map(|path| {
            if path.starts_with("src/") {
                Some(String::new())
            } else {
                path.find("/src/").map(|at| path[..=at].to_owned())
            }
        })
        .chain(released)
        .collect()
}

/// Whether `files` hold at `place` the manifest of the crate `name`, by
/// its name as crates.io takes one (case, `-` and `_` alike).
fn is_crate_at(files: &Files, place: &str, name: &str) -> bool {
    #[derive(Deserialize)]
    struct Manifest {
        package: Option<Package>,
    }
    #[derive(Deserialize)]
    struct Package {
        name: String,
    }
    let fold = |name: &str| name.to_ascii_lowercase().replace('_', "-");
    files
        .get(&format!("{place}Cargo.toml"))
        .and_then(|file| std::str::from_utf8(&file.bytes).ok())
        .and_then(|text| toml::from_str::<Manifest>(text).ok())
        .and_then(|manifest| manifest.package)
        .is_some_and(|package| fold(&package.name) == fold(name))
}

/// What `release` asks of `watched`, read against `before`, the files of
/// the release before it: the files it changes that the crate follows and
/// the evidence of security in what it changed there or in its changelog.
fn assess(watched: &Watched, before: &Files, release: &Files) -> (Vec<String>, Option<String>) {
    let followed = watched.followed_units();
    let paths: BTreeSet<&str> = before
        .keys()
        .chain(release.keys())
        .map(String::as_str)
        .collect();
    let touched: Vec<String> = paths
        .iter()
        .filter(|path| watched.follows_file(path, &followed))
        .filter(|path| {
            before.get(**path).map(|file| &file.digest)
                != release.get(**path).map(|file| &file.digest)
        })
        .map(|path| (*path).to_owned())
        .collect();
    let changelogs = paths
        .iter()
        .filter(|path| is_changelog(path))
        .map(|path| (*path).to_owned());
    let evidence = touched.iter().cloned().chain(changelogs).find_map(|path| {
        changed_lines(before.get(&path), release.get(&path))
            .into_iter()
            .find(|line| speaks_of_security(line))
            .map(|line| quoted(&path, &line))
    });
    (touched, evidence)
}

/// `path: line`, the line cut to [`QUOTED`] characters, on one line.
fn quoted(path: &str, line: &str) -> String {
    let cut: String = line.trim().chars().take(QUOTED).collect();
    super::items::one_line(&format!("{path}: {cut}"))
}

/// The work a release `version` of `watched` that changes `touched` asks.
fn work(watched: &Watched, version: &str, touched: &[String], evidence: Option<&str>) -> String {
    let mut what = if touched.is_empty() {
        format!(
            "{} {version} changes no file {} follows: follow it (the crate's manifest and \
             ci/adopted/{}.sha256)",
            watched.name, watched.directory, watched.name
        )
    } else {
        format!(
            "{} {version} changes {} file(s) {} follows ({}): read them for what {} has to take \
             over, then follow {version} (the crate's manifest and ci/adopted/{}.sha256)",
            watched.name,
            touched.len(),
            watched.directory,
            touched.join(", "),
            watched.directory,
            watched.name
        )
    };
    if let Some(evidence) = evidence {
        let _ = write!(what, "; it speaks of security ({evidence})");
    }
    what
}

/// The item of a release, timed by the intake's rule from `published`; no
/// item where the rule passes it over.
fn release_item(
    watched: &Watched,
    (version, published): (&str, Date),
    (touched, evidence): (&[String], Option<String>),
    today: Date,
) -> Option<Found> {
    let pinned = release_of(&watched.follows)?;
    let release = release_of(version)?;
    let due = due_of(&pinned, &release, published, evidence.is_some(), today)?;
    Some(Found {
        key: watched.key(version),
        urgency: if evidence.is_some() {
            Urgency::Urgent
        } else {
            Urgency::Routine
        },
        due,
        what: work(watched, version, touched, evidence.as_deref()),
    })
}

/// The newer releases of `entries` than `follows`, oldest first: neither
/// yanked nor of a development series.
fn newer_entries<'a>(entries: &'a [Entry], follows: &Version) -> Vec<(Version, &'a Entry)> {
    let mut newer: Vec<(Version, &Entry)> = entries
        .iter()
        .filter(|entry| !entry.yanked)
        .filter_map(|entry| Some((release_of(&entry.version)?, entry)))
        .filter(|(version, _)| version > follows && !version.is_development(false))
        .collect();
    newer.sort_by(|one, other| one.0.cmp(&other.0));
    newer
}

/// A crates.io upstream's releases after the one followed.
fn crate_releases(
    watched: &Watched,
    upstreams: &dyn Upstreams,
    today: Date,
) -> Result<Vec<Found>, Stopped> {
    let stopped = |found: Vec<Found>| move |unread: Unread| (found, unread);
    let entries = upstreams
        .index(&watched.name)
        .map_err(stopped(Vec::new()))?;
    let follows = watched.follows.as_str();
    let declared = watched.checksum.as_deref().unwrap_or_default();
    let listed = entries
        .as_ref()
        .and_then(|entries| entries.iter().find(|entry| entry.version == follows));
    let mut problems = Vec::new();
    match listed {
        None => problems.push(format!("{follows} is no release crates.io's index lists")),
        Some(entry) if entry.checksum != declared => problems.push(format!(
            "{follows}'s .crate has the checksum {}, not the {declared} the manifest declares",
            entry.checksum
        )),
        Some(entry) => {
            if entry.yanked {
                problems.push(format!("{follows} is yanked"));
            }
        }
    }
    // A version followed crates.io does not list as recorded is no base to
    // read the releases after it against.
    let Some(entry) = listed.filter(|entry| entry.checksum == declared).cloned() else {
        let found = vec![urgent_now(watched, &problems, today)];
        return Err((
            found,
            Unread::new(watched.source_name(), problems.join("; ")),
        ));
    };
    let entries = entries.unwrap_or_default();
    let base =
        release_files(watched, upstreams, follows, &entry.checksum).map_err(stopped(Vec::new()))?;
    problems.extend(unlike_followed(watched, &base));
    let mut found = Vec::new();
    if !problems.is_empty() {
        found.push(urgent_now(watched, &problems, today));
    }
    let Some(pinned) = release_of(follows) else {
        return Err((found, unversioned(watched)));
    };
    let mut before = base;
    for (_, entry) in newer_entries(&entries, &pinned) {
        let Some(published) = entry.published else {
            let unread = Unread::new(
                watched.source_name(),
                format!(
                    "crates.io's index names no day {} {} was published",
                    watched.name, entry.version
                ),
            );
            return Err((found, unread));
        };
        let release = match release_files(watched, upstreams, &entry.version, &entry.checksum) {
            Ok(release) => release,
            Err(unread) => return Err((found, unread)),
        };
        let (touched, evidence) = assess(watched, &before, &release);
        let mut item = release_item(
            watched,
            (&entry.version, published),
            (&touched, evidence),
            today,
        );
        if let (Some(item), Some(moved)) = (item.as_mut(), moved_repository(&before, &release)) {
            let _ = write!(item.what, "; {moved}");
        }
        found.extend(item);
        before = release;
    }
    Ok(found)
}

/// Where a release's manifest says its repository is, against the one
/// before it: said where it moved.
fn moved_repository(before: &Files, release: &Files) -> Option<String> {
    let before = repository_of(before)?;
    let now = repository_of(release)?;
    (normalised(&before) != normalised(&now))
        .then(|| format!("its repository moved from {before} to {now}"))
}

/// A URL without the endings that name one place twice: a `/` or `.git`
/// at its end.
fn normalised(url: &str) -> &str {
    let url = url.trim_end_matches('/');
    url.strip_suffix(".git").unwrap_or(url)
}

/// The repository a `.crate`'s manifest names.
fn repository_of(files: &Files) -> Option<String> {
    #[derive(Deserialize)]
    struct Manifest {
        package: Package,
    }
    #[derive(Deserialize)]
    struct Package {
        repository: Option<String>,
    }
    let text = std::str::from_utf8(&files.get("Cargo.toml")?.bytes).ok()?;
    toml::from_str::<Manifest>(text).ok()?.package.repository
}

/// The commit a `.crate` was packaged from, and the crate's place in its
/// repository, as `.cargo_vcs_info.json` says them.
fn packaged_from(files: &Files) -> Option<(String, String)> {
    #[derive(Deserialize)]
    struct Info {
        git: Git,
        #[serde(default)]
        path_in_vcs: String,
    }
    #[derive(Deserialize)]
    struct Git {
        sha1: String,
    }
    let info: Info = atomos_json::from_slice(&files.get(".cargo_vcs_info.json")?.bytes).ok()?;
    is_commit(&info.git.sha1).then_some((info.git.sha1, info.path_in_vcs))
}

/// `path`, a file of the repository beside a crate (`../` first), from the
/// repository's root, the crate at `place` in it: none where it leaves
/// the repository.
fn resolved(place: &str, path: &str) -> Option<String> {
    let mut parts: Vec<&str> = place.split('/').filter(|part| !part.is_empty()).collect();
    for part in path.split('/') {
        match part {
            ".." => {
                parts.pop()?;
            }
            "." | "" => {}
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// A crates.io release's files: its `.crate`'s, and each kept file beside
/// the crate (`../`), read from its repository at the commit the release
/// was packaged from -- absent where the repository no longer holds it.
fn release_files(
    watched: &Watched,
    upstreams: &dyn Upstreams,
    version: &str,
    checksum: &str,
) -> Result<Files, Unread> {
    let mut files = upstreams.release(&watched.name, version, checksum)?;
    let beside: Vec<&String> = watched
        .kept
        .keys()
        .filter(|path| path.starts_with("../"))
        .collect();
    if beside.is_empty() {
        return Ok(files);
    }
    let what = format!("{} {version}", watched.name);
    let (commit, place) = packaged_from(&files)
        .ok_or_else(|| Unread::new(&what, "the .crate names no commit it was packaged from"))?;
    let repository = repository_of(&files)
        .ok_or_else(|| Unread::new(&what, "the .crate names no repository it was packaged from"))?;
    // What a published manifest names is fetched only from the web, as
    // every repository a manifest declares is.
    if !repository.starts_with("https://") {
        return Err(Unread::new(
            &what,
            format!("the .crate names the repository {repository:?}, no https:// one"),
        ));
    }
    let mut wanted = Vec::new();
    for path in &beside {
        let within = resolved(&place, path)
            .ok_or_else(|| Unread::new(&what, format!("{path} leaves the repository")))?;
        wanted.push(((*path).clone(), within));
    }
    let units: Vec<String> = wanted.iter().map(|(_, within)| within.clone()).collect();
    let tree = upstreams.tree(&repository, &commit, &units)?;
    for (path, within) in wanted {
        if let Some(file) = tree.get(&within) {
            files.insert(path, file.clone());
        }
    }
    Ok(files)
}

/// The paths a Git upstream is read at: its units, the files it keeps, and
/// where the crate may lie its manifest and `src/`, whose files a crate
/// accounts for by its units.
fn wanted_units(watched: &Watched) -> Vec<String> {
    let places = crate_places(watched);
    watched
        .units
        .iter()
        .chain(watched.kept.keys())
        .cloned()
        .chain(
            places
                .iter()
                .flat_map(|place| [format!("{place}Cargo.toml"), format!("{place}src/")]),
        )
        .collect()
}

/// A repository that answers from another place than the one declared: an
/// item of its own.
fn moved(
    watched: &Watched,
    url: &str,
    upstreams: &dyn Upstreams,
    today: Date,
) -> Result<Option<Found>, Unread> {
    let now = upstreams.answers_at(url)?;
    Ok((normalised(&now) != normalised(url)).then(|| Found {
        key: watched.key(&now),
        urgency: Urgency::Routine,
        due: today,
        what: format!(
            "the repository {url} of {} answers from {now}: read where and why it moved, and declare \
             its source anew in {}'s manifest",
            watched.name, watched.directory
        ),
    }))
}

/// A Git upstream's tags after the one followed, as releases.
fn tags(
    watched: &Watched,
    url: &str,
    upstreams: &dyn Upstreams,
    today: Date,
) -> Result<Vec<Found>, Stopped> {
    let mut found = Vec::new();
    found.extend(moved(watched, url, upstreams, today).map_err(|unread| (Vec::new(), unread))?);
    let listed = match upstreams.tags(url) {
        Ok(listed) => listed,
        Err(unread) => return Err((found, unread)),
    };
    let units = wanted_units(watched);
    let Some(pinned) = release_of(&watched.follows)
        .filter(|_| listed.iter().any(|tag| tag.name == watched.follows))
    else {
        found.push(urgent_now(
            watched,
            &[format!("{} is no tag of {url}", watched.follows)],
            today,
        ));
        return Err((
            found,
            Unread::new(url, format!("no tag {}", watched.follows)),
        ));
    };
    let base = match upstreams.tree(url, &watched.follows, &units) {
        Ok(base) => base,
        Err(unread) => return Err((found, unread)),
    };
    let problems = unlike_followed(watched, &base);
    if !problems.is_empty() {
        found.push(urgent_now(watched, &problems, today));
    }
    let mut newer: Vec<(Version, &super::feeds::Tag)> = listed
        .iter()
        .filter_map(|tag| Some((release_of(&tag.name)?, tag)))
        .filter(|(version, _)| *version > pinned && !tag_in_development(version))
        .collect();
    newer.sort_by(|one, other| one.0.cmp(&other.0));
    let mut before = base;
    for (_, tag) in newer {
        let release = match upstreams.tree(url, &tag.name, &units) {
            Ok(release) => release,
            Err(unread) => return Err((found, unread)),
        };
        let (touched, evidence) = assess(watched, &before, &release);
        found.extend(release_item(
            watched,
            (&tag.name, tag.published),
            (&touched, evidence),
            today,
        ));
        before = release;
    }
    Ok(found)
}

/// A generated crate's upstream: a newer tag is a work item to generate
/// the crate from it.
fn generated(
    watched: &Watched,
    url: &str,
    upstreams: &dyn Upstreams,
    today: Date,
) -> Result<Vec<Found>, Stopped> {
    let mut found = Vec::new();
    found.extend(moved(watched, url, upstreams, today).map_err(|unread| (Vec::new(), unread))?);
    let listed = match upstreams.tags(url) {
        Ok(listed) => listed,
        Err(unread) => return Err((found, unread)),
    };
    let Some(pinned) = release_of(&watched.follows) else {
        return Err((found, unversioned(watched)));
    };
    let newest = listed
        .iter()
        .filter_map(|tag| Some((release_of_tag(&watched.name, &tag.name)?, tag)))
        .filter(|(version, _)| *version > pinned && !tag_in_development(version))
        .max_by(|one, other| one.0.cmp(&other.0));
    if let Some((version, tag)) = newest
        && let Some(due) = due_of(&pinned, &version, tag.published, false, today)
    {
        let by = if watched.generators.is_empty() {
            "by the generator its generated files name".to_owned()
        } else {
            format!(
                "by what ci/generated.tsv names for it ({})",
                watched.generators.join(", ")
            )
        };
        found.push(Found {
            key: watched.key(&tag.name),
            urgency: Urgency::Routine,
            due,
            what: format!(
                "{} {} is released after {}, which {} is generated from: generate it anew from {} \
                 {by}",
                watched.name, tag.name, watched.follows, watched.directory, tag.name
            ),
        });
    }
    Ok(found)
}

/// A Git upstream followed at a commit: the commits after it that change a
/// file the crate follows, or whose subject names the upstream.
fn commits(
    watched: &Watched,
    url: &str,
    upstreams: &dyn Upstreams,
    today: Date,
) -> Result<Vec<Found>, Stopped> {
    let mut found = Vec::new();
    found.extend(moved(watched, url, upstreams, today).map_err(|unread| (Vec::new(), unread))?);
    let units = wanted_units(watched);
    let listed = match upstreams.commits(url, &watched.follows) {
        Ok(listed) => listed,
        Err(unread) => return Err((found, unread)),
    };
    let base = match upstreams.tree(url, &watched.follows, &units) {
        Ok(base) => base,
        Err(unread) => return Err((found, unread)),
    };
    let problems = unlike_followed(watched, &base);
    if !problems.is_empty() {
        found.push(urgent_now(watched, &problems, today));
    }
    let followed = watched.followed_units();
    let prefix = format!("{}:", watched.name);
    let relevant: Vec<&super::feeds::Commit> = listed
        .iter()
        .filter(|commit| {
            commit.subject.starts_with(&prefix)
                || commit
                    .paths
                    .iter()
                    .any(|path| watched.follows_file(path, &followed))
        })
        .collect();
    let (Some(newest), Some(oldest)) = (relevant.first(), relevant.last()) else {
        return Ok(found);
    };
    let head = match upstreams.tree(url, &newest.id, &units) {
        Ok(head) => head,
        Err(unread) => return Err((found, unread)),
    };
    let (touched, evidence) = assess(watched, &base, &head);
    let evidence = evidence.or_else(|| {
        relevant
            .iter()
            .find(|commit| speaks_of_security(&commit.subject))
            .map(|commit| quoted(&commit.id[..12], &commit.subject))
    });
    // The step from the commit followed to the newest is one release past
    // it, timed by its first commit's day.
    let due = release_of("0")
        .zip(release_of("1"))
        .and_then(|(pinned, next)| {
            due_of(&pinned, &next, oldest.published, evidence.is_some(), today)
        });
    let subjects: Vec<String> = relevant
        .iter()
        .take(SUBJECTS)
        .map(|commit| format!("{} {}", &commit.id[..12], commit.subject))
        .collect();
    let mut what = format!(
        "{} commit(s) of {} after {} change a file {} follows or name it ({}{}), the newest {} of {}; \
         {} file(s) changed ({}): read them, take over what matters, and follow {}",
        relevant.len(),
        watched.name,
        &watched.follows[..12],
        watched.directory,
        subjects.join("; "),
        if relevant.len() > SUBJECTS {
            "; ..."
        } else {
            ""
        },
        &newest.id[..12],
        newest.published,
        touched.len(),
        touched.join(", "),
        newest.id
    );
    if let Some(evidence) = &evidence {
        let _ = write!(what, "; it speaks of security ({evidence})");
    }
    found.extend(due.map(|due| Found {
        key: watched.key(&watched.follows),
        urgency: if evidence.is_some() {
            Urgency::Urgent
        } else {
            Urgency::Routine
        },
        due,
        what,
    }));
    Ok(found)
}

/// Whether the crate that follows `watched` has reached `release`, an open
/// item's, now: a release or tag no newer than the one followed, or, of a
/// commit followed, another commit than the item's, the step it was of
/// taken. Of a moved repository, whether the manifest declares it there
/// now.
#[must_use]
pub fn reached(watched: &Watched, release: &str) -> bool {
    if let Source::Git(url) = &watched.source
        && release.contains("://")
    {
        return normalised(url) == normalised(release);
    }
    if is_commit(&watched.follows) || is_commit(release) {
        return release != watched.follows;
    }
    match (release_of(release), release_of(&watched.follows)) {
        (Some(release), Some(follows)) => release <= follows,
        _ => release == watched.follows,
    }
}

/// Whether `path` is a changelog at an upstream's root, by the names
/// projects give theirs (rustix's `CHANGES.md`, rug's `RELEASES.md`,
/// calloop's `CHANGELOG.md`, libwayland's `NEWS`).
#[must_use]
pub fn is_changelog(path: &str) -> bool {
    if path.contains('/') {
        return false;
    }
    let stem = path.split_once('.').map_or(path, |(stem, _)| stem);
    ["CHANGELOG", "CHANGES", "RELEASES", "NEWS", "HISTORY"]
        .iter()
        .any(|name| stem.eq_ignore_ascii_case(name))
}

/// The lines a release removed from a file and those it added, the removed
/// first: `before` and `after` the file's, absent where it was not there.
/// Counted as a multiset of lines, so that a line moved is no change and a
/// line kept, as a changelog keeps its older entries, none.
#[must_use]
pub fn changed_lines(before: Option<&File>, after: Option<&File>) -> Vec<String> {
    let lines = |file: Option<&File>| -> Vec<String> {
        file.map_or_default(|file| {
            String::from_utf8_lossy(&file.bytes)
                .lines()
                .map(str::to_owned)
                .collect()
        })
    };
    let (before, after) = (lines(before), lines(after));
    let (mut in_before, mut in_after) = (counted(&before), counted(&after));
    let mut changed = Vec::new();
    for line in &before {
        match in_after.get_mut(line.as_str()) {
            Some(left) if *left > 0 => *left -= 1,
            _ => changed.push(line.clone()),
        }
    }
    for line in &after {
        match in_before.get_mut(line.as_str()) {
            Some(left) if *left > 0 => *left -= 1,
            _ => changed.push(line.clone()),
        }
    }
    changed
}

/// How often each line of `lines` is there.
fn counted(lines: &[String]) -> BTreeMap<&str, usize> {
    let mut counted: BTreeMap<&str, usize> = BTreeMap::new();
    for line in lines {
        *counted.entry(line.as_str()).or_default() += 1;
    }
    counted
}

/// The words, as whole words in any case, that make a changed line speak of
/// security: decision 0125 §6's three, the names of an advisory -- RustSec
/// and GitHub's identifiers, a CVE -- and of the memory errors advisories
/// name, each a run of words (measurement 0178).
const SECURITY: &[&[&str]] = &[
    &["security"],
    &["soundness"],
    &["unsound"],
    &["unsoundness"],
    &["undefined", "behaviour"],
    &["undefined", "behavior"],
    &["use", "after", "free"],
    &["out", "of", "bounds"],
    &["double", "free"],
    &["memory", "safety"],
    &["buffer", "overflow"],
    &["data", "race"],
    &["cve"],
    &["rustsec"],
    &["ghsa"],
];

/// Whether `line` speaks of security: a word of the list `SECURITY`, a
/// word that begins `vulnerab` -- a name of code joined by `_` one word, no
/// run of them -- or a comment that justifies unsafe code (`// SAFETY:`,
/// `// Safety:`, a `# Safety` section) -- a soundness fix changes
/// the reasoning beside the unsafe code it fixes, whether or not its author
/// says the word (measurement 0178).
#[must_use]
pub fn speaks_of_security(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let words: Vec<&str> = lower
        // A name of code is one word: `undefined_behavior()` is
        // the template engine's setting of how an undefined value behaves.
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .filter(|word| !word.is_empty())
        .collect();
    let named = SECURITY
        .iter()
        .any(|run| words.windows(run.len()).any(|window| window == *run));
    named || words.iter().any(|word| word.starts_with("vulnerab")) || safety_comment(&lower)
}

/// Whether `lower`, a line in lower case, holds a comment that begins with
/// the word `safety`, a `#` before it allowed: `// safety:`, `/// # safety`,
/// `/* safety: ... */`.
fn safety_comment(lower: &str) -> bool {
    let mut rest = lower;
    while let Some(at) = rest.find("//").or_else(|| rest.find("/*")) {
        let after = &rest[at + 2..];
        let after = after
            .strip_prefix(['/', '!', '*'])
            .unwrap_or(after)
            .trim_start();
        let after = after.strip_prefix('#').map_or(after, str::trim_start);
        if let Some(tail) = after.strip_prefix("safety")
            && !tail.starts_with(|character: char| {
                character.is_ascii_alphanumeric() || character == '_'
            })
        {
            return true;
        }
        rest = &rest[at + 2..];
    }
    false
}

#[cfg(test)]
mod tests {
    //! Each kind of upstream surveyed against a registry of the tests' own,
    //! the cases of the Python watch this replaced among them; the oracle
    //! is decision 0125 §6's words and the intake's rule (REQ-DEP-16,
    //! REQ-DEP-17), written out as the items expected.

    use std::collections::BTreeMap;

    use atomos_conformance::origin::declaration::{Kind, Source};
    use atomos_intake::rule::Finding as _;
    use jiff::civil::{Date, date};

    use super::{
        Evidence, Watched, changed_lines, due_of, is_changelog, reached, release_of, resolved,
        speaks_of_security, survey,
    };
    use crate::watch::feeds::{Commit, Entry, Tag};
    use crate::watch::items::{Found, Urgency};
    use crate::watch::upstreams::{File, Files, Unread, Upstreams};

    const TODAY: Date = date(2099, 2, 1);
    const URL: &str = "https://git.example/up/project";
    const MOVED: &str = "https://git.example/elsewhere/project";

    /// The SHA-256 a test's file stands for: its FNV-1a, written as 64
    /// hexadecimal digits -- equal for equal bytes, as a digest is.
    fn digest(bytes: &[u8]) -> String {
        format!(
            "{:064x}",
            atomos_crc::fnv::hash(bytes, atomos_crc::fnv::START)
        )
    }

    fn file(text: &str) -> File {
        File {
            digest: digest(text.as_bytes()),
            bytes: text.as_bytes().to_vec(),
        }
    }

    fn files(pairs: &[(&str, &str)]) -> Files {
        pairs
            .iter()
            .map(|(path, text)| ((*path).to_owned(), file(text)))
            .collect()
    }

    fn day(days_before: i64) -> Date {
        TODAY
            .checked_sub(jiff::Span::new().days(days_before))
            .expect("a day")
    }

    /// A registry, repositories and their answers, of the test's own.
    #[derive(Default)]
    struct Registry {
        index: BTreeMap<String, Option<Vec<Entry>>>,
        releases: BTreeMap<(String, String), Files>,
        tags: BTreeMap<String, Vec<Tag>>,
        commits: BTreeMap<String, Vec<Commit>>,
        trees: BTreeMap<(String, String), Files>,
        moved: BTreeMap<String, String>,
    }

    fn unread(what: &str) -> Unread {
        Unread {
            what: what.to_owned(),
            why: "not served".to_owned(),
        }
    }

    impl Upstreams for Registry {
        fn index(&self, name: &str) -> Result<Option<Vec<Entry>>, Unread> {
            self.index.get(name).cloned().ok_or_else(|| unread(name))
        }

        fn release(&self, name: &str, version: &str, checksum: &str) -> Result<Files, Unread> {
            let entry = self.index.get(name).cloned().flatten().unwrap_or_default();
            if !entry
                .iter()
                .any(|entry| entry.version == version && entry.checksum == checksum)
            {
                return Err(unread(&format!("{name} {version} of {checksum}")));
            }
            self.releases
                .get(&(name.to_owned(), version.to_owned()))
                .cloned()
                .ok_or_else(|| unread(version))
        }

        fn tags(&self, url: &str) -> Result<Vec<Tag>, Unread> {
            self.tags.get(url).cloned().ok_or_else(|| unread(url))
        }

        fn commits(&self, url: &str, since: &str) -> Result<Vec<Commit>, Unread> {
            self.commits
                .get(&format!("{url} {since}"))
                .cloned()
                .ok_or_else(|| unread(since))
        }

        fn tree(&self, url: &str, revision: &str, units: &[String]) -> Result<Files, Unread> {
            let tree = self
                .trees
                .get(&(url.to_owned(), revision.to_owned()))
                .ok_or_else(|| unread(revision))?;
            Ok(tree
                .iter()
                .filter(|(path, _)| crate::watch::upstreams::wanted(path, units))
                .map(|(path, file)| (path.clone(), file.clone()))
                .collect())
        }

        fn answers_at(&self, url: &str) -> Result<String, Unread> {
            if url.contains("unanswered") {
                return Err(unread(url));
            }
            Ok(self
                .moved
                .get(url)
                .cloned()
                .unwrap_or_else(|| format!("{url}/")))
        }
    }

    /// An index entry of `files`' `.crate`, published `days` before today.
    fn entry(version: &str, files: &Files, days: i64, yanked: bool) -> Entry {
        let joined: Vec<u8> = files
            .iter()
            .flat_map(|(path, file)| [path.as_bytes(), &file.bytes].concat())
            .collect();
        Entry {
            version: version.to_owned(),
            checksum: digest(&joined),
            yanked,
            published: Some(day(days)),
        }
    }

    /// `crates/atomos-<name>` following crate `name` at `follows`.
    fn adopting(
        name: &str,
        follows: &str,
        checksum: &str,
        kept: &[(&str, &str)],
        units: &[&str],
    ) -> Watched {
        Watched {
            directory: format!("crates/atomos-{name}"),
            kind: Kind::Adopted,
            name: name.to_owned(),
            source: Source::CratesIo,
            follows: follows.to_owned(),
            checksum: Some(checksum.to_owned()),
            kept: kept
                .iter()
                .map(|(path, text)| ((*path).to_owned(), digest(text.as_bytes())))
                .collect(),
            units: units.iter().map(|unit| (*unit).to_owned()).collect(),
            generators: Vec::new(),
        }
    }

    /// `registry` serving crate `name`'s `releases`, each a version, its
    /// files, its age in days and whether yanked.
    fn served(
        registry: &mut Registry,
        name: &str,
        releases: &[(&str, Files, i64, bool)],
    ) -> Vec<Entry> {
        let mut entries = Vec::new();
        for (version, files, days, yanked) in releases {
            entries.push(entry(version, files, *days, *yanked));
            registry
                .releases
                .insert((name.to_owned(), (*version).to_owned()), files.clone());
        }
        registry
            .index
            .insert(name.to_owned(), Some(entries.clone()));
        entries
    }

    fn key_of(found: &[Found]) -> Vec<(String, Urgency, Date)> {
        found
            .iter()
            .map(|found| (found.key.release.clone(), found.urgency, found.due))
            .collect()
    }

    /// Verifies: REQ-DEP-269, REQ-DEP-271.
    /// Technique: scenario -- the Python watch's registry `lib`, each release
    /// read against the one before it: 1.1.0's followed file speaks of
    /// soundness (urgent, due at once), 1.2.0's changelog of a CVE (urgent),
    /// 1.3.0 keeps that entry and changes nothing followed, its changelog
    /// below `docs/` no changelog of the crate's (routine, held its week
    /// from the day it came out), 1.4.0 yanked (no item), a pre-release
    /// passed over.
    #[test]
    fn each_crates_io_release_is_read_against_the_one_before_it() {
        let mut registry = Registry::default();
        let soundness = "// Soundness: a's length checked.\nfn a() {}\n";
        let releases = [
            (
                "1.0.0",
                files(&[
                    ("src/a.rs", "fn a() {}\n"),
                    ("src/b.rs", "fn b() {}\n"),
                    ("CHANGES.md", "# 1.0.0\n"),
                ]),
                90,
                false,
            ),
            (
                "1.1.0",
                files(&[
                    ("src/a.rs", soundness),
                    ("src/b.rs", "fn b() {}\n"),
                    ("CHANGES.md", "# 1.1.0\n# 1.0.0\n"),
                ]),
                30,
                false,
            ),
            (
                "1.2.0",
                files(&[
                    ("src/a.rs", soundness),
                    ("src/b.rs", "fn b() {}\n"),
                    (
                        "CHANGES.md",
                        "# 1.2.0\nFixes CVE-2099-0001.\n# 1.1.0\n# 1.0.0\n",
                    ),
                ]),
                20,
                false,
            ),
            (
                "1.3.0",
                files(&[
                    ("src/a.rs", soundness),
                    ("src/b.rs", "fn b() {}\n"),
                    ("src/c.rs", "fn c() {}\n"),
                    (
                        "CHANGES.md",
                        "# 1.3.0\n# 1.2.0\nFixes CVE-2099-0001.\n# 1.1.0\n# 1.0.0\n",
                    ),
                    ("docs/CHANGES.md", "A security fix.\n"),
                ]),
                3,
                false,
            ),
            ("1.4.0", files(&[("src/a.rs", "fn a() {}\n")]), 2, true),
            (
                "1.5.0-rc.1",
                files(&[("src/a.rs", "fn a() {}\n")]),
                1,
                false,
            ),
        ];
        let entries = served(&mut registry, "lib", &releases);
        let watched = adopting(
            "lib",
            "1.0.0",
            &entries[0].checksum,
            &[("src/a.rs", "fn a() {}\n"), ("src/b.rs", "fn b() {}\n")],
            &["src/a.rs", "src/b.rs"],
        );
        let surveyed = survey(&watched, &registry, TODAY);
        assert_eq!(surveyed.unread, None);
        assert_eq!(
            key_of(&surveyed.found),
            [
                ("1.1.0".to_owned(), Urgency::Urgent, day(30)),
                ("1.2.0".to_owned(), Urgency::Urgent, day(20)),
                (
                    "1.3.0".to_owned(),
                    Urgency::Routine,
                    day(3)
                        .checked_add(jiff::Span::new().days(7))
                        .expect("a day")
                ),
            ]
        );
        assert_eq!(
            surveyed.found[0].what,
            "lib 1.1.0 changes 1 file(s) crates/atomos-lib follows (src/a.rs): read them for what \
             crates/atomos-lib has to take over, then follow 1.1.0 (the crate's manifest and \
             ci/adopted/lib.sha256); it speaks of security (src/a.rs: // Soundness: a's length checked.)"
        );
        assert_eq!(
            surveyed.found[1].what,
            "lib 1.2.0 changes no file crates/atomos-lib follows: follow it (the crate's manifest and \
             ci/adopted/lib.sha256); it speaks of security (CHANGES.md: Fixes CVE-2099-0001.)"
        );
    }

    /// Verifies: REQ-DEP-272.
    /// Technique: partition -- a version followed that is yanked (urgent,
    /// and the release after it read all the same), one the index does not
    /// list (urgent, nothing read against it, the source unread), a crate
    /// the index lists nothing of, a checksum not the one declared, an
    /// index that cannot be asked, a release without its day.
    #[test]
    fn a_version_followed_withdrawn_or_unlisted_is_urgent() {
        let mut registry = Registry::default();
        let entries = served(
            &mut registry,
            "old",
            &[
                ("2.0.0", files(&[("src/o.rs", "fn o() {}\n")]), 60, true),
                ("2.1.0", files(&[("src/o.rs", "fn o() { }\n")]), 40, false),
            ],
        );
        let old = adopting(
            "old",
            "2.0.0",
            &entries[0].checksum,
            &[("src/o.rs", "fn o() {}\n")],
            &["src/o.rs"],
        );
        let surveyed = survey(&old, &registry, TODAY);
        assert_eq!(
            key_of(&surveyed.found),
            [
                ("2.0.0".to_owned(), Urgency::Urgent, TODAY),
                ("2.1.0".to_owned(), Urgency::Routine, day(33))
            ]
        );
        assert!(
            surveyed.found[0]
                .what
                .contains("and 2.0.0 is yanked: read why"),
            "{}",
            surveyed.found[0].what
        );
        let gone = adopting("old", "3.0.0", &"0".repeat(64), &[], &[]);
        let surveyed = survey(&gone, &registry, TODAY);
        assert_eq!(
            key_of(&surveyed.found),
            [("3.0.0".to_owned(), Urgency::Urgent, TODAY)]
        );
        assert!(
            surveyed.found[0]
                .what
                .contains("3.0.0 is no release crates.io's index lists")
        );
        assert_eq!(
            surveyed.unread.map(|unread| unread.what),
            Some("crates.io old".to_owned())
        );
        let other = adopting("old", "2.1.0", &"0".repeat(64), &[], &[]);
        assert!(
            survey(&other, &registry, TODAY).found[0]
                .what
                .contains("not the 0000")
        );
        registry.index.insert("none".to_owned(), None);
        let none = adopting("none", "1.0.0", &"0".repeat(64), &[], &[]);
        assert!(survey(&none, &registry, TODAY).unread.is_some());
        let unasked = adopting("unasked", "1.0.0", &"0".repeat(64), &[], &[]);
        let surveyed = survey(&unasked, &registry, TODAY);
        assert_eq!((surveyed.found.len(), surveyed.unread.is_some()), (0, true));
        let mut undated = registry.index["old"].clone().expect("listed");
        undated[1].published = None;
        registry.index.insert("old".to_owned(), Some(undated));
        let surveyed = survey(&old, &registry, TODAY);
        assert_eq!(surveyed.found.len(), 1);
        assert!(
            surveyed
                .unread
                .expect("unread")
                .why
                .contains("names no day old 2.1.0 was published")
        );
    }

    /// Verifies: REQ-DEP-270.
    /// Technique: partition -- the records held to the version followed
    /// both ways: a file kept not as it is there; a file of src/ beneath no
    /// unit, in neither list; a unit recorded that is not there; a file not
    /// kept beneath a unit kept in part, and one beneath a unit said not
    /// taken, which are no finding.
    #[test]
    fn the_kept_files_are_held_to_the_version_followed_both_ways() {
        let mut registry = Registry::default();
        let followed = files(&[
            ("Cargo.toml", "[package]\nname = \"rec\"\n"),
            ("src/r.rs", "fn r() {}\n"),
            ("src/m/a.rs", "a\n"),
            ("src/m/part.rs", "p\n"),
            ("src/new.rs", "n\n"),
            ("src/t/x.rs", "x\n"),
        ]);
        let entries = served(&mut registry, "rec", &[("4.0.0", followed, 10, false)]);
        let watched = adopting(
            "rec",
            "4.0.0",
            &entries[0].checksum,
            &[("src/r.rs", "other\n"), ("src/m/a.rs", "a\n")],
            &["src/gone/", "src/r.rs", "src/m/", "src/t/"],
        );
        let surveyed = survey(&watched, &registry, TODAY);
        assert_eq!(
            key_of(&surveyed.found),
            [("4.0.0".to_owned(), Urgency::Urgent, TODAY)]
        );
        assert_eq!(
            surveyed.found[0].what,
            "crates/atomos-rec follows rec 4.0.0, and ci/adopted/rec.sha256 holds 1 file(s) not as \
             4.0.0 has them (src/r.rs), so 4.0.0 was recorded without being read; and \
             ci/adopted/rec.units records 1 unit(s) 4.0.0 does not have (src/gone/); and 4.0.0 has \
             1 file(s) of its src/ beneath no unit, in neither list (src/new.rs): record each one's \
             unit in ci/adopted/rec.units, and keep its files in ci/adopted/rec.sha256 and the \
             crate's ATTRIBUTION.md or say the unit not taken there: read why, take over what \
             matters, and record a release that stands (the crate's manifest and \
             ci/adopted/rec.sha256)"
        );
        // An upstream that is no crate records the units its code is cut
        // from, not all it has.
        let mut registry = Registry::default();
        let followed = files(&[("lib/a.c", "a\n"), ("lib/b.c", "b\n")]);
        let entries = served(&mut registry, "c", &[("1.0.0", followed, 10, false)]);
        let watched = adopting(
            "c",
            "1.0.0",
            &entries[0].checksum,
            &[("lib/a.c", "a\n")],
            &["lib/a.c"],
        );
        assert_eq!(survey(&watched, &registry, TODAY).found, []);
    }

    /// Verifies: REQ-DEP-270.
    /// Technique: partition -- a crate of a workspace followed in its
    /// repository (hayro's `hayro-syntax/` at a commit): a new file of its
    /// `src/` beneath no unit said; one of another member's `src/`, and one
    /// beside a workspace manifest at the root that names no package, not.
    #[test]
    fn a_crate_of_a_workspace_is_held_by_its_own_src() {
        let mut registry = Registry::default();
        registry.tags.insert(URL.to_owned(), vec![tag("v1.0", 400)]);
        registry.trees.insert(
            (URL.to_owned(), "v1.0".to_owned()),
            files(&[
                (
                    "Cargo.toml",
                    "[workspace]\nmembers = [\"project\", \"other\"]\n",
                ),
                ("src/root.rs", "r\n"),
                ("project/Cargo.toml", "[package]\nname = \"Project\"\n"),
                ("project/src/lib.rs", "l\n"),
                ("project/src/new.rs", "n\n"),
                ("other/Cargo.toml", "[package]\nname = \"other\"\n"),
                ("other/src/x.rs", "x\n"),
            ]),
        );
        let watched = git(
            Kind::Adopted,
            "v1.0",
            &[("project/src/lib.rs", "l\n")],
            &["project/src/lib.rs"],
        );
        let found = survey(&watched, &registry, TODAY).found;
        assert_eq!(
            key_of(&found),
            [("v1.0".to_owned(), Urgency::Urgent, TODAY)]
        );
        assert!(
            found[0]
                .what
                .contains("v1.0 has 1 file(s) of its project/src/ beneath no unit, in neither list (project/src/new.rs)"),
            "{}",
            found[0].what
        );
    }

    /// A release of `gen` packaged from the commit of `digit`s.
    fn packaged(digit: char) -> Files {
        let vcs = format!(
            "{{\"git\":{{\"sha1\":\"{}\"}},\"path_in_vcs\":\"crates/gen\"}}",
            digit.to_string().repeat(40)
        );
        files(&[
            ("src/s.rs", "fn s() {}\n"),
            (
                "Cargo.toml",
                "[package]\nname = \"gen\"\nrepository = \"https://git.example/up/gen\"\n",
            ),
            (".cargo_vcs_info.json", &vcs),
        ])
    }

    /// `gen`, followed at 5.0.0 for a file of its repository beside the
    /// crate besides one of its own: 5.1.0 plants a change in that file
    /// alone, 5.2.0's repository no longer holds it.
    fn beside() -> (Registry, Watched) {
        let mut registry = Registry::default();
        let entries = served(
            &mut registry,
            "gen",
            &[
                ("5.0.0", packaged('0'), 50, false),
                ("5.1.0", packaged('1'), 40, false),
                ("5.2.0", packaged('2'), 30, false),
            ],
        );
        for (commit, text) in [
            ('0', Some("fn ops() {}\n")),
            ('1', Some("fn ops() { routes() }\n")),
            ('2', None),
        ] {
            let tree = text.map_or_else(Files::new, |text| files(&[("codegen/src/ops.rs", text)]));
            registry.trees.insert(
                (
                    "https://git.example/up/gen".to_owned(),
                    commit.to_string().repeat(40),
                ),
                tree,
            );
        }
        let watched = adopting(
            "gen",
            "5.0.0",
            &entries[0].checksum,
            &[
                ("src/s.rs", "fn s() {}\n"),
                ("../../codegen/src/ops.rs", "fn ops() {}\n"),
            ],
            &["src/s.rs", "../../codegen/src/"],
        );
        (registry, watched)
    }

    /// Verifies: REQ-DEP-269.
    /// Technique: scenario -- a file followed from the repository beside
    /// the crate (s3s's generator, decision 0348), read at the commit each
    /// release was packaged from: a change planted in it alone is a work
    /// item that names it; a release whose repository no longer holds it,
    /// a change.
    #[test]
    fn a_file_beside_the_crate_is_read_from_its_repository_at_the_packaged_commit() {
        let (registry, watched) = beside();
        let surveyed = survey(&watched, &registry, TODAY);
        assert_eq!(surveyed.unread, None);
        assert_eq!(surveyed.found.len(), 2);
        assert!(surveyed.found[0].what.starts_with(
            "gen 5.1.0 changes 1 file(s) crates/atomos-gen follows (../../codegen/src/ops.rs)"
        ));
        assert!(
            surveyed.found[1]
                .what
                .starts_with("gen 5.2.0 changes 1 file(s)")
        );
    }

    /// Verifies: REQ-DEP-269, REQ-DEP-270, REQ-DEP-274.
    /// Technique: partition -- the edges of a reading: the watch's own
    /// finding named as such; a release no newer than the one followed,
    /// passed over by the rule; a path beside the crate through `.` and an
    /// empty step; a crates.io release followed that reads as no version,
    /// and a newer release whose files cannot be had, each the source
    /// unread; a tag followed whose files are not as kept, urgent.
    #[test]
    fn the_edges_of_a_reading_are_said() {
        assert_eq!(Evidence.id(), "a changed line that speaks of security");
        let one = release_of("1.0.0").expect("a version");
        assert_eq!(due_of(&one, &one, TODAY, false, TODAY), None);
        assert_eq!(
            resolved("crates/gen", ".././/codegen/./a.rs"),
            Some("crates/codegen/a.rs".to_owned())
        );
        let mut registry = Registry::default();
        let entries = served(
            &mut registry,
            "odd",
            &[("x", files(&[("src/a.rs", "a\n")]), 50, false)],
        );
        let odd = adopting("odd", "x", &entries[0].checksum, &[], &[]);
        let surveyed = survey(&odd, &registry, TODAY);
        assert!(
            surveyed
                .unread
                .expect("unread")
                .why
                .contains("reads as no version")
        );
        let entries = served(
            &mut registry,
            "gone",
            &[
                ("1.0.0", files(&[("src/a.rs", "a\n")]), 50, false),
                ("1.1.0", files(&[("src/a.rs", "b\n")]), 20, false),
            ],
        );
        registry
            .releases
            .remove(&("gone".to_owned(), "1.1.0".to_owned()));
        let gone = adopting("gone", "1.0.0", &entries[0].checksum, &[], &[]);
        assert!(survey(&gone, &registry, TODAY).unread.is_some());
        registry.tags.insert(URL.to_owned(), vec![tag("v1.0", 400)]);
        registry.trees.insert(
            (URL.to_owned(), "v1.0".to_owned()),
            files(&[("lib/quirc.c", "q\n")]),
        );
        let unlike = git(
            Kind::Adopted,
            "v1.0",
            &[("lib/quirc.c", "other\n")],
            &["lib/quirc.c"],
        );
        assert_eq!(
            key_of(&survey(&unlike, &registry, TODAY).found),
            [("v1.0".to_owned(), Urgency::Urgent, TODAY)]
        );
    }

    /// Verifies: REQ-DEP-274.
    /// Technique: partition -- a file beside the crate that cannot be
    /// found: a release that names no commit, one that names no repository,
    /// one that names a repository not on the web, a path that leaves the
    /// repository; each unread.
    #[test]
    fn a_file_beside_the_crate_that_cannot_be_found_leaves_the_source_unread() {
        let (mut registry, watched) = beside();
        let why = |registry: &Registry, watched: &Watched| {
            survey(watched, registry, TODAY).unread.expect("unread").why
        };
        let unpackaged = files(&[("src/s.rs", "fn s() {}\n")]);
        let entries = served(&mut registry, "gen", &[("5.0.0", unpackaged, 50, false)]);
        let watched = Watched {
            checksum: Some(entries[0].checksum.clone()),
            ..watched
        };
        assert!(why(&registry, &watched).contains("names no commit"));
        let unrepository = files(&[(
            ".cargo_vcs_info.json",
            "{\"git\":{\"sha1\":\"0000000000000000000000000000000000000000\"}}",
        )]);
        let entries = served(&mut registry, "gen", &[("5.0.0", unrepository, 50, false)]);
        let watched = Watched {
            checksum: Some(entries[0].checksum.clone()),
            ..watched
        };
        assert!(why(&registry, &watched).contains("names no repository"));
        let mut local = packaged('0');
        local.insert(
            "Cargo.toml".to_owned(),
            file("[package]\nname = \"gen\"\nrepository = \"file:///srv/gen\"\n"),
        );
        let entries = served(&mut registry, "gen", &[("5.0.0", local, 50, false)]);
        let watched = Watched {
            checksum: Some(entries[0].checksum.clone()),
            ..watched
        };
        assert!(why(&registry, &watched).contains("no https:// one"));
        let entries = served(&mut registry, "gen", &[("5.0.0", packaged('0'), 50, false)]);
        let leaving = Watched {
            kept: [("../../../../x/src/a.rs".to_owned(), digest(b"a"))].into(),
            checksum: Some(entries[0].checksum.clone()),
            ..watched
        };
        assert!(why(&registry, &leaving).contains("leaves the repository"));
    }

    /// Verifies: REQ-DEP-272.
    /// Technique: scenario -- a release whose manifest names another
    /// repository than the release before it: the move said in its item.
    #[test]
    fn a_release_whose_repository_moved_says_so() {
        let mut registry = Registry::default();
        let manifest = |at: &str| format!("[package]\nname = \"m\"\nrepository = \"{at}\"\n");
        let entries = served(
            &mut registry,
            "m",
            &[
                (
                    "1.0.0",
                    files(&[("Cargo.toml", &manifest("https://git.example/a/m.git"))]),
                    30,
                    false,
                ),
                (
                    "1.1.0",
                    files(&[("Cargo.toml", &manifest("https://git.example/a/m/"))]),
                    20,
                    false,
                ),
                (
                    "1.2.0",
                    files(&[("Cargo.toml", &manifest("https://git.example/b/m"))]),
                    10,
                    false,
                ),
            ],
        );
        let watched = adopting("m", "1.0.0", &entries[0].checksum, &[], &[]);
        let found = survey(&watched, &registry, TODAY).found;
        assert!(!found[0].what.contains("moved"));
        assert!(
            found[1].what.ends_with(
                "; its repository moved from https://git.example/a/m/ to https://git.example/b/m"
            ),
            "{}",
            found[1].what
        );
    }

    fn tag(name: &str, days: i64) -> Tag {
        Tag {
            name: name.to_owned(),
            commit: "0".repeat(40),
            published: day(days),
        }
    }

    fn git(kind: Kind, follows: &str, kept: &[(&str, &str)], units: &[&str]) -> Watched {
        Watched {
            directory: "crates/atomos-g".to_owned(),
            kind,
            name: "project".to_owned(),
            source: Source::Git(URL.to_owned()),
            follows: follows.to_owned(),
            checksum: None,
            kept: kept
                .iter()
                .map(|(path, text)| ((*path).to_owned(), digest(text.as_bytes())))
                .collect(),
            units: units.iter().map(|unit| (*unit).to_owned()).collect(),
            generators: Vec::new(),
        }
    }

    /// Verifies: REQ-DEP-269, REQ-DEP-272.
    /// Technique: scenario -- a Git upstream followed at a tag (`v1.0`):
    /// the tags after it read as releases, each against the one before
    /// it, a tag that reads as no version and a pre-release passed over;
    /// its repository moved, an item of its own; the tag followed gone,
    /// urgent and the source unread.
    #[test]
    fn a_git_upstream_followed_at_a_tag_is_read_by_its_newer_tags() {
        let mut registry = Registry::default();
        registry.tags.insert(
            URL.to_owned(),
            vec![
                tag("v1.0", 400),
                tag("v1.1", 20),
                tag("v2.0-rc1", 5),
                tag("nightly", 1),
            ],
        );
        registry.trees.insert(
            (URL.to_owned(), "v1.0".to_owned()),
            files(&[
                ("lib/quirc.c", "q\n"),
                ("lib/other.c", "o\n"),
                ("NEWS", "1.0\n"),
            ]),
        );
        registry.trees.insert(
            (URL.to_owned(), "v1.1".to_owned()),
            files(&[
                ("lib/quirc.c", "q2\n"),
                ("lib/other.c", "o\n"),
                ("NEWS", "1.1: a security fix\n1.0\n"),
            ]),
        );
        let watched = git(
            Kind::Adopted,
            "v1.0",
            &[("lib/quirc.c", "q\n")],
            &["lib/quirc.c", "lib/other.c"],
        );
        let surveyed = survey(&watched, &registry, TODAY);
        assert_eq!(surveyed.unread, None);
        assert_eq!(
            key_of(&surveyed.found),
            [("v1.1".to_owned(), Urgency::Urgent, day(20))]
        );
        assert!(
            surveyed.found[0]
                .what
                .ends_with("it speaks of security (NEWS: 1.1: a security fix)"),
            "{}",
            surveyed.found[0].what
        );
        registry.moved.insert(URL.to_owned(), MOVED.to_owned());
        let found = survey(&watched, &registry, TODAY).found;
        assert_eq!(
            key_of(&found)[0],
            (MOVED.to_owned(), Urgency::Routine, TODAY)
        );
        assert!(found[0].what.starts_with(&format!(
            "the repository {URL} of project answers from {MOVED}"
        )));
        assert!(reached(
            &Watched {
                source: Source::Git(MOVED.to_owned()),
                ..watched.clone()
            },
            MOVED
        ));
        assert!(!reached(&watched, MOVED));
        let gone = git(Kind::Adopted, "v0.9", &[], &[]);
        let surveyed = survey(&gone, &registry, TODAY);
        assert!(
            surveyed
                .found
                .iter()
                .any(|found| found.what.contains("v0.9 is no tag of"))
        );
        assert!(surveyed.unread.is_some());
    }

    /// Verifies: REQ-DEP-274.
    /// Technique: fault injection -- each read a Git upstream's survey asks
    /// failing in turn: where it answers, what it lists, the files at the
    /// version followed and at a newer one; each leaves the source unread
    /// and keeps what was found before.
    #[test]
    fn a_git_upstream_that_cannot_be_read_is_unread_whatever_failed() {
        let mut registry = Registry::default();
        let unanswered = Watched {
            source: Source::Git(format!("{URL}/unanswered")),
            ..git(Kind::Adopted, "v1.0", &[], &[])
        };
        assert!(survey(&unanswered, &registry, TODAY).unread.is_some());
        let generated_unanswered = Watched {
            kind: Kind::Generated,
            ..unanswered.clone()
        };
        assert!(
            survey(&generated_unanswered, &registry, TODAY)
                .unread
                .is_some()
        );
        let commit_unanswered = Watched {
            follows: "a".repeat(40),
            ..unanswered
        };
        assert!(
            survey(&commit_unanswered, &registry, TODAY)
                .unread
                .is_some()
        );
        let watched = git(Kind::Adopted, "v1.0", &[], &[]);
        assert!(survey(&watched, &registry, TODAY).unread.is_some());
        assert!(
            survey(
                &Watched {
                    kind: Kind::Generated,
                    ..watched.clone()
                },
                &registry,
                TODAY
            )
            .unread
            .is_some()
        );
        registry
            .tags
            .insert(URL.to_owned(), vec![tag("v1.0", 400), tag("v1.1", 20)]);
        assert!(survey(&watched, &registry, TODAY).unread.is_some());
        registry
            .trees
            .insert((URL.to_owned(), "v1.0".to_owned()), Files::new());
        assert!(survey(&watched, &registry, TODAY).unread.is_some());
    }

    fn commit(id: char, days: i64, subject: &str, paths: &[&str]) -> Commit {
        Commit {
            id: id.to_string().repeat(40),
            published: day(days),
            subject: subject.to_owned(),
            paths: paths.iter().map(|path| (*path).to_owned()).collect(),
        }
    }

    /// Verifies: REQ-DEP-269, REQ-DEP-271.
    /// Technique: scenario -- an upstream followed at a commit (hayro's
    /// `hayro-syntax:` subjects, Q13): the commits after it that change a
    /// file followed or whose subject names the upstream, one step timed
    /// by the first of them; one that does neither, none; a subject that
    /// speaks of security makes it urgent; the step reached once the crate
    /// follows another commit.
    #[test]
    fn an_upstream_followed_at_a_commit_is_read_by_the_commits_after_it() {
        let follows = "f".repeat(40);
        let mut registry = Registry::default();
        let mut watched = git(
            Kind::Adopted,
            &follows,
            &[("src/a.rs", "a\n"), ("src/b/old.rs", "o\n")],
            &["src/a.rs", "src/b/"],
        );
        watched.name = "hayro-syntax".to_owned();
        registry.commits.insert(
            format!("{URL} {follows}"),
            vec![
                commit('3', 2, "ci: run on Fridays", &["ci.yml"]),
                commit(
                    '2',
                    9,
                    "hayro-syntax: Remove a type parameter",
                    &["src/x.rs"],
                ),
                commit(
                    '1',
                    12,
                    "Read the cross-reference table",
                    &["src/a.rs", "src/b/new.rs"],
                ),
            ],
        );
        registry.trees.insert(
            (URL.to_owned(), follows.clone()),
            files(&[("src/a.rs", "a\n"), ("src/b/old.rs", "o\n")]),
        );
        registry.trees.insert(
            (URL.to_owned(), "2".repeat(40)),
            files(&[
                ("src/a.rs", "a2\n"),
                ("src/b/old.rs", "o\n"),
                ("src/b/new.rs", "n\n"),
            ]),
        );
        let surveyed = survey(&watched, &registry, TODAY);
        assert_eq!(surveyed.unread, None);
        assert_eq!(
            key_of(&surveyed.found),
            [(follows.clone(), Urgency::Routine, day(5))]
        );
        assert_eq!(
            surveyed.found[0].what,
            format!(
                "2 commit(s) of hayro-syntax after ffffffffffff change a file crates/atomos-g follows or \
                 name it (222222222222 hayro-syntax: Remove a type parameter; 111111111111 Read the \
                 cross-reference table), the newest 222222222222 of {}; 2 file(s) changed (src/a.rs, \
                 src/b/new.rs): read them, take over what matters, and follow {}",
                day(9),
                "2".repeat(40)
            )
        );
        registry.commits.insert(
            format!("{URL} {follows}"),
            vec![commit(
                '2',
                9,
                "hayro-syntax: fix an out-of-bounds read",
                &[],
            )],
        );
        let surveyed = survey(&watched, &registry, TODAY);
        assert_eq!(
            key_of(&surveyed.found),
            [(follows.clone(), Urgency::Urgent, day(9))]
        );
        assert!(surveyed.found[0].what.ends_with(
            "it speaks of security (222222222222: hayro-syntax: fix an out-of-bounds read)"
        ));
        registry.commits.insert(
            format!("{URL} {follows}"),
            vec![commit('3', 2, "ci: run on Fridays", &["ci.yml"])],
        );
        assert_eq!(survey(&watched, &registry, TODAY).found, []);
        registry.commits.insert(
            format!("{URL} {follows}"),
            (0..7)
                .map(|_| commit('2', 9, "hayro-syntax: x", &[]))
                .collect(),
        );
        assert!(
            survey(&watched, &registry, TODAY).found[0]
                .what
                .contains("hayro-syntax: x; ...)")
        );
        assert!(!reached(&watched, &follows));
        assert!(reached(&watched, &"e".repeat(40)));
    }

    /// Verifies: REQ-DEP-270, REQ-DEP-274.
    /// Technique: fault injection -- an upstream followed at a commit whose
    /// newest relevant commit's files, the followed commit's files or its
    /// commits cannot be read: each unread; and its kept files held to the
    /// followed commit's.
    #[test]
    fn an_upstream_followed_at_a_commit_that_cannot_be_read_is_unread() {
        let follows = "f".repeat(40);
        let mut registry = Registry::default();
        let watched = git(
            Kind::Adopted,
            &follows,
            &[("src/a.rs", "a\n")],
            &["src/a.rs"],
        );
        registry.commits.insert(
            format!("{URL} {follows}"),
            vec![commit('2', 9, "a change", &["src/a.rs"])],
        );
        registry.trees.insert(
            (URL.to_owned(), follows.clone()),
            files(&[("src/a.rs", "a\n")]),
        );
        assert!(survey(&watched, &registry, TODAY).unread.is_some());
        assert!(survey(&watched, &registry, TODAY).unread.is_some());
        registry.trees.remove(&(URL.to_owned(), follows.clone()));
        assert!(survey(&watched, &registry, TODAY).unread.is_some());
        registry.commits.clear();
        assert!(survey(&watched, &registry, TODAY).unread.is_some());
        let unlike = git(
            Kind::Adopted,
            &follows,
            &[("src/a.rs", "other\n")],
            &["src/a.rs"],
        );
        registry
            .commits
            .insert(format!("{URL} {follows}"), Vec::new());
        registry.trees.insert(
            (URL.to_owned(), follows.clone()),
            files(&[("src/a.rs", "a\n")]),
        );
        assert_eq!(
            key_of(&survey(&unlike, &registry, TODAY).found),
            [(follows, Urgency::Urgent, TODAY)]
        );
    }

    /// Verifies: REQ-DEP-269.
    /// Technique: partition -- a generated crate's upstream (the Wayland
    /// protocols' pins): its newest tag after the one generated from a work
    /// item to generate the crate anew, a pre-release and a tag of the .90
    /// numbering passed over; tags that name the upstream first, read past
    /// its name; none newer, none; a version followed that reads as none,
    /// the source unread.
    #[test]
    fn a_generated_crate_s_upstream_asks_for_its_newest_release() {
        let mut registry = Registry::default();
        registry.tags.insert(
            URL.to_owned(),
            vec![
                tag("1.50", 200),
                tag("1.51", 40),
                tag("1.52", 30),
                tag("1.53-rc", 2),
                tag("1.52.90", 20),
            ],
        );
        let watched = git(Kind::Generated, "1.50", &[], &[]);
        let found = survey(&watched, &registry, TODAY).found;
        assert_eq!(
            key_of(&found),
            [("1.52".to_owned(), Urgency::Routine, day(23))]
        );
        assert_eq!(
            found[0].what,
            "project 1.52 is released after 1.50, which crates/atomos-g is generated from: generate it \
             anew from 1.52 by the generator its generated files name"
        );
        let named = Watched {
            generators: vec![
                "cargo xtask wayland update".to_owned(),
                "cargo xtask generate wayland".to_owned(),
            ],
            ..watched
        };
        assert!(survey(&named, &registry, TODAY).found[0].what.ends_with(
            "generate it anew from 1.52 by what ci/generated.tsv names for it (cargo xtask \
                 wayland update, cargo xtask generate wayland)"
        ));
        assert_eq!(
            survey(&git(Kind::Generated, "1.52", &[], &[]), &registry, TODAY).found,
            []
        );
        let mut prefixed = Registry::default();
        prefixed.tags.insert(
            URL.to_owned(),
            vec![tag("project-1.50", 200), tag("project-1.51", 40)],
        );
        assert_eq!(
            key_of(&survey(&git(Kind::Generated, "1.50", &[], &[]), &prefixed, TODAY).found),
            [("project-1.51".to_owned(), Urgency::Routine, day(33))],
            "a tag that names its upstream first"
        );
        let unversioned = survey(&git(Kind::Generated, "main", &[], &[]), &registry, TODAY);
        assert_eq!(unversioned.found, []);
        assert!(
            unversioned
                .unread
                .expect("unread")
                .why
                .contains("reads as no version")
        );
    }

    /// Verifies: REQ-DEP-275.
    /// Technique: partition -- an item's release reached by the version
    /// followed, not reached, and releases that read as no version.
    #[test]
    fn an_item_is_reached_when_the_crate_follows_its_release() {
        let watched = adopting("lib", "1.2.0", "", &[], &[]);
        assert!(reached(&watched, "1.1.0"));
        assert!(reached(&watched, "1.2.0"));
        assert!(!reached(&watched, "1.3.0"));
        let named = adopting("lib", "main", "", &[], &[]);
        assert!(reached(&named, "main"));
        assert!(!reached(&named, "other"));
        assert_eq!(release_of("v1.0"), release_of("1.0"));
        assert_eq!(release_of("nightly"), None);
    }

    /// Verifies: REQ-DEP-271.
    /// Technique: partition -- the lines removed and added, a file new or
    /// gone whole, a line moved no change, a changelog's older entries kept.
    #[test]
    fn the_lines_a_release_changed_are_those_removed_then_those_added() {
        let (a, b) = (file("a\nb\nc\n"), file("a\nB\nc\nd\n"));
        assert_eq!(changed_lines(Some(&a), Some(&b)), ["b", "B", "d"]);
        assert_eq!(changed_lines(None, Some(&file("x\n"))), ["x"]);
        assert_eq!(changed_lines(Some(&file("x\n")), None), ["x"]);
        assert_eq!(
            changed_lines(Some(&file("a\nb\n")), Some(&file("b\na\n"))),
            Vec::<String>::new()
        );
        assert_eq!(
            changed_lines(Some(&file("a\n")), Some(&file("a\na\n"))),
            ["a"]
        );
    }

    /// Verifies: REQ-DEP-271.
    /// Technique: partition -- the words that make a line urgent, as words,
    /// in any case, and none within another word or a name of code (the
    /// smoke run's `undefined_behavior()`, a template engine's setting); a
    /// comment that justifies unsafe code as each upstream spells it, and
    /// the word elsewhere not (the Python watch's cases, measurement 0178).
    #[test]
    fn a_line_speaks_of_security_by_its_words_or_a_safety_comment() {
        for line in [
            "// Fixes a SOUNDNESS hole",
            "Fixes CVE-2026-1234.",
            "See RUSTSEC-2026-0486 and GHSA-jh2m-fhpj-3vr7.",
            "// was unsound; undefined behavior reachable",
            "Fix a vulnerability: use-after-free in Foo::drop",
            "An out-of-bounds read, a double free",
            "a data race and a buffer overflow, memory safety",
            "undefined behaviour",
            "unsoundness",
            "        // SAFETY: `getxattr` behaves",
            "// Safety: normalized_op2 lives long enough",
            "/// # Safety",
            "/* safety: held */",
            "//! safety",
            "x // y // SAFETY: z",
        ] {
            assert!(speaks_of_security(line), "{line}");
        }
        for line in [
            "let secure = 1; // insecurities, cvec, sound, overflowing_add",
            "let safety_margin = 2; // the margin",
            "/// Thread safety",
            "// safety_net",
            "/ safety",
            "let iter = ok!(state.undefined_behavior().try_iter(value));",
            "UndefinedBehavior::Strict",
        ] {
            assert!(!speaks_of_security(line), "{line}");
        }
    }

    /// Verifies: REQ-DEP-271.
    /// Technique: partition -- a changelog at the root by each name, with
    /// an extension or none, in any case; one below the root, none; another
    /// file, none.
    #[test]
    fn a_changelog_is_one_at_the_root_by_its_name() {
        for path in [
            "CHANGES.md",
            "changelog.md",
            "NEWS",
            "RELEASES.md",
            "HISTORY.rst",
        ] {
            assert!(is_changelog(path), "{path}");
        }
        for path in ["docs/CHANGES.md", "README.md", "CHANGELOGS"] {
            assert!(!is_changelog(path), "{path}");
        }
    }
}
