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
//!   checksum, and the commits of its repository's default branch after the
//!   one the newest release read was packaged from;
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

use atomos_cargo_workspace::manifest::package_text;
use atomos_cargo_workspace::origin::{Kind, Source};
use atomos_conformance::origin::Mapped;
use atomos_conformance::origin::items::declared;
use atomos_intake::rule::{Cadence, Finding, Intake, Line, Rater, Release, due};
use atomos_intake::version::{self, Depth, Version};
use jiff::civil::Date;

use super::feeds::{Entry, is_commit};
use super::items::{Found, Key, Urgency};
use super::lag::Lag;
use super::security::{Said, is_unchecked, is_unsafe, speaks_of_security};
use super::upstreams::{File, Files, Unread, Upstreams};

/// The longest piece of a changed line an item quotes.
const QUOTED: usize = 120;

/// How many subjects of commits an item names.
const SUBJECTS: usize = 5;

/// How many changed lines of one file an item quotes.
const DIFFERED: usize = 6;

/// What separates the newest release of a crates.io upstream read from the
/// commit of its repository an item of the commits after it is of, in the
/// item's key: `0.11.0@1a2b3c4d5e6f`.
const AFTER: char = '@';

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
    /// What the adopting crates' records map of it: each file to the
    /// crates' files that follow it, and the names they changed or kept.
    pub mapped: Mapped,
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

/// What a survey found: the items, how far the crates are behind, and
/// whether the upstream's source was read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Surveyed {
    /// What it asks.
    pub found: Vec<Found>,
    /// How far the crates that follow it are behind it, where its releases
    /// or commits were read.
    pub lag: Option<Lag>,
    /// Why its source could not be read, where it could not.
    pub unread: Option<Unread>,
}

/// Evidence that a release fixes something of security: the line that
/// says it. Severe by the watch's own predicate, the finding's: a changed
/// line of code the crate follows that speaks of security, or a changed
/// safety comment, is a fix nobody may have filed an advisory for
/// (measurement 0178). Its source is the releasing project's own words,
/// so the intake's rule 2 weighs it as the project's rating: its item is
/// urgent, opened and said the day it is first found, its deadline two
/// days after the later of its due day and that day, as decision 0125 §6
/// has it -- and the release held as every release is, never taken
/// without its hold (the coordinator's ruling attack-r23 D2, 2026-12-30;
/// the owner's D-20261230-0003).
struct Evidence;

impl Finding for Evidence {
    fn id(&self) -> &'static str {
        "a changed line that speaks of security"
    }

    fn severe_by(&self) -> Vec<Rater> {
        vec![Rater::Project]
    }
}

/// When a release published on `published` is due for the line that
/// follows `follows`, as of `today`, with or without `evidence`: the
/// intake's rule, a project whose fixes ship in its next release (Rust's
/// crates, libwayland, hayro: `series`) -- held its week with evidence or
/// without, the evidence the project's own words. Where the rule passes
/// it over, as no update, none.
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
        authorities: BTreeSet::new(),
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
    let mut lag = None;
    let read = match (&watched.source, watched.kind) {
        (Source::Git(url), Kind::Generated) => {
            generated(watched, url, upstreams, (today, &mut lag))
        }
        (Source::CratesIo, _) => crate_releases(watched, upstreams, (today, &mut lag)),
        (Source::Git(url), _) if is_commit(&watched.follows) => {
            commits(watched, url, upstreams, (today, &mut lag))
        }
        (Source::Git(url), _) => tags(watched, url, upstreams, (today, &mut lag)),
    };
    match read {
        Ok(found) => Surveyed {
            found,
            lag,
            unread: None,
        },
        Err((found, unread)) => Surveyed {
            found,
            lag,
            unread: Some(unread),
        },
    }
}

/// How far `watched`'s crates are behind among `releases`, read on
/// `today`.
fn lag_of<'a>(
    watched: &Watched,
    releases: impl IntoIterator<Item = super::lag::Release<'a>>,
    today: Date,
) -> Option<Lag> {
    super::lag::measured(
        (&watched.directory, &watched.name),
        &watched.follows,
        releases,
        today,
    )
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
    Found::version(
        watched.key(&watched.follows),
        Urgency::Urgent,
        today,
        format!(
            "{} follows {} {}, and {}: read why, take over what matters, and record a release that \
             stands (the crate's manifest and ci/adopted/{}.sha256)",
            watched.directory,
            watched.name,
            watched.follows,
            problems.join("; and "),
            watched.name
        ),
    )
}

/// Whether the upstream file `path` is of a language whose declarations
/// the watch reads: Rust (`.rs`) and C (`.c`, `.h`).
fn is_read_language(path: &str) -> bool {
    matches!(
        path.rsplit_once('.').map(|(_, extension)| extension),
        Some("rs" | "c" | "h")
    )
}

/// Whether the upstream file `path` is beneath `unit`: the file itself, or
/// a directory ending in `/` above it.
fn beneath(path: &str, unit: &str) -> bool {
    path == unit || (unit.ends_with('/') && path.starts_with(unit))
}

/// What [`unlike_followed`] finds of `watched` and `files`, the comparison
/// made again only where `upstreams` keeps no pass of it ([`super::comparison`]).
fn compared(watched: &Watched, files: &Files, upstreams: &dyn Upstreams) -> Vec<String> {
    super::comparison::compared(watched, files, upstreams.comparisons(), || {
        unlike_followed(watched, files)
    })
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
    // Each name a record maps, held to the upstream file that declares it
    // at the version followed, where the file is of a language read; one
    // of such a language that cannot be read so is said, never passed.
    let mut undeclared = Vec::new();
    let mut unread = BTreeSet::new();
    for (path, item, _) in &watched.mapped.names {
        let Some(file) = files.get(path.as_str()) else {
            continue;
        };
        let read = std::str::from_utf8(&file.bytes)
            .ok()
            .and_then(|text| declared(path, text));
        match read {
            Some(declared) if !declared.contains(item) => {
                undeclared.push(format!("{item} of {path}"));
            }
            None if is_read_language(path) => {
                unread.insert(path.as_str());
            }
            _ => {}
        }
    }
    if !unread.is_empty() {
        problems.push(format!(
            "{} file(s) of {} the `## Names` of {}'s ATTRIBUTION.md name items of could not be \
             read for what they declare ({}): read them by hand",
            unread.len(),
            watched.follows,
            watched.directory,
            unread.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    if !undeclared.is_empty() {
        problems.push(format!(
            "the `## Names` of {}'s ATTRIBUTION.md name {} item(s) {} does not declare ({}): \
             read the upstream file and name its item",
            watched.directory,
            undeclared.len(),
            watched.follows,
            undeclared.join(", ")
        ));
    }
    let absent: Vec<&str> = watched
        .units
        .iter()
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
/// crate at it, `hayro-syntax/` for one of a workspace. The root of a
/// crates.io release is its crate's.
fn crate_places(watched: &Watched) -> BTreeSet<String> {
    let released = matches!(watched.source, Source::CratesIo).then(String::new);
    watched
        .units
        .iter()
        .chain(watched.kept.keys())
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
    let fold = |name: &str| name.to_ascii_lowercase().replace('_', "-");
    files
        .get(&format!("{place}Cargo.toml"))
        .and_then(|file| std::str::from_utf8(&file.bytes).ok())
        .and_then(|text| package_text(text, "name"))
        .is_some_and(|package| fold(&package) == fold(name))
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
    let changed: Vec<(&str, Vec<String>)> = touched
        .iter()
        .map(|path| {
            (
                path.as_str(),
                changed_lines(before.get(path), release.get(path)),
            )
        })
        .collect();
    // Undefined behaviour is a fault of unsafe code where RustSec words it:
    // said in code, it is evidence beside a changed line of `unsafe`, or in
    // a language every line of which is unchecked.
    let beside_unsafe = changed
        .iter()
        .any(|(_, lines)| lines.iter().any(|line| is_unsafe(line)));
    let code = changed.iter().find_map(|(path, lines)| {
        let said = Said::Code {
            beside_unsafe: beside_unsafe || is_unchecked(path),
        };
        lines
            .iter()
            .find(|line| speaks_of_security(line, said))
            .map(|line| quoted(path, line))
    });
    let evidence = code.or_else(|| {
        paths
            .iter()
            .filter(|path| is_changelog(path))
            .find_map(|path| {
                changed_lines(before.get(*path), release.get(*path))
                    .into_iter()
                    .find(|line| speaks_of_security(line, Said::Statement))
                    .map(|line| quoted(path, &line))
            })
    });
    (touched, evidence)
}

/// `path: line`, the line cut to [`QUOTED`] characters: kept as it is,
/// and shown on one line, its controls escaped, where the item it is the
/// evidence of is written or said.
fn quoted(path: &str, line: &str) -> String {
    let cut: String = line.trim().chars().take(QUOTED).collect();
    format!("{path}: {cut}")
}

/// The lines `after` changed of `before` -- each file's, absent where it
/// was not there -- the removed marked `-` and the added `+`, as
/// [`changed_lines`] counts them.
fn marked_lines(before: Option<&File>, after: Option<&File>) -> Vec<String> {
    let lines = |file: Option<&File>| -> Vec<String> {
        file.map_or_default(|file| {
            String::from_utf8_lossy(&file.bytes)
                .lines()
                .map(str::to_owned)
                .collect()
        })
    };
    let (before_lines, after_lines) = (lines(before), lines(after));
    let (mut in_before, mut in_after) = (counted(&before_lines), counted(&after_lines));
    let mut marked = Vec::new();
    for line in &before_lines {
        match in_after.get_mut(line.as_str()) {
            Some(left) if *left > 0 => *left -= 1,
            _ => marked.push(format!("-{}", line.trim())),
        }
    }
    for line in &after_lines {
        match in_before.get_mut(line.as_str()) {
            Some(left) if *left > 0 => *left -= 1,
            _ => marked.push(format!("+{}", line.trim())),
        }
    }
    marked
}

/// What each file of `touched` maps to and how it changed, `base` the
/// upstream's files the diff starts from (the version followed; for the
/// commits after the newest release read, that release) and `release` the
/// files it ends at: the crates' files that follow it and the names they
/// changed, from the records' `## Files` and `## Names`, and upstream's diff
/// from `base`, quoted -- what the item asks to be read, named where it
/// lands: kept as it is, and shown on one line, its controls escaped, where
/// the item it is part of is written or said.
fn mapped_to(watched: &Watched, base: &Files, release: &Files, touched: &[String]) -> String {
    let mut said = Vec::new();
    for path in touched {
        let mut part = path.clone();
        let files = watched.mapped.follows(path);
        if !files.is_empty() {
            let _ = write!(part, " -> {}", files.join(", "));
        }
        let names: Vec<String> = watched
            .mapped
            .names
            .iter()
            .filter(|(of, _, _)| of == path)
            .map(|(_, item, became)| match became {
                Some((_, new)) => format!("{item} is {new}"),
                None => format!("{item} kept"),
            })
            .collect();
        if !names.is_empty() {
            let _ = write!(part, " ({})", names.join(", "));
        }
        let diff = marked_lines(base.get(path), release.get(path));
        let shown: Vec<String> = diff
            .iter()
            .take(DIFFERED)
            .map(|line| line.chars().take(QUOTED).collect())
            .collect();
        if !shown.is_empty() {
            let more = if diff.len() > DIFFERED { " | ..." } else { "" };
            let _ = write!(part, ": {}{more}", shown.join(" | "));
        }
        said.push(part);
    }
    said.join("; ")
}

/// The work a release `version` of `watched` that changes `touched` asks.
fn work(
    watched: &Watched,
    version: &str,
    (touched, map): (&[String], &str),
    evidence: Option<&str>,
) -> String {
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
    if !map.is_empty() {
        let _ = write!(what, "; upstream's diff, and what follows it: {map}");
    }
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
    (touched, map, evidence): (&[String], &str, Option<String>),
    today: Date,
) -> Option<Found> {
    let pinned = release_of(&watched.follows)?;
    let release = release_of(version)?;
    let due = due_of(&pinned, &release, published, evidence.is_some(), today)?;
    Some(Found::version(
        watched.key(version),
        if evidence.is_some() {
            Urgency::Urgent
        } else {
            Urgency::Routine
        },
        due,
        work(watched, version, (touched, map), evidence.as_deref()),
    ))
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
    (today, lag): (Date, &mut Option<Lag>),
) -> Result<Vec<Found>, Stopped> {
    let stopped = |found: Vec<Found>| move |unread: Unread| (found, unread);
    let entries = upstreams
        .index(&watched.name)
        .map_err(stopped(Vec::new()))?;
    *lag = lag_of(
        watched,
        entries
            .iter()
            .flatten()
            .filter(|entry| !entry.yanked)
            .filter_map(|entry| {
                Some((
                    release_of(&entry.version)?,
                    entry.version.as_str(),
                    entry.published,
                ))
            })
            .filter(|(version, _, _)| !version.is_development(false)),
        today,
    );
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
    let base = upstreams
        .release(&watched.name, follows, &entry.checksum)
        .map_err(stopped(Vec::new()))?;
    problems.extend(compared(watched, &base, upstreams));
    let mut found = Vec::new();
    if !problems.is_empty() {
        found.push(urgent_now(watched, &problems, today));
    }
    let Some(pinned) = release_of(follows) else {
        return Err((found, unversioned(watched)));
    };
    let (mut before, mut newest) = (base.clone(), follows.to_owned());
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
        let release = match upstreams.release(&watched.name, &entry.version, &entry.checksum) {
            Ok(release) => release,
            Err(unread) => return Err((found, unread)),
        };
        let (touched, evidence) = assess(watched, &before, &release);
        let map = mapped_to(watched, &base, &release, &touched);
        let mut item = release_item(
            watched,
            (&entry.version, published),
            (&touched, &map, evidence),
            today,
        );
        if let (Some(item), Some(moved)) = (item.as_mut(), moved_repository(&before, &release)) {
            let _ = write!(item.what, "; {moved}");
        }
        found.extend(item);
        before = release;
        newest.clone_from(&entry.version);
    }
    // Read after the releases, from the newest of them, so that what a
    // release carries is said by its own item alone, and a branch that
    // cannot be read is said as an item of its own and leaves the releases
    // read.
    found.extend(
        match branch(watched, upstreams, (&newest, &before), today) {
            Ok(item) => item,
            Err(unread) => Some(branch_unread(watched, &newest, &unread, today)),
        },
    );
    Ok(found)
}

/// The item of a branch [`branch`] could not read: said, never passed over,
/// keyed as the branch's items are, and withdrawn by the first run that
/// reads the branch again; `newest` the release it was to be read after.
fn branch_unread(watched: &Watched, newest: &str, unread: &Unread, today: Date) -> Found {
    Found::version(
        watched.key(&format!("{newest}{AFTER}unread")),
        Urgency::Routine,
        today,
        format!(
            "the commits after the one {} {} was packaged from could not be read ({}): read its \
             repository's default branch for fixes no release carries yet, by hand until it reads",
            watched.name,
            newest,
            atomos_error::said(unread)
        ),
    )
}

/// The commits of the repository the newest crates.io release read was
/// packaged from, after its commit, that change a file the crate follows:
/// fixes no release carries yet, which a reading of releases alone would
/// not see. One item of them, keyed `<release>@<newest commit>`, timed by
/// the first of them, reached once the crate follows a newer release. A
/// release that names no commit or no `https://` repository is read by its
/// releases alone; `release` is its version and its files.
fn branch(
    watched: &Watched,
    upstreams: &dyn Upstreams,
    (release, base): (&str, &Files),
    today: Date,
) -> Result<Option<Found>, Unread> {
    let (Some((commit, place)), Some(repository)) = (packaged_from(base), repository_of(base))
    else {
        return Ok(None);
    };
    if !repository.starts_with("https://") {
        return Ok(None);
    }
    let repository = normalised(&repository);
    let listed = upstreams.commits(repository, &commit)?;
    let followed = watched.followed_units();
    let prefix = match place.trim_end_matches('/') {
        "" => String::new(),
        place => format!("{place}/"),
    };
    let within = |path: &str| path.strip_prefix(prefix.as_str()).map(str::to_owned);
    let relevant: Vec<&super::feeds::Commit> = listed
        .iter()
        .filter(|listed| {
            listed
                .paths
                .iter()
                .filter_map(|path| within(path))
                .any(|path| watched.follows_file(&path, &followed))
        })
        .collect();
    let (Some(newest), Some(oldest)) = (relevant.first(), relevant.last()) else {
        return Ok(None);
    };
    let units: Vec<String> = followed
        .iter()
        .chain(watched.kept.keys())
        .map(|unit| format!("{prefix}{unit}"))
        .collect();
    let head: Files = upstreams
        .tree(repository, &newest.id, &units)?
        .into_iter()
        .filter_map(|(path, file)| Some((within(&path)?, file)))
        .collect();
    // What the release holds of the units read at the newest commit, and
    // nothing beside: a file of the `.crate` outside them is no change.
    let released: Files = base
        .iter()
        .filter(|(path, _)| watched.follows_file(path, &followed))
        .map(|(path, file)| (path.clone(), file.clone()))
        .collect();
    let (touched, evidence) = assess(watched, &released, &head);
    let evidence = evidence.or_else(|| {
        relevant
            .iter()
            .find(|listed| speaks_of_security(&listed.subject, Said::Statement))
            .map(|listed| quoted(&listed.id[..12], &listed.subject))
    });
    let due = release_of("0")
        .zip(release_of("1"))
        .and_then(|(pinned, next)| {
            due_of(&pinned, &next, oldest.published, evidence.is_some(), today)
        });
    let subjects: Vec<String> = relevant
        .iter()
        .take(SUBJECTS)
        .map(|listed| format!("{} {}", &listed.id[..12], listed.subject))
        .collect();
    let mut what = format!(
        "{} commit(s) of {repository} after {} {} was packaged from ({}), in no release yet, change \
         a file {} follows ({}{}), the newest {} of {}; {} file(s) changed ({}): read them, take \
         over what matters, and follow the release that carries them",
        relevant.len(),
        watched.name,
        release,
        &commit[..12],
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
    );
    let map = mapped_to(watched, &released, &head, &touched);
    if !map.is_empty() {
        let _ = write!(what, "; upstream's diff, and what follows it: {map}");
    }
    if let Some(evidence) = &evidence {
        let _ = write!(what, "; it speaks of security ({evidence})");
    }
    Ok(due.map(|due| {
        Found::version(
            watched.key(&format!("{release}{AFTER}{}", &newest.id[..12])),
            if evidence.is_some() {
                Urgency::Urgent
            } else {
                Urgency::Routine
            },
            due,
            what,
        )
    }))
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
    let text = std::str::from_utf8(&files.get("Cargo.toml")?.bytes).ok()?;
    package_text(text, "repository")
}

/// The commit a `.crate` was packaged from, and the crate's place in its
/// repository, as `.cargo_vcs_info.json` says them (its one reader,
/// [`atomos_cargo::packaged`]).
fn packaged_from(files: &Files) -> Option<(String, String)> {
    let vcs_info = &files.get(atomos_cargo::packaged::VCS_INFO)?.bytes;
    let packaged = atomos_cargo::packaged::read(vcs_info).ok()?;
    Some((packaged.commit, packaged.path_in_vcs))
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
    Ok((normalised(&now) != normalised(url)).then(|| Found::version(watched.key(&now), Urgency::Routine, today, format!(
            "the repository {url} of {} answers from {now}: read where and why it moved, and declare \
             its source anew in {}'s manifest",
            watched.name, watched.directory
        ))))
}

/// A Git upstream's tags after the one followed, as releases.
fn tags(
    watched: &Watched,
    url: &str,
    upstreams: &dyn Upstreams,
    (today, lag): (Date, &mut Option<Lag>),
) -> Result<Vec<Found>, Stopped> {
    let mut found = Vec::new();
    found.extend(moved(watched, url, upstreams, today).map_err(|unread| (Vec::new(), unread))?);
    let listed = match upstreams.tags(url) {
        Ok(listed) => listed,
        Err(unread) => return Err((found, unread)),
    };
    *lag = tags_lag(watched, &listed, today);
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
    let problems = compared(watched, &base, upstreams);
    if !problems.is_empty() {
        found.push(urgent_now(watched, &problems, today));
    }
    let mut newer: Vec<(Version, &super::feeds::Tag)> = listed
        .iter()
        .filter_map(|tag| Some((release_of(&tag.name)?, tag)))
        .filter(|(version, _)| *version > pinned && !tag_in_development(version))
        .collect();
    newer.sort_by(|one, other| one.0.cmp(&other.0));
    let mut before = base.clone();
    for (_, tag) in newer {
        let release = match upstreams.tree(url, &tag.name, &units) {
            Ok(release) => release,
            Err(unread) => return Err((found, unread)),
        };
        let (touched, evidence) = assess(watched, &before, &release);
        let map = mapped_to(watched, &base, &release, &touched);
        found.extend(release_item(
            watched,
            (&tag.name, tag.published),
            (&touched, &map, evidence),
            today,
        ));
        before = release;
    }
    Ok(found)
}

/// How far `watched`'s crates are behind among its repository's `listed`
/// tags, those of a development series left out.
fn tags_lag(watched: &Watched, listed: &[super::feeds::Tag], today: Date) -> Option<Lag> {
    lag_of(
        watched,
        listed
            .iter()
            .filter_map(|tag| {
                Some((
                    release_of(&tag.name)?,
                    tag.name.as_str(),
                    Some(tag.published),
                ))
            })
            .filter(|(version, _, _)| !tag_in_development(version)),
        today,
    )
}

/// A generated crate's upstream: a newer tag is a work item to generate
/// the crate from it.
fn generated(
    watched: &Watched,
    url: &str,
    upstreams: &dyn Upstreams,
    (today, lag): (Date, &mut Option<Lag>),
) -> Result<Vec<Found>, Stopped> {
    let mut found = Vec::new();
    found.extend(moved(watched, url, upstreams, today).map_err(|unread| (Vec::new(), unread))?);
    let listed = match upstreams.tags(url) {
        Ok(listed) => listed,
        Err(unread) => return Err((found, unread)),
    };
    *lag = tags_lag(watched, &listed, today);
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
        found.push(Found::version(
            watched.key(&tag.name),
            Urgency::Routine,
            due,
            format!(
                "{} {} is released after {}, which {} is generated from: generate it anew from {} \
                 {by}",
                watched.name, tag.name, watched.follows, watched.directory, tag.name
            ),
        ));
    }
    Ok(found)
}

/// A Git upstream followed at a commit: the commits after it that change a
/// file the crate follows, or whose subject names the upstream.
fn commits(
    watched: &Watched,
    url: &str,
    upstreams: &dyn Upstreams,
    (today, lag): (Date, &mut Option<Lag>),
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
    let problems = compared(watched, &base, upstreams);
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
    *lag = Some(commits_lag(watched, &relevant, &listed, today));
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
            .find(|commit| speaks_of_security(&commit.subject, Said::Statement))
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
    let map = mapped_to(watched, &base, &head, &touched);
    if !map.is_empty() {
        let _ = write!(what, "; upstream's diff, and what follows it: {map}");
    }
    if let Some(evidence) = &evidence {
        let _ = write!(what, "; it speaks of security ({evidence})");
    }
    found.extend(due.map(|due| {
        Found::version(
            watched.key(&watched.follows),
            if evidence.is_some() {
                Urgency::Urgent
            } else {
                Urgency::Routine
            },
            due,
            what,
        )
    }));
    Ok(found)
}

/// The lag of `watched`, which follows a commit: the `relevant` commits
/// after it, newest first, of all those `listed`.
fn commits_lag(
    watched: &Watched,
    relevant: &[&super::feeds::Commit],
    listed: &[super::feeds::Commit],
    today: Date,
) -> Lag {
    let short = |id: &str| id.get(..12).unwrap_or(id).to_owned();
    super::lag::of_commits(
        (&watched.directory, &watched.name),
        &watched.follows,
        (
            relevant.len(),
            relevant.first().map(|newest| short(&newest.id)).as_deref(),
        ),
        (
            relevant.last().map(|oldest| oldest.published),
            listed.iter().map(|commit| commit.published).max(),
        ),
        today,
    )
}

/// Whether the crate that follows `watched` has reached `release`, an open
/// item's, now: a release or tag no newer than the one followed, or, of a
/// commit followed, another commit than the item's, the step it was of
/// taken; of the commits after a release, a newer release followed than
/// it. Of a moved repository, whether the manifest declares it there now.
#[must_use]
pub fn reached(watched: &Watched, release: &str) -> bool {
    if let Source::Git(url) = &watched.source
        && release.contains("://")
    {
        return normalised(url) == normalised(release);
    }
    // Commits after a release: reached once the crate follows a newer one.
    if let Some((after, _)) = release.split_once(AFTER) {
        return release_of(after)
            .zip(release_of(&watched.follows))
            .is_some_and(|(after, follows)| after < follows);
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

#[cfg(test)]
mod tests {
    //! Each kind of upstream surveyed against a registry of the tests' own,
    //! the cases of the Python watch this replaced among them; the oracle
    //! is decision 0125 §6's words and the intake's rule (REQ-DEP-16,
    //! REQ-DEP-17), written out as the items expected.

    use std::collections::BTreeMap;

    use atomos_cargo_workspace::origin::{Kind, Source};
    use atomos_conformance::origin::Mapped;
    use atomos_intake::rule::{Finding as _, Rater};
    use jiff::civil::{Date, date};

    use super::{
        Evidence, Watched, assess, changed_lines, due_of, is_changelog, is_unchecked, marked_lines,
        reached, release_of, survey,
    };
    use crate::feeds::{Commit, Entry, Tag};
    use crate::items::{Found, Urgency};
    use crate::upstreams::{File, Files, Unread, Upstreams};

    const TODAY: Date = date(2099, 2, 1);
    const URL: &str = "https://git.example/up/project";
    const MOVED: &str = "https://git.example/elsewhere/project";

    /// The SHA-256 a test's file stands for: its FNV-1a, written as 64
    /// hexadecimal digits -- equal for equal bytes, as a digest is.
    fn digest(bytes: &[u8]) -> String {
        format!(
            "{:064x}",
            atomos_checksum::fnv::hash(bytes, atomos_checksum::fnv::START)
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
                .filter(|(path, _)| crate::upstreams::wanted(path, units))
                .map(|(path, file)| (path.clone(), file.clone()))
                .collect())
        }

        fn page(&self, url: &str) -> Result<String, Unread> {
            Err(unread(url))
        }

        fn file(&self, url: &str) -> Result<crate::upstreams::File, Unread> {
            Err(unread(url))
        }

        fn debian_index(&self, suite: &crate::debian::Suite) -> Result<String, Unread> {
            Err(unread(&suite.index()))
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
            mapped: Mapped::default(),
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
    /// soundness (urgent, and due a week after it came out as every
    /// release is: the project's own word opens no fast lane, the ruling
    /// attack-r23 D2), 1.2.0's changelog of a CVE (urgent, its week too),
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
                ("1.1.0".to_owned(), Urgency::Urgent, day(23)),
                ("1.2.0".to_owned(), Urgency::Urgent, day(13)),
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
             ci/adopted/lib.sha256); upstream's diff, and what follows it: src/a.rs: +// \
             Soundness: a's length checked.; it speaks of security (src/a.rs: // Soundness: a's \
             length checked.)"
        );
        assert_eq!(
            surveyed.found[1].what,
            "lib 1.2.0 changes no file crates/atomos-lib follows: follow it (the crate's manifest and \
             ci/adopted/lib.sha256); it speaks of security (CHANGES.md: Fixes CVE-2099-0001.)"
        );
    }

    /// Verifies: REQ-DEP-271.
    /// Technique: partition -- a release with and without a line that
    /// speaks of security, in its hold and past it. Oracle: the
    /// coordinator's ruling attack-r23 D2 (2026-12-30): the line is the
    /// releasing project's own word, rated so as the intake's finding, and
    /// a project's own word never makes its release due without its hold;
    /// its item is urgent all the same, opened the day it is found.
    #[test]
    fn the_project_s_own_word_of_security_leaves_its_release_held() {
        assert_eq!(Evidence.severe_by(), [Rater::Project]);
        let pinned = release_of("1.0.0").expect("a version");
        let next = release_of("1.1.0").expect("a version");
        let week_after = |published: Date| {
            published
                .checked_add(jiff::Span::new().days(7))
                .expect("a day")
        };
        for published in [day(3), day(30)] {
            for evidence in [false, true] {
                assert_eq!(
                    due_of(&pinned, &next, published, evidence, TODAY),
                    Some(week_after(published)),
                    "{published} {evidence}"
                );
            }
        }
    }

    /// Verifies: REQ-DEP-272.
    /// Technique: partition -- a version followed that is yanked (urgent,
    /// and the release after it read all the same), one the index does not
    /// list (urgent, nothing read against it, the source unread), a crate
    /// the index lists nothing of, a checksum not the one declared, an
    /// index that cannot be asked, a release without its day.
    /// Verifies: REQ-DEP-295, the survey's side: a survey reads crates and
    /// repositories alone, so its registry answers each Debian suite as
    /// unread, by the suite's index. Technique: each of the three suites.
    /// Oracle: specification (the watch reads Debian's suites, the survey
    /// none).
    #[test]
    fn the_survey_s_registry_reads_no_debian_suite() {
        let registry = Registry::default();
        let unread: Vec<String> = crate::debian::SUITES
            .iter()
            .filter_map(|suite| registry.debian_index(suite).err())
            .map(|unread| unread.what)
            .collect();
        let indexes: Vec<String> = crate::debian::SUITES
            .iter()
            .map(crate::debian::Suite::index)
            .collect();
        assert_eq!(unread, indexes);
    }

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

    /// Verifies: REQ-DEP-269, REQ-DEP-270, REQ-DEP-274.
    /// Technique: partition -- the edges of a reading: the watch's own
    /// finding named as such; a release no newer than the one followed,
    /// passed over by the rule; a crates.io release followed that reads as
    /// no version, and a newer release whose files cannot be had, each the
    /// source unread; a tag followed whose files are not as kept, urgent.
    #[test]
    fn the_edges_of_a_reading_are_said() {
        assert_eq!(Evidence.id(), "a changed line that speaks of security");
        let one = release_of("1.0.0").expect("a version");
        assert_eq!(due_of(&one, &one, TODAY, false, TODAY), None);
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
            mapped: Mapped::default(),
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
            [("v1.1".to_owned(), Urgency::Urgent, day(13))]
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
                 src/b/new.rs): read them, take over what matters, and follow {}; upstream's diff, \
                 and what follows it: src/a.rs: -a | +a2; src/b/new.rs: +n",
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
            [(follows.clone(), Urgency::Urgent, day(2))]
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

    /// Verifies: REQ-DEP-269. Technique: scenario -- a step of commits
    /// whose newest tree holds the files followed as the commit followed
    /// does. Oracle: specification (an item names the step and quotes no
    /// diff, for there is none).
    #[test]
    fn a_step_that_changes_no_file_followed_quotes_no_diff() {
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
            vec![commit('2', 9, "hayro-syntax: Remove a type parameter", &[])],
        );
        for revision in [follows.clone(), "2".repeat(40)] {
            registry.trees.insert(
                (URL.to_owned(), revision),
                files(&[("src/a.rs", "a\n"), ("src/b/old.rs", "o\n")]),
            );
        }
        assert_eq!(
            survey(&watched, &registry, TODAY).found[0].what,
            format!(
                "1 commit(s) of hayro-syntax after ffffffffffff change a file crates/atomos-g \
                 follows or name it (222222222222 hayro-syntax: Remove a type parameter), the \
                 newest 222222222222 of {}; 0 file(s) changed (): read them, take over what \
                 matters, and follow {}",
                day(9),
                "2".repeat(40)
            )
        );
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
                "cargo xtask protocol update".to_owned(),
                "cargo xtask build generated wayland".to_owned(),
            ],
            ..watched
        };
        assert!(survey(&named, &registry, TODAY).found[0].what.ends_with(
            "generate it anew from 1.52 by what ci/generated.tsv names for it (cargo xtask \
                 protocol update, cargo xtask build generated wayland)"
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
    /// Technique: scenario over `MiniJinja`'s two comments as the router read
    /// them (crates/minijinja's src/filters.rs at 3.0.0 and 3.1.0) -- a
    /// release whose changed lines say "undefined behavior" in code that
    /// changes no `unsafe` opens a routine item; the same words beside a
    /// changed line of `unsafe` code, or in the changelog, an urgent one.
    #[test]
    fn undefined_behaviour_is_urgent_beside_unsafe_code_or_in_the_changelog() {
        let watched = adopting(
            "lib",
            "1.0.0",
            "",
            &[("src/filters.rs", "a\n")],
            &["src/filters.rs"],
        );
        let before = files(&[("src/filters.rs", "a\n")]);
        let urgent = |release: &Files| assess(&watched, &before, release).1;
        let comment = "a\n/// Iterates with strict undefined behavior.\n";
        assert_eq!(urgent(&files(&[("src/filters.rs", comment)])), None);
        let beside = format!("{comment}unsafe {{ s.get_unchecked(0) }}\n");
        assert_eq!(
            urgent(&files(&[("src/filters.rs", beside.as_str())])),
            Some("src/filters.rs: /// Iterates with strict undefined behavior.".to_owned())
        );
        assert_eq!(
            urgent(&files(&[
                ("src/filters.rs", comment),
                (
                    "CHANGELOG.md",
                    "- Fixed undefined behavior in `Value::from_raw`.\n"
                ),
            ])),
            Some("CHANGELOG.md: - Fixed undefined behavior in `Value::from_raw`.".to_owned())
        );
        // C has no safe subset: said in a file of it, undefined behaviour is
        // urgent beside no `unsafe`.
        let watched = adopting(
            "lib",
            "1.0.0",
            "",
            &[("lib/decode.c", "a\n")],
            &["lib/decode.c"],
        );
        let before = files(&[("lib/decode.c", "a\n")]);
        assert_eq!(
            assess(
                &watched,
                &before,
                &files(&[(
                    "lib/decode.c",
                    "a\n/* avoid undefined behaviour on shift */\n"
                )])
            )
            .1,
            Some("lib/decode.c: /* avoid undefined behaviour on shift */".to_owned())
        );
        assert!(is_unchecked("x.hpp") && !is_unchecked("x.rs") && !is_unchecked("Makefile"));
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

    /// The files of a `.crate` packaged from `commit` of `URL`, at the
    /// repository's root, holding `pairs`.
    fn packaged_at(commit: &str, pairs: &[(&str, &str)]) -> Files {
        packaged_in(commit, (URL, ""), pairs)
    }

    /// The files of a `.crate` packaged from `commit` of `repository`, the
    /// crate at `place` in it (empty at its root), holding `pairs`.
    fn packaged_in(
        commit: &str,
        (repository, place): (&str, &str),
        pairs: &[(&str, &str)],
    ) -> Files {
        let mut packaged = files(pairs);
        packaged.extend(files(&[
            (
                ".cargo_vcs_info.json",
                &format!("{{\"git\": {{\"sha1\": \"{commit}\"}}, \"path_in_vcs\": \"{place}\"}}"),
            ),
            (
                "Cargo.toml",
                &format!("[package]\nname = \"lib\"\nrepository = \"{repository}\"\n"),
            ),
        ]));
        packaged
    }

    /// What a survey of `lib` 1.0.0 finds, `release` its `.crate`, packaged
    /// from the commit `99..9` of `repository`, whose branch after it holds
    /// `commits`, newest first, the newest holding `head`; the crate
    /// follows `src/a.rs` and `src/b.rs` as [`lib_mapped`] maps them.
    fn found_on_branch(
        release: Files,
        repository: &str,
        commits: Vec<Commit>,
        head: Files,
    ) -> Vec<Found> {
        let mut registry = Registry::default();
        let entries = served(&mut registry, "lib", &[("1.0.0", release, 90, false)]);
        registry
            .trees
            .insert((repository.to_owned(), commits[0].id.clone()), head);
        registry
            .commits
            .insert(format!("{repository} {}", "9".repeat(40)), commits);
        let mut watched = adopting(
            "lib",
            "1.0.0",
            &entries[0].checksum,
            &[("src/a.rs", "fn a() {}\n"), ("src/b.rs", "fn b() {}\n")],
            &["src/a.rs", "src/b.rs"],
        );
        watched.mapped = lib_mapped();
        let surveyed = survey(&watched, &registry, TODAY);
        assert_eq!(surveyed.unread, None);
        surveyed.found
    }

    /// What the record of `crates/atomos-lib` maps of `lib`: `src/a.rs` to
    /// its `src/a.rs`, `a` renamed `read_a`, and `b` kept.
    fn lib_mapped() -> Mapped {
        let mut mapped = Mapped::default();
        mapped.add(
            "crates/atomos-lib",
            "## Names\n\n- `lib:src/a.rs` `a` -> `src/a.rs` `read_a`\n- `lib:src/b.rs` `b` -- kept: a C interface\n\n## Files\n\n- `lib:src/a.rs` -> `src/a.rs` -- unchanged but for names\n- `lib:src/b.rs` -> `src/b.rs` -- unchanged but for format\n",
            "lib",
        );
        mapped
    }

    /// Verifies: REQ-DEP-269 (the watch's work item names where a change
    /// lands, CONTRIBUTING §5d rule 47). Technique: scenario -- a fixture
    /// release that changes a followed file: the item quotes upstream's
    /// diff from the version followed and names the crate's file and the
    /// name it renamed. Oracle: specification (the records' `## Files` and
    /// `## Names`).
    #[test]
    fn a_release_s_item_quotes_its_diff_and_names_where_it_lands() {
        let mut registry = Registry::default();
        let entries = served(
            &mut registry,
            "lib",
            &[
                (
                    "1.0.0",
                    files(&[("src/a.rs", "fn a() {}\n"), ("src/b.rs", "fn b() {}\n")]),
                    90,
                    false,
                ),
                (
                    "1.1.0",
                    files(&[
                        ("src/a.rs", "fn a(x: u8) {}\n"),
                        ("src/b.rs", "fn b() {}\n"),
                    ]),
                    30,
                    false,
                ),
            ],
        );
        let mut watched = adopting(
            "lib",
            "1.0.0",
            &entries[0].checksum,
            &[("src/a.rs", "fn a() {}\n"), ("src/b.rs", "fn b() {}\n")],
            &["src/a.rs", "src/b.rs"],
        );
        watched.mapped = lib_mapped();
        let surveyed = survey(&watched, &registry, TODAY);
        assert_eq!(surveyed.unread, None);
        assert_eq!(
            surveyed
                .found
                .iter()
                .map(|found| found.what.as_str())
                .collect::<Vec<_>>(),
            [
                "lib 1.1.0 changes 1 file(s) crates/atomos-lib follows (src/a.rs): read them for what \
              crates/atomos-lib has to take over, then follow 1.1.0 (the crate's manifest and \
              ci/adopted/lib.sha256); upstream's diff, and what follows it: src/a.rs -> \
              crates/atomos-lib/src/a.rs (a is read_a): -fn a() {} | +fn a(x: u8) {}"
            ]
        );
    }

    /// Verifies: REQ-DEP-272 (the names a record maps, held at the version
    /// followed). Technique: partition -- a name the upstream file declares,
    /// one it does not, one of a file of no language read, one of a Rust
    /// file that does not parse. Oracle: specification (the items the file
    /// declares; a file that cannot be read so said).
    #[test]
    fn a_name_the_upstream_file_does_not_declare_is_urgent() {
        let mut registry = Registry::default();
        let release = files(&[
            ("src/a.rs", "fn other() {}\n"),
            ("src/b.rs", "fn b() {}\n"),
            ("build.rs", "fn (\n"),
        ]);
        let entries = served(&mut registry, "lib", &[("1.0.0", release, 90, false)]);
        let mut watched = adopting(
            "lib",
            "1.0.0",
            &entries[0].checksum,
            &[("src/a.rs", "fn other() {}\n"), ("src/b.rs", "fn b() {}\n")],
            &["src/a.rs", "src/b.rs"],
        );
        watched.mapped = lib_mapped();
        watched
            .mapped
            .names
            .push(("src/c.dat".to_owned(), "anything".to_owned(), None));
        watched
            .mapped
            .names
            .push(("build.rs".to_owned(), "main".to_owned(), None));
        let surveyed = survey(&watched, &registry, TODAY);
        assert_eq!(
            key_of(&surveyed.found),
            [("1.0.0".to_owned(), Urgency::Urgent, TODAY)]
        );
        let what = &surveyed.found[0].what;
        assert!(
            what.contains(
                "the `## Names` of crates/atomos-lib's ATTRIBUTION.md name 1 item(s) 1.0.0 does \
                 not declare (a of src/a.rs)"
            ),
            "{what}"
        );
        assert!(
            what.contains(
                "1 file(s) of 1.0.0 the `## Names` of crates/atomos-lib's ATTRIBUTION.md name \
                 items of could not be read for what they declare (build.rs)"
            ),
            "{what}"
        );
        assert!(!what.contains("src/c.dat"), "{what}");
    }

    /// Verifies: REQ-DEP-269 (a crates.io upstream read on its default
    /// branch too). Technique: scenario -- rqrr's case: a release packaged
    /// from a commit, and commits after it on the repository's default
    /// branch, one changing a followed file, one not; the item keyed by the
    /// release and the newest commit, reached once the crate follows
    /// another release; a branch that cannot be read said, the releases
    /// read. Oracle: specification.
    #[test]
    fn a_crates_io_upstream_is_read_on_its_branch_after_the_release() {
        let packed = "9".repeat(40);
        let mut registry = Registry::default();
        let release = packaged_at(
            &packed,
            &[("src/a.rs", "fn a() {}\n"), ("src/b.rs", "fn b() {}\n")],
        );
        let entries = served(&mut registry, "lib", &[("1.0.0", release, 90, false)]);
        registry.commits.insert(
            format!("{URL} {packed}"),
            vec![
                commit('2', 3, "Update the documentation", &["README.md"]),
                commit('1', 10, "Align version 21's grid", &["src/a.rs"]),
            ],
        );
        registry.trees.insert(
            (URL.to_owned(), "1".repeat(40)),
            files(&[
                ("src/a.rs", "fn a() { align(); }\n"),
                ("src/b.rs", "fn b() {}\n"),
            ]),
        );
        let mut watched = adopting(
            "lib",
            "1.0.0",
            &entries[0].checksum,
            &[("src/a.rs", "fn a() {}\n"), ("src/b.rs", "fn b() {}\n")],
            &["src/a.rs", "src/b.rs"],
        );
        watched.mapped = lib_mapped();
        let surveyed = survey(&watched, &registry, TODAY);
        assert_eq!(surveyed.unread, None);
        assert_eq!(
            key_of(&surveyed.found),
            [("1.0.0@111111111111".to_owned(), Urgency::Routine, day(3))]
        );
        assert_eq!(
            surveyed.found[0].what,
            format!(
                "1 commit(s) of {URL} after lib 1.0.0 was packaged from (999999999999), in no \
                 release yet, change a file crates/atomos-lib follows (111111111111 Align version \
                 21's grid), the newest 111111111111 of {}; 1 file(s) changed (src/a.rs): read \
                 them, take over what matters, and follow the release that carries them; \
                 upstream's diff, and what follows it: src/a.rs -> crates/atomos-lib/src/a.rs (a \
                 is read_a): -fn a() {{}} | +fn a() {{ align(); }}",
                day(10)
            )
        );
        assert!(!reached(&watched, "1.0.0@111111111111"));
        watched.follows = "1.1.0".to_owned();
        assert!(reached(&watched, "1.0.0@111111111111"));
        // A branch that cannot be read is said as an item of its own, and
        // leaves the releases read.
        registry.commits.clear();
        watched.follows = "1.0.0".to_owned();
        let surveyed = survey(&watched, &registry, TODAY);
        assert_eq!(surveyed.unread, None);
        assert_eq!(
            key_of(&surveyed.found),
            [("1.0.0@unread".to_owned(), Urgency::Routine, TODAY)]
        );
        assert!(
            surveyed.found[0].what.starts_with(
                "the commits after the one lib 1.0.0 was packaged from could not be read ("
            ),
            "{}",
            surveyed.found[0].what
        );
        // A release that names no repository is read by its releases alone.
        let mut bare = Registry::default();
        let entries = served(
            &mut bare,
            "lib",
            &[(
                "1.0.0",
                files(&[("src/a.rs", "fn a() {}\n"), ("src/b.rs", "fn b() {}\n")]),
                90,
                false,
            )],
        );
        watched.checksum = Some(entries[0].checksum.clone());
        assert_eq!(survey(&watched, &bare, TODAY).found, Vec::new());
    }

    /// Verifies: REQ-DEP-269 (a crates.io upstream read on its default
    /// branch too). Technique: scenario -- the crate follows 1.0.0, and
    /// 1.1.0, packaged from a later commit, carries a fix of the branch:
    /// the branch read from 1.1.0's commit, so that the fix is said by
    /// 1.1.0's item alone and the branch's item quotes only what came after
    /// 1.1.0; it stays open while the crate follows 1.0.0 or 1.1.0, and is
    /// reached by a newer release. Oracle: specification.
    #[test]
    fn a_crates_io_upstream_s_branch_is_read_from_the_newest_release() {
        let sources = [("src/a.rs", "fn a() {}\n"), ("src/b.rs", "fn b() {}\n")];
        let fixed = [
            ("src/a.rs", "fn a() { fix(); }\n"),
            ("src/b.rs", "fn b() {}\n"),
        ];
        let mut registry = Registry::default();
        let entries = served(
            &mut registry,
            "lib",
            &[
                ("1.0.0", packaged_at(&"9".repeat(40), &sources), 90, false),
                ("1.1.0", packaged_at(&"8".repeat(40), &fixed), 30, false),
            ],
        );
        // The branch after 1.0.0's commit holds the fix 1.1.0 carries; the
        // one after 1.1.0's, only what came later.
        registry.commits.insert(
            format!("{URL} {}", "9".repeat(40)),
            vec![
                commit('2', 3, "Align b", &["src/b.rs"]),
                commit('1', 40, "Fix a", &["src/a.rs"]),
            ],
        );
        registry.commits.insert(
            format!("{URL} {}", "8".repeat(40)),
            vec![commit('2', 3, "Align b", &["src/b.rs"])],
        );
        registry.trees.insert(
            (URL.to_owned(), "2".repeat(40)),
            files(&[
                ("src/a.rs", "fn a() { fix(); }\n"),
                ("src/b.rs", "fn b() { align(); }\n"),
            ]),
        );
        let mut watched = adopting(
            "lib",
            "1.0.0",
            &entries[0].checksum,
            &sources,
            &["src/a.rs", "src/b.rs"],
        );
        watched.mapped = lib_mapped();
        let surveyed = survey(&watched, &registry, TODAY);
        assert_eq!(surveyed.unread, None);
        assert_eq!(
            key_of(&surveyed.found),
            [
                ("1.1.0".to_owned(), Urgency::Routine, day(23)),
                ("1.1.0@222222222222".to_owned(), Urgency::Routine, day(-4)),
            ]
        );
        assert_eq!(
            surveyed.found[1].what,
            format!(
                "1 commit(s) of {URL} after lib 1.1.0 was packaged from (888888888888), in no \
                 release yet, change a file crates/atomos-lib follows (222222222222 Align b), the \
                 newest 222222222222 of {}; 1 file(s) changed (src/b.rs): read them, take over \
                 what matters, and follow the release that carries them; upstream's diff, and \
                 what follows it: src/b.rs -> crates/atomos-lib/src/b.rs (b kept): -fn b() {{}} | \
                 +fn b() {{ align(); }}",
                day(3)
            )
        );
        assert!(!reached(&watched, "1.1.0@222222222222"));
        watched.follows = "1.1.0".to_owned();
        assert!(!reached(&watched, "1.1.0@222222222222"));
        watched.follows = "1.2.0".to_owned();
        assert!(reached(&watched, "1.1.0@222222222222"));
        assert!(!reached(&watched, "main@222222222222"));
        // A branch that cannot be read is said after the newest release.
        registry.commits.clear();
        watched.follows = "1.0.0".to_owned();
        let surveyed = survey(&watched, &registry, TODAY);
        assert_eq!(surveyed.found[1].key.release, "1.1.0@unread");
        assert!(
            surveyed.found[1].what.starts_with(
                "the commits after the one lib 1.1.0 was packaged from could not be read ("
            ),
            "{}",
            surveyed.found[1].what
        );
    }

    /// Verifies: REQ-DEP-269 (a crates.io upstream read on its default
    /// branch too). Technique: partition -- a crate in a directory of its
    /// repository's workspace, read there and not at the root; more commits
    /// than an item names, the newest's subject speaking of security where
    /// the diff does not (urgent, and due a week after the first came, held
    /// as every release is: the project's own word opens no fast lane); a
    /// file followed changed in its last line's end alone, its name kept (no
    /// line quoted); commits whose change is taken back (no file changed, no
    /// diff); commits that change no file followed (no item); a repository
    /// not reached by `https://` (not read). Oracle: specification.
    #[test]
    fn a_crates_io_upstream_s_branch_is_read_in_its_place_and_by_its_subjects() {
        let packed = "9".repeat(40);
        let sources = [("src/a.rs", "fn a() {}\n"), ("src/b.rs", "fn b() {}\n")];
        let in_place: &[&str] = &["crates/lib/src/b.rs"];
        let found = found_on_branch(
            packaged_in(&packed, (URL, "crates/lib"), &sources),
            URL,
            vec![
                commit('6', 2, "Fix an out-of-bounds read", in_place),
                commit('5', 3, "Tidy b", in_place),
                commit('4', 4, "Tidy b", in_place),
                commit('3', 5, "Tidy b", in_place),
                commit('2', 6, "Tidy b", in_place),
                commit('1', 7, "Tidy b", in_place),
                commit('0', 8, "Change the root crate's b", &["src/b.rs"]),
            ],
            files(&[
                ("crates/lib/src/a.rs", "fn a() {}\n"),
                ("crates/lib/src/b.rs", "fn b() {}"),
                ("src/b.rs", "fn other() {}\n"),
            ]),
        );
        assert_eq!(
            key_of(&found),
            [("1.0.0@666666666666".to_owned(), Urgency::Urgent, TODAY)]
        );
        assert_eq!(
            found[0].what,
            format!(
                "6 commit(s) of {URL} after lib 1.0.0 was packaged from (999999999999), in no \
                 release yet, change a file crates/atomos-lib follows (666666666666 Fix an \
                 out-of-bounds read; 555555555555 Tidy b; 444444444444 Tidy b; 333333333333 Tidy \
                 b; 222222222222 Tidy b; ...), the newest 666666666666 of {}; 1 file(s) changed \
                 (src/b.rs): read them, take over what matters, and follow the release that \
                 carries them; upstream's diff, and what follows it: src/b.rs -> \
                 crates/atomos-lib/src/b.rs (b kept); it speaks of security (666666666666: Fix an \
                 out-of-bounds read)",
                day(2)
            )
        );
        let found = found_on_branch(
            packaged_at(&packed, &sources),
            URL,
            vec![commit(
                '1',
                12,
                "Try a change, then take it back",
                &["src/a.rs"],
            )],
            files(&sources),
        );
        assert_eq!(
            key_of(&found),
            [("1.0.0@111111111111".to_owned(), Urgency::Routine, day(5))]
        );
        assert_eq!(
            found[0].what,
            format!(
                "1 commit(s) of {URL} after lib 1.0.0 was packaged from (999999999999), in no \
                 release yet, change a file crates/atomos-lib follows (111111111111 Try a change, \
                 then take it back), the newest 111111111111 of {}; 0 file(s) changed (): read \
                 them, take over what matters, and follow the release that carries them",
                day(12)
            )
        );
        let none = found_on_branch(
            packaged_at(&packed, &sources),
            URL,
            vec![commit('1', 4, "Update the documentation", &["README.md"])],
            files(&sources),
        );
        assert_eq!(none, Vec::new());
        let unread = "git://git.example/up/project";
        let not_https = found_on_branch(
            packaged_in(&packed, (unread, ""), &sources),
            unread,
            vec![commit('1', 4, "Change a", &["src/a.rs"])],
            files(&[("src/a.rs", "fn a(x: u8) {}\n")]),
        );
        assert_eq!(not_https, Vec::new());
    }

    /// Verifies: REQ-DEP-269. Technique: partition -- a line removed, one
    /// added, one moved, a file new and one gone. Oracle: specification
    /// (the multiset of lines, marked).
    #[test]
    fn the_lines_a_release_changed_are_marked_removed_and_added() {
        let before = file("a\nb\nc\n");
        let after = file("c\na\nd\n");
        assert_eq!(marked_lines(Some(&before), Some(&after)), ["-b", "+d"]);
        assert_eq!(marked_lines(None, Some(&file("n\n"))), ["+n"]);
        assert_eq!(marked_lines(Some(&file("g\n")), None), ["-g"]);
    }
}
