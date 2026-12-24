// SPDX-License-Identifier: Apache-2.0

//! Adopted code's record, judged as the tree holds it and offline: a job of
//! the driver's own that the legacy `deps` stage starts (decision 0125 §6,
//! changed 2026-12-22; decision 0200, "new checks are written only in Rust").
//!
//! Adopted code is another project's code taken into a crate of atomos's own
//! and held to the whole standard there (decisions 0125 and 0149). What is
//! kept of its source is a record: `ci/adopted.tsv` names each adopting
//! crate, the upstream crate, the version it was taken from and the version
//! its code follows now, with that `.crate` file's SHA-256;
//! `ci/adopted/<upstream>.sha256` holds the SHA-256 of every upstream file
//! the crate follows, at that version -- a file of the `.crate` by its path
//! in it, `src/...rs`, or one of the repository beside the crate by its
//! path from the crate's own directory, `../` first (s3s's generator,
//! `../../codegen/src/...rs`, decision 0348), which the watch reads at the
//! commit the release was packaged from; the crate's `ATTRIBUTION.md` names
//! the same files. The stage asks three questions, each answered a line `FAIL` or
//! `NOTE`, a tab, what was found:
//!
//! - `cargo xtask adopted check <root>`: the record is whole and agrees with
//!   itself;
//! - `cargo xtask adopted lock <root>`: a `Cargo.lock` of the versions
//!   followed, for cargo audit to read against the run's advisory snapshot;
//! - `cargo xtask adopted unjudged <root> [<index>]`: what the run's
//!   advisory snapshot cannot judge, a line `SKIP` naming the crates --
//!   every crate followed where no snapshot is current (no `<index>`), and
//!   where one is, each crate whose crates.io index entry `<index>`, the
//!   snapshot's registry, does not keep: whether upstream yanked the version
//!   followed is not known there. Unjudged is never a pass: the stage's skip,
//!   which a strict run refuses and `ci/skips-allowed.tsv` judges;
//! - `cargo xtask adopted advisories <root> <report.json>`: cargo audit's
//!   report on that lock. A vulnerability or an unsound advisory against a
//!   version followed fails, unless a row of `ci/adopted-advisories.tsv`
//!   clears it and holds -- its fix taken over in a commit of the history up
//!   to HEAD that changes the adopting crate, or its file one the crate does
//!   not follow. An unmaintained advisory or a notice is a note: adopted
//!   code is atomos's own and maintained here. A version followed that
//!   upstream yanked -- read from crates.io's index entries the snapshot
//!   keeps -- fails, and no row clears it.
//!
//! Nothing here asks the network: the same tree, read against the same
//! snapshot, has the same verdict on any day. A newer upstream release is a
//! dated work item of the scheduled watch (`ci/adopted.py watch`), never a
//! failure of the tree. The status: 0 nothing failed, 1 a `FAIL` line said,
//! 2 what is judged could not be read, 3 a usage error.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_output::Output;
use serde::Deserialize;

/// The status of a question whose record or report could not be read: no
/// pass, and no finding either.
pub const UNREADABLE: u8 = 2;

/// The kinds of advisory that say nothing of adopted code's own soundness:
/// its upstream's upkeep, and notices.
const MAINTAINED_HERE: [&str; 2] = ["unmaintained", "notice"];

/// The kind cargo audit says a release upstream withdrew under: no advisory.
const YANKED: &str = "yanked";

/// The registry every version followed is a release of, as a lock names it.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// The table of how advisories against adopted code were read.
const EXEMPTIONS: &str = "ci/adopted-advisories.tsv";

/// The table of adopted code.
const REGISTRY: &str = "ci/adopted.tsv";

/// Why what is judged could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file could not be read.
    #[error("{} could not be read", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A line of a table is not in its form: a line that says nothing
    /// checkable clears nothing.
    #[error("{file}: {line:?} {why}")]
    Malformed {
        /// The table.
        file: String,
        /// The line.
        line: String,
        /// What is wrong with it.
        why: String,
    },
    /// cargo audit wrote no report.
    #[error("{} is empty: cargo audit wrote no report (its error is above)", path.display())]
    NoReport {
        /// Where the report was to be.
        path: PathBuf,
    },
    /// The report is not cargo audit's.
    #[error("{} is no cargo audit JSON report", path.display())]
    Report {
        /// The report.
        path: PathBuf,
        /// Why, by kind and place, never by what it held (CONTRIBUTING §6).
        #[source]
        source: crate::json::Unparsed,
    },
    /// Git could not say whether a row's commit holds.
    #[error("Git could not be asked of a row's commit")]
    Git(#[from] crate::repository::Error),
}

/// A line of what was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// What fails the stage.
    Fail(String),
    /// What the stage says, and does not fail.
    Note(String),
    /// What the stage could not judge: its skip, never a pass.
    Skip(String),
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fail(text) => write!(formatter, "FAIL\t{text}"),
            Self::Note(text) => write!(formatter, "NOTE\t{text}"),
            Self::Skip(text) => write!(formatter, "SKIP\t{text}"),
        }
    }
}

/// A row of `ci/adopted.tsv`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The adopting crate's directory.
    pub directory: String,
    /// The upstream crate.
    pub upstream: String,
    /// The version its code was taken from.
    pub base: String,
    /// The version its code follows now.
    pub follows: String,
    /// The SHA-256 of that version's `.crate` file.
    pub checksum: String,
}

/// How a row of `ci/adopted-advisories.tsv` says an advisory was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// Its fix was taken over into the adopting crate.
    Taken,
    /// The upstream file it is in is not in the adopted copy.
    Absent,
}

/// A row of `ci/adopted-advisories.tsv`: what clears one advisory against
/// one adopting crate, said so that it can be checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exemption {
    /// The advisory's identifier.
    pub advisory: String,
    /// The adopting crate's directory.
    pub directory: String,
    /// The day it was read.
    pub read: String,
    /// How it was read.
    pub way: Way,
    /// The upstream release or commit of the fix, or the upstream file left
    /// out.
    pub upstream: String,
    /// The commit of atomos's that took the fix over; `-` for a file left
    /// out.
    pub ours: String,
    /// Why, in a line.
    pub reason: String,
}

/// The rows of `ci/adopted-advisories.tsv`, by advisory and adopting crate.
pub type Exemptions = BTreeMap<(String, String), Exemption>;

/// The upstream files each upstream crate's code is followed in: each path
/// and its SHA-256, by upstream crate.
pub type Kept = BTreeMap<String, BTreeMap<String, String>>;

/// What says why a commit is not one of this history that changes a
/// directory, or `None` where it is: a row's fix taken over, checked.
pub type Landed<'a> = dyn FnMut(&str, &str) -> Result<Option<String>, Error> + 'a;

/// cargo audit's JSON report, as far as it is read here.
#[derive(Debug, Deserialize)]
pub struct Report {
    database: Database,
    vulnerabilities: Vulnerabilities,
    warnings: BTreeMap<String, Vec<Audited>>,
}

/// The advisory database a report was read against.
#[derive(Debug, Deserialize)]
struct Database {
    #[serde(rename = "advisory-count")]
    advisory_count: u64,
}

/// A report's vulnerabilities.
#[derive(Debug, Deserialize)]
struct Vulnerabilities {
    list: Vec<Audited>,
}

/// An advisory that names a package of the lock.
#[derive(Debug, Deserialize)]
struct Audited {
    package: Package,
    advisory: Option<Advisory>,
    versions: Option<Versions>,
}

impl Audited {
    /// The advisory's identifier, or what says it has none.
    fn identifier(&self) -> &str {
        self.advisory
            .as_ref()
            .and_then(|advisory| advisory.id.as_deref())
            .unwrap_or("an advisory without an identifier")
    }

    /// The advisory's title, or what says it has none.
    fn title(&self) -> &str {
        self.advisory
            .as_ref()
            .and_then(|advisory| advisory.title.as_deref())
            .unwrap_or("no title")
    }

    /// The releases the advisory says are patched, or `none`.
    fn patched(&self) -> String {
        self.versions
            .as_ref()
            .and_then(|versions| versions.patched.as_ref())
            .filter(|patched| !patched.is_empty())
            .map_or_else(|| "none".to_owned(), |patched| patched.join(", "))
    }
}

/// A package of the lock.
#[derive(Debug, Deserialize)]
struct Package {
    name: String,
    version: String,
}

/// What an advisory says of itself.
#[derive(Debug, Deserialize)]
struct Advisory {
    id: Option<String>,
    title: Option<String>,
}

/// The versions an advisory says are patched.
#[derive(Debug, Deserialize)]
struct Versions {
    patched: Option<Vec<String>>,
}

/// `cargo xtask adopted`, as the legacy `deps` stage asks it: what was found,
/// a line each on standard output, and the status.
pub fn main(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let judged = match arguments {
        [mode, root] if mode == "check" => check(Path::new(root)),
        [mode, root] if mode == "lock" => locked(Path::new(root)).map(|text| {
            atomos_output::answer(&text);
            Vec::new()
        }),
        [mode, root] if mode == "unjudged" => read(Path::new(root), REGISTRY)
            .and_then(|text| registry(&text))
            .map(|rows| unjudged(&rows, None)),
        [mode, root, index] if mode == "unjudged" => read(Path::new(root), REGISTRY)
            .and_then(|text| registry(&text))
            .map(|rows| unjudged(&rows, Some(Path::new(index)))),
        [mode, root, report] if mode == "advisories" => {
            judged_advisories(Path::new(root), Path::new(report))
        }
        _ => {
            output.error(
                "adopted takes check <root>, lock <root>, unjudged <root> [<index>] or advisories \
                 <root> <report.json>",
            );
            return ExitCode::from(crate::task::USAGE);
        }
    };
    match judged {
        Ok(found) => {
            let mut text = String::new();
            for line in &found {
                text.push_str(&line.to_string());
                text.push('\n');
            }
            atomos_output::answer(&text);
            if found.iter().any(|line| matches!(line, Finding::Fail(_))) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::from(UNREADABLE)
        }
    }
}

/// The rows of `ci/adopted.tsv`, read from `text`: five fields and the
/// row's why, as the list declares its columns; a debt's and a grant's
/// cells, which C-LISTS-1 holds (CONTRIBUTING §10), passed over.
///
/// # Errors
///
/// A row of other than five fields and a why that says something.
pub fn registry(text: &str) -> Result<Vec<Row>, Error> {
    records(text)
        .map(|line| {
            let fields: Vec<&str> = line
                .split('\t')
                .filter(|field| {
                    !["until: ", "row: ", "granted: "]
                        .iter()
                        .any(|cell| field.starts_with(cell))
                })
                .collect();
            match fields[..] {
                [directory, upstream, base, follows, checksum, why] if !why.trim().is_empty() => {
                    Ok(Row {
                        directory: directory.to_owned(),
                        upstream: upstream.to_owned(),
                        base: base.to_owned(),
                        follows: follows.to_owned(),
                        checksum: checksum.to_owned(),
                    })
                }
                _ => Err(malformed(
                    REGISTRY,
                    line,
                    format!("has {} fields, not 5 and why", fields.len()),
                )),
            }
        })
        .collect()
}

/// The upstream files a `.sha256` file keeps, read from `text`, the file
/// `file`: each path, and its SHA-256, as `sha256sum` writes them.
///
/// # Errors
///
/// A line that is no SHA-256, two spaces and a path.
pub fn kept(text: &str, file: &str) -> Result<BTreeMap<String, String>, Error> {
    text.lines()
        .map(|line| match line.split_once("  ") {
            Some((digest, path)) if is_sha256(digest) => Ok((path.to_owned(), digest.to_owned())),
            _ => Err(malformed(
                file,
                line,
                "is no SHA-256, two spaces and a path".to_owned(),
            )),
        })
        .collect()
}

/// A release's version as its three numbers, or `None` for a pre-release or
/// for what is no version at all: a pre-release is no release to follow.
#[must_use]
pub fn version(text: &str) -> Option<(u64, u64, u64)> {
    let core = match text.split_once('+') {
        Some((core, build)) if !build.is_empty() && build.bytes().all(identifier_byte) => core,
        Some(_) => return None,
        None => text,
    };
    let number = |part: &str| {
        part.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| part.parse::<u64>().ok())
            .flatten()
    };
    match core.split('.').map(number).collect::<Vec<_>>()[..] {
        [Some(major), Some(minor), Some(patch)] => Some((major, minor, patch)),
        _ => None,
    }
}

/// The upstream files an `ATTRIBUTION.md`, `text`, names: each upstream
/// file in backticks, `src/...rs` or `../.../src/...rs`.
#[must_use]
pub fn attributed(text: &str) -> BTreeSet<String> {
    let mut named = BTreeSet::new();
    let mut rest = text;
    while let Some(start) = ["`src/", "`../"]
        .iter()
        .filter_map(|opening| rest.find(opening))
        .min()
    {
        let after = &rest[start + 1..];
        let end = after
            .bytes()
            .position(|byte| !path_byte(byte))
            .unwrap_or(after.len());
        let (path, beyond) = after.split_at(end);
        if beyond.starts_with('`') && is_upstream_file(path) {
            named.insert(path.to_owned());
            rest = &beyond[1..];
        } else {
            rest = after;
        }
    }
    named
}

/// What the record of the tree at `root` says of itself: a `FAIL` for each
/// way it disagrees with itself, a `NOTE` for each adopting crate whole.
///
/// # Errors
///
/// A table or file of the record that could not be read, or a line of one
/// out of its form.
pub fn check(root: &Path) -> Result<Vec<Finding>, Error> {
    let rows = registry(&read(root, REGISTRY)?)?;
    let mut found = Vec::new();
    let mut kept_by_directory: BTreeMap<&str, Kept> = BTreeMap::new();
    for Row {
        directory,
        upstream,
        base,
        follows,
        checksum,
    } in &rows
    {
        if !root.join(directory).is_dir() {
            found.push(Finding::Fail(format!(
                "{directory} is in {REGISTRY} and not in the tree"
            )));
            continue;
        }
        let (Some(taken), Some(now)) = (version(base), version(follows)) else {
            found.push(Finding::Fail(format!(
                "{directory}: {base} or {follows} is no release of {upstream}'s"
            )));
            continue;
        };
        if now < taken {
            found.push(Finding::Fail(format!(
                "{directory} follows {upstream} {follows}, before the {base} it was taken from"
            )));
        }
        if !is_sha256(checksum) {
            found.push(Finding::Fail(format!(
                "{directory}: {checksum:?} is no SHA-256 of {upstream} {follows}'s .crate"
            )));
        }
        let sums = format!("ci/adopted/{upstream}.sha256");
        let Some(text) = read_if_there(root, &sums)? else {
            found.push(Finding::Fail(format!(
                "{sums} is missing: the files {directory} keeps of {upstream}"
            )));
            continue;
        };
        let files = kept(&text, &sums)?;
        found.push(Finding::Note(format!(
            "{directory}: {} file(s) of {upstream} {follows} kept, taken from {base}",
            files.len()
        )));
        kept_by_directory
            .entry(directory)
            .or_default()
            .insert(upstream.clone(), files);
    }
    for (directory, kept_files) in &kept_by_directory {
        let attribution = format!("{directory}/ATTRIBUTION.md");
        let Some(text) = read_if_there(root, &attribution)? else {
            found.push(Finding::Fail(format!(
                "{attribution} is missing: where its code comes from"
            )));
            continue;
        };
        let named = attributed(&text);
        for (upstream, files) in kept_files {
            for path in files.keys().filter(|path| !named.contains(*path)) {
                found.push(Finding::Fail(format!(
                    "{upstream}'s {path} is kept and {attribution} does not name it"
                )));
            }
        }
        let every: BTreeSet<&String> = kept_files.values().flat_map(BTreeMap::keys).collect();
        for path in named.iter().filter(|path| !every.contains(path)) {
            found.push(Finding::Fail(format!(
                "{attribution} names {path}, which no file of ci/adopted/ for {directory} keeps"
            )));
        }
    }
    Ok(found)
}

/// A `Cargo.lock` of the versions `rows` follow, for cargo audit to judge.
#[must_use]
pub fn lock(rows: &[Row]) -> String {
    let packages: Vec<String> = rows
        .iter()
        .map(|row| {
            format!(
                "\n[[package]]\nname = \"{}\"\nversion = \"{}\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{}\"\n",
                row.upstream, row.follows, row.checksum
            )
        })
        .collect();
    format!("version = 4\n{}", packages.concat())
}

/// The `Cargo.lock` of the versions the adopted code of the checkout at
/// `root` follows ([`lock`] of its `ci/adopted.tsv`): what cargo audit
/// judges, and the crates whose index entries the advisory snapshot keeps.
///
/// # Errors
///
/// `ci/adopted.tsv` could not be read, or a row is not in its form.
pub fn locked(root: &Path) -> Result<String, Error> {
    read(root, REGISTRY)
        .and_then(|text| registry(&text))
        .map(|rows| lock(&rows))
}

/// The rows of `ci/adopted-advisories.tsv`, read from `text`.
///
/// # Errors
///
/// A row of any other shape than the table's, or a second row for the same
/// advisory and crate: a row that says nothing checkable clears nothing.
pub fn exemptions(text: &str) -> Result<Exemptions, Error> {
    let mut rows = Exemptions::new();
    for line in records(text) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [advisory, directory, read, way, upstream, ours, reason] = fields[..] else {
            return Err(malformed(
                EXEMPTIONS,
                line,
                format!("has {} fields, not 7", fields.len()),
            ));
        };
        let way = match way {
            "taken" if !upstream.is_empty() && is_commit(ours) => Way::Taken,
            "taken" => {
                return Err(malformed(
                    EXEMPTIONS,
                    line,
                    "names no upstream release or commit, or no commit of atomos's, for a fix taken over"
                        .to_owned(),
                ));
            }
            "absent" if is_upstream_file(upstream) && ours == "-" => Way::Absent,
            "absent" => {
                return Err(malformed(
                    EXEMPTIONS,
                    line,
                    "names no upstream file, src/...rs, with `-` for atomos's commit, for a file left out"
                        .to_owned(),
                ));
            }
            other => {
                return Err(malformed(
                    EXEMPTIONS,
                    line,
                    format!("says {other:?}, neither `taken` nor `absent`"),
                ));
            }
        };
        let wrong = if !is_advisory(advisory) {
            Some(format!("names {advisory:?}, no advisory's identifier"))
        } else if !is_date(read) {
            Some(format!("dates it {read:?}, no date"))
        } else if reason.trim().is_empty() {
            Some("gives no reason".to_owned())
        } else {
            None
        };
        if let Some(why) = wrong {
            return Err(malformed(EXEMPTIONS, line, why));
        }
        let key = (advisory.to_owned(), directory.to_owned());
        if rows.contains_key(&key) {
            return Err(malformed(
                EXEMPTIONS,
                line,
                format!("is a second row for {advisory} and {directory}"),
            ));
        }
        rows.insert(
            key,
            Exemption {
                advisory: advisory.to_owned(),
                directory: directory.to_owned(),
                read: read.to_owned(),
                way,
                upstream: upstream.to_owned(),
                ours: ours.to_owned(),
                reason: reason.to_owned(),
            },
        );
    }
    Ok(rows)
}

/// cargo audit's JSON report, `text`, read from `path`.
///
/// # Errors
///
/// An empty file -- cargo audit wrote none -- or one that is no report of
/// cargo audit's.
pub fn report(text: &str, path: &Path) -> Result<Report, Error> {
    if text.trim().is_empty() {
        return Err(Error::NoReport {
            path: path.to_owned(),
        });
    }
    serde_json::from_str(text).map_err(|source| Error::Report {
        path: path.to_owned(),
        source: crate::json::Unparsed::of(&source),
    })
}

/// What cargo audit's `report` on the versions `rows` follow means for
/// adopted code: a vulnerability or an unsound advisory fails, unless a row
/// of `exemptions` clears it and holds -- `kept` each upstream's followed
/// files, `landed` why a commit is not one of this history that changes a
/// directory, or `None`; an unmaintained advisory or a notice is a note.
///
/// # Errors
///
/// What `landed` could not answer.
pub fn advisories(
    rows: &[Row],
    report: &Report,
    exemptions: &Exemptions,
    kept: &Kept,
    landed: &mut Landed<'_>,
) -> Result<Vec<Finding>, Error> {
    let mut followers: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    for row in rows {
        followers
            .entry((&row.upstream, &row.follows))
            .or_default()
            .push(&row.directory);
    }
    let named: Vec<(&str, &Audited)> =
        report
            .vulnerabilities
            .list
            .iter()
            .map(|audited| ("vulnerability", audited))
            .chain(report.warnings.iter().flat_map(|(kind, found)| {
                found.iter().map(move |audited| (kind.as_str(), audited))
            }))
            .collect();
    let nobody = [format!("no crate {REGISTRY} names")];
    let none = BTreeMap::new();
    let mut found = Vec::new();
    let mut used = BTreeSet::new();
    for (kind, audited) in &named {
        let Package { name, version } = &audited.package;
        let (identifier, title, patched) =
            (audited.identifier(), audited.title(), audited.patched());
        let directories: Vec<String> = followers
            .get(&(name.as_str(), version.as_str()))
            .map_or_else(
                || nobody.to_vec(),
                |crates| {
                    crates
                        .iter()
                        .map(|directory| (*directory).to_owned())
                        .collect()
                },
            );
        for directory in directories {
            if *kind == YANKED {
                // No advisory and no row can clear it: the release is
                // withdrawn, whatever was read of it.
                found.push(Finding::Fail(format!(
                    "{directory} follows {name} {version}, which upstream yanked: read why, take over what matters, and follow a release that is not yanked"
                )));
                continue;
            }
            let said = format!(
                "{directory} follows {name} {version}, which {identifier} names ({kind}: {title}; patched: {patched})"
            );
            if MAINTAINED_HERE.contains(kind) {
                found.push(Finding::Note(format!(
                    "{said}: adopted code is atomos's own and maintained here"
                )));
                continue;
            }
            let key = (identifier.to_owned(), directory.clone());
            let Some(row) = exemptions.get(&key) else {
                found.push(Finding::Fail(format!(
                    "{said}: take over its fix and follow a patched release, or record how it was read in {EXEMPTIONS}"
                )));
                continue;
            };
            used.insert(key);
            let wrong = match row.way {
                Way::Taken => landed(&row.ours, &row.directory)?,
                Way::Absent => kept
                    .get(name)
                    .unwrap_or(&none)
                    .contains_key(&row.upstream)
                    .then(|| format!("{} follows {name}'s {}", row.directory, row.upstream)),
            };
            found.push(match (wrong, row.way) {
                (Some(wrong), _) => Finding::Fail(format!(
                    "{EXEMPTIONS}'s row for {identifier} and {directory} does not hold: {wrong}"
                )),
                (None, Way::Taken) => Finding::Note(format!(
                    "{said}: read on {}, its fix ({}) taken over in {}: {}",
                    row.read, row.upstream, row.ours, row.reason
                )),
                (None, Way::Absent) => Finding::Note(format!(
                    "{said}: read on {}, {} is not in the copy: {}",
                    row.read, row.upstream, row.reason
                )),
            });
        }
    }
    for (advisory, directory) in exemptions.keys().filter(|key| !used.contains(*key)) {
        found.push(Finding::Note(format!(
            "{EXEMPTIONS}'s row for {advisory} and {directory} clears no advisory of this snapshot: remove it once the version followed has moved past it"
        )));
    }
    let count = report.database.advisory_count;
    if count == 0 {
        // An empty database judges nothing: cargo audit passes over it, and
        // drops an advisory whose identifier is the template's
        // (RUSTSEC-0000-0000) as silently.
        found.push(Finding::Fail(
            "the advisory database holds no advisory: no version followed was judged".to_owned(),
        ));
    }
    found.push(Finding::Note(format!(
        "{count} advisories read, {} against the versions adopted code follows",
        named.len()
    )));
    Ok(found)
}

/// What the run's advisory snapshot cannot judge of the versions `rows`
/// follow, said as the stage's skip naming the crates: all of them where no
/// snapshot is current (`index` none), and where one is, each crate whose
/// crates.io index entry `index` -- the snapshot's registry, as cargo keeps
/// one -- does not hold, so that whether upstream yanked the version
/// followed is not known. Nothing where everything can be judged.
#[must_use]
pub fn unjudged(rows: &[Row], index: Option<&Path>) -> Vec<Finding> {
    let crates: BTreeSet<&str> = rows.iter().map(|row| row.upstream.as_str()).collect();
    let Some(index) = index else {
        return if crates.is_empty() {
            Vec::new()
        } else {
            vec![Finding::Skip(format!(
                "the advisories against adopted code: not judged, the advisory snapshot is not \
                 current, for {}",
                crates.into_iter().collect::<Vec<_>>().join(", ")
            ))]
        };
    };
    // A registry that cannot be listed keeps no entry: each crate unjudged.
    let registries: Vec<PathBuf> = std::fs::read_dir(index.join("index")).map_or_else(
        |_| Vec::new(),
        |entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.path().join(".cache"))
                .collect()
        },
    );
    let missing: Vec<&str> = crates
        .into_iter()
        .filter(|name| {
            let entry = cached(name);
            !registries
                .iter()
                .any(|registry| registry.join(&entry).is_file())
        })
        .collect();
    if missing.is_empty() {
        Vec::new()
    } else {
        vec![Finding::Skip(format!(
            "the yanked versions adopted code follows: not judged, the advisory snapshot keeps no \
             index entry of {}; the refresh of the snapshot's owner keeps them once given this \
             checkout (cargo xtask schedule run advisory-snapshot ., as that user; a gate host \
             does so before a gate)",
            missing.join(", ")
        ))]
    }
}

/// Where cargo keeps a crate's index entry beneath a registry's `.cache`:
/// its name in lower case, beneath `1` or `2` for a name of so many
/// letters, `3/<its first>` for three, and its first two and next two
/// letters for a longer one.
fn cached(name: &str) -> PathBuf {
    let name = name.to_ascii_lowercase();
    let prefix = match name.len() {
        0 | 1 => "1".to_owned(),
        2 => "2".to_owned(),
        3 => format!("3/{}", &name[..1]),
        _ => format!("{}/{}", &name[..2], &name[2..4]),
    };
    Path::new(&prefix).join(name)
}

/// `advisories` over the tree at `root` and the report at `report_path`.
fn judged_advisories(root: &Path, report_path: &Path) -> Result<Vec<Finding>, Error> {
    let report = report(&read_file(report_path)?, report_path)?;
    let rows = registry(&read(root, REGISTRY)?)?;
    let exemptions = exemptions(&read(root, EXEMPTIONS)?)?;
    let mut kept_files = Kept::new();
    for row in &rows {
        let sums = format!("ci/adopted/{}.sha256", row.upstream);
        kept_files.insert(row.upstream.clone(), kept(&read(root, &sums)?, &sums)?);
    }
    advisories(
        &rows,
        &report,
        &exemptions,
        &kept_files,
        &mut |commit, directory| Ok(crate::repository::landed(root, commit, directory)?),
    )
}

/// The lines of a table that say something: neither empty nor a comment.
fn records(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// `line` of `file`, and what is wrong with it.
fn malformed(file: &str, line: &str, why: String) -> Error {
    Error::Malformed {
        file: file.to_owned(),
        line: line.to_owned(),
        why,
    }
}

/// The file `file` of the tree at `root`.
fn read(root: &Path, file: &str) -> Result<String, Error> {
    read_file(&root.join(file))
}

/// The file at `path`.
fn read_file(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })
}

/// The file `file` of the tree at `root`, or `None` where there is none.
fn read_if_there(root: &Path, file: &str) -> Result<Option<String>, Error> {
    let path = root.join(file);
    if path.is_file() {
        read_file(&path).map(Some)
    } else {
        Ok(None)
    }
}

/// Whether `text` is `count` lowercase hexadecimal digits, `count` in
/// `lengths`.
fn is_hex(text: &str, lengths: std::ops::RangeInclusive<usize>) -> bool {
    lengths.contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether `text` is a SHA-256 as `sha256sum` writes one.
fn is_sha256(text: &str) -> bool {
    is_hex(text, 64..=64)
}

/// Whether `text` names a commit, as Git abbreviates one or not.
fn is_commit(text: &str) -> bool {
    is_hex(text, 7..=40)
}

/// Whether `text` is `count` decimal digits.
fn is_digits(text: &str, count: usize) -> bool {
    text.len() == count && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether `text` is a date, `YYYY-MM-DD`.
fn is_date(text: &str) -> bool {
    matches!(text.split('-').collect::<Vec<_>>()[..], [year, month, day]
        if is_digits(year, 4) && is_digits(month, 2) && is_digits(day, 2))
}

/// Whether `text` is an advisory's identifier: a `RUSTSEC-`, `GHSA-` or
/// `CVE-` one.
fn is_advisory(text: &str) -> bool {
    match text.split('-').collect::<Vec<_>>()[..] {
        ["RUSTSEC", year, number] => is_digits(year, 4) && is_digits(number, 4),
        ["CVE", year, number] => {
            is_digits(year, 4) && number.len() >= 4 && is_digits(number, number.len())
        }
        ["GHSA", first, second, third] => [first, second, third].iter().all(|part| {
            part.len() == 4
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
        }),
        _ => false,
    }
}

/// Whether `byte` may be in a version's build metadata.
fn identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')
}

/// Whether `byte` may be in an upstream file's path as a record names it.
fn path_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'/' | b'.' | b'-')
}

/// Whether `text` is an upstream source file as a record names one: one of
/// the `.crate`, `src/...rs`, or one of the repository beside the crate,
/// `../` once or more, then a directory's path and its `src/...rs`, no
/// segment of it empty, `.` or `..`.
fn is_upstream_file(text: &str) -> bool {
    let mut rest = text;
    let mut beside = false;
    while let Some(after) = rest.strip_prefix("../") {
        rest = after;
        beside = true;
    }
    let source = if beside {
        rest.split_once("/src/").and_then(|(directory, source)| {
            directory
                .split('/')
                .all(|segment| !matches!(segment, "" | "." | ".."))
                .then_some(source)
        })
    } else {
        rest.strip_prefix("src/")
    };
    source
        .and_then(|source| source.strip_suffix(".rs"))
        .is_some_and(|middle| {
            !middle.is_empty()
                && middle
                    .split('/')
                    .all(|segment| !matches!(segment, "" | "." | ".."))
        })
        && text.bytes().all(path_byte)
}

#[cfg(test)]
mod tests {
    //! Decision 0125 §6 (changed 2026-12-22), each requirement a topic: the
    //! record judged as it agrees with itself, the versions followed as a
    //! lock, the advisories against them and the rows that clear one, the
    //! history a row's commit is checked in, and the command the legacy
    //! stage asks. The oracle of each case is the requirement's own words,
    //! written out as the expected lines.

    use std::path::Path;

    use proptest::prelude::*;

    use super::{
        Error, Exemption, Finding, Kept, Row, Way, advisories, attributed, check, exemptions, kept,
        lock, main, registry, report, unjudged, version,
    };

    /// A SHA-256 of `digit` repeated, as the tables write one.
    fn digest(digit: char) -> String {
        std::iter::repeat_n(digit, 64).collect()
    }

    /// `files` written under `root`, each a path and its text.
    fn written(root: &Path, files: &[(&str, &str)]) {
        for (path, text) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a file's directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
    }

    /// A tree whose record is whole: crates/atomos-a adopts src/a.rs of
    /// `upstream` 1.0.0, taken from 1.0.0.
    fn whole(root: &Path) {
        written(
            root,
            &[
                (
                    "ci/adopted.tsv",
                    &format!(
                        "# directory, upstream, base, follows, checksum, why\n\ncrates/atomos-a\tupstream\t1.0.0\t1.0.0\t{}\ta\n",
                        digest('0')
                    ),
                ),
                (
                    "ci/adopted/upstream.sha256",
                    &format!("{}  src/a.rs\n", digest('1')),
                ),
                (
                    "crates/atomos-a/ATTRIBUTION.md",
                    "From upstream 1.0.0: `src/a.rs`.\n",
                ),
                ("ci/adopted-advisories.tsv", "# advisory, directory, ...\n"),
            ],
        );
    }

    fn row(directory: &str, upstream: &str, follows: &str) -> Row {
        Row {
            directory: directory.to_owned(),
            upstream: upstream.to_owned(),
            base: "1.0.0".to_owned(),
            follows: follows.to_owned(),
            checksum: digest('0'),
        }
    }

    fn fail(text: &str) -> Finding {
        Finding::Fail(text.to_owned())
    }

    fn note(text: &str) -> Finding {
        Finding::Note(text.to_owned())
    }

    fn arguments(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    mod the_record {
        use super::{
            Error, Finding, Row, check, digest, fail, kept, note, registry, whole, written,
        };

        /// Equivalence class "whole": every row's crate there, its versions
        /// releases in order, its files kept and attributed.
        #[test]
        fn a_record_whole_and_agreeing_with_itself_passes_with_a_note_per_crate() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            whole(directory.path());
            assert_eq!(
                check(directory.path()).expect("read"),
                [note(
                    "crates/atomos-a: 1 file(s) of upstream 1.0.0 kept, taken from 1.0.0"
                )]
            );
        }

        /// A crate may adopt from more than one upstream: its
        /// ATTRIBUTION.md names the files of them all.
        #[test]
        fn a_crate_adopting_from_two_upstreams_is_attributed_for_both() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            whole(root);
            written(
                root,
                &[
                    (
                        "ci/adopted.tsv",
                        &format!(
                            "crates/atomos-a\tupstream\t1.0.0\t1.0.0\t{0}\ta\ncrates/atomos-a\tother\t2.0.0\t2.1.0\t{0}\tb\n",
                            digest('0')
                        ),
                    ),
                    (
                        "ci/adopted/other.sha256",
                        &format!("{}  src/b.rs\n", digest('2')),
                    ),
                    (
                        "crates/atomos-a/ATTRIBUTION.md",
                        "`src/a.rs` of upstream, `src/b.rs` of other\n",
                    ),
                ],
            );
            assert_eq!(
                check(root).expect("read"),
                [
                    note("crates/atomos-a: 1 file(s) of upstream 1.0.0 kept, taken from 1.0.0"),
                    note("crates/atomos-a: 1 file(s) of other 2.1.0 kept, taken from 2.0.0"),
                ]
            );
        }

        /// A file of the repository beside the crate is kept and attributed
        /// as one of the `.crate` is (decision 0348: s3s's generator,
        /// watched through s3s's row): named, the record is whole; not
        /// named, a failure that names it.
        #[test]
        fn a_file_of_the_repository_beside_the_crate_is_attributed_or_named_missing() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            whole(root);
            written(
                root,
                &[(
                    "ci/adopted/upstream.sha256",
                    &format!(
                        "{}  ../../codegen/src/ops.rs\n{}  src/a.rs\n",
                        digest('2'),
                        digest('1')
                    ),
                )],
            );
            assert_eq!(
                check(root).expect("read"),
                [
                    note("crates/atomos-a: 2 file(s) of upstream 1.0.0 kept, taken from 1.0.0"),
                    fail(
                        "upstream's ../../codegen/src/ops.rs is kept and crates/atomos-a/ATTRIBUTION.md does not name it"
                    ),
                ]
            );
            written(
                root,
                &[(
                    "crates/atomos-a/ATTRIBUTION.md",
                    "From upstream 1.0.0: `src/a.rs`, and of its repository `../../codegen/src/ops.rs`.\n",
                )],
            );
            assert_eq!(
                check(root).expect("read"),
                [note(
                    "crates/atomos-a: 2 file(s) of upstream 1.0.0 kept, taken from 1.0.0"
                )]
            );
        }

        /// Decision table: each way the record can disagree with itself, a
        /// row of its own, each a failure that names it.
        #[test]
        fn each_way_a_record_disagrees_with_itself_is_a_failure_that_names_it() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            whole(root);
            let rows = [
                format!(
                    "crates/atomos-gone\tupstream\t1.0.0\t1.0.0\t{}\twhy",
                    digest('0')
                ),
                format!("crates/atomos-b\tb\t1.0\t1.0.0\t{}\twhy", digest('0')),
                format!("crates/atomos-c\tc\t1.2.0\t1.1.0\t{}\twhy", digest('0')),
                "crates/atomos-d\td\t1.0.0\t1.0.0\tABC\twhy".to_owned(),
                format!("crates/atomos-e\te\t1.0.0\t1.0.0\t{}\twhy", digest('0')),
                format!("crates/atomos-f\tf\t1.0.0\t1.0.0\t{}\twhy", digest('0')),
                format!("crates/atomos-g\tg\t1.0.0\t1.0.0\t{}\twhy", digest('0')),
            ];
            written(
                root,
                &[
                    ("ci/adopted.tsv", &format!("{}\n", rows.join("\n"))),
                    ("crates/atomos-b/lib.rs", ""),
                    ("crates/atomos-c/ATTRIBUTION.md", "`src/c.rs`"),
                    (
                        "ci/adopted/c.sha256",
                        &format!("{}  src/c.rs\n", digest('3')),
                    ),
                    ("crates/atomos-d/ATTRIBUTION.md", "`src/d.rs`"),
                    (
                        "ci/adopted/d.sha256",
                        &format!("{}  src/d.rs\n", digest('4')),
                    ),
                    ("crates/atomos-e/lib.rs", ""),
                    ("crates/atomos-f/lib.rs", ""),
                    (
                        "ci/adopted/f.sha256",
                        &format!("{}  src/f.rs\n", digest('5')),
                    ),
                    (
                        "crates/atomos-g/ATTRIBUTION.md",
                        "`src/g.rs` and `src/h.rs`, not `src/i.txt`",
                    ),
                    (
                        "ci/adopted/g.sha256",
                        &format!("{}  src/g.rs\n{}  src/j.rs\n", digest('6'), digest('7')),
                    ),
                ],
            );
            let found = check(root).expect("read");
            let failures: Vec<&Finding> = found
                .iter()
                .filter(|line| matches!(line, Finding::Fail(_)))
                .collect();
            assert_eq!(
                failures,
                [
                    &fail("crates/atomos-gone is in ci/adopted.tsv and not in the tree"),
                    &fail("crates/atomos-b: 1.0 or 1.0.0 is no release of b's"),
                    &fail("crates/atomos-c follows c 1.1.0, before the 1.2.0 it was taken from"),
                    &fail("crates/atomos-d: \"ABC\" is no SHA-256 of d 1.0.0's .crate"),
                    &fail("ci/adopted/e.sha256 is missing: the files crates/atomos-e keeps of e"),
                    &fail("crates/atomos-f/ATTRIBUTION.md is missing: where its code comes from"),
                    &fail(
                        "g's src/j.rs is kept and crates/atomos-g/ATTRIBUTION.md does not name it"
                    ),
                    &fail(
                        "crates/atomos-g/ATTRIBUTION.md names src/h.rs, which no file of ci/adopted/ for crates/atomos-g keeps"
                    ),
                ]
            );
        }

        /// A table that cannot be read, or a line out of its form, is no
        /// pass and no finding: the question is unanswered.
        #[test]
        fn a_record_that_cannot_be_read_is_an_error_not_a_verdict() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let unread = check(root).expect_err("no table");
            assert!(
                matches!(unread, Error::Read { ref path, .. } if path.ends_with("ci/adopted.tsv")),
                "{unread:?}"
            );
            assert_eq!(
                unread.to_string(),
                format!(
                    "{} could not be read",
                    root.join("ci/adopted.tsv").display()
                )
            );
            whole(root);
            written(root, &[("ci/adopted/upstream.sha256", "not a sum\n")]);
            assert_eq!(
                check(root).expect_err("a sum out of its form").to_string(),
                "ci/adopted/upstream.sha256: \"not a sum\" is no SHA-256, two spaces and a path"
            );
            let history = Error::from(crate::repository::Error::Refused {
                asked: "git rev-parse".to_owned(),
                said: "not a repository".to_owned(),
            });
            let said = atomos_error::said(&history);
            assert!(
                said.starts_with("Git could not be asked of a row's commit")
                    && said.contains("git rev-parse failed: not a repository"),
                "{said}"
            );
        }

        /// Boundary values of a row's shape: five fields and a why, no more
        /// or fewer, the why saying something; a debt's cells passed over;
        /// a comment and an empty line say nothing.
        #[test]
        fn a_row_of_other_than_five_fields_and_a_why_is_refused() {
            assert_eq!(registry("# a comment\n\n").expect("read"), []);
            let row = Row {
                directory: "a".to_owned(),
                upstream: "b".to_owned(),
                base: "c".to_owned(),
                follows: "d".to_owned(),
                checksum: "e".to_owned(),
            };
            assert_eq!(
                registry("a\tb\tc\td\te\tf\n").expect("six"),
                std::slice::from_ref(&row)
            );
            assert_eq!(
                registry("a\tb\tc\td\te\tuntil: 2027-01-15\tf\trow: M0.1\n").expect("a debt's"),
                [row]
            );
            assert_eq!(
                registry("a\tb\tc\td\te\n").expect_err("five").to_string(),
                "ci/adopted.tsv: \"a\\tb\\tc\\td\\te\" has 5 fields, not 5 and why"
            );
            assert_eq!(
                registry("a\tb\tc\td\te\t \n")
                    .expect_err("no why")
                    .to_string(),
                "ci/adopted.tsv: \"a\\tb\\tc\\td\\te\\t \" has 6 fields, not 5 and why"
            );
            assert_eq!(
                registry("a\tb\tc\td\te\tf\tg\n")
                    .expect_err("seven")
                    .to_string(),
                "ci/adopted.tsv: \"a\\tb\\tc\\td\\te\\tf\\tg\" has 7 fields, not 5 and why"
            );
            assert_eq!(
                kept(&format!("{}  src/a.rs\n", digest('a')), "x.sha256").expect("read")["src/a.rs"],
                digest('a')
            );
            assert!(
                kept(&format!("{} src/a.rs\n", digest('a')), "x.sha256").is_err(),
                "one space"
            );
            assert!(
                kept(&format!("{}  src/a.rs\n", digest('A')), "x.sha256").is_err(),
                "upper case"
            );
        }
    }

    mod the_parsers {
        use super::{attributed, version};

        /// Equivalence classes and boundaries of a version: a release with
        /// or without build metadata is one; a pre-release, a version of
        /// other than three numbers, and a number beyond 64 bits are not.
        #[test]
        fn a_release_is_three_numbers_and_a_pre_release_none() {
            assert_eq!(version("1.27.0"), Some((1, 27, 0)));
            assert_eq!(version("0.0.0+build.7-a"), Some((0, 0, 0)));
            for not in [
                "",
                "1",
                "1.2",
                "1.2.3.4",
                "1..3",
                "a.b.c",
                "1.2.3-rc.1",
                "1.2.3+",
                "1.2.3+a+b",
                "1.2.3+a_b",
                "18446744073709551616.0.0",
            ] {
                assert_eq!(version(not), None, "{not:?}");
            }
            assert_eq!(version("18446744073709551615.0.0"), Some((u64::MAX, 0, 0)));
        }

        /// What an ATTRIBUTION.md names: each `src/...rs` in backticks, the
        /// way decision 0125 writes them, and nothing else.
        #[test]
        fn an_attribution_names_each_upstream_file_in_backticks() {
            let named = attributed(
                "`src/a.rs`, `src/b/c-d_e.rs`; `src/no.txt`, `src/.rs`, `src/open.rs, `src/a+b.rs` `src/x.rs``src/y.rs`",
            );
            assert_eq!(
                named.into_iter().collect::<Vec<_>>(),
                ["src/a.rs", "src/b/c-d_e.rs", "src/x.rs", "src/y.rs"],
                "two names back to back are each in backticks"
            );
            assert!(attributed("no backticks: src/a.rs").is_empty());
        }

        /// Partition of a file of the repository beside the crate (s3s's
        /// generator, decision 0348): `../` once or more, a directory, its
        /// `src/...rs` -- named; no directory, an empty, `.` or `..`
        /// segment, no `src/`, no `.rs`, an empty name -- not.
        #[test]
        fn an_attribution_names_a_file_of_the_repository_beside_the_crate() {
            let named = attributed(
                "`../../codegen/src/v1/ops.rs`, `../tool/src/a.rs` and `src/b.rs`; not \
                 `../src/a.rs`, `../..//src/a.rs`, `../../a/./src/b.rs`, `../../a/../src/b.rs`, \
                 `../../codegen/v1/ops.rs`, `../../codegen/src/ops.txt`, `../../codegen/src/.rs`, \
                 `../../codegen/src//a.rs`, `../../codegen/src/../a.rs`",
            );
            assert_eq!(
                named.into_iter().collect::<Vec<_>>(),
                [
                    "../../codegen/src/v1/ops.rs",
                    "../tool/src/a.rs",
                    "src/b.rs"
                ]
            );
        }
    }

    mod the_lock {
        use super::{digest, lock, row};

        /// The versions followed, as a Cargo.lock of version 4 that cargo
        /// audit reads: one package each, from crates.io, with its checksum.
        #[test]
        fn the_lock_names_each_version_followed_with_its_checksum() {
            assert_eq!(lock(&[]), "version = 4\n");
            assert_eq!(
                lock(&[
                    row("crates/a", "rustix", "1.1.7"),
                    row("crates/b", "rug", "1.27.0")
                ]),
                format!(
                    "version = 4\n\n[[package]]\nname = \"rustix\"\nversion = \"1.1.7\"\n\
                     source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{0}\"\n\
                     \n[[package]]\nname = \"rug\"\nversion = \"1.27.0\"\n\
                     source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{0}\"\n",
                    digest('0')
                )
            );
        }
    }

    mod the_rows {
        use super::{Exemption, Way, exemptions};

        const TAKEN: &str = "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234\tthe length checked as 1.0.1 does";
        const ABSENT: &str = "GHSA-ab12-cd34-ef56\tcrates/atomos-a\t2026-12-22\tabsent\tsrc/fs/xattr.rs\t-\tthe trim left extended attributes out";

        /// A row that says how an advisory was read, in either way, is read
        /// whole; comments and empty lines say nothing.
        #[test]
        fn a_row_of_either_way_is_read_whole() {
            let rows = exemptions(&format!("# the table's comment\n\n{TAKEN}\n{ABSENT}\nCVE-2026-12345\tcrates/atomos-b\t2026-12-22\ttaken\tabcdef0\t0123456789abcdef0123456789abcdef01234567\ta reason\n"))
                .expect("read");
            assert_eq!(rows.len(), 3);
            assert_eq!(
                rows[&("RUSTSEC-2099-0001".to_owned(), "crates/atomos-a".to_owned())],
                Exemption {
                    advisory: "RUSTSEC-2099-0001".to_owned(),
                    directory: "crates/atomos-a".to_owned(),
                    read: "2026-12-22".to_owned(),
                    way: Way::Taken,
                    upstream: "1.0.1".to_owned(),
                    ours: "abc1234".to_owned(),
                    reason: "the length checked as 1.0.1 does".to_owned(),
                }
            );
            assert_eq!(
                rows[&(
                    "GHSA-ab12-cd34-ef56".to_owned(),
                    "crates/atomos-a".to_owned()
                )]
                    .way,
                Way::Absent
            );
        }

        /// Decision table of a row's faults (the coordinator's decision of
        /// 2026-12-22: no free-text ignore): each one refuses the table,
        /// naming the fault.
        #[test]
        fn a_row_that_says_nothing_checkable_is_refused_naming_why() {
            let cases = [
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234",
                    "has 6 fields, not 7",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t\tabc1234\tr",
                    "names no upstream release or commit, or no commit of atomos's, for a fix taken over",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc123\tr",
                    "names no upstream release or commit, or no commit of atomos's, for a fix taken over",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tABC1234\tr",
                    "names no upstream release or commit, or no commit of atomos's, for a fix taken over",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\tabsent\tsrc/a.txt\t-\tr",
                    "names no upstream file, src/...rs, with `-` for atomos's commit, for a file left out",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\tabsent\tsrc/a.rs\tabc1234\tr",
                    "names no upstream file, src/...rs, with `-` for atomos's commit, for a file left out",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\tignored\t1.0.1\t-\tr",
                    "says \"ignored\", neither `taken` nor `absent`",
                ),
                (
                    "RUSTSEC-99-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234\tr",
                    "names \"RUSTSEC-99-0001\", no advisory's identifier",
                ),
                (
                    "GHSA-AB12-cd34-ef56\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234\tr",
                    "names \"GHSA-AB12-cd34-ef56\", no advisory's identifier",
                ),
                (
                    "CVE-2026-123\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234\tr",
                    "names \"CVE-2026-123\", no advisory's identifier",
                ),
                (
                    "OSV-2026-1\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234\tr",
                    "names \"OSV-2026-1\", no advisory's identifier",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t22.12.2026\ttaken\t1.0.1\tabc1234\tr",
                    "dates it \"22.12.2026\", no date",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-2\ttaken\t1.0.1\tabc1234\tr",
                    "dates it \"2026-12-2\", no date",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234\t  ",
                    "gives no reason",
                ),
            ];
            for (line, why) in cases {
                assert_eq!(
                    exemptions(line).expect_err(line).to_string(),
                    format!("ci/adopted-advisories.tsv: {line:?} {why}")
                );
            }
            assert_eq!(
                exemptions(&format!("{TAKEN}\n{TAKEN}\n"))
                    .expect_err("twice")
                    .to_string(),
                format!(
                    "ci/adopted-advisories.tsv: {TAKEN:?} is a second row for RUSTSEC-2099-0001 and crates/atomos-a"
                )
            );
        }
    }

    mod the_advisories {
        use std::collections::BTreeMap;
        use std::path::Path;

        use super::{
            Error, Exemption, Finding, Kept, Row, Way, advisories, digest, fail, note, report, row,
        };

        /// A report of cargo audit's with `vulnerabilities` and `warnings`
        /// (JSON), read against a database of `count` advisories.
        fn audited(count: u64, vulnerabilities: &str, warnings: &str) -> super::super::Report {
            report(
                &format!(
                    "{{\"database\":{{\"advisory-count\":{count},\"last-commit\":null}},\
                     \"lockfile\":{{\"dependency-count\":1}},\
                     \"vulnerabilities\":{{\"found\":true,\"count\":1,\"list\":[{vulnerabilities}]}},\
                     \"warnings\":{{{warnings}}}}}"
                ),
                Path::new("report.json"),
            )
            .expect("a report")
        }

        /// An advisory of cargo audit's report: `id` and `title` (JSON, or
        /// `null`) against `package` `version`, patched in `patched`.
        fn finding(id: &str, package: &str, version: &str, patched: &str) -> String {
            format!(
                "{{\"advisory\":{id},\"package\":{{\"name\":\"{package}\",\"version\":\"{version}\"}},\"versions\":{{\"patched\":{patched},\"unaffected\":[]}},\"kind\":\"x\"}}"
            )
        }

        fn advisory(id: &str, title: &str) -> String {
            format!("{{\"id\":\"{id}\",\"title\":\"{title}\",\"date\":\"2099-01-01\"}}")
        }

        fn exemption(
            advisory: &str,
            way: Way,
            upstream: &str,
            ours: &str,
        ) -> ((String, String), Exemption) {
            (
                (advisory.to_owned(), "crates/atomos-a".to_owned()),
                Exemption {
                    advisory: advisory.to_owned(),
                    directory: "crates/atomos-a".to_owned(),
                    read: "2026-12-22".to_owned(),
                    way,
                    upstream: upstream.to_owned(),
                    ours: ours.to_owned(),
                    reason: "a reason".to_owned(),
                },
            )
        }

        fn rows() -> Vec<Row> {
            vec![row("crates/atomos-a", "upstream", "1.0.0")]
        }

        fn kept() -> Kept {
            BTreeMap::from([(
                "upstream".to_owned(),
                BTreeMap::from([("src/a.rs".to_owned(), digest('1'))]),
            )])
        }

        /// A commit every row names landed: the history is another
        /// requirement's, asked of Git in its own test.
        fn landed() -> impl FnMut(&str, &str) -> Result<Option<String>, Error> {
            |_: &str, _: &str| Ok(None)
        }

        /// The oracle of the checked-in table: no advisory, no row, a
        /// database read -- a pass with the count said.
        #[test]
        fn no_advisory_against_a_version_followed_passes_saying_what_was_read() {
            let report = super::super::report(
                "{\"database\":{\"advisory-count\":1673},\"vulnerabilities\":{\"list\":[]},\"warnings\":{}}",
                Path::new("report.json"),
            )
            .expect("a report");
            assert_eq!(
                advisories(&rows(), &report, &BTreeMap::new(), &kept(), &mut landed())
                    .expect("judged"),
                [note(
                    "1673 advisories read, 0 against the versions adopted code follows"
                )]
            );
        }

        /// Decision table of decision 0125 §6 as changed 2026-12-22: by the
        /// advisory's kind and the row that reads it, a failure or a note.
        #[test]
        fn a_vulnerability_or_unsoundness_fails_unless_a_row_holds_and_the_rest_are_notes() {
            let said = |id: &str, kind: &str| {
                format!(
                    "crates/atomos-a follows upstream 1.0.0, which {id} names ({kind}: t; patched: >= 1.0.1)"
                )
            };
            let report = audited(
                5,
                &[
                    finding(
                        &advisory("RUSTSEC-2099-0001", "t"),
                        "upstream",
                        "1.0.0",
                        "[\">= 1.0.1\"]",
                    ),
                    finding(
                        &advisory("RUSTSEC-2099-0002", "t"),
                        "upstream",
                        "1.0.0",
                        "[\">= 1.0.1\"]",
                    ),
                    finding(
                        &advisory("RUSTSEC-2099-0003", "t"),
                        "upstream",
                        "1.0.0",
                        "[\">= 1.0.1\"]",
                    ),
                ]
                .join(","),
                &format!(
                    "\"unmaintained\":[{}],\"notice\":[{}],\"unsound\":[{}]",
                    finding(
                        &advisory("RUSTSEC-2099-0004", "t"),
                        "upstream",
                        "1.0.0",
                        "[\">= 1.0.1\"]"
                    ),
                    finding(
                        &advisory("RUSTSEC-2099-0005", "t"),
                        "upstream",
                        "1.0.0",
                        "[\">= 1.0.1\"]"
                    ),
                    finding(
                        &advisory("RUSTSEC-2099-0006", "t"),
                        "upstream",
                        "1.0.0",
                        "[\">= 1.0.1\"]"
                    ),
                ),
            );
            let rows_read = BTreeMap::from([
                exemption("RUSTSEC-2099-0002", Way::Taken, "1.0.1", "abc1234"),
                exemption("RUSTSEC-2099-0003", Way::Absent, "src/gone.rs", "-"),
                exemption("RUSTSEC-2099-0006", Way::Absent, "src/a.rs", "-"),
                exemption("RUSTSEC-2099-0009", Way::Absent, "src/old.rs", "-"),
            ]);
            assert_eq!(
                advisories(&rows(), &report, &rows_read, &kept(), &mut landed()).expect("judged"),
                [
                    fail(&format!(
                        "{}: take over its fix and follow a patched release, or record how it was read in ci/adopted-advisories.tsv",
                        said("RUSTSEC-2099-0001", "vulnerability")
                    )),
                    note(&format!(
                        "{}: read on 2026-12-22, its fix (1.0.1) taken over in abc1234: a reason",
                        said("RUSTSEC-2099-0002", "vulnerability")
                    )),
                    note(&format!(
                        "{}: read on 2026-12-22, src/gone.rs is not in the copy: a reason",
                        said("RUSTSEC-2099-0003", "vulnerability")
                    )),
                    note(&format!(
                        "{}: adopted code is atomos's own and maintained here",
                        said("RUSTSEC-2099-0005", "notice")
                    )),
                    note(&format!(
                        "{}: adopted code is atomos's own and maintained here",
                        said("RUSTSEC-2099-0004", "unmaintained")
                    )),
                    fail(
                        "ci/adopted-advisories.tsv's row for RUSTSEC-2099-0006 and crates/atomos-a does not hold: crates/atomos-a follows upstream's src/a.rs"
                    ),
                    note(
                        "ci/adopted-advisories.tsv's row for RUSTSEC-2099-0009 and crates/atomos-a clears no advisory of this snapshot: remove it once the version followed has moved past it"
                    ),
                    note("5 advisories read, 6 against the versions adopted code follows"),
                ]
            );
        }

        /// Decision 0125 §6 with the snapshot's index entries (laneuids,
        /// 2026-12-22): a version followed that upstream yanked fails, and a
        /// row naming it clears nothing, for a yanked release carries no
        /// advisory a row could read.
        #[test]
        fn a_version_followed_that_upstream_yanked_fails_whatever_a_row_says() {
            let report = audited(
                1,
                "",
                &format!(
                    "\"yanked\":[{}]",
                    finding("null", "upstream", "1.0.0", "null")
                ),
            );
            let rows_read = BTreeMap::from([exemption(
                "an advisory without an identifier",
                Way::Absent,
                "src/gone.rs",
                "-",
            )]);
            assert_eq!(
                advisories(&rows(), &report, &rows_read, &kept(), &mut landed()).expect("judged"),
                [
                    fail(
                        "crates/atomos-a follows upstream 1.0.0, which upstream yanked: read why, take over what matters, and follow a release that is not yanked"
                    ),
                    note(
                        "ci/adopted-advisories.tsv's row for an advisory without an identifier and crates/atomos-a clears no advisory of this snapshot: remove it once the version followed has moved past it"
                    ),
                    note("1 advisories read, 1 against the versions adopted code follows"),
                ]
            );
        }

        /// A row whose commit did not land in this history clears nothing:
        /// what the history says of it is the failure.
        #[test]
        fn a_row_whose_fix_did_not_land_fails_with_what_the_history_says() {
            let report = audited(
                1,
                &finding(
                    &advisory("RUSTSEC-2099-0001", "t"),
                    "upstream",
                    "1.0.0",
                    "[]",
                ),
                "",
            );
            let rows_read = BTreeMap::from([exemption(
                "RUSTSEC-2099-0001",
                Way::Taken,
                "1.0.1",
                "abc1234",
            )]);
            let mut asked = Vec::new();
            let found = advisories(
                &rows(),
                &report,
                &rows_read,
                &kept(),
                &mut |commit: &str, directory: &str| {
                    asked.push((commit.to_owned(), directory.to_owned()));
                    Ok(Some(format!("{commit} is not in the history up to HEAD")))
                },
            )
            .expect("judged");
            assert_eq!(
                asked,
                [("abc1234".to_owned(), "crates/atomos-a".to_owned())]
            );
            assert_eq!(
                found[0],
                fail(
                    "ci/adopted-advisories.tsv's row for RUSTSEC-2099-0001 and crates/atomos-a does not hold: abc1234 is not in the history up to HEAD"
                )
            );
        }

        /// What the history could not say is no verdict: the question fails
        /// unanswered, never passes.
        #[test]
        fn a_history_that_cannot_be_asked_leaves_the_question_unanswered() {
            let report = audited(
                1,
                &finding(
                    &advisory("RUSTSEC-2099-0001", "t"),
                    "upstream",
                    "1.0.0",
                    "[]",
                ),
                "",
            );
            let rows_read = BTreeMap::from([exemption(
                "RUSTSEC-2099-0001",
                Way::Taken,
                "1.0.1",
                "abc1234",
            )]);
            let unanswered = advisories(
                &rows(),
                &report,
                &rows_read,
                &kept(),
                &mut |_: &str, _: &str| {
                    Err(Error::NoReport {
                        path: "history".into(),
                    })
                },
            );
            assert!(
                matches!(unanswered, Err(Error::NoReport { .. })),
                "{unanswered:?}"
            );
        }

        /// The boundaries of what a report may leave out: an advisory with
        /// no identifier, title or patched release, a package no row
        /// follows, and an empty database, which judges nothing.
        #[test]
        fn what_a_report_leaves_out_is_said_and_an_empty_database_fails() {
            let report = audited(
                0,
                &[
                    finding("null", "upstream", "1.0.0", "null"),
                    finding(&advisory("RUSTSEC-2099-0002", "t"), "other", "2.0.0", "[]"),
                ]
                .join(","),
                "",
            );
            let found = advisories(&rows(), &report, &BTreeMap::new(), &kept(), &mut landed())
                .expect("judged");
            assert_eq!(
                found,
                [
                    fail(
                        "crates/atomos-a follows upstream 1.0.0, which an advisory without an identifier names (vulnerability: no title; patched: none): take over its fix and follow a patched release, or record how it was read in ci/adopted-advisories.tsv"
                    ),
                    fail(
                        "no crate ci/adopted.tsv names follows other 2.0.0, which RUSTSEC-2099-0002 names (vulnerability: t; patched: none): take over its fix and follow a patched release, or record how it was read in ci/adopted-advisories.tsv"
                    ),
                    fail("the advisory database holds no advisory: no version followed was judged"),
                    note("0 advisories read, 2 against the versions adopted code follows"),
                ]
            );
            let rows_two = [
                row("crates/atomos-a", "upstream", "1.0.0"),
                row("crates/atomos-b", "upstream", "1.0.0"),
            ];
            let report = audited(
                1,
                &finding(
                    &advisory("RUSTSEC-2099-0001", "t"),
                    "upstream",
                    "1.0.0",
                    "[]",
                ),
                "",
            );
            let found = advisories(
                &rows_two,
                &report,
                &BTreeMap::new(),
                &Kept::new(),
                &mut landed(),
            )
            .expect("judged");
            assert_eq!(
                found
                    .iter()
                    .filter(|line| matches!(line, Finding::Fail(_)))
                    .count(),
                2,
                "each crate that follows it"
            );
        }

        /// A report that is none: cargo audit wrote nothing, or what it
        /// wrote is not its report.
        #[test]
        fn a_report_that_is_none_cannot_be_judged() {
            let empty = report(" \n", Path::new("r.json")).expect_err("empty");
            assert_eq!(
                empty.to_string(),
                "r.json is empty: cargo audit wrote no report (its error is above)"
            );
            let other = report("{\"vulnerabilities\":{}}", Path::new("r.json"))
                .expect_err("not cargo audit's");
            assert!(matches!(other, Error::Report { .. }), "{other:?}");
            assert_eq!(other.to_string(), "r.json is no cargo audit JSON report");
            // The fault under it is said by kind and place, never by what
            // the file held (CONTRIBUTING §6).
            let held = report("{\"vulnerabilities\":\"hunter2\"}", Path::new("r.json"))
                .expect_err("a value of another kind");
            let said = atomos_error::said(&held);
            assert!(
                said.starts_with("r.json is no cargo audit JSON report")
                    && said.contains("a value is not what the document holds there, at line 1")
                    && !said.contains("hunter2"),
                "{said}"
            );
        }
    }

    mod what_is_not_judged {
        use std::path::Path;

        use super::{Finding, row, unjudged, written};

        /// Decision 0125 §6, as the coordinator ruled on 2026-12-23: with
        /// no current advisory snapshot nothing is judged, and the stage
        /// says so, naming each crate followed -- a skip, never a pass.
        #[test]
        fn a_snapshot_that_is_not_current_judges_nothing_and_names_every_crate() {
            let rows = [
                row("crates/atomos-a", "upstream", "1.0.0"),
                row("crates/atomos-b", "other", "2.0.0"),
                row("crates/atomos-c", "upstream", "1.0.0"),
            ];
            assert_eq!(
                unjudged(&rows, None),
                [Finding::Skip(
                    "the advisories against adopted code: not judged, the advisory snapshot is \
                     not current, for other, upstream"
                        .to_owned()
                )]
            );
            assert_eq!(unjudged(&[], None), []);
            // Said as a line of its own kind: a skip, never a pass.
            assert_eq!(
                Finding::Skip("a reason".to_owned()).to_string(),
                "SKIP\ta reason"
            );
        }

        /// The same ruling: where the snapshot keeps no index entry of a
        /// crate followed, whether upstream yanked its version is not
        /// judged, and the stage names that crate -- each other crate, kept
        /// where cargo keeps it for its name's length, judged.
        #[test]
        fn a_crate_whose_index_entry_the_snapshot_does_not_keep_is_named_unjudged() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let index = directory.path();
            let kept = "index/index.crates.io-1949cf8c6b5b557f/.cache";
            written(
                index,
                &[
                    (&format!("{kept}/up/st/upstream"), "entry"),
                    (&format!("{kept}/3/r/rug"), "entry"),
                    (&format!("{kept}/2/ab"), "entry"),
                    (&format!("{kept}/1/a"), "entry"),
                ],
            );
            let rows = [
                row("crates/atomos-a", "upstream", "1.0.0"),
                row("crates/atomos-b", "rug", "1.0.0"),
                row("crates/atomos-c", "ab", "1.0.0"),
                row("crates/atomos-d", "rustix", "1.0.0"),
                row("crates/atomos-e", "calloop", "1.0.0"),
            ];
            assert_eq!(
                unjudged(&rows, Some(index)),
                [Finding::Skip(
                    "the yanked versions adopted code follows: not judged, the advisory snapshot \
                     keeps no index entry of calloop, rustix; the refresh of the snapshot's \
                     owner keeps them once given this checkout (cargo xtask schedule run \
                     advisory-snapshot ., as that user; a gate host does so before a gate)"
                        .to_owned()
                )]
            );
            assert_eq!(unjudged(&rows[..3], Some(index)), []);
            // A name of one letter, kept in lower case beneath `1`.
            assert_eq!(
                unjudged(&[row("crates/atomos-f", "A", "1.0.0")], Some(index)),
                []
            );
            // A snapshot with no registry at all keeps none of them.
            let none = unjudged(&rows[..1], Some(&Path::new(index).join("absent")));
            assert_eq!(none.len(), 1, "{none:?}");
        }
    }

    mod the_history {
        use std::path::Path;

        use crate::repository::landed;

        /// Git asked in `root`, by a person of the test's own; what it said.
        fn git(root: &Path, arguments: &[&str]) -> String {
            let said = atomos_testkit::run::Run::new("git")
                .args(arguments)
                .current_dir(root)
                // The machine's own configuration left out: a signing key or
                // a hook of the developer's would make the history another;
                // and a hook's repository, where the tests run inside one.
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "atomos")
                .env("GIT_AUTHOR_EMAIL", "atomos@invalid")
                .env("GIT_COMMITTER_NAME", "atomos")
                .env("GIT_COMMITTER_EMAIL", "atomos@invalid")
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .expect("asked");
            assert!(
                said.status.success(),
                "git {arguments:?}: {}",
                String::from_utf8_lossy(&said.stderr)
            );
            String::from_utf8_lossy(&said.stdout).trim().to_owned()
        }

        /// A row's commit holds only as a commit of the history up to HEAD
        /// that changes the adopting crate; each other case says why not.
        #[test]
        fn a_commit_holds_only_in_the_history_up_to_head_and_changing_the_crate() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            git(root, &["init", "-q", "-b", "main"]);
            std::fs::create_dir_all(root.join("crates/atomos-a")).expect("made");
            std::fs::write(root.join("crates/atomos-a/lib.rs"), "a").expect("written");
            git(root, &["add", "."]);
            git(root, &["commit", "-q", "-m", "the fix taken over"]);
            let fix = git(root, &["rev-parse", "HEAD"]);
            std::fs::write(root.join("other"), "b").expect("written");
            git(root, &["add", "."]);
            git(root, &["commit", "-q", "-m", "elsewhere"]);
            let elsewhere = git(root, &["rev-parse", "HEAD"]);
            git(root, &["checkout", "-q", "-b", "aside"]);
            std::fs::write(root.join("crates/atomos-a/lib.rs"), "c").expect("written");
            git(root, &["commit", "-q", "-am", "never landed"]);
            let aside = git(root, &["rev-parse", "HEAD"]);
            git(root, &["checkout", "-q", "main"]);
            assert_eq!(
                landed(root, &fix[..12], "crates/atomos-a").expect("asked"),
                None
            );
            assert_eq!(
                landed(root, &elsewhere, "crates/atomos-a").expect("asked"),
                Some(format!("{elsewhere} changes nothing in crates/atomos-a"))
            );
            assert_eq!(
                landed(root, &aside, "crates/atomos-a").expect("asked"),
                Some(format!("{aside} is not in the history up to HEAD"))
            );
            assert_eq!(
                landed(
                    root,
                    "0123456789abcdef0123456789abcdef01234567",
                    "crates/atomos-a"
                )
                .expect("asked"),
                Some(
                    "0123456789abcdef0123456789abcdef01234567 is no commit of this history"
                        .to_owned()
                )
            );
        }
    }

    mod the_command {
        use std::process::ExitCode;

        use super::{arguments, main, whole, written};

        /// The command the legacy stage asks, each status: 0 nothing
        /// failed, 1 a failure said, 2 what is judged unreadable, 3 a usage
        /// error -- through the driver's own entry, as the stage starts it.
        #[test]
        fn the_command_answers_each_question_with_its_status() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let at = root.display().to_string();
            let at = at.as_str();
            assert_eq!(
                main(&arguments(&["check"])),
                ExitCode::from(crate::task::USAGE)
            );
            assert_eq!(
                main(&arguments(&["watch", at])),
                ExitCode::from(crate::task::USAGE)
            );
            assert_eq!(
                main(&arguments(&["check", at])),
                ExitCode::from(super::super::UNREADABLE)
            );
            assert_eq!(
                main(&arguments(&["lock", at])),
                ExitCode::from(super::super::UNREADABLE)
            );
            whole(root);
            assert_eq!(
                crate::task::main(["xtask", "adopted", "check", at].map(Into::into).to_vec()),
                ExitCode::SUCCESS
            );
            assert_eq!(main(&arguments(&["lock", at])), ExitCode::SUCCESS);
            // What is not judged is said, and fails nothing: with no
            // snapshot, and with one that keeps no registry.
            assert_eq!(main(&arguments(&["unjudged", at])), ExitCode::SUCCESS);
            assert_eq!(main(&arguments(&["unjudged", at, at])), ExitCode::SUCCESS);
            let report = root.join("report.json");
            std::fs::write(
                &report,
                "{\"database\":{\"advisory-count\":9},\"vulnerabilities\":{\"list\":[]},\"warnings\":{}}",
            )
            .expect("written");
            let report = report.display().to_string();
            assert_eq!(
                main(&arguments(&["advisories", at, &report])),
                ExitCode::SUCCESS
            );
            written(root, &[("crates/atomos-a/ATTRIBUTION.md", "nothing named")]);
            assert_eq!(main(&arguments(&["check", at])), ExitCode::FAILURE);
            assert_eq!(
                main(&arguments(&[
                    "advisories",
                    at,
                    &root.join("none.json").display().to_string()
                ])),
                ExitCode::from(super::super::UNREADABLE)
            );
        }

        /// The advisories over a tree whose row names a commit, asked of
        /// the tree's own history: a fix in no repository fails.
        #[test]
        fn the_advisories_are_judged_against_the_tree_s_own_history() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            whole(root);
            written(
                root,
                &[(
                    "ci/adopted-advisories.tsv",
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\t0123456789abcdef0123456789abcdef01234567\ta reason\n",
                )],
            );
            let report = root.join("report.json");
            std::fs::write(
                &report,
                "{\"database\":{\"advisory-count\":9},\"vulnerabilities\":{\"list\":[{\"advisory\":{\"id\":\"RUSTSEC-2099-0001\",\"title\":\"t\"},\"package\":{\"name\":\"upstream\",\"version\":\"1.0.0\"},\"versions\":{\"patched\":[]}}]},\"warnings\":{}}",
            )
            .expect("written");
            let judged = super::super::judged_advisories(root, &report).expect("judged");
            assert_eq!(
                judged[0],
                super::fail(
                    "ci/adopted-advisories.tsv's row for RUSTSEC-2099-0001 and crates/atomos-a does not hold: 0123456789abcdef0123456789abcdef01234567 is no commit of this history"
                )
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Any text, as a table or a report, is read or refused, never a
        /// panic: what the stage reads comes from any commit.
        #[test]
        fn any_text_is_read_or_refused_never_panicking(text in "\\PC{0,200}", tabs in proptest::collection::vec("[a-z0-9./`-]{0,12}", 0..9)) {
            let line = tabs.join("\t");
            let _ = registry(&text);
            let _ = registry(&line);
            let _ = kept(&text, "x.sha256");
            let _ = exemptions(&text);
            let _ = exemptions(&line);
            let _ = attributed(&text);
            let _ = version(&text);
            let _ = report(&text, Path::new("r.json"));
        }

        /// A release's version read back is the numbers it was written from.
        #[test]
        fn a_version_written_reads_back_as_its_numbers(major: u64, minor: u64, patch: u64) {
            prop_assert_eq!(version(&format!("{major}.{minor}.{patch}")), Some((major, minor, patch)));
        }
    }
}
