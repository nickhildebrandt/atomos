// SPDX-License-Identifier: Apache-2.0

//! The upstream watch: every upstream the code of a checkout follows or is
//! generated from, and every crate its locks pin, read for newer releases,
//! each a dated work item -- the scheduled job `upstream-watch`
//! (`cargo xtask schedule run upstream-watch`, docs/ci.md "Scheduled
//! jobs"), never a stage: a newer upstream release fails no tree (decision
//! 0125 §6, changed 2026-12-22; roadmap M24.9).
//!
//! What is watched is read from the checkout the job runs in, as the
//! manifests declare it ([`atomos_conformance::origin`]): each upstream of
//! an adopted crate by its kind -- a crates.io release, a Git tag, a Git
//! commit ([`survey`]) -- with the files `ci/adopted/<upstream>.sha256`
//! keeps and the units `ci/adopted/<upstream>.units` records, each
//! upstream once however many crates follow it; each upstream of a
//! generated crate by its tags; and each crate of crates.io that
//! `Cargo.lock` or `fuzz/Cargo.lock` pins ([`dependencies`]); and each
//! Debian package `ci/tools.tsv` pins, by the indexes of Debian 13's suites
//! ([`debian`]). When each is
//! due is the intake's rule ([`atomos_intake::rule::due`]): a release taken
//! a week after it came out -- where a line it changes speaks of security
//! too, for that is the project's own word, which opens no fast lane (rule
//! 2 as amended 2026-12-30): such an item is urgent, opened and said the
//! day it is first found. Its deadline is [`items::ROUTINE_DAYS`],
//! [`items::PROMPT_DAYS`] where a pinned host package's security update
//! of QEMU or Mesa is behind, or [`items::URGENT_DAYS`] where urgent,
//! after the later of its due day and the day first found.
//!
//! Beside the versions, the dates (decision 0412 point 3): each dated fact
//! the checkout holds -- a row of the register of technology choices, a
//! module's page cut to atomos -- opens its item at its lead before it
//! lapses ([`dates`]); and each part read for versions says how far it is
//! behind, an upstream gone quiet with an open advisory an item of its
//! own ([`lag`]).
//!
//! The items and the day each source was last read are kept in the job's
//! state, `~/.local/state/atomos-watch/` ([`items`]); each change of an item
//! is said once, a line each, in the job's journal. The open items, every
//! part's lag, the lag per kind and each source's last reading are
//! published beside the state, each table stamped with when it was written
//! and when it goes stale ([`published`]), for the coordination's tools to
//! pull. A source that could not be read is said each run, with the day it
//! was last read, and stale past its lifetime (decision 0147): the job then
//! fails, never a silent pass, the items of that source are kept as they
//! were, and the published table of sources names it stale.
//!
//! A release's `.crate` and a revision's files are read from their
//! archives in memory, within bounds, by atomos's own tar reader
//! ([`archive`]): no member of a foreign archive is ever laid on disk.
//!
//! The records of an adopted upstream are held to its files once, and
//! again only when the records or the files changed ([`comparison`]).
//!
//! The watch is a program of its own, `atomos-watch` ([`main`]), which
//! the job builds from the checkout and starts there with `cargo run`: a
//! `.crate`'s gzip is read through Debian's zlib, and apart, the build
//! program links no C library but OpenSSL (decision 0200, amended
//! 2026-12-30). What it shares with the driver -- the supervised start of
//! a program, the one digest of a file's bytes, the manifests of adopted
//! code -- it takes from the driver's library, `atomos-ci`, which links no
//! C library of its own.

#![forbid(unsafe_code)]

pub mod archive;
pub mod comparison;
pub mod dates;
pub mod debian;
pub mod dependencies;
pub mod feeds;
pub mod items;
pub mod lag;
pub mod liveness;
pub mod published;
pub mod security;
pub mod suites;
pub mod survey;
pub mod upstreams;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_cargo_workspace::origin::{self, Kind, Source};
use atomos_conformance::origin::{KEPT, Mapped, sums, units};
use atomos_output::Output;
use atomos_suites::Suites;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use jiff::civil::Date;
use jiff::{SignedDuration, Timestamp};

use dependencies::Pinned;
use items::{Found, Item, Key, Reading, Said};
use lag::Lag;
use survey::Watched;
use upstreams::Upstreams;

/// The job's state beneath the person's home: its items, the days its
/// sources were read, and the repositories it keeps.
pub const STATE: &str = ".local/state/atomos-watch";

/// The items file in the state.
pub const ITEMS: &str = "items.tsv";

/// The file of the days the sources were read, in the state.
pub const READ: &str = "read.tsv";

/// The repositories' bare clones, in the state; the `.crate` files and
/// the index's answers beside them ([`upstreams::ARCHIVES`],
/// [`upstreams::ANSWERS`]).
pub const REPOSITORIES: &str = "repositories";

/// Why the watch could not run.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file of the checkout or of the state could not be read.
    #[error("{} could not be read", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The checkout's manifests could not be read.
    #[error("the checkout's crates could not be read")]
    Manifests(#[source] atomos_ci::adopted::Error),
    /// A manifest declares no origin that can be read.
    #[error("the origin {manifest} declares could not be read")]
    Undeclared {
        /// The manifest.
        manifest: String,
        /// Why.
        #[source]
        error: origin::Error,
    },
    /// A record of `ci/adopted/` is out of its form.
    #[error("{file} is out of its form: {why}")]
    Record {
        /// The record.
        file: String,
        /// Why, the reader's words.
        why: String,
    },
    /// A lock could not be read.
    #[error("{lock} could not be read")]
    Lock {
        /// The lock.
        lock: &'static str,
        /// Why.
        #[source]
        error: atomos_cargo::lock::Malformed,
    },
    /// A file the watch keeps is out of its form.
    #[error("{} is out of its form", path.display())]
    Kept {
        /// The file.
        path: PathBuf,
        /// Its first line out of it.
        #[source]
        error: items::Malformed,
    },
    /// A file of the state could not be written.
    #[error("{} could not be written", path.display())]
    Written {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The network could not be prepared.
    #[error(transparent)]
    Unprepared(#[from] upstreams::Unread),
    /// A person said an item read that the watch does not keep.
    #[error(transparent)]
    NoItem(#[from] items::NoItem),
    /// A published table could not be written in its form.
    #[error("{table} could not be written in its form")]
    Unwritable {
        /// The table.
        table: &'static str,
        /// The record it could not hold, and why.
        #[source]
        error: published::Unpublished,
    },
    /// The checkout's schedule code, which every machine's reading of its
    /// jobs is held to, could not be read.
    #[error("the checkout's schedule code could not be read")]
    Code(#[source] atomos_ci::liveness::reading::Unasked),
    /// The checkout's line, which a fuzzing campaign's programs are held
    /// to, could not be read.
    #[error("the checkout's line of develop could not be read")]
    Line(#[source] atomos_ci::liveness::results::Unlined),
    /// The list of tools, whose pinned rows are watched, could not be
    /// read.
    #[error("{} could not be read", atomos_conformance::tools::LIST)]
    Tools(#[source] atomos_conformance::tools::Malformed),
}

/// What a run said: the changes of the items, a line each, and what it
/// says of each source it could not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The items' changes.
    pub said: Vec<Said>,
    /// The sources not read.
    pub readings: Vec<Reading>,
    /// The items open after the run.
    pub open: usize,
    /// The items published: every open one but those of an advisory still
    /// embargoed.
    pub published: usize,
    /// How far each part read for versions is behind.
    pub lag: Vec<Lag>,
}

impl Report {
    /// Whether every source was read.
    #[must_use]
    pub fn whole(&self) -> bool {
        self.readings.is_empty()
    }

    /// Its lines, as the job says them.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.said
            .iter()
            .map(ToString::to_string)
            .chain(self.readings.iter().map(ToString::to_string))
            .collect()
    }
}

/// What makes one upstream watched once: the kind of the crates that
/// follow it, its name, its source, the release or commit followed, and a
/// crates.io release's checksum.
type Group = (Kind, String, String, String, Option<String>);

/// A file of the checkout at `root`, by its path there.
fn read(root: &Path, path: &str) -> Result<String, Error> {
    let path = root.join(path);
    std::fs::read_to_string(&path).map_err(|source| Error::Read { path, source })
}

/// A file of the checkout at `root` that may be absent: its text, or none.
fn read_if_there(root: &Path, path: &str) -> Result<Option<String>, Error> {
    match std::fs::read_to_string(root.join(path)) {
        Ok(text) => Ok(Some(text)),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Error::Read {
            path: root.join(path),
            source,
        }),
    }
}

/// Every upstream the checkout at `root` watches: each upstream of an
/// adopted crate, once for every crate that follows the same release or
/// commit, with its kept files and units; and each upstream of a
/// generated crate.
///
/// # Errors
///
/// [`Error`]: a manifest or a record of `ci/adopted/` that cannot be read.
pub fn watched(root: &Path) -> Result<Vec<Watched>, Error> {
    let manifests = atomos_ci::adopted::manifests(root).map_err(Error::Manifests)?;
    let mut grouped: BTreeMap<Group, Vec<String>> = BTreeMap::new();
    for (manifest, text) in &manifests {
        let origin = origin::read(text).map_err(|error| Error::Undeclared {
            manifest: manifest.clone(),
            error,
        })?;
        if !matches!(origin.kind(), Kind::Adopted | Kind::Generated) {
            continue;
        }
        let directory = manifest.strip_suffix("/Cargo.toml").unwrap_or(manifest);
        for upstream in origin.upstreams() {
            let follows = upstream.follows().unwrap_or(upstream.version()).to_owned();
            let source = upstream.source().to_string();
            grouped
                .entry((
                    origin.kind(),
                    upstream.name().to_owned(),
                    source,
                    follows,
                    upstream
                        .checksum()
                        .filter(|_| *upstream.source() == Source::CratesIo)
                        .map(str::to_owned),
                ))
                .or_default()
                .push(directory.to_owned());
        }
    }
    let registry = read(root, atomos_conformance::generated::REGISTRY)?;
    let registered = atomos_conformance::generated::registered(&registry);
    let mut watched = Vec::new();
    for ((kind, name, source, follows, checksum), directories) in grouped {
        let (kept, units) = if kind == Kind::Adopted {
            records(root, &name)?
        } else {
            (BTreeMap::new(), Vec::new())
        };
        let mut generators: Vec<String> = Vec::new();
        if kind == Kind::Generated {
            for row in &registered {
                let within = directories
                    .iter()
                    .any(|directory| row.path.starts_with(&format!("{directory}/")));
                if within && !generators.contains(&row.generator) {
                    generators.push(row.generator.clone());
                }
            }
        }
        let source = match source.strip_prefix("git+") {
            Some(url) => Source::Git(url.to_owned()),
            None => Source::CratesIo,
        };
        // What the adopting crates' records map of the upstream, for its
        // items to name where a change lands and its names to be held.
        let mut mapped = Mapped::default();
        if kind == Kind::Adopted {
            for directory in &directories {
                let text = read(root, &format!("{directory}/ATTRIBUTION.md"))?;
                mapped.add(directory, &text, &name);
            }
        }
        watched.push(Watched {
            directory: directories.join(" and "),
            kind,
            name,
            source,
            follows,
            checksum,
            kept,
            units,
            generators,
            mapped,
        });
    }
    Ok(watched)
}

/// What the locks' crate `name`, pinned at `versions`, asks on `today`:
/// its newer releases past the intake's week, or, where the index lists it
/// no more, an urgent item; and how far each version pinned is behind; or
/// why its source could not be read.
fn dependency(
    upstreams: &dyn Upstreams,
    name: &str,
    versions: &BTreeMap<String, BTreeSet<&'static str>>,
    today: Date,
) -> Result<(Vec<Found>, Vec<Lag>), upstreams::Unread> {
    match upstreams.index(name)? {
        Some(entries) => {
            let found = dependencies::behind(name, versions, &entries, today)
                .map_err(upstreams::unread_by(name))?;
            Ok((found, dependencies::lags(name, versions, &entries, today)))
        }
        None => Ok((
            vec![dependencies::unlisted(name, versions, today)],
            Vec::new(),
        )),
    }
}

/// `error` said whole, every cause under it with it.
fn said_whole<E: std::error::Error + 'static>(error: E) -> String {
    atomos_error::said(&error)
}

/// The files `ci/adopted/<name>.sha256` keeps, each with its SHA-256, and
/// the units `ci/adopted/<name>.units` records -- both kept of every
/// adopted upstream (C-ORIGIN-1).
fn records(root: &Path, name: &str) -> Result<(BTreeMap<String, String>, Vec<String>), Error> {
    let sums_path = format!("{KEPT}{name}.sha256");
    let kept = sums::read(&read(root, &sums_path)?).map_err(|error| Error::Record {
        file: sums_path.clone(),
        why: atomos_error::said(&error),
    })?;
    let units_path = format!("{KEPT}{name}.units");
    let units = units::read(&read(root, &units_path)?)
        .map_err(|error| Error::Record {
            file: units_path.clone(),
            why: atomos_error::said(&error),
        })?
        .into_keys()
        .collect();
    Ok((
        kept.into_iter()
            .map(|(path, kept)| (path, kept.digest))
            .collect(),
        units,
    ))
}

/// What a run read of the world: the items found, each part's lag, the
/// crates and places whose source it could not read, and each source read
/// or not, with why.
#[derive(Default)]
struct World {
    current: Vec<Found>,
    lags: Vec<Lag>,
    unread_crates: BTreeSet<(String, String)>,
    unread_places: Vec<&'static str>,
    read_sources: BTreeSet<String>,
    unread_sources: BTreeMap<String, String>,
}

/// What the run over the checkout at `root` reads through `upstreams` on
/// `today`: every public test collection `collections` pins, each newer
/// version tried by `trials`, every upstream `watched` follows, every
/// crate the locks pin as `pinned`, the dated facts the checkout holds,
/// and each part's open advisories.
fn reading(
    root: &Path,
    (upstreams, trials): (&dyn Upstreams, &dyn suites::Trials),
    (watched, pinned, collections): (&[Watched], &Pinned, &Suites),
    today: Date,
) -> World {
    let collected = suites::read(collections, (upstreams, trials), today);
    let mut read = World {
        current: collected.current,
        unread_crates: collected.unread_crates,
        read_sources: collected.read_sources,
        unread_sources: collected.unread_sources,
        ..World::default()
    };
    for one in watched {
        let surveyed = survey::survey(one, upstreams, today);
        read.current.extend(surveyed.found);
        read.lags.extend(surveyed.lag);
        if let Some(unread) = surveyed.unread {
            read.unread_crates
                .insert((one.directory.clone(), one.name.clone()));
            read.unread_sources
                .insert(one.source_name(), atomos_error::said(&unread));
        } else {
            read.read_sources.insert(one.source_name());
        }
    }
    for (name, versions) in pinned {
        let source = format!("crates.io {name}");
        match dependency(upstreams, name, versions, today) {
            Ok((found, lag)) => {
                read.current.extend(found);
                read.lags.extend(lag);
                read.read_sources.insert(source);
            }
            Err(unread) => {
                for directory in versions.values().flatten() {
                    read.unread_crates
                        .insert(((*directory).to_owned(), name.clone()));
                }
                read.unread_sources.insert(source, said_whole(unread));
            }
        }
    }
    // The dated facts the checkout holds, each source read whole or not
    // at all: the items of one not read are kept as they were.
    for (source, place, facts) in [
        (
            dates::LOOKS,
            atomos_conformance::technology_register::REGISTER,
            dates::looks(root),
        ),
        (
            dates::CHECKS,
            atomos_conformance::documents::CUT_PLACES[1],
            dates::checks(root),
        ),
    ] {
        match facts {
            Ok(facts) => {
                read.current
                    .extend(facts.iter().filter_map(|fact| fact.found(today)));
                read.read_sources.insert(source.to_owned());
            }
            Err(unread) => {
                read.unread_places.push(place);
                read.unread_sources
                    .insert(source.to_owned(), atomos_error::said(&unread));
            }
        }
    }
    // Each part's open advisories counted, and an upstream gone quiet with
    // one an item of its own.
    let (lags, quiet) = lag::advised(std::mem::take(&mut read.lags), &read.current, today);
    read.lags = lags;
    read.current.extend(quiet);
    // A source read for one crate and not for another is unread.
    let unread_sources = &read.unread_sources;
    read.read_sources
        .retain(|source| !unread_sources.contains_key(source));
    read
}

/// The crates of the items of `previous` whose source `read` could not
/// read -- a crate, a lock that pins it, or a place of dated facts: their
/// items are kept as they were.
fn unread_previous(previous: &BTreeMap<Key, Item>, read: &World) -> BTreeSet<(String, String)> {
    previous
        .keys()
        .filter(|key| {
            read.unread_places
                .iter()
                .any(|place| key.directory.starts_with(place))
                || read
                    .unread_crates
                    .contains(&(key.directory.clone(), key.upstream.clone()))
                || key.directory.split(" and ").any(|lock| {
                    read.unread_crates
                        .contains(&(lock.to_owned(), key.upstream.clone()))
                })
        })
        .map(Key::crate_of)
        .collect()
}

/// Whether the item `key` names is reached: a collection's by the version
/// `collections` pins; else where each lock, list or crate it names has, a
/// lock by its `pinned` versions, the list of tools by the versions its
/// `rows` pin, a crate by what it follows now among `watched`, by its
/// kind's rule -- however the crates that follow the upstream are grouped
/// now; a crate that follows it no longer has, and so has a dated fact no
/// longer found, whose day was written anew or whose row went.
fn reached(
    key: &Key,
    collections: &Suites,
    (pinned, rows): (&Pinned, &[debian::Pinned]),
    watched: &[Watched],
) -> bool {
    if let Some(reached) = suites::reached(collections, key) {
        return reached;
    }
    key.directory.split(" and ").all(|part| {
        if dependencies::LOCKS.contains(&part) {
            return dependencies::reached(pinned, &key.upstream, &key.release);
        }
        if part == atomos_conformance::tools::LIST {
            return debian::reached(rows, &key.upstream, &key.release);
        }
        watched
            .iter()
            .find(|one| {
                one.name == key.upstream
                    && one
                        .directory
                        .split(" and ")
                        .any(|directory| directory == part)
            })
            .is_none_or(|one| survey::reached(one, &key.release))
    })
}

/// The items the watch's `state` keeps: none before its first run.
///
/// # Errors
///
/// [`Error`]: the file could not be read, or is out of its form.
fn kept_items(state: &Path) -> Result<BTreeMap<Key, items::Item>, Error> {
    Ok(match read_if_there(state, ITEMS)? {
        Some(text) => items::read(&text).map_err(|error| Error::Kept {
            path: state.join(ITEMS),
            error,
        })?,
        None => BTreeMap::new(),
    })
}

/// What Debian's suites ask of the rows a checkout's list pins.
struct DebianSuites {
    /// The rows: none where the checkout has no list.
    rows: Vec<debian::Pinned>,
    /// The items found.
    found: Vec<Found>,
    /// The suites read, as sources.
    read: BTreeSet<String>,
    /// The suites not read, as sources, each with why.
    unread: BTreeMap<String, String>,
}

impl DebianSuites {
    /// Its items joined to what the run `read`, its suites to the sources
    /// read or not, and every row to the crates not read where a suite was
    /// not read: the rows.
    fn joined(self, read: &mut World) -> Vec<debian::Pinned> {
        read.current.extend(self.found);
        read.read_sources.extend(self.read);
        if !self.unread.is_empty() {
            for row in &self.rows {
                read.unread_crates
                    .insert((atomos_conformance::tools::LIST.to_owned(), row.name.clone()));
            }
        }
        read.unread_sources.extend(self.unread);
        self.rows
    }
}

/// The rows the list of the checkout at `root` pins, each looked up in
/// Debian's suites through `upstreams` on `today` ([`debian`]); no suite
/// asked where no row is pinned.
///
/// # Errors
///
/// [`Error`]: the list could not be read.
fn debian_suites(
    root: &Path,
    upstreams: &dyn Upstreams,
    today: Date,
) -> Result<DebianSuites, Error> {
    // A checkout without the list watches no host package.
    let rows = match read_if_there(root, atomos_conformance::tools::LIST)? {
        Some(text) => debian::pinned(&atomos_ci::tools::read(&text).map_err(Error::Tools)?),
        None => Vec::new(),
    };
    let mut suites = DebianSuites {
        rows,
        found: Vec::new(),
        read: BTreeSet::new(),
        unread: BTreeMap::new(),
    };
    if suites.rows.is_empty() {
        return Ok(suites);
    }
    for suite in &debian::SUITES {
        let found = upstreams.debian_index(suite).and_then(|index| {
            debian::behind(&suites.rows, suite, &index, today)
                .map_err(upstreams::unread_by(&suite.index()))
        });
        match found {
            Ok(found) => {
                suites.found.extend(found);
                suites.read.insert(suite.source());
            }
            Err(unread) => {
                suites.unread.insert(suite.source(), said_whole(unread));
            }
        }
    }
    Ok(suites)
}

/// The watch run over the checkout at `root`, reading through
/// `upstreams` at `now` and judging the scheduled jobs' liveness by `jobs`
/// ([`liveness`]), its items and the days its sources were read kept in
/// `state`, and its tables published there, each standing for two of the
/// job's `period`s: what it said.
///
/// # Errors
///
/// [`Error`]: the checkout, or what the state keeps, could not be read, or
/// the state could not be written.
pub fn watch(
    root: &Path,
    state: &Path,
    (upstreams, trials): (&dyn Upstreams, &dyn suites::Trials),
    now: Timestamp,
    period: SignedDuration,
    jobs: &liveness::Jobs,
) -> Result<Report, Error> {
    let today = jiff::tz::Offset::UTC.to_datetime(now).date();
    let watched = watched(root)?;
    let collections = Suites::read(&read(root, suites::TABLE)?).map_err(|error| Error::Record {
        file: suites::TABLE.to_owned(),
        why: atomos_error::said(&error),
    })?;
    let mut locks = Vec::new();
    for lock in dependencies::LOCKS {
        locks.push((lock, read(root, lock)?));
    }
    let pinned =
        dependencies::pinned(&locks).map_err(|(lock, error)| Error::Lock { lock, error })?;
    let mut read_world = reading(
        root,
        (upstreams, trials),
        (&watched, &pinned, &collections),
        today,
    );
    let rows = debian_suites(root, upstreams, today)?.joined(&mut read_world);
    let items_path = state.join(ITEMS);
    let (lively_before, previous): (BTreeMap<Key, Item>, BTreeMap<Key, Item>) = kept_items(state)?
        .into_iter()
        .partition(|(key, _)| liveness::is_of(key));
    let reached = |key: &Key| reached(key, &collections, (&pinned, &rows), &watched);
    let unread = unread_previous(&previous, &read_world);
    let current = std::mem::take(&mut read_world.current);
    let (mut kept, mut said) = items::merge(&previous, current, &unread, reached, today);
    let judged_before = liveness::before(state);
    let (lively, lively_said) = lively(root, &judged_before, jobs, &lively_before, today)?;
    kept.extend(lively);
    kept.sort_by(|one, other| (one.deadline, &one.key).cmp(&(other.deadline, &other.key)));
    said.extend(lively_said);
    for one in &jobs.taken {
        let machine = if one.watching {
            liveness::WATCHING
        } else {
            &one.reading.machine
        };
        read_world.read_sources.insert(liveness::source(machine));
    }
    for (machine, why) in &jobs.unread {
        read_world
            .unread_sources
            .insert(liveness::source(machine), why.clone());
    }
    let read_path = state.join(READ);
    let last = match read_if_there(state, READ)? {
        Some(text) => items::read_readings(&text).map_err(|error| Error::Kept {
            path: read_path.clone(),
            error,
        })?,
        None => BTreeMap::new(),
    };
    let (days, readings) = items::readings(
        &last,
        &read_world.read_sources,
        &read_world.unread_sources,
        today,
    );
    // The state the watch keeps for itself holds embargoed advisories'
    // items: its owner's alone. What it publishes is anyone's to read.
    write(&items_path, &items::written(&kept), PRIVATE)?;
    write(&read_path, &items::written_readings(&days), PRIVATE)?;
    keep_judged(state, jobs, &judged_before)?;
    let public = published::Items::of(&kept);
    let asked = (&read_world.read_sources, readings.as_slice(), today);
    let stamp = published::Stamp::new(now, period);
    publish(state, &public, &read_world.lags, asked, stamp)?;
    Ok(Report {
        said,
        readings,
        open: kept.len(),
        published: public.len(),
        lag: read_world.lags,
    })
}

/// The jobs' liveness by `jobs` ([`liveness`]) merged on `today` with
/// its items `before`, apart from the upstreams': an item of a job is
/// reached once nothing is found of it, and a machine not judged -- its
/// reading stale, unread or gone -- keeps its items, as the idle class's
/// item of no machine does while any reading is unread or stale; the code
/// compared is the checkout's at `root`, the readings judged before
/// `judged_before`. The items kept and what is said.
///
/// # Errors
///
/// [`Error::Code`]: the checkout's schedule code could not be read;
/// [`Error::Line`]: a campaign is to be held to the checkout's line, which
/// could not be read.
fn lively(
    root: &Path,
    judged_before: &BTreeMap<String, atomos_ci::liveness::reading::Reading>,
    jobs: &liveness::Jobs,
    before: &BTreeMap<Key, Item>,
    today: Date,
) -> Result<(Vec<Item>, Vec<Said>), Error> {
    use atomos_ci::liveness::{reading, results};
    let code = if jobs.taken.is_empty() {
        String::new()
    } else {
        reading::code_of(root).map_err(Error::Code)?
    };
    // `develop`'s line, where a campaign is held to it.
    let line = if jobs
        .taken
        .iter()
        .flat_map(|one| &one.reading.jobs)
        .any(|seen| seen.job == atomos_ci::schedule::FUZZING.name && seen.produced.good.is_some())
    {
        results::line_of(root).map_err(Error::Line)?
    } else {
        Vec::new()
    };
    let judged = liveness::judged(&jobs.taken, judged_before, &code, &line, jobs.now);
    // Some machine's jobs not judged: no job is said on no machine.
    let partial = !jobs.unread.is_empty() || !judged.kept.is_empty();
    let judged_here = |machine: &str| {
        if machine == liveness::EVERY_MACHINE {
            !partial
        } else {
            !judged.kept.contains(machine)
                && jobs.taken.iter().any(|one| one.reading.machine == machine)
        }
    };
    let found: Vec<Found> = judged
        .found
        .into_iter()
        .filter(|found| found.key.directory != liveness::EVERY_MACHINE || !partial)
        // A machine whose pulled reading cannot be read keeps its items as
        // they were, their text too.
        .filter(|found| !jobs.unread.contains_key(&found.key.directory))
        .collect();
    let unjudged: BTreeSet<(String, String)> = before
        .keys()
        .filter(|key| !judged_here(&key.directory))
        .map(Key::crate_of)
        .collect();
    Ok(items::merge(before, found, &unjudged, |_| true, today))
}

/// Each reading of `jobs` the watch has not judged before -- by
/// `judged_before` -- kept in its `state` as the one judged last: its
/// restarts are held to it next. A reading judged again is not kept again,
/// so that a reading's restarts are held to the reading before it, as they
/// were.
///
/// # Errors
///
/// [`Error::Written`]: the place of the readings judged, or one of them,
/// could not be written.
fn keep_judged(
    state: &Path,
    jobs: &liveness::Jobs,
    judged_before: &BTreeMap<String, atomos_ci::liveness::reading::Reading>,
) -> Result<(), Error> {
    let judged_path = state.join(liveness::JUDGED);
    std::fs::create_dir_all(&judged_path).map_err(|source| Error::Written {
        path: judged_path.clone(),
        source,
    })?;
    for one in jobs.taken.iter().filter(|one| {
        judged_before
            .get(&one.reading.machine)
            .is_none_or(|before| before.read != one.reading.read)
    }) {
        write(
            &judged_path.join(format!("{}.tsv", one.reading.machine)),
            &atomos_ci::liveness::reading::written(&one.reading),
            PRIVATE,
        )?;
    }
    Ok(())
}

/// The tables of `items`, the public open items, of `lags`, and of the
/// sources `asked` -- those read, what was said of the others, on which
/// day -- published in `state`, each stamped `stamp`.
fn publish(
    state: &Path,
    items: &published::Items<'_>,
    lags: &[Lag],
    (read, said, today): (&BTreeSet<String>, &[Reading], Date),
    stamp: published::Stamp,
) -> Result<(), Error> {
    let place = state.join(published::PUBLISHED);
    std::fs::create_dir_all(&place).map_err(|source| Error::Written {
        path: place.clone(),
        source,
    })?;
    let unwritable = |table| move |error| Error::Unwritable { table, error };
    let items = published::items(items, &stamp).map_err(unwritable(published::ITEMS))?;
    let lag = published::lag(lags, &stamp).map_err(unwritable(published::LAG))?;
    let sources = published::sources(read, said, today, &stamp);
    let sources = sources.map_err(unwritable(published::READ))?;
    write(&place.join(published::ITEMS), &items, PUBLIC)?;
    write(&place.join(published::LAG), &lag, PUBLIC)?;
    let kinds = published::kinds(&lag::summed(lags), &stamp);
    let kinds = kinds.map_err(unwritable(published::KINDS))?;
    write(&place.join(published::READ), &sources, PUBLIC)?;
    write(&place.join(published::KINDS), &kinds, PUBLIC)
}

/// The mode of a file the watch keeps for itself.
const PRIVATE: u32 = 0o600;

/// The mode of a table it publishes.
const PUBLIC: u32 = 0o644;

/// `text` written to `path` whole, of `mode`, synced before it is named: a
/// reader sees the file before or after, never between.
fn write(path: &Path, text: &str, mode: u32) -> Result<(), Error> {
    replace(
        path,
        Attributes::mode(mode),
        Existing::Replaced,
        |mut file| file.write_all(text.as_bytes()),
    )
    .map_err(|source| Error::Written {
        path: path.to_owned(),
        source,
    })
}

/// The item of `key` the watch keeps in `state` said read by a person on
/// `today` -- the day first said so kept -- and written back: the item as
/// it is after it. An urgent item read is never said unread past its day
/// to be read ([`items::READ_DAYS`]).
///
/// # Errors
///
/// [`Error`]: the items file could not be read, is out of its form, keeps
/// no item of `key`, or could not be written.
pub fn read_item(state: &Path, key: &Key, today: Date) -> Result<items::Item, Error> {
    let items_path = state.join(ITEMS);
    let text = read_if_there(state, ITEMS)?.unwrap_or_default();
    let mut kept = items::read(&text).map_err(|error| Error::Kept {
        path: items_path.clone(),
        error,
    })?;
    let item = items::marked_read(&mut kept, key, today)?;
    let mut ordered: Vec<items::Item> = kept.into_values().collect();
    ordered.sort_by(|one, other| (one.deadline, &one.key).cmp(&(other.deadline, &other.key)));
    write(&items_path, &items::written(&ordered), PRIVATE)?;
    Ok(item)
}

/// The watch run as the scheduled job runs it, every `period`: over the
/// checkout at `root`, its state beneath `home`, reading the network at
/// `now`, and the readings of the jobs ([`liveness::gathered`]): its own
/// `machine`'s taken as it runs, every other's pulled beside its state.
///
/// # Errors
///
/// [`Error`]: as [`watch`], or the state's place could not be made.
pub fn run(
    root: &Path,
    home: &Path,
    machine: &dyn atomos_ci::liveness::reading::Machine,
    now: Timestamp,
    period: SignedDuration,
) -> Result<Report, Error> {
    use atomos_ci::liveness::{ends, reading};
    let state = home.join(STATE);
    let network =
        upstreams::Network::new(upstreams::CRATES_INDEX, upstreams::CRATES_DOWNLOADS, &state)?;
    let own = reading::take(
        machine,
        &home.join(ends::STATE),
        &home.join(atomos_ci::continuous::results::HOME),
        &reading::own_code(),
        now,
    );
    let jobs = liveness::gathered(&state, own, now);
    let trials = suites::Tried {
        root: root.to_owned(),
        place: state.join(suites::TRIALS),
        upstreams: &network,
        cargo: atomos_ci::process::Program::cargo(),
        until: std::time::Instant::now() + suites::WITHIN,
    };
    let report = watch(root, &state, (&network, &trials), now, period, &jobs)?;
    // What a run that read every source did not ask is needed no more; a
    // run that could not read one keeps what that source asked before.
    let ended = network.ended(report.whole());
    ended.map_err(|(path, source)| Error::Written { path, source })?;
    Ok(report)
}

/// The usage `main` says of a command line it cannot read.
pub const USAGE: &str = "usage: atomos-watch <home> | read-item <home> <directory> <upstream> <release>: the person's home, beneath which the watch keeps its state; started by `cargo xtask schedule run upstream-watch` in the checkout it watches, and by `cargo xtask component confirm` to say the item of that crate's directory or lock, upstream and release read today";

/// Why the program's run failed.
#[derive(Debug, thiserror::Error)]
enum Failed {
    /// The command line was neither one home nor an item to say read.
    #[error("{USAGE}")]
    Misused,
    /// The watch could not run.
    #[error("the upstream watch could not run")]
    Unwatched(#[source] Error),
    /// An item could not be said read.
    #[error("the upstream watch's item could not be said read")]
    NotSaidRead(#[source] Error),
    /// Sources of the watch could not be read.
    #[error(
        "{count} source(s) of the upstream watch could not be read, each said above with the day it was last read (decision 0147)"
    )]
    SourcesUnread {
        /// How many.
        count: usize,
    },
}

/// The program `atomos-watch`, which `cargo xtask schedule run
/// upstream-watch` starts in the checkout at `root` with the person's home
/// as its one argument: the watch run as [`run`] runs it, `now`, the jobs
/// of its own `machine` read as it runs, its tables stamped stale two of
/// the job's periods later, each change of an item and each source not
/// read said, a line each, and how many are open and published. Fails where the watch could not run or a source was not
/// read (decision 0147: never a silent pass), and with the driver's status
/// of a misused command line ([`atomos_ci::task::USAGE`]) where it is not
/// one path. `read-item`, the home, a crate's directory or lock, an
/// upstream and a release -- what `cargo xtask component confirm` starts
/// it with -- says that item read on the day of `now` instead
/// ([`read_item`]), and fails where the watch keeps no such item.
pub fn main(
    arguments: &[String],
    root: &Path,
    machine: &dyn atomos_ci::liveness::reading::Machine,
    now: Timestamp,
    output: &Output,
) -> ExitCode {
    match program(arguments, root, machine, now, output) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failed) => {
            output.error(&atomos_error::said(&failed));
            match failed {
                Failed::Misused => ExitCode::from(atomos_ci::task::USAGE),
                Failed::Unwatched(_) | Failed::NotSaidRead(_) | Failed::SourcesUnread { .. } => {
                    ExitCode::FAILURE
                }
            }
        }
    }
}

/// The watch over the checkout at `root`, its state beneath the home
/// `arguments` name, `today`: each change of an item said, and each source
/// not read; failed where one was not. Or the item `arguments` name said
/// read, and said so.
fn program(
    arguments: &[String],
    root: &Path,
    machine: &dyn atomos_ci::liveness::reading::Machine,
    now: Timestamp,
    output: &Output,
) -> Result<(), Failed> {
    let today = jiff::tz::Offset::UTC.to_datetime(now).date();
    if let [command, home, directory, upstream, release] = arguments
        && command == "read-item"
    {
        let key = Key::new(directory, upstream, release);
        let item =
            read_item(&Path::new(home).join(STATE), &key, today).map_err(Failed::NotSaidRead)?;
        let read = item.read.unwrap_or(today);
        output.answer(&format!(
            "{} {} {}: said read on {read}\n",
            item.key.directory, item.key.upstream, item.key.release
        ));
        return Ok(());
    }
    let [home] = arguments else {
        return Err(Failed::Misused);
    };
    let period = SignedDuration::from_hours(i64::from(atomos_ci::schedule::WATCH_HOURS));
    let report = run(root, Path::new(home), machine, now, period).map_err(Failed::Unwatched)?;
    told(&report, output)
}

/// What a run of the upstream watch said, said: each change of an item and
/// each source not read, a line each, and how many are open and published;
/// failed where a source was not read.
fn told(report: &Report, output: &Output) -> Result<(), Failed> {
    for line in report.lines() {
        output.note(&line);
    }
    output.note(&format!(
        "{} change(s) of the upstream watch's items said, {} open, {} published with the lag of \
         {} part(s) in {}/{}",
        report.said.len(),
        report.open,
        report.published,
        report.lag.len(),
        STATE,
        published::PUBLISHED
    ));
    if report.whole() {
        Ok(())
    } else {
        Err(Failed::SourcesUnread {
            count: report.readings.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    //! The watch over a checkout of the test's own, read through a stand-in
    //! of the network: what it watches, read from the manifests and
    //! `ci/adopted/`; a first run and a second; a source not read; each
    //! record that cannot be read. The oracle is decision 0125 §6's words.

    use std::fmt::Write as _;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_conformance::technology_register::REGISTER;
    use atomos_output::Output;
    use jiff::civil::{Date, date};
    use jiff::{SignedDuration, Timestamp};

    use super::feeds::{Commit, Entry, Tag};
    use super::items::{Said, Urgency};
    use super::liveness::Jobs;
    use super::upstreams::{Files, Unread, Upstreams};
    use super::{Error, ITEMS, READ, run, watch, watched};

    const TODAY: Date = date(2099, 2, 1);

    /// The job's period.
    const PERIOD: SignedDuration = SignedDuration::from_hours(24);

    /// Noon of `day`, UTC: the moment a run reads on that day.
    fn now(day: Date) -> Timestamp {
        jiff::tz::Offset::UTC
            .to_timestamp(day.at(12, 0, 0, 0))
            .expect("a moment")
    }

    /// No reading of any machine's jobs: the upstreams alone watched.
    fn no_jobs() -> Jobs {
        Jobs::none(now(TODAY))
    }

    /// A machine whose name and systemd stand nowhere beneath `directory`:
    /// its jobs cannot be read.
    fn nowhere(directory: &Path) -> atomos_ci::liveness::reading::Systemd {
        atomos_ci::liveness::reading::Systemd {
            hostname: directory.join("no-hostname"),
            systemctl: directory.join("no-systemctl"),
            journalctl: directory.join("no-journalctl"),
        }
    }

    /// The router's VM as a test has it: named `router`, its systemd
    /// knowing none of the jobs' units, its journal saying nothing.
    struct Bare;

    impl atomos_ci::liveness::reading::Machine for Bare {
        fn name(&self) -> Result<String, atomos_ci::liveness::reading::Unasked> {
            Ok("router".to_owned())
        }

        fn units(
            &self,
            _units: &[String],
        ) -> Result<String, atomos_ci::liveness::reading::Unasked> {
            Ok(String::new())
        }

        fn cursor(&self) -> Result<String, atomos_ci::liveness::reading::Unasked> {
            Ok("s=1".to_owned())
        }

        fn said(
            &self,
            _unit: &str,
            _cursor: &str,
        ) -> Result<Vec<String>, atomos_ci::liveness::reading::Unasked> {
            Ok(Vec::new())
        }
    }

    /// The schedule's code as this program was built from it, written in
    /// the checkout at `root`, which a reading of the jobs is held to.
    fn schedule_code(root: &Path) {
        for (path, bytes) in atomos_ci::schedule::CODE {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
            std::fs::write(file, bytes).expect("written");
        }
    }

    /// A network that lists crate `lib` at 1.0.0 and 1.1.0 -- the second
    /// changing nothing followed -- a crate `dep` the locks pin at 0.1.0
    /// and 0.2.0, and nothing else: every other question unread -- and
    /// Debian's suites as `debian` says: none read where it is none; where
    /// it is `Some(security)`, `libepoxy0` at 1.5.10-3 in `trixie`, nothing
    /// in `trixie-updates`, and `trixie-security` read, listing nothing,
    /// where `security`, else unread.
    struct Stand {
        debian: Option<bool>,
    }

    /// [`Stand`] with no Debian suite read.
    const STAND: Stand = Stand { debian: None };

    fn unread(what: &str) -> Unread {
        Unread {
            what: what.to_owned(),
            why: "not served".to_owned(),
        }
    }

    fn entry(version: &str, checksum: &str, days: i64) -> Entry {
        Entry {
            version: version.to_owned(),
            checksum: checksum.to_owned(),
            yanked: false,
            published: TODAY.checked_sub(jiff::Span::new().days(days)).ok(),
        }
    }

    impl Upstreams for Stand {
        fn index(&self, name: &str) -> Result<Option<Vec<Entry>>, Unread> {
            match name {
                "lib" => Ok(Some(vec![
                    entry("1.0.0", &"a".repeat(64), 60),
                    entry("1.1.0", &"b".repeat(64), 30),
                ])),
                "dep" => Ok(Some(vec![entry("0.1.0", "x", 90), entry("0.2.0", "y", 20)])),
                "listed-nowhere" => Ok(None),
                _ => Err(unread(name)),
            }
        }

        fn release(&self, _name: &str, _version: &str, _checksum: &str) -> Result<Files, Unread> {
            Ok([(
                "src/a.rs".to_owned(),
                super::upstreams::File {
                    digest: "1".repeat(64),
                    bytes: b"fn a() {}\n".to_vec(),
                },
            )]
            .into())
        }

        fn tags(&self, url: &str) -> Result<Vec<Tag>, Unread> {
            Err(unread(url))
        }

        fn commits(&self, url: &str, _since: &str) -> Result<Vec<Commit>, Unread> {
            Err(unread(url))
        }

        fn tree(&self, url: &str, _revision: &str, _units: &[String]) -> Result<Files, Unread> {
            Err(unread(url))
        }

        fn answers_at(&self, url: &str) -> Result<String, Unread> {
            Ok(url.to_owned())
        }

        fn page(&self, url: &str) -> Result<String, Unread> {
            match url {
                "https://e.org/x/" => {
                    Ok("<a href=\"t1.tar.gz\"> <a href=\"t3.tar.gz\"> t2.tar.gz".to_owned())
                }
                _ => Err(unread(url)),
            }
        }

        fn file(&self, url: &str) -> Result<super::upstreams::File, Unread> {
            Err(unread(url))
        }

        fn debian_index(&self, suite: &super::debian::Suite) -> Result<String, Unread> {
            match (self.debian, suite.name) {
                (None, _) | (Some(false), "trixie-security") => Err(unread(&suite.index())),
                (Some(_), "trixie") => Ok(format!(
                    "Package: libepoxy0\nVersion: 1.5.10-3\nArchitecture: amd64\n\
                     Filename: pool/main/libe/libepoxy/libepoxy0_1.5.10-3_amd64.deb\n\
                     SHA256: {}\n\n",
                    "0".repeat(64)
                )),
                (Some(_), _) => Ok(String::new()),
            }
        }
    }

    /// Trials that pass a collection's version 2, fail its version 3, and
    /// cannot be made of any other.
    struct Tried;

    impl super::suites::Trials for Tried {
        fn trial(
            &self,
            _suite: &atomos_suites::Suite,
            version: &str,
            origin: &str,
        ) -> Result<super::suites::Trial, Unread> {
            match version {
                "2" | "3" => Ok(super::suites::Trial {
                    sha256: "c".repeat(64),
                    size: 5,
                    proposed: std::path::PathBuf::from(format!("/state/suites/xml-{version}.tsv")),
                    passed: version == "2",
                    said: if version == "2" {
                        String::new()
                    } else {
                        "3 cases miss".to_owned()
                    },
                }),
                _ => Err(unread(origin)),
            }
        }
    }

    fn written(root: &Path, files: &[(&str, &str)]) {
        for (path, text) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
    }

    fn lock(packages: &[(&str, &str)]) -> String {
        let mut text = "version = 4\n".to_owned();
        for (name, version) in packages {
            let _ = writeln!(
                text,
                "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"{}\"\nchecksum = \"{}\"",
                super::dependencies::CRATES_IO,
                "0".repeat(64)
            );
        }
        text
    }

    /// The register of technology choices, of one row looked at two days
    /// before [`TODAY`]: no look of it due.
    const LOOKED: &str = "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives \
                          compared | Open gap, carried by | Looked at |\n| --- | --- | --- | --- | \
                          --- | --- |\n| Build | rust-lld | Q-1 | GNU ld | none | 2099-01-30 |\n";

    /// A module and its page cut to atomos, checked two days before
    /// [`TODAY`]: no check of it due.
    const MODULE: [(&str, &str); 2] = [
        (
            "crates/atomos-modules/src/kiosk.rs",
            "pub const ID: ModuleId = ModuleId::new(\"kiosk\");\n",
        ),
        (
            "docs/modules/kiosk.md",
            "## Cut to atomos\n\nRead [the guide](https://example.org/guide).\n\n**Checked:** 2099-01-30\n",
        ),
    ];

    /// A checkout: `crates/atomos-a` and `crates/atomos-b` adopt `lib` at
    /// 1.0.0, the second cutting its file from the first's, `crates/atomos-p`
    /// is generated from a Git upstream by two commands, and the locks pin
    /// `dep` 0.1.0.
    fn checkout(root: &Path) {
        let adopted = |name: &str| {
            format!(
                "[package]\nname = \"{name}\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n\
                 [[package.metadata.atomos.origin.upstream]]\nchecksum = \"{}\"\nfollows = \"1.0.0\"\n\
                 licence = \"MIT\"\nname = \"lib\"\nsource = \"crates.io\"\nversion = \"1.0.0\"\n",
                "a".repeat(64)
            )
        };
        written(
            root,
            &[
                ("crates/atomos-a/Cargo.toml", &adopted("atomos-a")),
                (
                    "crates/atomos-a/ATTRIBUTION.md",
                    "## Files\n\n- `lib:src/a.rs` -> `src/a.rs` -- unchanged but for names\n",
                ),
                ("crates/atomos-b/Cargo.toml", &adopted("atomos-b")),
                (
                    "crates/atomos-b/ATTRIBUTION.md",
                    "## Names\n\n- `lib:src/a.rs` `a` -- kept: a C interface\n\n## Files\n\n- \
                     `lib:src/a.rs` (listed by atomos-a) -> `src/lib.rs` -- cut: the rest\n",
                ),
                (
                    "crates/atomos-p/Cargo.toml",
                    "[package]\nname = \"atomos-p\"\n\n[package.metadata.atomos.origin]\nkind = \"generated\"\n\n\
                     [[package.metadata.atomos.origin.upstream]]\nlicence = \"MIT\"\nname = \"protocols\"\n\
                     source = \"git+https://git.example/protocols\"\nversion = \"1.50\"\n",
                ),
                (
                    "crates/atomos-own/Cargo.toml",
                    "[package]\nname = \"atomos-own\"\n\n[package.metadata.atomos.origin]\nkind = \"own\"\n",
                ),
                (
                    "ci/adopted/lib.sha256",
                    &format!("{}  src/a.rs\n", "1".repeat(64)),
                ),
                ("ci/adopted/lib.units", "src/a.rs\n"),
                (
                    "ci/generated.tsv",
                    "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[source:]\t[part:]\t[unmarked:]\t[held:]\twhy\n\
                     crates/atomos-p/src/generated/\tcargo xtask build generated p\tcrates/atomos-p/x/\tthe code\n\
                     crates/atomos-p/x/pins.yaml\tcargo xtask p update\tthe releases\theld: a check\tthe pins\n\
                     crates/atomos-p/src/generated/two/\tcargo xtask build generated p\tcrates/atomos-p/x/\tmore\n\
                     crates/atomos-pq/src/generated/\tcargo xtask build generated pq\tcrates/atomos-pq/x/\tanother's\n",
                ),
                ("Cargo.lock", &lock(&[("dep", "0.1.0")])),
                ("fuzz/Cargo.lock", &lock(&[])),
                (REGISTER, LOOKED),
                (super::suites::TABLE, &collections(&[])),
            ],
        );
        written(root, &MODULE);
    }

    /// atomos-suites' table of the collections `rows` name, each `(name,
    /// version, page)`, judged by atomos-xml's test.
    fn collections(rows: &[(&str, &str, &str)]) -> String {
        let mut table = format!(
            "# kind: data\n# columns:\t{}\n",
            atomos_suites::FORM.names().join("\t")
        );
        for (name, version, page) in rows {
            let _ = writeln!(
                table,
                "{name}\tp\tfree\tno\t{version}\thttps://e.org/x/t{{version}}.tar.gz\t{}\t7\tlisted {page}\tatomos-xml/w3c_suite\tx",
                "a".repeat(64)
            );
        }
        table
    }

    /// Verifies: REQ-CI-6181.
    /// Technique: scenario -- a collection whose page lists a newer
    /// version opens an item of the crate its test judges, its work the
    /// trial's verdict -- here a failure, a finding with its deadline --;
    /// a collection whose page cannot be read is said unread; once the
    /// table pins the newer version, the item closes.
    #[test]
    fn a_newer_collection_is_tried_and_its_item_closes_once_it_is_pinned() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("checkout");
        let state = directory.path().join("state");
        std::fs::create_dir_all(&state).expect("made");
        checkout(&root);
        written(
            &root,
            &[(
                super::suites::TABLE,
                &collections(&[
                    ("xml", "1", "https://e.org/x/"),
                    ("gone", "1", "https://e.org/gone/"),
                ]),
            )],
        );
        let first = watch(
            &root,
            &state,
            (&STAND, &Tried),
            now(TODAY),
            PERIOD,
            &no_jobs(),
        )
        .expect("ran");
        let item = first
            .said
            .iter()
            .find(|said| said.item.key.upstream == "xml")
            .expect("an item of the newer version");
        assert_eq!(
            (
                item.change.word(),
                item.item.key.directory.as_str(),
                item.item.key.release.as_str(),
                item.item.due,
                item.item.deadline
            ),
            ("OPENED", "crates/atomos-xml", "3", TODAY, date(2099, 2, 15))
        );
        assert!(
            item.item.what.ends_with("fail against it, a finding to mend or to set aside by the clause that lets a processor differ: 3 cases miss"),
            "{}",
            item.item.what
        );
        assert!(first.lines().iter().any(|line| line.starts_with(
            "UNREAD\tthe public test collection gone: never read; \"https://e.org/gone/ could not be read"
        )));
        written(
            &root,
            &[(
                super::suites::TABLE,
                &collections(&[("xml", "3", "https://e.org/x/")]),
            )],
        );
        let pinned = watch(
            &root,
            &state,
            (&STAND, &Tried),
            now(TODAY),
            PERIOD,
            &no_jobs(),
        )
        .expect("ran");
        let closed: Vec<(&str, &str)> = pinned
            .said
            .iter()
            .filter(|said| said.item.key.upstream == "xml")
            .map(|said| (said.change.word(), said.item.key.release.as_str()))
            .collect();
        assert_eq!(closed, [("CLOSED", "3")]);
    }

    /// A checkout at `root` that follows nothing, its locks empty, and
    /// holds one row of the register of technology choices and one module's
    /// page cut to atomos, neither near its lead.
    fn a_checkout_of_dated_facts_alone(root: &Path) {
        written(root, &[(super::suites::TABLE, &collections(&[]))]);
        std::fs::create_dir_all(root.join("crates")).expect("made");
        std::fs::create_dir_all(root.join("fuzz")).expect("made");
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(root.join("ci/generated.tsv"), "").expect("written");
        for lock in ["Cargo.lock", "fuzz/Cargo.lock"] {
            std::fs::write(root.join(lock), "version = 4\n").expect("written");
        }
        let register = root.join(atomos_conformance::technology_register::REGISTER);
        std::fs::create_dir_all(register.parent().expect("a directory")).expect("made");
        std::fs::write(
            register,
            "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | Open gap, carried by | Looked at |\n\
             | --- | --- | --- | --- | --- | --- |\n| Build | rust-lld | Q-1 | GNU ld | none | 2999-01-01 |\n",
        )
        .expect("written");
        for (path, text) in [
            (
                "crates/atomos-modules/src/kiosk.rs",
                "pub const ID: ModuleId = ModuleId::new(\"kiosk\");\n",
            ),
            (
                "docs/modules/kiosk.md",
                "## Cut to atomos\n\n**Checked:** 2999-01-01\n",
            ),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
    }

    /// Verifies: REQ-DEP-269.
    /// Technique: scenario -- what a checkout watches: an upstream two
    /// crates follow once, both named; a generated crate's upstream with
    /// the commands ci/generated.tsv names for its files, not another
    /// crate's whose name it begins; an own crate, nothing.
    #[test]
    fn what_a_checkout_watches_is_read_from_its_manifests() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        checkout(directory.path());
        let watched = watched(directory.path()).expect("read");
        let named: Vec<(&str, &str, &str)> = watched
            .iter()
            .map(|one| {
                (
                    one.directory.as_str(),
                    one.name.as_str(),
                    one.follows.as_str(),
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("crates/atomos-a and crates/atomos-b", "lib", "1.0.0"),
                ("crates/atomos-p", "protocols", "1.50")
            ]
        );
        assert_eq!(watched[0].units, ["src/a.rs"]);
        assert_eq!(watched[0].kept["src/a.rs"], "1".repeat(64));
        // What both crates' records map of it, each file by the repository's
        // root.
        assert_eq!(
            watched[0].mapped.files["src/a.rs"],
            ["crates/atomos-a/src/a.rs", "crates/atomos-b/src/lib.rs"]
        );
        assert_eq!(
            watched[0].mapped.names,
            [("src/a.rs".to_owned(), "a".to_owned(), None)]
        );
        assert_eq!(
            watched[1].source_name(),
            "git https://git.example/protocols"
        );
        // Each command once, of the crate's own files alone.
        assert_eq!(
            watched[1].generators,
            ["cargo xtask build generated p", "cargo xtask p update"]
        );
        assert_eq!(watched[0].generators, Vec::<String>::new());
    }

    /// The crate at `directory` of the checkout at `root` made to follow
    /// `lib` 1.1.0.
    fn follow(root: &Path, directory: &str) {
        let manifest = format!("{directory}/Cargo.toml");
        let text = std::fs::read_to_string(root.join(&manifest))
            .expect("read")
            .replace("follows = \"1.0.0\"", "follows = \"1.1.0\"")
            .replace(&"a".repeat(64), &"b".repeat(64));
        written(root, &[(&manifest, &text)]);
    }

    /// Verifies: REQ-DEP-269, REQ-DEP-273, REQ-DEP-274, REQ-DEP-275.
    /// Technique: scenario -- a first run opens an item of each newer
    /// release, keeps them and the days its sources were read, and says
    /// the source it could not read; a second run says nothing new; one of
    /// the two crates following the release, the other's item is carried
    /// on; once both follow it and the lock pins the newer one, both items
    /// close.
    #[test]
    fn a_run_keeps_its_items_and_says_each_change_and_each_source_not_read() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("checkout");
        let state = directory.path().join("state");
        std::fs::create_dir_all(&state).expect("made");
        checkout(&root);
        let first = watch(
            &root,
            &state,
            (&STAND, &Tried),
            now(TODAY),
            PERIOD,
            &no_jobs(),
        )
        .expect("ran");
        let opened: Vec<String> = first
            .said
            .iter()
            .map(|said| format!("{} {}", said.change.word(), said.item.key.release))
            .collect();
        // lib 1.1.0 came out 30 days ago and dep 0.2.0 20 days ago: both
        // due, neither overdue on the day they are first found -- the
        // deadline counts from the later of the due day and that day.
        assert_eq!(opened, ["OPENED 1.1.0", "OPENED 0.2.0"]);
        assert!(
            first
                .said
                .iter()
                .all(|said| said.item.deadline == date(2099, 2, 15))
        );
        assert_eq!(first.open, 2);
        assert!(!first.whole());
        assert_eq!(
            first.lines().last().map(String::as_str),
            Some(
                "UNREAD\tgit https://git.example/protocols: never read; \
                 \"https://git.example/protocols could not be read: not served\""
            )
        );
        let kept = std::fs::read_to_string(state.join(READ)).expect("read");
        assert!(
            kept.contains(&format!("{TODAY}\t\"crates.io lib\"\n")),
            "{kept}"
        );
        assert!(
            kept.contains(&format!("{TODAY}\t\"crates.io dep\"\n")),
            "{kept}"
        );
        let second = watch(
            &root,
            &state,
            (&STAND, &Tried),
            now(TODAY),
            PERIOD,
            &no_jobs(),
        )
        .expect("ran");
        assert_eq!(second.said, []);
        // One of the two crates follows 1.1.0: the other's lag is carried
        // into its own item, the day first found and the deadline kept.
        follow(&root, "crates/atomos-a");
        let regrouped = watch(
            &root,
            &state,
            (&STAND, &Tried),
            now(TODAY),
            PERIOD,
            &no_jobs(),
        )
        .expect("ran");
        let said: Vec<(&str, &str)> = regrouped
            .said
            .iter()
            .map(|said| (said.change.word(), said.item.key.directory.as_str()))
            .collect();
        assert_eq!(said, [("OPENED", "crates/atomos-b")]);
        assert_eq!(
            (
                regrouped.said[0].item.found,
                regrouped.said[0].item.deadline
            ),
            (TODAY, date(2099, 2, 15))
        );
        follow(&root, "crates/atomos-b");
        written(&root, &[("Cargo.lock", &lock(&[("dep", "0.2.0")]))]);
        let third = watch(
            &root,
            &state,
            (&STAND, &Tried),
            now(TODAY),
            PERIOD,
            &no_jobs(),
        )
        .expect("ran");
        let closed: Vec<&str> = third.said.iter().map(|said| said.change.word()).collect();
        assert_eq!(closed, ["CLOSED", "CLOSED"]);
        assert_eq!(third.open, 0);
    }

    /// Verifies: REQ-DEP-274, REQ-DEP-292.
    /// Technique: boundary -- a source last read three days before a run
    /// that cannot read it, past its two days: the run's tables are
    /// stamped fresh, and the published table of sources names it stale by
    /// its name, the sources it read read.
    #[test]
    fn a_source_not_read_past_its_lifetime_is_published_stale() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("checkout");
        let state = directory.path().join("state");
        std::fs::create_dir_all(&state).expect("made");
        checkout(&root);
        std::fs::write(
            state.join(READ),
            "2099-01-29\t\"git https://git.example/protocols\"\n",
        )
        .expect("written");
        let report = watch(
            &root,
            &state,
            (&STAND, &Tried),
            now(TODAY),
            PERIOD,
            &no_jobs(),
        )
        .expect("ran");
        assert!(report.lines().iter().any(|line| line.starts_with(
            "STALE\tgit https://git.example/protocols: last read 2099-01-29, past its lifetime"
        )));
        let published = state.join(super::published::PUBLISHED);
        let text = std::fs::read_to_string(published.join(super::published::READ)).expect("read");
        let table = super::published::read_sources(&text).expect("read");
        assert!(!table.stamp.is_stale(now(TODAY)));
        assert_eq!(
            super::published::stale(&table),
            ["git https://git.example/protocols"]
        );
        let row = |source: &str| {
            table
                .rows
                .iter()
                .find(|(_, row)| row[0] == source)
                .map(|(_, row)| [row[1].as_str(), row[2].as_str()])
        };
        assert_eq!(row("crates.io lib"), Some(["2099-02-01", "read"]));
        assert_eq!(row("crates.io dep"), Some(["2099-02-01", "read"]));
        // The items' table of the same run is fresh: what tells the gate
        // the source behind its items is stale is this table alone.
        let items = std::fs::read_to_string(published.join(super::published::ITEMS)).expect("read");
        assert_eq!(
            super::published::read(&items, &super::published::ITEM_FORM)
                .expect("read")
                .stamp,
            table.stamp
        );
    }

    /// Verifies: REQ-DEP-295, REQ-DEP-274.
    /// Technique: scenario -- a checkout whose list pins `libepoxy0`: no
    /// suite read, nothing opened and each suite said unread; a newer
    /// version in Debian's main suite is a routine item of the list,
    /// fourteen days from the day found, while the security suite unread
    /// is said and keeps it, even once the row has moved; read again, the
    /// moved row closes it. Oracle: the coordinator's ruling of 2026-12-30
    /// (block virgltests' review, finding 3) and decision 0147.
    #[test]
    fn a_pinned_host_package_behind_debian_s_suite_is_an_item_of_the_list() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("checkout");
        let state = directory.path().join("state");
        std::fs::create_dir_all(&state).expect("made");
        checkout(&root);
        let row = |version: &str| {
            format!(
                "package\tlibepoxy0\t{version}\teffect\tci/host-setup.sh\tthe drawer of every 3D \
                 screen\n"
            )
        };
        // A run of the watch on a network whose Debian suites are as
        // `debian` says ([`Stand`]).
        let run = |debian| {
            watch(
                &root,
                &state,
                (&Stand { debian }, &Tried),
                now(TODAY),
                PERIOD,
                &no_jobs(),
            )
        };
        written(&root, &[("ci/tools.tsv", &row("1.5.10-2"))]);
        let unread = run(None).expect("ran");
        let opened = unread
            .said
            .iter()
            .filter(|said| said.item.key.directory == "ci/tools.tsv")
            .count();
        let lines = unread.lines();
        let mut suites: Vec<&str> = lines
            .iter()
            .filter_map(|line| line.strip_prefix("UNREAD\tDebian "))
            .filter_map(|line| line.split_once(':'))
            .map(|(suite, _)| suite)
            .collect();
        suites.sort_unstable();
        assert_eq!(
            (opened, suites),
            (0, vec!["trixie", "trixie-security", "trixie-updates"])
        );
        let first = run(Some(false)).expect("ran");
        let item = first
            .said
            .iter()
            .find(|said| said.item.key.directory == "ci/tools.tsv")
            .expect("an item of the list");
        assert_eq!(
            (
                item.change.word(),
                item.item.key.upstream.as_str(),
                item.item.key.release.as_str(),
                item.item.urgency,
                item.item.deadline
            ),
            (
                "OPENED",
                "libepoxy0",
                "1.5.10-3",
                Urgency::Routine,
                date(2099, 2, 15)
            )
        );
        assert!(first.lines().iter().any(|line| line.starts_with(
            "UNREAD\tDebian trixie-security: never read; \"https://security.debian.org/"
        )));
        written(&root, &[("ci/tools.tsv", &row("1.5.10-3"))]);
        let kept = run(Some(false)).expect("ran");
        // What was said of ci/tools.tsv's items: each change and release.
        let of_tools = |said: &[Said]| -> Vec<(String, String)> {
            said.iter()
                .filter(|said| said.item.key.directory == "ci/tools.tsv")
                .map(|said| (said.change.word().to_owned(), said.item.key.release.clone()))
                .collect()
        };
        assert_eq!(of_tools(&kept.said), []);
        let closed = run(Some(true)).expect("ran");
        assert_eq!(
            of_tools(&closed.said),
            [("CLOSED".to_owned(), "1.5.10-3".to_owned())]
        );
        written(&root, &[("ci/tools.tsv", "package\tlibepoxy0\n")]);
        assert!(matches!(run(Some(true)), Err(Error::Tools(_))));
    }

    /// Verifies: REQ-DEP-274.
    /// Technique: fault injection -- a dependency whose index cannot be
    /// asked keeps its item and is said; a crate a lock pins that the index
    /// lists no more (a takedown) is an urgent item due that day.
    #[test]
    fn a_dependency_whose_source_cannot_be_read_keeps_its_items() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("checkout");
        let state = directory.path().join("state");
        std::fs::create_dir_all(&state).expect("made");
        checkout(&root);
        watch(
            &root,
            &state,
            (&STAND, &Tried),
            now(TODAY),
            PERIOD,
            &no_jobs(),
        )
        .expect("ran");
        written(
            &root,
            &[
                (
                    "Cargo.lock",
                    &lock(&[("dep", "0.1.0"), ("listed-nowhere", "1.0.0")]),
                ),
                ("fuzz/Cargo.lock", &lock(&[("unasked", "1.0.0")])),
            ],
        );
        let report = watch(
            &root,
            &state,
            (&STAND, &Tried),
            now(TODAY),
            PERIOD,
            &no_jobs(),
        )
        .expect("ran");
        let said: Vec<(&str, &str, Urgency, Date)> = report
            .said
            .iter()
            .map(|said| {
                (
                    said.change.word(),
                    said.item.key.upstream.as_str(),
                    said.item.urgency,
                    said.item.due,
                )
            })
            .collect();
        assert_eq!(said, [("OPENED", "listed-nowhere", Urgency::Urgent, TODAY)]);
        assert!(report.said[0].item.what.starts_with(
            "listed-nowhere 1.0.0 is pinned, and crates.io's index lists no crate listed-nowhere"
        ));
        assert!(report.lines().iter().any(|line| line
            == "UNREAD\tcrates.io unasked: never read; \"unasked could not be read: not served\""));
        let items = std::fs::read_to_string(state.join(ITEMS)).expect("read");
        assert!(items.contains("\tCargo.lock\tdep\t0.2.0\t"), "{items}");
    }

    /// Verifies: REQ-DEP-271, REQ-DEP-275.
    /// Technique: scenario -- an urgent item the watch opened, said read by
    /// a person through the state, then unread past its two days by a later
    /// run says nothing of reading; a key no item is of, an items file out
    /// of its form and a state with no items file are refused. Oracle: the
    /// coordinator's ruling of 2026-12-30 20:55 on the review of fastlane,
    /// finding 2 (a).
    #[test]
    fn a_person_says_an_item_read_through_the_state() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("checkout");
        let state = directory.path().join("state");
        std::fs::create_dir_all(&state).expect("made");
        checkout(&root);
        written(
            &root,
            &[("Cargo.lock", &lock(&[("listed-nowhere", "1.0.0")]))],
        );
        watch(
            &root,
            &state,
            (&STAND, &Tried),
            now(TODAY),
            PERIOD,
            &no_jobs(),
        )
        .expect("ran");
        let key = super::Key::new(
            "Cargo.lock",
            "listed-nowhere",
            super::dependencies::UNLISTED,
        );
        let item = super::read_item(&state, &key, TODAY).expect("an item");
        assert_eq!((item.urgency, item.read), (Urgency::Urgent, Some(TODAY)));
        let items = std::fs::read_to_string(state.join(ITEMS)).expect("read");
        assert!(
            items.contains(&format!(
                "\topened\t{TODAY}\tsource\tversion\tCargo.lock\tlisted-nowhere\t"
            )),
            "{items}"
        );
        let later = TODAY.checked_add(jiff::Span::new().days(5)).expect("a day");
        let report = watch(
            &root,
            &state,
            (&STAND, &Tried),
            now(later),
            PERIOD,
            &no_jobs(),
        )
        .expect("ran");
        assert!(
            report
                .said
                .iter()
                .all(|said| said.change != super::items::Change::ReadOverdue),
            "{:?}",
            report.said
        );
        let other = super::Key::new("Cargo.lock", "listed-nowhere", "9.9.9");
        assert!(matches!(
            super::read_item(&state, &other, TODAY),
            Err(Error::NoItem(super::items::NoItem(refused))) if refused == other
        ));
        std::fs::write(state.join(ITEMS), "not an item\n").expect("written");
        assert!(matches!(
            super::read_item(&state, &key, TODAY),
            Err(Error::Kept { .. })
        ));
        let empty = directory.path().join("empty");
        std::fs::create_dir_all(&empty).expect("made");
        assert!(matches!(
            super::read_item(&empty, &key, TODAY),
            Err(Error::NoItem(_))
        ));
    }

    /// Verifies: REQ-DEP-274.
    /// Technique: partition -- each record a run cannot read is an error,
    /// never a verdict: a lock gone, a lock that is none, a manifest whose
    /// origin is none, a `.sha256` or `.units` out of form, the public test
    /// collections' table out of form, the items or days kept out of form,
    /// a state that cannot be written, members that cannot be listed, a
    /// place of the published tables that is a file.
    #[test]
    fn a_record_that_cannot_be_read_is_an_error_not_a_verdict() {
        let failed = |change: &dyn Fn(&Path, &Path)| {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let (root, state) = (
                directory.path().join("checkout"),
                directory.path().join("state"),
            );
            std::fs::create_dir_all(&state).expect("made");
            checkout(&root);
            change(&root, &state);
            watch(
                &root,
                &state,
                (&STAND, &Tried),
                now(TODAY),
                PERIOD,
                &no_jobs(),
            )
            .expect_err("no verdict")
        };
        assert!(matches!(
            failed(&|root, _| std::fs::remove_file(root.join("fuzz/Cargo.lock")).expect("removed")),
            Error::Read { .. }
        ));
        assert!(matches!(
            failed(&|root, _| written(root, &[("Cargo.lock", "[[package]")])),
            Error::Lock {
                lock: "Cargo.lock",
                ..
            }
        ));
        assert!(matches!(
            failed(&|root, _| written(root, &[("crates/atomos-x/Cargo.toml", "[package]\n")])),
            Error::Undeclared { .. }
        ));
        assert!(matches!(
            failed(&|root, _| written(root, &[("ci/adopted/lib.sha256", "no digest\n")])),
            Error::Record { .. }
        ));
        assert!(matches!(
            failed(&|root, _| written(root, &[("ci/adopted/lib.units", "a b\n")])),
            Error::Record { .. }
        ));
        assert!(matches!(
            failed(&|root, _| written(root, &[(super::suites::TABLE, "no table\n")])),
            Error::Record { file, .. } if file == super::suites::TABLE
        ));
        assert!(matches!(
            failed(
                &|root, _| std::fs::remove_file(root.join("ci/adopted/lib.sha256"))
                    .expect("removed")
            ),
            Error::Read { .. }
        ));
        assert!(matches!(
            failed(&|_, state| written(state, &[(ITEMS, "x\n")])),
            Error::Kept { .. }
        ));
        assert!(matches!(
            failed(&|_, state| written(state, &[(READ, "x\n")])),
            Error::Kept { .. }
        ));
        // A state no file can be made in: closed to the test's own user.
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes its own state directory to provoke a refusal"
        )]
        let closed = failed(&|_, state| {
            std::fs::set_permissions(state, std::os::unix::fs::PermissionsExt::from_mode(0o500))
                .expect("closed");
        });
        assert!(matches!(closed, Error::Written { .. }));
        assert!(matches!(
            failed(&|_, state| std::fs::create_dir_all(state.join(READ)).expect("made")),
            Error::Read { .. }
        ));
        // A place of the published tables that is a file.
        assert!(matches!(
            failed(&|_, state| written(state, &[(super::published::PUBLISHED, "a file")])),
            Error::Written { path, .. } if path.ends_with(super::published::PUBLISHED)
        ));
        assert!(matches!(
            failed(&|root, _| std::fs::remove_dir_all(root.join("crates")).expect("removed")),
            Error::Manifests(_)
        ));
        let said =
            failed(&|root, _| std::fs::remove_file(root.join("Cargo.lock")).expect("removed"));
        assert!(
            atomos_error::said(&said).contains("Cargo.lock could not be read"),
            "{}",
            atomos_error::said(&said)
        );
    }

    /// Verifies: REQ-DEP-291.
    /// Technique: boundary through the clock the watch is given -- a row of
    /// the register looked at on 2098-12-15 lapses on 2099-02-14: no item
    /// the day before its lead, opened on its first day, overdue the day it
    /// lapses; kept as it was while the register cannot be read; closed
    /// once the row says a new look.
    #[test]
    fn a_look_of_the_register_is_a_date_item_of_the_watch() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("checkout");
        checkout(&root);
        let register = |looked: &str| LOOKED.replace("2099-01-30", looked);
        written(&root, &[(REGISTER, &register("2098-12-15"))]);
        let said = |state: &Path, day: Date| {
            std::fs::create_dir_all(state).expect("made");
            watch(&root, state, (&STAND, &Tried), now(day), PERIOD, &no_jobs())
                .expect("ran")
                .said
                .into_iter()
                .filter(|said| said.item.key.directory == REGISTER)
                .map(|said| {
                    (
                        said.change.word(),
                        said.item.key.release.clone(),
                        said.item.due,
                        said.item.deadline,
                    )
                })
                .collect::<Vec<_>>()
        };
        let early = directory.path().join("early");
        assert_eq!(said(&early, date(2099, 1, 30)), []);
        let state = directory.path().join("state");
        let opened = (
            "OPENED",
            "2099-02-14".to_owned(),
            date(2099, 1, 31),
            date(2099, 2, 13),
        );
        assert_eq!(
            said(&state, date(2099, 1, 31)),
            std::slice::from_ref(&opened)
        );
        assert_eq!(said(&early, date(2099, 1, 31)), [opened]);
        assert_eq!(said(&state, date(2099, 2, 13)), []);
        assert_eq!(
            said(&state, date(2099, 2, 14)),
            [(
                "OVERDUE",
                "2099-02-14".to_owned(),
                date(2099, 1, 31),
                date(2099, 2, 13)
            )]
        );
        written(&root, &[(REGISTER, "# Performance\n")]);
        assert_eq!(said(&state, date(2099, 2, 15)), []);
        let kept = std::fs::read_to_string(state.join(ITEMS)).expect("read");
        assert!(
            kept.contains("\tdate\tdocs/planning/performance.md\t"),
            "{kept}"
        );
        written(&root, &[(REGISTER, &register("2099-02-15"))]);
        assert_eq!(
            said(&state, date(2099, 2, 15))
                .into_iter()
                .map(|(word, ..)| word)
                .collect::<Vec<_>>(),
            ["CLOSED"]
        );
    }

    /// The checkout at `root` made to follow `lib` 1.0.0 as the stand-in
    /// crates.io serves it, the generated crate taken out: the server's
    /// address, and what it is asked.
    fn served_world(root: &Path) -> (String, super::upstreams::tests::Asked) {
        use atomos_archive::tar::Header;

        use super::archive::tests::file;
        use super::upstreams::tests::{packed, served};
        checkout(root);
        std::fs::remove_dir_all(root.join("crates/atomos-p")).expect("removed");
        let (followed, followed_sum) = packed(&[
            (Header::directory(b"lib-1.0.0/"), b""),
            file("lib-1.0.0/src/a.rs", b"fn a() {}\n"),
        ]);
        let (newer, newer_sum) = packed(&[
            (Header::directory(b"lib-1.1.0/"), b""),
            file("lib-1.1.0/src/a.rs", b"fn b() {}\n"),
        ]);
        for manifest in ["crates/atomos-a/Cargo.toml", "crates/atomos-b/Cargo.toml"] {
            let text = std::fs::read_to_string(root.join(manifest))
                .expect("read")
                .replace(&"a".repeat(64), &followed_sum);
            written(root, &[(manifest, &text)]);
        }
        written(
            root,
            &[(
                "ci/adopted/lib.sha256",
                &format!(
                    "{}  src/a.rs\n",
                    atomos_ci::digest::of_bytes(b"fn a() {}\n")
                ),
            )],
        );
        let line = |name: &str, version: &str, checksum: &str| {
            format!(
                "{{\"name\":\"{name}\",\"vers\":\"{version}\",\"cksum\":\"{checksum}\",\"yanked\":false,\"pubtime\":\"2099-01-01T00:00:00Z\"}}\n"
            )
        };
        served(
            [
                (
                    "/3/l/lib".to_owned(),
                    (
                        200,
                        format!(
                            "{}{}",
                            line("lib", "1.0.0", &followed_sum),
                            line("lib", "1.1.0", &newer_sum)
                        )
                        .into_bytes(),
                    ),
                ),
                (
                    "/3/d/dep".to_owned(),
                    (200, line("dep", "0.1.0", &"0".repeat(64)).into_bytes()),
                ),
                ("/crates/lib/lib-1.0.0.crate".to_owned(), (200, followed)),
                ("/crates/lib/lib-1.1.0.crate".to_owned(), (200, newer)),
            ]
            .into(),
        )
    }

    /// Verifies: REQ-DEP-294.
    /// Technique: scenario -- the watch over the network as the job reads
    /// it, against the test's own crates.io: a first run fetches the
    /// `.crate` of the release followed and of the newer one and opens the
    /// newer one's item; a second against the same world fetches no
    /// archive, asks the index by what it kept, says no change and leaves
    /// the first run's items open as they were.
    #[test]
    fn a_second_run_against_an_unchanged_world_fetches_no_archive() {
        use super::upstreams::Network;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (root, state) = (
            directory.path().join("checkout"),
            directory.path().join("state"),
        );
        let (address, asked) = served_world(&root);
        let downloads = format!("{address}/crates/");
        let ran = || {
            let network = Network::new(&address, &downloads, &state).expect("ready");
            let report = watch(
                &root,
                &state,
                (&network, &Tried),
                now(TODAY),
                PERIOD,
                &no_jobs(),
            )
            .expect("ran");
            assert!(report.whole(), "{:?}", report.lines());
            network.ended(true).expect("ended");
            let items = std::fs::read_to_string(state.join(ITEMS)).expect("read");
            let mut fetched: Vec<String> = std::mem::take(&mut *asked.lock().expect("asked"))
                .into_iter()
                .filter(|(path, _)| {
                    Path::new(path)
                        .extension()
                        .is_some_and(|ending| ending.eq_ignore_ascii_case("crate"))
                })
                .map(|(path, _)| path)
                .collect();
            fetched.sort();
            (report, items, fetched)
        };
        let (first, items, fetched) = ran();
        assert_eq!(
            first
                .said
                .iter()
                .map(|said| format!("{} {}", said.change.word(), said.item.key.release))
                .collect::<Vec<_>>(),
            ["OPENED 1.1.0"]
        );
        assert_eq!(
            fetched,
            ["/crates/lib/lib-1.0.0.crate", "/crates/lib/lib-1.1.0.crate"]
        );
        let (second, kept, fetched) = ran();
        assert_eq!((second.said, second.open), (Vec::new(), first.open));
        assert_eq!(fetched, Vec::<String>::new());
        assert_eq!(kept, items);
        let published = std::fs::read_to_string(
            state
                .join(super::published::PUBLISHED)
                .join(super::published::ITEMS),
        )
        .expect("published");
        let table = super::published::read(&published, &super::published::ITEM_FORM).expect("read");
        assert_eq!(table.rows.len(), second.published);
        let mode = |path: &Path| {
            std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(path).expect("there").permissions(),
            ) & 0o777
        };
        assert_eq!(mode(&state.join(ITEMS)), 0o600);
        // The one comparison of lib's records passed, kept for the next
        // run, which took it as passed and kept it again.
        let compared = state.join(super::comparison::COMPARED);
        assert_eq!(mode(&compared), 0o600);
        assert_eq!(
            std::fs::read_to_string(&compared)
                .expect("read")
                .lines()
                .filter(|line| !line.starts_with('#'))
                .count(),
            1
        );
        assert_eq!(
            mode(
                &state
                    .join(super::published::PUBLISHED)
                    .join(super::published::ITEMS)
            ),
            0o644
        );
    }

    /// Verifies: REQ-DEP-274.
    /// Technique: scenario -- the job's run over a checkout that follows
    /// nothing and pins nothing: no source asked, nothing unread; and one
    /// whose state's place cannot be made, refused.
    #[test]
    fn the_job_s_run_makes_its_state_beneath_the_home() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("checkout");
        written(
            &root,
            &[
                ("crates/.keep", ""),
                ("ci/generated.tsv", ""),
                ("Cargo.lock", "version = 4\n"),
                ("fuzz/Cargo.lock", "version = 4\n"),
                (REGISTER, LOOKED),
                (super::suites::TABLE, &collections(&[])),
            ],
        );
        written(&root, &MODULE);
        let home = directory.path().join("home");
        // The watch's own machine's jobs not read -- its name not had --:
        // said, and failed; nothing judged of any job.
        let nowhere = nowhere(directory.path());
        let report = run(&root, &home, &nowhere, now(TODAY), PERIOD).expect("ran");
        assert!(!report.whole());
        assert_eq!(report.lines().len(), 1);
        assert!(
            report.lines()[0].starts_with("UNREAD\tjobs of the-watch-s-machine: never read; "),
            "{:?}",
            report.lines()
        );
        assert_eq!(report.said, []);
        assert!(home.join(super::STATE).join(super::REPOSITORIES).is_dir());
        written(directory.path(), &[("plain", "")]);
        assert!(matches!(
            run(
                &root,
                &directory.path().join("plain"),
                &nowhere,
                now(TODAY),
                PERIOD
            ),
            Err(Error::Unprepared(_))
        ));
    }

    /// Verifies: REQ-DEP-274.
    /// Technique: scenario -- the program as the scheduled job starts it:
    /// over a checkout that follows nothing it reads nothing and passes; a
    /// command line that is not one home is misused; a checkout that cannot
    /// be read fails; a report with a source not read fails.
    /// Oracle: specification (decision 0125 section 6; decision 0147: never
    /// a silent pass on a source not read).
    #[test]
    fn the_program_fails_on_a_source_not_read_and_on_a_misused_line() {
        let (output, _kept) = Output::kept(false);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("checkout");
        a_checkout_of_dated_facts_alone(&root);
        schedule_code(&root);
        let home = directory.path().join("home");
        let named = vec![home.to_str().expect("a path in UTF-8").to_owned()];
        assert_eq!(
            super::main(&[], &root, &Bare, now(TODAY), &output),
            ExitCode::from(atomos_ci::task::USAGE)
        );
        assert_eq!(
            super::main(&named, &root, &Bare, now(TODAY), &output),
            ExitCode::SUCCESS
        );
        assert!(home.join(super::STATE).join(ITEMS).exists());
        assert_eq!(
            super::main(
                &named,
                &directory.path().join("none"),
                &Bare,
                now(TODAY),
                &output
            ),
            ExitCode::FAILURE
        );
        // The watch's own machine's jobs unread: a source not read.
        assert_eq!(
            super::main(
                &named,
                &root,
                &nowhere(directory.path()),
                now(TODAY),
                &output
            ),
            ExitCode::FAILURE
        );
        let unread = super::Report {
            said: Vec::new(),
            readings: vec![super::items::Reading::Unread {
                source: "crates.io lib".to_owned(),
                why: "lib could not be read: timed out".to_owned(),
                last: None,
            }],
            open: 0,
            published: 0,
            lag: Vec::new(),
        };
        assert!(matches!(
            super::told(&unread, &output),
            Err(super::Failed::SourcesUnread { count: 1 })
        ));
    }

    /// Verifies: REQ-DEP-271, REQ-DEP-275.
    /// Technique: scenario -- the program as `cargo xtask component
    /// confirm` starts it: an item the watch does not keep said read, then
    /// one it keeps, then a line of the item's words short.
    /// Oracle: the coordinator's ruling of 2026-12-30 20:55 on the review of
    /// fastlane, finding 2 (a) -- an urgent item is said read by a person,
    /// the day kept in the watch's own state, and a key no item is of
    /// fails, named.
    #[test]
    fn an_item_is_said_read_in_the_watch_s_state() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let home = directory.path().join("home");
        let named = |words: &[&str]| -> Vec<String> {
            ["read-item", home.to_str().expect("a path in UTF-8")]
                .iter()
                .chain(words)
                .map(|word| (*word).to_owned())
                .collect()
        };
        let item = named(&["Cargo.lock", "syn", "2.0.1"]);
        let (output, kept) = Output::kept(false);
        assert_eq!(
            super::main(&item, directory.path(), &Bare, now(TODAY), &output),
            ExitCode::FAILURE
        );
        assert_eq!(
            super::main(
                &named(&["Cargo.lock", "syn"]),
                directory.path(),
                &Bare,
                now(TODAY),
                &output
            ),
            ExitCode::from(atomos_ci::task::USAGE)
        );
        drop(output);
        assert!(
            kept.status()
                .contains("the upstream watch keeps no item of Cargo.lock syn 2.0.1"),
            "{}",
            kept.status()
        );
        let items = home.join(super::STATE).join(ITEMS);
        std::fs::create_dir_all(items.parent().expect("a directory")).expect("made");
        std::fs::write(
            &items,
            "2099-01-10\t2099-01-10\t2099-01-12\t2099-01-12\turgent\topened\t-\tsource\tversion\t\
             Cargo.lock\tsyn\t2.0.1\t\"w\"\n",
        )
        .expect("written");
        let (output, kept) = Output::kept(false);
        assert_eq!(
            super::main(&item, directory.path(), &Bare, now(TODAY), &output),
            ExitCode::SUCCESS
        );
        drop(output);
        assert!(
            kept.answered()
                .contains("Cargo.lock syn 2.0.1: said read on 2099-02-01"),
            "{}",
            kept.answered()
        );
        let kept = std::fs::read_to_string(&items).expect("read");
        assert!(
            kept.contains(
                "\turgent\topened\t2099-02-01\tsource\tversion\tCargo.lock\tsyn\t2.0.1\t\"w\"\n"
            ),
            "{kept}"
        );
    }

    /// The watch's own machine's reading as the test laid it in `own`, as
    /// the watch takes it as it runs: none where the test laid none.
    fn own_reading(
        own: &Path,
    ) -> Result<atomos_ci::liveness::reading::Reading, atomos_ci::liveness::reading::Untaken> {
        use atomos_ci::liveness::reading::{READING, Unasked, Untaken, read};
        let file = own.join(READING);
        std::fs::read_to_string(&file)
            .map(|text| read(&text).expect("a reading"))
            .map_err(|error| {
                Untaken::Unasked(Unasked {
                    asked: file.display().to_string(),
                    why: atomos_error::said(&error),
                })
            })
    }

    /// Beneath `directory`, a checkout that holds the schedule's code as
    /// this program was built from it and watches nothing but its dated
    /// facts, none near its lead, the watch's
    /// state, and the state the watch's machine keeps its reading in: their
    /// paths.
    fn scheduled(directory: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let root = directory.join("checkout");
        let state = directory.join("state");
        let own = directory.join("own");
        std::fs::create_dir_all(&own).expect("made");
        std::fs::create_dir_all(&state).expect("made");
        a_checkout_of_dated_facts_alone(&root);
        schedule_code(&root);
        (root, state, own)
    }

    /// Verifies: REQ-CI-6242. Technique: state-transition -- a job's item
    /// open on the watch's machine; its reading gone: the item kept, not
    /// closed, and the reading said unread.
    #[test]
    fn a_machine_whose_reading_is_gone_keeps_its_items() {
        use atomos_ci::liveness::reading::written as reading_written;

        use super::liveness;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (root, state, own) = scheduled(directory.path());
        let now = now(TODAY);
        let reading = own.join(atomos_ci::liveness::reading::READING);
        std::fs::write(&reading, reading_written(&router_reading(now, false, None)))
            .expect("written");
        let first = watch(
            &root,
            &state,
            (&STAND, &Tried),
            now,
            PERIOD,
            &liveness::gathered(&state, own_reading(&own), now),
        )
        .expect("ran");
        assert!(
            first
                .said
                .iter()
                .any(|said| said.item.key.upstream == "sanitizers"),
            "{:?}",
            first.said
        );
        std::fs::remove_file(&reading).expect("removed");
        let gone = watch(
            &root,
            &state,
            (&STAND, &Tried),
            now,
            PERIOD,
            &liveness::gathered(&state, own_reading(&own), now),
        )
        .expect("ran");
        assert_eq!(gone.said, []);
        assert_eq!(gone.open, first.open);
        assert!(!gone.whole());
        // Another machine's reading pulled: read under its own name.
        let pulled = atomos_ci::liveness::reading::Reading {
            machine: "atomos-build4".to_owned(),
            ..router_reading(now, true, None)
        };
        written(
            &state,
            &[("readings/atomos-build4.tsv", &reading_written(&pulled))],
        );
        let both = watch(
            &root,
            &state,
            (&STAND, &Tried),
            now,
            PERIOD,
            &liveness::gathered(&state, own_reading(&own), now),
        )
        .expect("ran");
        assert!(
            !both
                .lines()
                .iter()
                .any(|line| line.contains("jobs of atomos-build4")),
            "{:?}",
            both.lines()
        );
        // No room for the readings judged: the run fails, saying where.
        std::fs::remove_dir_all(state.join(liveness::JUDGED)).expect("removed");
        std::fs::write(state.join(liveness::JUDGED), "").expect("written");
        assert!(matches!(
            watch(
                &root,
                &state,
                (&STAND, &Tried),
                now,
                PERIOD,
                &liveness::gathered(&state, own_reading(&own), now)
            ),
            Err(Error::Written { .. })
        ));
    }

    /// The checkout at `root` made a repository of one commit, as `develop`
    /// is: the commit's name, abbreviated to eight digits.
    fn committed(root: &Path) -> String {
        atomos_testkit::repository::made(root, &[]);
        let committed = atomos_testkit::run::Run::new("git")
            .args([
                "-c",
                "user.name=breaker",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "--quiet",
                "--allow-empty",
                "--message",
                "develop",
            ])
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_WORK_TREE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("git runs");
        assert!(committed.status.success(), "{committed:?}");
        atomos_ci::liveness::results::line_of(root).expect("the line")[0]
            .commit
            .get(..8)
            .expect("a name")
            .to_owned()
    }

    /// The router's reading of its jobs at `now`: every job of the router's
    /// VM installed and good, the sanitizers' never run unless
    /// `sanitizers_good`; the fuzzing job's campaigns of no good result,
    /// but one over `fuzzed` where it is named.
    fn router_reading(
        now: jiff::Timestamp,
        sanitizers_good: bool,
        fuzzed: Option<&str>,
    ) -> atomos_ci::liveness::reading::Reading {
        use atomos_ci::liveness::reading::{Seen, Unit};
        use atomos_ci::liveness::results::Produced;
        let good_end = atomos_ci::liveness::ends::End {
            at: now,
            result: "success".to_owned(),
            exit: "exited".to_owned(),
            status: "0".to_owned(),
            invocation: None,
            said: atomos_ci::liveness::ends::Said::Nothing,
        };
        let installed = Unit {
            load: "loaded".to_owned(),
            enabled: "enabled".to_owned(),
            active: "active".to_owned(),
            result: "success".to_owned(),
            restarts: 0,
        };
        let seen = |job: &atomos_ci::schedule::Job| {
            let good = job.name != "sanitizers" || sanitizers_good;
            let here = job.place == atomos_ci::schedule::Place::RouterVm;
            let unit = |unit: Unit| if here { unit } else { Unit::absent() };
            Seen {
                job: job.name.to_owned(),
                service: unit(installed.clone()),
                timer: unit(Unit {
                    result: "-".to_owned(),
                    ..installed.clone()
                }),
                good: (here && good).then_some(now),
                ended: (here && good).then(|| good_end.clone()),
                produced: Produced {
                    newest: None,
                    good: if job.name == "fuzzing" {
                        fuzzed.map(|revision| (now, revision.to_owned()))
                    } else {
                        (here && good).then(|| (now, "0123abcd".to_owned()))
                    },
                },
            }
        };
        atomos_ci::liveness::reading::Reading {
            machine: "router".to_owned(),
            read: now,
            code: atomos_ci::liveness::reading::own_code(),
            jobs: atomos_ci::schedule::JOBS
                .iter()
                .copied()
                .map(seen)
                .collect(),
        }
    }

    /// Verifies: REQ-CI-6242. Technique: scenario through the watch -- a
    /// checkout that holds the schedule's code as this program was built
    /// from it, and the watch's machine's reading of its jobs, every job of
    /// its place installed but one, which never ran: one liveness item
    /// opened and said, the reading kept as judged; the next run says
    /// nothing new; the job good, the item closes. A pulled reading of a
    /// machine out of its form is said unread, and fails the run.
    #[test]
    fn the_watch_judges_the_jobs_liveness_and_says_each_item_once() {
        use atomos_ci::liveness::reading::written as reading_written;

        use super::liveness;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (root, state, own) = scheduled(directory.path());
        let now = now(TODAY);
        std::fs::write(
            own.join("reading.tsv"),
            reading_written(&router_reading(now, false, None)),
        )
        .expect("written");
        let jobs = liveness::gathered(&state, own_reading(&own), now);
        assert_eq!(jobs.unread, std::collections::BTreeMap::new());
        // The watch run again over the reading the watch's machine keeps.
        let rewatched = || {
            watch(
                &root,
                &state,
                (&STAND, &Tried),
                now,
                PERIOD,
                &liveness::gathered(&state, own_reading(&own), now),
            )
        };
        let first = watch(&root, &state, (&STAND, &Tried), now, PERIOD, &jobs).expect("ran");
        let said: Vec<(&str, &str, &str)> = first
            .said
            .iter()
            .map(|said| {
                (
                    said.change.word(),
                    said.item.key.directory.as_str(),
                    said.item.key.upstream.as_str(),
                )
            })
            .collect();
        // The router holds no build machine's job: the release VM's and the
        // guard's are not read, and the idle class has no machine read.
        assert!(
            said.contains(&("OPENED", "router", "sanitizers")),
            "{said:?}"
        );
        assert!(
            said.contains(&("OPENED", "atomos-build4", "budgets-judged")),
            "{said:?}"
        );
        assert!(
            said.contains(&("OPENED", "every-machine-read", "mutation")),
            "{said:?}"
        );
        assert!(
            first
                .said
                .iter()
                .any(|said| said.item.what.starts_with("it has no run on record; ")),
            "{:?}",
            first.said
        );
        assert!(first.whole(), "{:?}", first.lines());
        assert!(state.join("judged/router.tsv").is_file());
        let again = watch(&root, &state, (&STAND, &Tried), now, PERIOD, &jobs).expect("ran");
        assert_eq!(again.said, []);
        // A campaign good by its record is held to the checkout's line:
        // none to read, the run fails; read, it is develop's newest.
        std::fs::write(
            own.join("reading.tsv"),
            reading_written(&router_reading(now, true, Some("0123abcd"))),
        )
        .expect("written");
        assert!(matches!(rewatched(), Err(Error::Line(_))));
        let newest = committed(&root);
        std::fs::write(
            own.join("reading.tsv"),
            reading_written(&router_reading(now, true, Some(&newest))),
        )
        .expect("written");
        let good = rewatched().expect("ran");
        assert_eq!(
            good.said
                .iter()
                .map(|said| (said.change.word(), said.item.key.upstream.as_str()))
                .collect::<Vec<_>>(),
            [("CLOSED", "fuzzing"), ("CLOSED", "sanitizers")]
        );
        // A pulled reading out of its form: said, its machine unjudged.
        written(&state, &[("readings/atomos-build4.tsv", "x\n")]);
        let unread = rewatched().expect("ran");
        assert!(!unread.whole());
        assert!(
            unread
                .lines()
                .iter()
                .any(|line| line.starts_with("UNREAD\tjobs of atomos-build4: never read; ")),
            "{:?}",
            unread.lines()
        );
        assert_eq!(unread.said, []);
    }
}
