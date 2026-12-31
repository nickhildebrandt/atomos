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
//! `Cargo.lock` or `fuzz/Cargo.lock` pins ([`dependencies`]). When each is
//! due is the intake's rule ([`atomos_intake::rule::due`]): a release taken
//! a week after it came out -- where a line it changes speaks of security
//! too, for that is the project's own word, which opens no fast lane (rule
//! 2 as amended 2026-12-30): such an item is urgent, opened and said the
//! day it is first found. Its deadline is [`items::ROUTINE_DAYS`], or
//! [`items::URGENT_DAYS`] where urgent, after the later of its due day and
//! the day first found.
//!
//! The items and the day each source was last read are kept in the job's
//! state, `~/.local/state/atomos-watch/` ([`items`]); each change of an item
//! is said once, a line each, for the coordination's attention log. A
//! source that could not be read is said each run, with the day it was
//! last read, and stale past its lifetime (decision 0147): the job then
//! fails, never a silent pass, and the items of that source are kept as
//! they were.
//!
//! A release's `.crate` and a revision's files are read from their
//! archives in memory, within bounds, by atomos's own tar reader
//! ([`archive`]): no member of a foreign archive is ever laid on disk.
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
pub mod dependencies;
pub mod feeds;
pub mod items;
pub mod survey;
pub mod upstreams;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_cargo_workspace::origin::{self, Kind, Source};
use atomos_conformance::origin::{KEPT, Mapped, sums, units};
use atomos_output::Output;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use jiff::civil::Date;

use items::{Found, Key, Reading, Said};
use survey::Watched;
use upstreams::Upstreams;

/// The job's state beneath the person's home: its items, the days its
/// sources were read, and the repositories it keeps.
pub const STATE: &str = ".local/state/atomos-watch";

/// The items file in the state.
pub const ITEMS: &str = "items.tsv";

/// The file of the days the sources were read, in the state.
pub const READ: &str = "read.tsv";

/// The repositories' bare clones, in the state.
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
/// no more, an urgent item; or why its source could not be read.
fn dependency(
    upstreams: &dyn Upstreams,
    name: &str,
    versions: &BTreeMap<String, BTreeSet<&'static str>>,
    today: Date,
) -> Result<Vec<Found>, upstreams::Unread> {
    match upstreams.index(name)? {
        Some(entries) => dependencies::behind(name, versions, &entries, today)
            .map_err(upstreams::unread_by(name)),
        None => Ok(vec![dependencies::unlisted(name, versions, today)]),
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

/// The watch run over the checkout at `root`, reading through
/// `upstreams` on `today`, its items and the days its sources were read
/// kept in `state`: what it said.
///
/// # Errors
///
/// [`Error`]: the checkout, or what the state keeps, could not be read, or
/// the state could not be written.
pub fn watch(
    root: &Path,
    state: &Path,
    upstreams: &dyn Upstreams,
    today: Date,
) -> Result<Report, Error> {
    let watched = watched(root)?;
    let mut locks = Vec::new();
    for lock in dependencies::LOCKS {
        locks.push((lock, read(root, lock)?));
    }
    let pinned =
        dependencies::pinned(&locks).map_err(|(lock, error)| Error::Lock { lock, error })?;
    let mut current = Vec::new();
    let mut unread_crates = BTreeSet::new();
    let mut read_sources = BTreeSet::new();
    let mut unread_sources: BTreeMap<String, String> = BTreeMap::new();
    for one in &watched {
        let surveyed = survey::survey(one, upstreams, today);
        current.extend(surveyed.found);
        if let Some(unread) = surveyed.unread {
            unread_crates.insert((one.directory.clone(), one.name.clone()));
            unread_sources.insert(one.source_name(), atomos_error::said(&unread));
        } else {
            read_sources.insert(one.source_name());
        }
    }
    for (name, versions) in &pinned {
        let source = format!("crates.io {name}");
        let directories: BTreeSet<&str> = versions.values().flatten().copied().collect();
        match dependency(upstreams, name, versions, today) {
            Ok(found) => {
                current.extend(found);
                read_sources.insert(source);
            }
            Err(unread) => {
                for directory in directories {
                    unread_crates.insert((directory.to_owned(), name.clone()));
                }
                unread_sources.insert(source, said_whole(unread));
            }
        }
    }
    // A source read for one crate and not for another is unread.
    let read_sources: BTreeSet<String> = read_sources
        .into_iter()
        .filter(|source| !unread_sources.contains_key(source))
        .collect();
    let items_path = state.join(ITEMS);
    let previous = match read_if_there(state, ITEMS)? {
        Some(text) => items::read(&text).map_err(|error| Error::Kept {
            path: items_path.clone(),
            error,
        })?,
        None => BTreeMap::new(),
    };
    // Reached where each lock or crate the item names has: a lock by its
    // pins, a crate by what it follows now, by its kind's rule -- however
    // the crates that follow the upstream are grouped now; a crate that
    // follows it no longer has.
    let reached = |key: &Key| {
        key.directory.split(" and ").all(|part| {
            if dependencies::LOCKS.contains(&part) {
                return dependencies::reached(&pinned, &key.upstream, &key.release);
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
    };
    let unread_previous: BTreeSet<(String, String)> = previous
        .keys()
        .map(Key::crate_of)
        .filter(|(directory, name)| {
            unread_crates.contains(&(directory.clone(), name.clone()))
                || directory
                    .split(" and ")
                    .any(|lock| unread_crates.contains(&(lock.to_owned(), name.clone())))
        })
        .collect();
    let (kept, said) = items::merge(&previous, current, &unread_previous, reached, today);
    let read_path = state.join(READ);
    let last = match read_if_there(state, READ)? {
        Some(text) => items::read_readings(&text).map_err(|error| Error::Kept {
            path: read_path.clone(),
            error,
        })?,
        None => BTreeMap::new(),
    };
    let (days, readings) = items::readings(&last, &read_sources, &unread_sources, today);
    write(&items_path, &items::written(&kept))?;
    write(&read_path, &items::written_readings(&days))?;
    Ok(Report {
        said,
        readings,
        open: kept.len(),
    })
}

/// `text` written to `path` whole, synced before it is named: a reader sees
/// the file before or after, never between.
fn write(path: &Path, text: &str) -> Result<(), Error> {
    replace(
        path,
        Attributes::mode(0o644),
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
    write(&items_path, &items::written(&ordered))?;
    Ok(item)
}

/// The watch run as the scheduled job runs it: over the checkout at
/// `root`, its state beneath `home`, reading the network.
///
/// # Errors
///
/// [`Error`]: as [`watch`], or the state's place could not be made.
pub fn run(root: &Path, home: &Path, today: Date) -> Result<Report, Error> {
    let state = home.join(STATE);
    let network = upstreams::Network::new(
        upstreams::CRATES_INDEX,
        upstreams::CRATES_DOWNLOADS,
        &state.join(REPOSITORIES),
    )?;
    watch(root, &state, &network, today)
}

/// The usage `main` says of a command line it cannot read.
pub const USAGE: &str = "usage: atomos-watch <home> | read-item <home> <directory> <upstream> <release>: the person's home, beneath which the watch keeps its state; started by `cargo xtask schedule run upstream-watch` in the checkout it watches, and by `cargo xtask schedule read-item` to say the item of that crate's directory or lock, upstream and release read today";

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
/// as its one argument: the watch run as [`run`] runs it, `today`, each
/// change of an item and each source not read said, a line each, and how
/// many are open. Fails where the watch could not run or a source was not
/// read (decision 0147: never a silent pass), and with the driver's status
/// of a misused command line ([`atomos_ci::task::USAGE`]) where it is not
/// one path. `read-item`, the home, a crate's directory or lock, an
/// upstream and a release -- what `cargo xtask schedule read-item` starts
/// it with -- says that item read on `today` instead ([`read_item`]), and
/// fails where the watch keeps no such item.
pub fn main(arguments: &[String], root: &Path, today: Date, output: &Output) -> ExitCode {
    match program(arguments, root, today, output) {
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
fn program(arguments: &[String], root: &Path, today: Date, output: &Output) -> Result<(), Failed> {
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
    let report = run(root, Path::new(home), today).map_err(Failed::Unwatched)?;
    told(&report, output)
}

/// What a run of the upstream watch said, said: each change of an item and
/// each source not read, a line each, and how many are open; failed where
/// a source was not read.
fn told(report: &Report, output: &Output) -> Result<(), Failed> {
    for line in report.lines() {
        output.note(&line);
    }
    output.note(&format!(
        "{} change(s) of the upstream watch's items said, {} open",
        report.said.len(),
        report.open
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
    use std::path::Path;
    use std::process::ExitCode;

    use atomos_output::Output;
    use jiff::civil::{Date, date};

    use super::feeds::{Commit, Entry, Tag};
    use super::items::Urgency;
    use super::upstreams::{Files, Unread, Upstreams};
    use super::{Error, ITEMS, READ, run, watch, watched};

    const TODAY: Date = date(2099, 2, 1);

    /// A network that lists crate `lib` at 1.0.0 and 1.1.0 -- the second
    /// changing nothing followed -- a crate `dep` the locks pin at 0.1.0
    /// and 0.2.0, and nothing else: every other question unread.
    struct Stand;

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
                     crates/atomos-p/src/generated/\tcargo xtask generate p\tcrates/atomos-p/x/\tthe code\n\
                     crates/atomos-p/x/pins.yaml\tcargo xtask p update\tthe releases\theld: a check\tthe pins\n\
                     crates/atomos-p/src/generated/two/\tcargo xtask generate p\tcrates/atomos-p/x/\tmore\n\
                     crates/atomos-pq/src/generated/\tcargo xtask generate pq\tcrates/atomos-pq/x/\tanother's\n",
                ),
                ("Cargo.lock", &lock(&[("dep", "0.1.0")])),
                ("fuzz/Cargo.lock", &lock(&[])),
            ],
        );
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
            ["cargo xtask generate p", "cargo xtask p update"]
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
        let first = watch(&root, &state, &Stand, TODAY).expect("ran");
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
        let second = watch(&root, &state, &Stand, TODAY).expect("ran");
        assert_eq!(second.said, []);
        // One of the two crates follows 1.1.0: the other's lag is carried
        // into its own item, the day first found and the deadline kept.
        follow(&root, "crates/atomos-a");
        let regrouped = watch(&root, &state, &Stand, TODAY).expect("ran");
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
        let third = watch(&root, &state, &Stand, TODAY).expect("ran");
        let closed: Vec<&str> = third.said.iter().map(|said| said.change.word()).collect();
        assert_eq!(closed, ["CLOSED", "CLOSED"]);
        assert_eq!(third.open, 0);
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
        watch(&root, &state, &Stand, TODAY).expect("ran");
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
        let report = watch(&root, &state, &Stand, TODAY).expect("ran");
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
        watch(&root, &state, &Stand, TODAY).expect("ran");
        let key = super::Key::new(
            "Cargo.lock",
            "listed-nowhere",
            super::dependencies::UNLISTED,
        );
        let item = super::read_item(&state, &key, TODAY).expect("an item");
        assert_eq!((item.urgency, item.read), (Urgency::Urgent, Some(TODAY)));
        let items = std::fs::read_to_string(state.join(ITEMS)).expect("read");
        assert!(
            items.contains(&format!("\topened\t{TODAY}\tCargo.lock\tlisted-nowhere\t")),
            "{items}"
        );
        let later = TODAY.checked_add(jiff::Span::new().days(5)).expect("a day");
        let report = watch(&root, &state, &Stand, later).expect("ran");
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
    /// origin is none, a `.sha256` or `.units` out of form, the items or
    /// days kept out of form, a state that cannot be written, members that
    /// cannot be listed.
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
            watch(&root, &state, &Stand, TODAY).expect_err("no verdict")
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
        assert!(matches!(
            failed(&|_, state| std::fs::set_permissions(
                state,
                std::os::unix::fs::PermissionsExt::from_mode(0o500)
            )
            .expect("closed")),
            Error::Written { .. }
        ));
        assert!(matches!(
            failed(&|_, state| std::fs::create_dir_all(state.join(READ)).expect("made")),
            Error::Read { .. }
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
            ],
        );
        let home = directory.path().join("home");
        let report = run(&root, &home, TODAY).expect("ran");
        assert!(report.whole());
        assert_eq!(report.said, []);
        assert!(home.join(super::STATE).join(super::REPOSITORIES).is_dir());
        written(directory.path(), &[("plain", "")]);
        assert!(matches!(
            run(&root, &directory.path().join("plain"), TODAY),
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
        written(
            &root,
            &[
                ("crates/.keep", ""),
                ("ci/generated.tsv", ""),
                ("Cargo.lock", "version = 4\n"),
                ("fuzz/Cargo.lock", "version = 4\n"),
            ],
        );
        let home = directory.path().join("home");
        let named = vec![home.to_str().expect("a path in UTF-8").to_owned()];
        assert_eq!(
            super::main(&[], &root, TODAY, &output),
            ExitCode::from(atomos_ci::task::USAGE)
        );
        assert_eq!(
            super::main(&named, &root, TODAY, &output),
            ExitCode::SUCCESS
        );
        assert!(home.join(super::STATE).join(ITEMS).exists());
        assert_eq!(
            super::main(&named, &directory.path().join("none"), TODAY, &output),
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
        };
        assert!(matches!(
            super::told(&unread, &output),
            Err(super::Failed::SourcesUnread { count: 1 })
        ));
    }

    /// Verifies: REQ-DEP-271.
    /// Technique: scenario -- the program as `cargo xtask schedule
    /// read-item` starts it: an item the watch does not keep said read, then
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
            super::main(&item, directory.path(), TODAY, &output),
            ExitCode::FAILURE
        );
        assert_eq!(
            super::main(
                &named(&["Cargo.lock", "syn"]),
                directory.path(),
                TODAY,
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
            "2099-01-10\t2099-01-10\t2099-01-12\t2099-01-12\turgent\topened\t-\tCargo.lock\t\
             syn\t2.0.1\t\"w\"\n",
        )
        .expect("written");
        let (output, kept) = Output::kept(false);
        assert_eq!(
            super::main(&item, directory.path(), TODAY, &output),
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
            kept.contains("\turgent\topened\t2099-02-01\tCargo.lock\tsyn\t2.0.1\t\"w\"\n"),
            "{kept}"
        );
    }
}
