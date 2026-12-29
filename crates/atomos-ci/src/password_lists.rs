// SPDX-License-Identifier: Apache-2.0

//! The lists of compromised passwords built again from their sources
//! (decision 0270, its amendment of 2026-12-23; roadmap M6.30): a job of
//! stage 3's `mechanism` stage.
//!
//! `atomos-password-policy` ships its lists as files of fingerprints, which
//! no reader of a diff can judge, each made by its ignored test
//! `the_shipped_lists_are_built_from_their_sources` from lists published
//! elsewhere, which `data/sources.tsv` pins by their address and SHA-256.
//! Every gate holds the files to that record; only building them again
//! holds the record and the files to the sources. The job does so, from a
//! cache of the sources the machine keeps:
//!
//! - **Held.** Each source and the held-out list the record names is taken
//!   from the cache where its SHA-256 is the one pinned, and is otherwise
//!   fetched again from its HTTPS address beside it, through the one HTTPS
//!   client by the driver's policy ([`crate::fetch`]) -- a redirect followed
//!   to HTTPS alone, any answer but `200` a failure -- and held to the pin
//!   before it takes the cached copy's place; whatever goes wrong
//!   after a fetch began, nothing of it is left. A source that cannot be
//!   fetched, or is fetched with another SHA-256, fails the job: a list
//!   whose sources are gone is no list a release can show to be what it
//!   says, and a skip would let it pass (decision 0270, REQ-CI-607).
//! - **Built.** The test is built, then run by its exact name with
//!   `--ignored`, both with the run's jobserver and saying what they say
//!   into the job's log, the cache named by `ATOMOS_PASSWORD_LISTS`: it
//!   builds every list again and holds it to its file byte for byte, finds
//!   every source password a list can hold on it, and counts the held-out
//!   passwords found against the rate the list's size gives. The job passes
//!   where the test passed and libtest's log of the run names it passed,
//!   and fails where it failed, did not build, or was passed over.
//!
//! The cache is `$XDG_CACHE_HOME/atomos-ci/password-lists`, or
//! `$HOME/.cache/atomos-ci/password-lists` -- as the run's environment,
//! which the job's program inherits, names them; a relative path is no
//! base directory (the XDG Base Directory specification) -- the person's,
//! kept between runs, since a pinned source never changes under its name.
//! One job
//! holds it at a time, by the lock a snapshot's refresh is held with
//! ([`crate::snapshot::adopted::alone`]). `sha256sum` is `ci/tools.tsv`'s
//! row for the stage; the driver chooses no cryptography of its own. A job
//! asked to end ends what it runs -- a fetch within the step it waits in,
//! connecting, the handshake, sending, the answer or the body -- and is
//! cancelled. A run killed outright cleans nothing up, so before it takes
//! the sources, under the lock, a job removes the file a fetch of an
//! earlier run left beside each source's place, and says so in its log.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use atomos_http_agent::policy;
use atomos_https::Client;

use crate::fetch::{Body, Fetch, Unfetched};
use crate::process::{Error, Program};
use crate::replay::Setting;
use crate::run::Outcome;

/// The record of the sources, from the repository's root.
pub const RECORD: &str = "crates/atomos-password-policy/data/sources.tsv";

/// The package whose test builds the lists.
pub const PACKAGE: &str = "atomos-password-policy";

/// Its test program that holds the lists.
pub const PROGRAM: &str = "shipped";

/// The test that builds the lists again from their sources.
pub const TEST: &str = "the_shipped_lists_are_built_from_their_sources";

/// The variable that names the directory of the sources to the test.
pub const VARIABLE: &str = "ATOMOS_PASSWORD_LISTS";

/// The variable that makes the test write the lists and the record anew,
/// which the job never hands on.
pub const BLESS: &str = "ATOMOS_BLESS";

/// The cache's place under the person's cache directory.
pub const CACHE: &str = "atomos-ci/password-lists";

/// libtest's log of the test's run, in the cache: a line `ok <test>` for a
/// test that ran and passed.
pub const TEST_LOG: &str = ".test.log";

/// What every finding of the job cites.
const DECISION: &str = "decision 0270";

/// How long each step may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The cache waited for while another job holds it: a run's job on the
    /// same account, whose sources are kept and whose test took 41.3 s on a
    /// build VM (measurement 0239).
    pub locking: Duration,
    /// One source fetched: Pwdb's ten million, 94 MB, at 1.4 Mbit/s.
    pub fetching: Duration,
    /// The most bytes one source may hold: Pwdb's ten million, the largest,
    /// is 94 MB, and a list of ten times as many is no source of these.
    pub largest: u64,
    /// One source's SHA-256: a second for 100 MB, on any disk.
    pub summing: Duration,
    /// The test's build, in release: the crate and its dependencies, from
    /// nothing. Every bound together, each source fetched and summed twice,
    /// lies below the stage's floor, so that a step that hangs is named by
    /// its own bound first (docs/ci.md, "Every job has a deadline").
    pub building: Duration,
    /// The test's run: 88.8 s on the developer workstation under the load
    /// of other builds (measurement 0239), ten times that on a machine
    /// loaded further.
    pub testing: Duration,
}

/// The job's bounds.
pub const BOUNDS: Bounds = Bounds {
    locking: Duration::from_mins(20),
    fetching: Duration::from_mins(10),
    largest: 1 << 30,
    summing: Duration::from_mins(1),
    building: Duration::from_mins(30),
    testing: Duration::from_mins(15),
};

/// A list the record pins: a source, or the held-out list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Its file's name in the cache, as the test reads it.
    pub name: String,
    /// Its SHA-256, in hexadecimal.
    pub digest: String,
    /// Where it is fetched from.
    pub url: String,
}

/// Why the record names no list to fetch.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unrecorded {
    /// A source's line has fields other than its name, its SHA-256 and its
    /// address.
    #[error(
        "line {line} of {RECORD} is a {kind} of {fields} fields, not of its kind, its name, its \
         SHA-256 and its address"
    )]
    Fields {
        /// The line, counted from one.
        line: usize,
        /// Its kind.
        kind: String,
        /// How many fields it has.
        fields: usize,
    },
    /// A name that is no file's in a directory.
    #[error("line {line} of {RECORD} names {name:?}, which is no file's name in a directory")]
    Name {
        /// The line, counted from one.
        line: usize,
        /// The name.
        name: String,
    },
    /// A SHA-256 that is not 64 lower-case hexadecimal digits.
    #[error("line {line} of {RECORD} pins {digest:?}, which is no SHA-256 in hexadecimal")]
    Digest {
        /// The line, counted from one.
        line: usize,
        /// What it pins.
        digest: String,
    },
    /// An address that is not HTTPS.
    #[error("line {line} of {RECORD} fetches from {url:?}, which is no HTTPS address")]
    Address {
        /// The line, counted from one.
        line: usize,
        /// The address.
        url: String,
    },
    /// No source at all.
    #[error("{RECORD} names no list the lists are built from")]
    Empty,
}

/// The sources and the held-out list `record` pins, in its order: its
/// lines of the kinds `source` and `held-out`, comments, blank lines and
/// the lists built passed over.
///
/// # Errors
///
/// [`Unrecorded`] for the first line of those kinds out of its form, and
/// where there is none.
pub fn sources(record: &str) -> Result<Vec<Source>, Unrecorded> {
    let mut sources = Vec::new();
    for (index, text) in record.lines().enumerate() {
        let line = index + 1;
        let fields: Vec<&str> = text.split('\t').collect();
        let kind = fields.first().copied().unwrap_or_default();
        if !matches!(kind, "source" | "held-out") {
            continue;
        }
        let [_, name, digest, url] = fields[..] else {
            return Err(Unrecorded::Fields {
                line,
                kind: kind.to_owned(),
                fields: fields.len(),
            });
        };
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
            return Err(Unrecorded::Name {
                line,
                name: name.to_owned(),
            });
        }
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Unrecorded::Digest {
                line,
                digest: digest.to_owned(),
            });
        }
        if !url.starts_with("https://") {
            return Err(Unrecorded::Address {
                line,
                url: url.to_owned(),
            });
        }
        sources.push(Source {
            name: name.to_owned(),
            digest: digest.to_owned(),
            url: url.to_owned(),
        });
    }
    if sources.is_empty() {
        return Err(Unrecorded::Empty);
    }
    Ok(sources)
}

/// The cache's directory in the person's cache directory `cache_home`, as
/// `atomos_directories` finds it; None where none is known.
#[must_use]
pub fn cache(cache_home: Result<&Path, atomos_directories::Error>) -> Option<PathBuf> {
    cache_home.ok().map(|directory| directory.join(CACHE))
}

/// The lists of the repository `setting` names built again from their
/// sources in the person's cache, as the job's environment -- the run's,
/// which the driver's own program inherits -- names it; what it did
/// written to `log`: how the job came out.
#[must_use]
pub fn run(setting: &Setting, log: File) -> Outcome {
    let directories = atomos_directories::Directories::of_this_process();
    let place = cache(directories.base(atomos_directories::Base::Cache));
    judged(setting, place.as_deref(), log, BOUNDS)
}

/// The lists built again from their sources in `place`, within `bounds`,
/// what it did written to `log`: how the job came out.
#[must_use]
pub fn judged(setting: &Setting, place: Option<&Path>, mut log: File, bounds: Bounds) -> Outcome {
    let record = match std::fs::read_to_string(setting.root.join(RECORD)) {
        Ok(record) => record,
        Err(error) => {
            return failed(
                &mut log,
                format!(
                    "{RECORD} could not be read, and the lists are built again from what it pins \
                     ({DECISION}): {}",
                    atomos_error::said(&error)
                ),
            );
        }
    };
    let sources = match sources(&record) {
        Ok(sources) => sources,
        Err(error) => {
            return failed(
                &mut log,
                format!("{} ({DECISION})", atomos_error::said(&error)),
            );
        }
    };
    let Some(place) = place else {
        return failed(
            &mut log,
            format!(
                "neither XDG_CACHE_HOME nor HOME names an absolute path, and the sources are kept \
                 in the person's cache ({DECISION})"
            ),
        );
    };
    let locked = std::fs::create_dir_all(place)
        .map_err(|error| atomos_error::said(&error))
        .and_then(|()| {
            crate::snapshot::adopted::alone(place, bounds.locking)
                .map_err(|error| atomos_error::said(&error))
        });
    let _locked = match locked {
        Ok(locked) => locked,
        Err(why) => {
            return failed(
                &mut log,
                format!(
                    "{} could not be held for the sources: {why} ({DECISION})",
                    place.display()
                ),
            );
        }
    };
    let stop = &setting.stop;
    let client = Client::new(policy::DRIVER);
    let fetch = |url: &str, into: &Path| {
        fetched(
            &client,
            &Fetch::new(url, bounds.fetching, bounds.largest).until(stop),
            into,
        )
    };
    let sum = |path: &Path| summed(path, bounds.summing, stop);
    match held(place, &sources, &fetch, &sum) {
        Ok(lines) => {
            for line in lines {
                let _ = writeln!(log, "        {line}");
            }
        }
        Err(Unheld::Cancelled) => return Outcome::Cancelled,
        Err(Unheld::Failed(why)) => return failed(&mut log, format!("{why} ({DECISION})")),
    }
    tested(setting, place, &mut log, bounds)
}

/// Why a step did not do its part: the job was asked to end, or what
/// failed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Unheld {
    /// The job, or the driver, was asked to end, and the step's program
    /// was ended.
    Cancelled,
    /// It failed, so.
    Failed(String),
}

/// What `error`, which ended a program of the job, makes of the step.
fn unheld(error: &Error) -> Unheld {
    if matches!(error, Error::Stopped { .. } | Error::Interrupted { .. }) {
        return Unheld::Cancelled;
    }
    Unheld::Failed(atomos_error::said(error))
}

/// `fetch` made through `client` into `into`: its body, where the source's
/// server answers `200`; any other answer, a failure that names it.
fn fetched(client: &Client, fetch: &Fetch<'_>, into: &Path) -> Result<(), Unheld> {
    match crate::fetch::fetched(client, fetch, Body::File(into)) {
        Ok(fetched) if fetched.held() => Ok(()),
        Ok(fetched) => Err(Unheld::Failed(format!(
            "the server answered {}",
            fetched.status
        ))),
        Err(Unfetched::Stopped) => Err(Unheld::Cancelled),
        Err(error) => Err(Unheld::Failed(atomos_error::said(&error))),
    }
}

/// The SHA-256 of the file at `path`, as `sha256sum` says it, within
/// `within` and until `stop`.
fn summed(path: &Path, within: Duration, stop: &Arc<AtomicBool>) -> Result<String, Unheld> {
    let said = Program::new("sha256sum")
        .arg("--")
        .arg(path)
        .until(Arc::clone(stop))
        .output(within)
        .map_err(|error| unheld(&error))?;
    let output = String::from_utf8_lossy(&said.output);
    match output.split_once("  ") {
        Some((digest, _)) if said.exit.success() => Ok(digest.to_owned()),
        _ => Err(Unheld::Failed(format!(
            "sha256sum ended with status {} and said no sum of {}: {}",
            said.exit.status(),
            path.display(),
            String::from_utf8_lossy(&said.errors).trim()
        ))),
    }
}

/// Each of `sources` in `place`, made where it is not: taken where `sum`
/// gives its digest, fetched by `fetch` beside it and put in its place
/// once `sum` gives the fetched file the digest, nothing of a fetch left
/// where any of that fails. What was done, a line a source; or why a
/// source is not held.
///
/// A run killed while it fetched -- by `SIGKILL`, a power cut -- cannot
/// remove its fetch: each source's, of this job's own naming, is removed
/// first, under the lock that says no other run writes one.
fn held(
    place: &Path,
    sources: &[Source],
    fetch: &dyn Fn(&str, &Path) -> Result<(), Unheld>,
    sum: &dyn Fn(&Path) -> Result<String, Unheld>,
) -> Result<Vec<String>, Unheld> {
    let mut lines = Vec::new();
    for source in sources {
        let left = fetching_of(place, source);
        match std::fs::remove_file(&left) {
            Ok(()) => lines.push(format!(
                "{}: removed the fetch a run before left, .{}.fetching",
                source.name, source.name
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Unheld::Failed(format!(
                    "{} could not be removed: {}",
                    left.display(),
                    atomos_error::said(&error)
                )));
            }
        }
    }
    for source in sources {
        let path = place.join(&source.name);
        let mut how = format!("fetched from {}", source.url);
        if path.is_file() {
            if sum(&path)? == source.digest {
                lines.push(format!("{}: kept, its SHA-256 the one pinned", source.name));
                continue;
            }
            how = format!(
                "fetched again from {}, as the copy kept had another SHA-256",
                source.url
            );
        }
        let fetching = fetching_of(place, source);
        let taken = fetch(&source.url, &fetching)
            .map_err(|unheld| match unheld {
                Unheld::Failed(why) => Unheld::Failed(format!(
                    "{} could not be fetched from {}: {why}",
                    source.name, source.url
                )),
                Unheld::Cancelled => Unheld::Cancelled,
            })
            .and_then(|()| sum(&fetching))
            .and_then(|digest| {
                if digest == source.digest {
                    return Ok(());
                }
                Err(Unheld::Failed(format!(
                    "{}, fetched from {}, has the SHA-256 {digest}, and {RECORD} pins {}",
                    source.name, source.url, source.digest
                )))
            })
            .and_then(|()| {
                atomos_syscall_process::replacement::moved(
                    atomos_syscall_process::replacement::Name::path(&fetching),
                    atomos_syscall_process::replacement::Name::path(&path),
                    atomos_syscall_process::replacement::Existing::Replaced,
                )
                .map_err(|error| {
                    Unheld::Failed(format!(
                        "{} could not be put in its place: {}",
                        path.display(),
                        atomos_error::said(&error)
                    ))
                })
            });
        if let Err(unheld) = taken {
            let _ = std::fs::remove_file(&fetching);
            return Err(unheld);
        }
        lines.push(format!("{}: {how}", source.name));
    }
    Ok(lines)
}

/// Where `source` is fetched to in `place`, beside its own place: the
/// one name a fetch of this job's has.
fn fetching_of(place: &Path, source: &Source) -> PathBuf {
    place.join(format!(".{}.fetching", source.name))
}

/// The test built and then run by its name over the sources in `place`,
/// both with the run's jobserver and within `bounds`, what each said
/// written to `log`: how the job came out.
fn tested(setting: &Setting, place: &Path, log: &mut File, bounds: Bounds) -> Outcome {
    // In the repository's root, with the job's environment but never
    // blessed, whoever asks it: the job holds the files, and writes none.
    let test = |arguments: &[&OsStr], within: Duration| {
        setting
            .environment
            .iter()
            .filter(|(name, _)| name != BLESS)
            .fold(
                Program::cargo().current_dir(&setting.root),
                |program, (name, value)| program.env(name, value),
            )
            .env_remove(BLESS)
            .env(VARIABLE, place)
            .args([
                "test",
                "--locked",
                "--release",
                "--package",
                PACKAGE,
                "--test",
                PROGRAM,
            ])
            .args(arguments)
            .start(log, setting.jobserver.as_ref())
            .and_then(|mut started| started.finished(within, Some(&setting.stop)))
    };
    match test(&[OsStr::new("--no-run")], bounds.building) {
        Ok(exit) if exit.success() => {}
        Ok(exit) => {
            return failed(
                log,
                format!(
                    "{PACKAGE}'s test {PROGRAM} did not build: cargo ended with status {}; what \
                     it said is above ({DECISION})",
                    exit.status()
                ),
            );
        }
        Err(error) => return ended(log, &error),
    }
    let logged = place.join(TEST_LOG);
    let _ = std::fs::remove_file(&logged);
    let ran = test(
        &[
            OsStr::new("--"),
            OsStr::new("--ignored"),
            OsStr::new("--exact"),
            OsStr::new(TEST),
            OsStr::new("--show-output"),
            OsStr::new("--logfile"),
            logged.as_os_str(),
        ],
        bounds.testing,
    );
    match ran {
        Ok(exit) if exit.success() => {}
        Ok(exit) => {
            return failed(
                log,
                format!(
                    "the lists are not what their sources make: {TEST} ended with status {}; \
                     what it said is above ({DECISION})",
                    exit.status()
                ),
            );
        }
        Err(error) => return ended(log, &error),
    }
    let passed = format!("ok {TEST}");
    let logged = std::fs::read_to_string(&logged).unwrap_or_default();
    if !logged.lines().any(|line| line == passed) {
        return failed(
            log,
            format!(
                "{TEST} was not run: {PACKAGE}'s test {PROGRAM} holds no test of that name, or \
                 passed it over ({DECISION})"
            ),
        );
    }
    let _ = writeln!(
        log,
        "        the lists are what their sources in {} make, byte for byte",
        place.display()
    );
    Outcome::Passed
}

/// How the job comes out where `error` ended its program: cancelled where
/// the job or the driver was asked to end, failed, saying why, otherwise.
fn ended(log: &mut File, error: &Error) -> Outcome {
    match unheld(error) {
        Unheld::Cancelled => Outcome::Cancelled,
        Unheld::Failed(why) => failed(log, format!("{why} ({DECISION})")),
    }
}

/// `why` written to `log` as the job's failure, and the failure.
fn failed(log: &mut File, why: String) -> Outcome {
    let _ = writeln!(log, "  FAIL  {why}");
    Outcome::Failed(why)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use super::{BOUNDS, CACHE, Source, Unheld, Unrecorded, fetched, held, sources, summed};
    use crate::deadline::{Work, bounds_of};
    use crate::fetch::Fetch;
    use crate::fetch::tests::{World, answered, path};
    use crate::model::Stage;

    /// The SHA-256 of `a password`, as sha256sum says it.
    const SUM: &str = "afd1368cbf1509870eecbbce3c3bc4614e5d10e9f03aa6590db688d4cffbe86b";

    /// Verifies: REQ-CI-607. Technique: boundary value analysis -- the
    /// longest the job's steps may take together. Oracle: docs/ci.md --
    /// every bound of the job, the lock, each source of the record fetched
    /// and summed twice, the build and the test, lies below the mechanism
    /// stage's floor, so that a step that hangs is named by its own bound.
    #[test]
    fn the_job_s_bounds_together_lie_below_its_stage_s_floor() {
        // The record, as RECORD names it from the repository's root.
        let record = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../atomos-password-policy/data/sources.tsv"
        ));
        let count = u32::try_from(sources(record).expect("its sources").len()).expect("a few");
        let longest = BOUNDS.locking
            + (BOUNDS.fetching + BOUNDS.summing * 2) * count
            + BOUNDS.building
            + BOUNDS.testing;
        let floor = bounds_of(Stage::Mechanism, &Work::default()).floor;
        assert!(longest < floor, "{longest:?} is not below {floor:?}");
    }

    /// A pinned line of `kind`, named `name`, pinning `digest`.
    fn line(kind: &str, name: &str, digest: &str) -> String {
        format!("{kind}\t{name}\t{digest}\thttps://lists.example/{name}")
    }

    /// Verifies: REQ-CI-607. Technique: equivalence partitioning of the
    /// record's lines. Oracle: specification -- the sources and the
    /// held-out list, in order, and the first line out of form refused for
    /// itself.
    #[test]
    fn the_record_s_sources_are_read_and_a_line_out_of_form_refused() {
        let digest = "0".repeat(64);
        let record = format!(
            "# a comment\n\n{}\n{}\nbuilt\tcommon\t8\ta\t{digest}\t1\n",
            line("source", "first", &digest),
            line("held-out", "held", &digest)
        );
        assert_eq!(
            sources(&record),
            Ok(vec![
                Source {
                    name: "first".to_owned(),
                    digest: digest.clone(),
                    url: "https://lists.example/first".to_owned(),
                },
                Source {
                    name: "held".to_owned(),
                    digest: digest.clone(),
                    url: "https://lists.example/held".to_owned(),
                },
            ])
        );
        for (text, refused) in [
            (
                format!("# none\nsource\tfirst\t{digest}\n"),
                Unrecorded::Fields {
                    line: 2,
                    kind: "source".to_owned(),
                    fields: 3,
                },
            ),
            (
                line("source", "../first", &digest),
                Unrecorded::Name {
                    line: 1,
                    name: "../first".to_owned(),
                },
            ),
            (
                line("held-out", "..", &digest),
                Unrecorded::Name {
                    line: 1,
                    name: "..".to_owned(),
                },
            ),
            (
                line("source", ".", &digest),
                Unrecorded::Name {
                    line: 1,
                    name: ".".to_owned(),
                },
            ),
            (
                line("source", "", &digest),
                Unrecorded::Name {
                    line: 1,
                    name: String::new(),
                },
            ),
            (
                line("source", "first", &"A".repeat(64)),
                Unrecorded::Digest {
                    line: 1,
                    digest: "A".repeat(64),
                },
            ),
            (
                line("source", "first", "00"),
                Unrecorded::Digest {
                    line: 1,
                    digest: "00".to_owned(),
                },
            ),
            (
                format!("source\tfirst\t{digest}\thttp://lists.example/first"),
                Unrecorded::Address {
                    line: 1,
                    url: "http://lists.example/first".to_owned(),
                },
            ),
            ("# nothing pinned\n".to_owned(), Unrecorded::Empty),
        ] {
            assert_eq!(sources(&text), Err(refused), "{text}");
        }
        assert_eq!(
            Unrecorded::Fields {
                line: 2,
                kind: "source".to_owned(),
                fields: 3
            }
            .to_string(),
            "line 2 of crates/atomos-password-policy/data/sources.tsv is a source of 3 fields, \
             not of its kind, its name, its SHA-256 and its address"
        );
        assert_eq!(
            Unrecorded::Empty.to_string(),
            "crates/atomos-password-policy/data/sources.tsv names no list the lists are built from"
        );
    }

    /// Verifies: REQ-CI-607. Technique: decision table over the two
    /// variables, each absolute, relative, empty or unset. Oracle: the XDG
    /// Base Directory specification's cache, which takes no relative path.
    #[test]
    fn the_cache_is_under_the_person_s_cache_directory() {
        let os = |text: &'static str| Some(OsStr::new(text));
        let cache = |cache_home: Option<&OsStr>, home: Option<&OsStr>| {
            let directories = atomos_directories::Directories::of(|variable| match variable {
                atomos_directories::Variable::CacheHome => cache_home.map(OsStr::to_os_string),
                atomos_directories::Variable::Home => home.map(OsStr::to_os_string),
                _ => None,
            });
            super::cache(directories.base(atomos_directories::Base::Cache))
        };
        let under_home = Some(PathBuf::from("/home/ada/.cache").join(CACHE));
        assert_eq!(
            cache(os("/cached"), os("/home/ada")),
            Some(Path::new("/cached").join(CACHE))
        );
        assert_eq!(cache(os(""), os("/home/ada")), under_home);
        assert_eq!(cache(os("cached"), os("/home/ada")), under_home);
        assert_eq!(cache(None, os("/home/ada")), under_home);
        assert_eq!(cache(None, os("")), None);
        assert_eq!(cache(os("cached"), os("home/ada")), None);
        assert_eq!(cache(None, None), None);
    }

    /// A fetch that writes `bytes`, counting its calls in `count`.
    fn writing<'a>(
        bytes: &'a str,
        count: &'a RefCell<usize>,
    ) -> impl Fn(&str, &Path) -> Result<(), Unheld> + 'a {
        move |_, into| {
            *count.borrow_mut() += 1;
            std::fs::write(into, bytes).map_err(|error| Unheld::Failed(atomos_error::said(&error)))
        }
    }

    /// A sum that is the file's text.
    fn text(path: &Path) -> Result<String, Unheld> {
        std::fs::read_to_string(path).map_err(|error| Unheld::Failed(atomos_error::said(&error)))
    }

    /// The one list the unit tests pin, and its cache, made.
    fn pinned(directory: &Path) -> (PathBuf, [Source; 1]) {
        let place = directory.join("cache");
        std::fs::create_dir_all(&place).expect("made");
        (
            place,
            [Source {
                name: "list".to_owned(),
                digest: "the pinned".to_owned(),
                url: "https://lists.example/list".to_owned(),
            }],
        )
    }

    /// The names in `place`.
    fn names(place: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(place)
            .expect("read")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// Verifies: REQ-CI-607. Technique: state transition of a source in
    /// the cache -- missing, kept, changed. Oracle: specification -- what
    /// is pinned is taken, anything else fetched and held to the pin
    /// before it takes the place.
    #[test]
    fn a_source_is_kept_where_its_sum_is_pinned_and_fetched_where_it_is_not() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (place, pinned) = pinned(directory.path());
        let count = RefCell::new(0);
        let fetch = writing("the pinned", &count);
        assert_eq!(
            held(&place, &pinned, &fetch, &text),
            Ok(vec![
                "list: fetched from https://lists.example/list".to_owned()
            ])
        );
        assert_eq!(
            held(&place, &pinned, &fetch, &text),
            Ok(vec!["list: kept, its SHA-256 the one pinned".to_owned()])
        );
        assert_eq!(*count.borrow(), 1);
        std::fs::write(place.join("list"), "changed").expect("written");
        assert_eq!(
            held(&place, &pinned, &fetch, &text),
            Ok(vec![
                "list: fetched again from https://lists.example/list, as the copy kept had \
                 another SHA-256"
                    .to_owned()
            ])
        );
        assert_eq!(*count.borrow(), 2);
        assert_eq!(text(&place.join("list")), Ok("the pinned".to_owned()));
        assert_eq!(names(&place), ["list"], "nothing fetched is left beside it");
    }

    /// Verifies: REQ-CI-607. Technique: error guessing -- each way a
    /// source is not held, after its fetch began. Oracle: specification --
    /// a missing source is a failure, never a skip; a job asked to end is
    /// cancelled; and nothing fetched is kept either way.
    #[test]
    fn a_source_not_fetched_or_fetched_otherwise_fails_and_leaves_nothing() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (place, pinned) = pinned(directory.path());
        let count = RefCell::new(0);
        assert_eq!(
            held(&place, &pinned, &writing("another", &count), &text),
            Err(Unheld::Failed(
                "list, fetched from https://lists.example/list, has the SHA-256 another, and \
                 crates/atomos-password-policy/data/sources.tsv pins the pinned"
                    .to_owned()
            ))
        );
        // A fetch that wrote part of the file and failed, or was ended.
        for (said, unheld) in [
            (
                Unheld::Failed("cut short".to_owned()),
                Unheld::Failed(
                    "list could not be fetched from https://lists.example/list: cut short"
                        .to_owned(),
                ),
            ),
            (Unheld::Cancelled, Unheld::Cancelled),
        ] {
            let partly = |_: &str, into: &Path| {
                std::fs::write(into, "the pin").expect("written");
                Err(said.clone())
            };
            assert_eq!(held(&place, &pinned, &partly, &text), Err(unheld));
        }
        // Fetched whole, and its sum ended.
        let ended = |_: &Path| Err(Unheld::Cancelled);
        assert_eq!(
            held(&place, &pinned, &writing("the pinned", &count), &ended),
            Err(Unheld::Cancelled)
        );
        assert_eq!(names(&place), Vec::<String>::new());
        // The kept copy's sum failing fails it.
        std::fs::write(place.join("list"), "kept").expect("written");
        let unsummed = |_: &Path| Err(Unheld::Failed("no sum".to_owned()));
        assert_eq!(
            held(&place, &pinned, &writing("the pinned", &count), &unsummed),
            Err(Unheld::Failed("no sum".to_owned()))
        );
        // A place it cannot be put: a directory of its name, which a file
        // cannot replace.
        std::fs::remove_file(place.join("list")).expect("removed");
        std::fs::create_dir(place.join("list")).expect("made");
        let said = held(&place, &pinned, &writing("the pinned", &count), &text);
        assert!(
            matches!(said, Err(Unheld::Failed(ref why)) if why.contains("/list could not be put in its place: ")),
            "{said:?}"
        );
        assert_eq!(names(&place), ["list"], "nothing fetched is left");
    }

    /// A FIFO in `directory`, which no one writes: what opens it to read
    /// waits.
    fn fifo(directory: &Path) -> PathBuf {
        let path = directory.join("fifo");
        let made = atomos_testkit::run::Run::new("mkfifo")
            .args([&path])
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(made.status.success(), "mkfifo: {made:?}");
        path
    }

    /// Verifies: REQ-CI-607. Technique: the positive, the refused and the
    /// ended partitions of the fetch and of `sha256sum`, against a server
    /// of the test's own over HTTPS and on files of the test's own. Oracle:
    /// sha256sum's known answer; a source the server answers otherwise
    /// than `200`, or that nobody answers at, a failure that says why; and
    /// a job asked to end -- here before its fetch, and while `sha256sum`
    /// waits on a FIFO no one writes -- cancelled.
    #[test]
    fn a_source_is_fetched_and_summed_or_each_says_why_not() {
        let world =
            World::start(
                |asked: &atomos_testkit::http::Asked<'_>| match path(asked).as_str() {
                    "/source" => answered(200, b"a password"),
                    _ => answered(404, b"none"),
                },
            );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let running = Arc::new(AtomicBool::new(false));
        let into = directory.path().join("fetched");
        let fetch = |url: &str, stop: &Arc<AtomicBool>| {
            fetched(
                &world.client,
                &Fetch::new(url, BOUNDS.fetching, BOUNDS.largest).until(stop),
                &into,
            )
        };
        assert_eq!(fetch(&world.url("/source"), &running), Ok(()));
        assert_eq!(std::fs::read(&into).expect("read"), b"a password");
        assert_eq!(summed(&into, BOUNDS.summing, &running), Ok(SUM.to_owned()));
        std::fs::remove_file(&into).expect("removed");
        assert_eq!(
            fetch(&world.url("/missing"), &running),
            Err(Unheld::Failed("the server answered 404".to_owned()))
        );
        assert!(!into.exists(), "nothing of a refused source is written");
        let (_held, refusing) = atomos_testkit::listening::refusing();
        let said = fetch(&format!("https://localhost:{}/", refusing.port()), &running);
        assert!(
            matches!(said, Err(Unheld::Failed(ref why)) if why.starts_with("it was not answered: ")),
            "{said:?}"
        );
        let missing = directory.path().join("missing");
        let said = summed(&missing, BOUNDS.summing, &running);
        assert!(
            matches!(said, Err(Unheld::Failed(ref why)) if why.starts_with("sha256sum ended with status 1 and said no sum of ")),
            "{said:?}"
        );
        let ending = Arc::new(AtomicBool::new(true));
        assert_eq!(
            fetch(&world.url("/source"), &ending),
            Err(Unheld::Cancelled)
        );
        let unwritten = fifo(directory.path());
        assert_eq!(
            summed(&unwritten, BOUNDS.summing, &ending),
            Err(Unheld::Cancelled)
        );
        // A program that cannot be started is a failure, said.
        let said = summed(
            &directory.path().join("x".repeat(256 * 1024)),
            BOUNDS.summing,
            &running,
        );
        assert!(
            matches!(said, Err(Unheld::Failed(ref why)) if why.contains(" could not be started")),
            "{said:?}"
        );
    }
}
