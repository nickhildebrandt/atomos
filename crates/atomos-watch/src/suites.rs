// SPDX-License-Identifier: Apache-2.0

//! The public test collections watched (decision 0442; the owner,
//! D-20261229-1109): each row of atomos-suites' table read for a newer
//! version by the way its row says -- a page that lists its releases, its
//! repository's tags, or its default branch's last commit --, and a newer
//! one fetched, held to the digest it is taken at, and tried: the row's
//! tests run against it in a checkout of the job's own whose table pins
//! it ([`Trials`]). What the trial found is the item's work, and the table
//! with the row so pinned is kept beside the items for the commit that
//! takes it -- the proposal. A newer version is a work item of the crates
//! whose tests it judges, due the day it is found: no software runs from
//! a collection, so the intake's week of grace for a release has nothing
//! to guard here, and a red of the new version is a finding with its
//! deadline, never a silent stay on the old. The item closes when the
//! table pins that version, or one later.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_ci::process::Program;
use atomos_suites::{Newest, Suite, Suites, Test, order};
use jiff::civil::Date;

use super::items::{Found, Key, Urgency};
use super::upstreams::{Unread, Upstreams, unread_by};

/// The table, beneath the checkout.
pub const TABLE: &str = "crates/atomos-suites/data/suites.tsv";

/// Where the trials are made, beneath the job's state: a checkout of the
/// job's own, its target, the store its corpora are laid in, and the
/// proposed tables.
pub const TRIALS: &str = "suites";

/// How long one build and run of a collection's tests may take: a cold
/// build of the crates that read it, on the job's machine.
const TRIED: Duration = Duration::from_hours(1);

/// How long one Git command on the trials' checkout may take.
const LOCAL: Duration = Duration::from_mins(10);

/// How long a run's trials may take together, from the first: a share of
/// the job's three hours, so that a day of several newer collections ends
/// within them -- a trial past it is a source not read, said, and tried on
/// the next run.
pub const WITHIN: Duration = Duration::from_mins(90);

/// What a trial of a newer version found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trial {
    /// The version's archive's SHA-256, in 64 lower-case hexadecimal
    /// digits.
    pub sha256: String,
    /// Its bytes.
    pub size: u64,
    /// The table with the row pinned at it, kept for the commit that takes
    /// it.
    pub proposed: PathBuf,
    /// Whether every test of the row passed against it.
    pub passed: bool,
    /// What the tests said that failed, on one line; empty where all
    /// passed.
    pub said: String,
}

/// What the watch asks of a trial.
pub trait Trials {
    /// The collection `suite` at `version`, fetched from `origin`, its
    /// row's tests run against it.
    ///
    /// # Errors
    ///
    /// [`Unread`]: the archive could not be had, or the trial could not be
    /// made -- the table written, the corpora laid, the tests built.
    fn trial(&self, suite: &Suite, version: &str, origin: &str) -> Result<Trial, Unread>;
}

/// What a day's reading of the collections found: the items of the newer
/// versions tried, the sources read, and those not read -- each with why,
/// and the crates whose tests it judges -- in the forms the watch keeps of
/// every source.
#[derive(Debug, Default)]
pub struct Read {
    /// The items of the newer versions tried.
    pub current: Vec<Found>,
    /// The collections' sources read.
    pub read_sources: BTreeSet<String>,
    /// The crates a collection not read judges: each directory the item
    /// names, and the collection's name.
    pub unread_crates: BTreeSet<(String, String)>,
    /// The collections' sources not read, with why.
    pub unread_sources: BTreeMap<String, String>,
}

/// Every collection of `suites` read through `upstreams` on `today` for a
/// version newer than its pin, each newer one tried by `trials` and an
/// item made of its verdict; a collection whose page or repository cannot
/// be read, or whose newer version cannot be tried, is a source not read.
#[must_use]
pub fn read(
    suites: &Suites,
    (upstreams, trials): (&dyn Upstreams, &dyn Trials),
    today: Date,
) -> Read {
    let mut read = Read::default();
    for suite in suites.all() {
        let source = source_name(suite);
        let tried = newer(suite, upstreams, today).and_then(|newer| {
            newer
                .map(|(version, due)| {
                    trials
                        .trial(suite, &version, &suite.origin_of(&version))
                        .map(|trial| found(suite, (&version, due), &trial))
                })
                .transpose()
        });
        match tried {
            Ok(found) => {
                read.current.extend(found);
                read.read_sources.insert(source);
            }
            Err(unread) => {
                read.unread_crates
                    .insert((directory(suite), suite.name.clone()));
                read.unread_sources
                    .insert(source, super::said_whole(unread));
            }
        }
    }
    read
}

/// The name the watch reads a collection's source by.
#[must_use]
pub fn source_name(suite: &Suite) -> String {
    format!("the public test collection {}", suite.name)
}

/// The crates whose tests `suite` judges, as an item names them: their
/// directories, joined by ` and `.
#[must_use]
pub fn directory(suite: &Suite) -> String {
    let mut crates: Vec<String> = Vec::new();
    for test in &suite.tests {
        let named = format!("crates/{}", test.krate);
        if !crates.contains(&named) {
            crates.push(named);
        }
    }
    crates.join(" and ")
}

/// The newest version of `suite` its way names, read through `upstreams`,
/// with the day it is due, where it is newer than the version pinned.
///
/// # Errors
///
/// [`Unread`]: the page or repository could not be read, or it names no
/// version pinned.
pub fn newer(
    suite: &Suite,
    upstreams: &dyn Upstreams,
    today: Date,
) -> Result<Option<(String, Date)>, Unread> {
    match &suite.newest {
        Newest::Listed { page } => {
            let listed = suite.listed(&upstreams.page(page)?);
            if !listed
                .iter()
                .any(|one| order(one, &suite.version) == Ordering::Equal)
            {
                return Err(unpinned(page, &suite.version));
            }
            Ok(listed
                .last()
                .filter(|newest| order(newest, &suite.version) == Ordering::Greater)
                .map(|newest| (newest.clone(), today)))
        }
        Newest::Tags { repository, prefix } => {
            let tags = upstreams.tags(repository)?;
            let names: Vec<&str> = tags.iter().map(|tag| tag.name.as_str()).collect();
            if !names.contains(&suite.version.as_str()) {
                return Err(unpinned(repository, &suite.version));
            }
            let releases = Suite::releases(prefix, &names);
            let newest = releases.last().copied();
            let newer = newest.filter(|newest| {
                Suite::releases(prefix, &[newest, &suite.version]).last() == Some(newest)
                    && *newest != suite.version
            });
            Ok(newer.map(|newest| {
                let published = tags
                    .iter()
                    .find(|tag| tag.name == newest)
                    .map_or(today, |tag| tag.published);
                (newest.to_owned(), published.min(today))
            }))
        }
        Newest::Commits { repository } => {
            let commits = upstreams.commits(repository, &suite.version)?;
            Ok(commits.first().map(|newest| {
                let first = commits
                    .iter()
                    .map(|commit| commit.published)
                    .min()
                    .unwrap_or(today);
                (newest.id.clone(), first.min(today))
            }))
        }
    }
}

/// The source at `url` read, the version `pinned` not among those it
/// names: its reading has gone wrong -- the page's form changed, say -- or
/// the publisher has withdrawn the version, and either way no newer one
/// can be told from it.
fn unpinned(url: &str, pinned: &str) -> Unread {
    Unread::new(
        url,
        format!(
            "it names no version {pinned}, the one pinned: its form is read wrong or the version withdrawn, and a newer one cannot be told"
        ),
    )
}

/// What the watch makes of `suite`'s newer `version`, due on `due`, as
/// `trial` found it.
#[must_use]
pub fn found(suite: &Suite, (version, due): (&str, Date), trial: &Trial) -> Found {
    let tests: Vec<String> = suite.tests.iter().map(Test::to_string).collect();
    let verdict = if trial.passed {
        format!("its tests ({}) pass against it", tests.join(", "))
    } else {
        format!(
            "its tests ({}) fail against it, a finding to mend or to set aside by the clause that lets a processor differ: {}",
            tests.join(", "),
            trial.said
        )
    };
    let origin = suite.origin_of(version);
    // Over plain HTTP no one vouches for the bytes: the digest is the
    // server's word alone, until the publisher's own is held to it.
    let unvouched = if suite.plain() {
        "; its digest was taken over plain HTTP, which no one vouches for: hold it to the digest the publisher states before pinning it"
    } else {
        ""
    };
    Found::version(
        Key::new(&directory(suite), &suite.name, version),
        Urgency::Routine,
        due,
        format!(
            "pin the public test collection {} at {version} ({origin}, SHA-256 {}, {} bytes{unvouched}; the table proposed: {}): {verdict}",
            suite.name,
            trial.sha256,
            trial.size,
            trial.proposed.display()
        ),
    )
}

/// Whether the table `suites` pins the collection of `key` at its release
/// or later -- `None` where `key` is no collection's.
#[must_use]
pub fn reached(suites: &Suites, key: &Key) -> Option<bool> {
    let suite = suites
        .named(&key.upstream)
        .filter(|suite| directory(suite) == key.directory)?;
    Some(match &suite.newest {
        Newest::Commits { .. } => suite.version == key.release,
        Newest::Listed { .. } => order(&suite.version, &key.release) != Ordering::Less,
        Newest::Tags { prefix, .. } => {
            Suite::releases(prefix, &[&key.release, &suite.version]).last()
                == Some(&suite.version.as_str())
        }
    })
}

/// The table `table` with `suite`'s row pinned at `version`, of `sha256`
/// and `size`, every other line as it was -- read and written through the
/// table's one form (`atomos_suites::Suites::repinned`), so that a value
/// fetched that is no column, or out of its column's form, is refused.
///
/// # Errors
///
/// [`Unread`]: the trial of `suite` at `version` cannot be made, the
/// table not pinned anew, with why.
pub fn proposed(
    table: &str,
    suite: &Suite,
    (version, sha256, size): (&str, &str, u64),
) -> Result<String, Unread> {
    Suites::repinned(table, &suite.name, (version, sha256, size)).map_err(|error| {
        Unread::new(
            format!("{} at {version}", suite.name),
            atomos_error::said(&error),
        )
    })
}

/// Trials made for real: the archive fetched through the watch's network,
/// the table written in a checkout of the job's own -- a worktree of the
/// job's checkout at its commit --, the corpora laid there by `cargo xtask
/// setup corpora` and each test run by Cargo against them.
pub struct Tried<'u> {
    /// The job's checkout.
    pub root: PathBuf,
    /// Where the trials are made: [`TRIALS`] beneath the job's state.
    pub place: PathBuf,
    /// The network the archive is fetched through.
    pub upstreams: &'u dyn Upstreams,
    /// Cargo, which lays the corpora and runs the tests: the toolchain's
    /// own where the job runs ([`Program::cargo`]).
    pub cargo: Program,
    /// When the run's trials must have ended ([`WITHIN`] after they began):
    /// each step of a trial is bounded by what is left.
    pub until: Instant,
}

impl std::fmt::Debug for Tried<'_> {
    /// Its places; the network says nothing of itself.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Tried")
            .field("root", &self.root)
            .field("place", &self.place)
            .field("cargo", &self.cargo)
            .finish_non_exhaustive()
    }
}

impl Trials for Tried<'_> {
    fn trial(&self, suite: &Suite, version: &str, origin: &str) -> Result<Trial, Unread> {
        let what = format!("{} at {version}", suite.name);
        self.left(&what)?;
        let archive = self.upstreams.file(origin)?;
        let size = u64::try_from(archive.bytes.len()).unwrap_or(u64::MAX);
        let table = std::fs::read_to_string(self.root.join(TABLE)).map_err(unread_by(&what))?;
        let written = proposed(&table, suite, (version, &archive.digest, size))?;
        std::fs::create_dir_all(&self.place).map_err(unread_by(&what))?;
        let kept = self.place.join(format!("{}-{version}.tsv", suite.name));
        std::fs::write(&kept, &written).map_err(unread_by(&what))?;
        let checkout = self.checkout(&what)?;
        std::fs::write(checkout.join(TABLE), &written).map_err(unread_by(&what))?;
        // The archive had already is handed to the lay, which keeps it at
        // its digest's place: it is not fetched a second time.
        let taken = self.place.join(format!("{}-{version}.archive", suite.name));
        std::fs::write(&taken, &archive.bytes).map_err(unread_by(&what))?;
        let failed = self.tests(&checkout, suite, (&taken, &what));
        std::fs::remove_file(&taken).map_err(unread_by(&what))?;
        // The trial's checkout is laid again from the job's commit by the
        // next trial; its table is put back at once all the same.
        git(&checkout, &["checkout", "--", TABLE], &what)?;
        let failed = failed?;
        Ok(Trial {
            sha256: archive.digest,
            size,
            proposed: kept,
            passed: failed.is_empty(),
            said: failed.join(" / "),
        })
    }
}

impl Tried<'_> {
    /// What is left of the run's time for trials, where any is.
    fn left(&self, what: &str) -> Result<Duration, Unread> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Unread::new(
                what,
                format!(
                    "the run's trials took their {} minutes; it is tried on the next run",
                    WITHIN.as_secs() / 60
                ),
            ));
        }
        Ok(left)
    }

    /// The trials' checkout at the job's commit, made where it is not.
    fn checkout(&self, what: &str) -> Result<PathBuf, Unread> {
        let checkout = self.place.join("checkout");
        self.left(what)?;
        let head = git(&self.root, &["rev-parse", "HEAD"], what)?;
        let head = String::from_utf8_lossy(&head).trim().to_owned();
        if checkout.join(".git").exists() {
            git(
                &checkout,
                &["checkout", "--quiet", "--force", "--detach", &head],
                what,
            )?;
        } else {
            let place = checkout.to_string_lossy().into_owned();
            git(
                &self.root,
                &[
                    "worktree", "add", "--quiet", "--force", "--detach", &place, &head,
                ],
                what,
            )?;
        }
        Ok(checkout)
    }

    /// The corpora laid in the trials' store and each of `suite`'s tests
    /// run against them in `checkout`: each test that failed, with what it
    /// said.
    fn tests(
        &self,
        checkout: &Path,
        suite: &Suite,
        (taken, what): (&Path, &str),
    ) -> Result<Vec<String>, Unread> {
        let target = self.place.join("target");
        let store = self.place.join("store");
        let cargo = || {
            self.cargo
                .clone()
                .with_the_caller_s_variables()
                .current_dir(checkout)
                .env("CARGO_TARGET_DIR", &target)
        };
        // The lay told the time left but a minute, so that it says where it
        // stood before the trial's bound ends it.
        let left = self.left(what)?;
        let laid = cargo()
            .args(["xtask", "setup", "corpora", "--into"])
            .arg(&store)
            .arg("--taken")
            .arg(taken)
            .arg("--within")
            .arg(
                left.saturating_sub(Duration::from_mins(1))
                    .as_secs()
                    .max(1)
                    .to_string(),
            )
            .output(TRIED.min(left))
            .map_err(unread_by(what))?;
        if !laid.exit.success() {
            return Err(Unread::new(what, last(&laid.errors)));
        }
        let mut failed = Vec::new();
        for test in &suite.tests {
            let left = self.left(what)?;
            let ran = cargo()
                .args(["test", "--locked", "-p", &test.krate])
                .args(["--features", "network", "--test", &test.target])
                // The counts of the pinned version are the old version's:
                // the verdict is every case's own.
                .args(["--", "--skip", atomos_suites::PINNED_COUNTS])
                .env(atomos_suites::VARIABLE, &store)
                .output(TRIED.min(left))
                .map_err(unread_by(what))?;
            if !ran.exit.success() {
                let mut said = ran.output;
                said.extend_from_slice(&ran.errors);
                failed.push(format!("{test}: {}", failure(&said)));
            } else if passed(&ran.output) == 0 {
                failed.push(format!("{test}: it ran no test"));
            }
        }
        Ok(failed)
    }
}

/// Git run in `directory` with `arguments`: what it said, or why not.
fn git(directory: &Path, arguments: &[&str], what: &str) -> Result<Vec<u8>, Unread> {
    let said = Program::new("git")
        .arg("-C")
        .arg(directory)
        .args(arguments)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output(LOCAL)
        .map_err(unread_by(what))?;
    if said.exit.success() {
        Ok(said.output)
    } else {
        Err(Unread::new(what, last(&said.errors)))
    }
}

/// How many tests a run of libtest says passed: a target its feature left
/// empty, or whose tests are all ignored, passes none.
fn passed(said: &[u8]) -> usize {
    String::from_utf8_lossy(said)
        .lines()
        .filter_map(|line| line.strip_prefix("test result: ok. "))
        .filter_map(|rest| rest.split_once(" passed"))
        .filter_map(|(count, _)| count.parse::<usize>().ok())
        .sum()
}

/// The last lines a program said, on one line.
fn last(said: &[u8]) -> String {
    let text = String::from_utf8_lossy(said);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    lines[lines.len().saturating_sub(3)..].join(" / ")
}

/// What a failed test run said of its failure, on one line: the line its
/// panic was said on and the one after, or its last lines where none
/// panicked.
fn failure(said: &[u8]) -> String {
    let text = String::from_utf8_lossy(said);
    let lines: Vec<&str> = text.lines().collect();
    lines
        .iter()
        .position(|line| line.contains("panicked at"))
        .map_or_else(
            || last(said),
            |at| lines[at..(at + 2).min(lines.len())].join(" "),
        )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Instant;

    use atomos_suites::Suites;
    use jiff::civil::{Date, date};

    use super::super::feeds::{Commit, Entry, Tag};
    use super::super::upstreams::{File, Files, Unread, Upstreams};
    use super::{
        Trial, Trials as _, Tried, directory, failure, found, newer, proposed, reached, source_name,
    };
    use crate::items::{Key, Urgency};

    const TODAY: Date = date(2099, 2, 1);

    /// A table of three collections, one of each way to the newest.
    fn table() -> String {
        let row = |name: &str, version: &str, origin: &str, newest: &str, tests: &str| {
            format!(
                "{name}\tp\tfree\tno\t{version}\t{origin}\t{}\t7\t{newest}\t{tests}\tx\n",
                "a".repeat(64)
            )
        };
        format!(
            "# kind: data\n# columns:\t{}\n{}{}{}",
            atomos_suites::FORM.names().join("\t"),
            row(
                "listed",
                "20130923",
                "https://e.org/x/t{version}.tar.gz",
                "listed https://e.org/x/",
                "atomos-xml/w3c_suite"
            ),
            row(
                "tagged",
                "data-2020-01-01",
                "https://e.org/t/{version}.tar.gz",
                "tags https://e.org/t data-",
                "atomos-yaml/suite,atomos-yaml/other,atomos-json/suite"
            ),
            row(
                "branch",
                "abc",
                "https://e.org/b/{version}.tar.gz",
                "commits https://e.org/b",
                "atomos-json/suite"
            ),
        )
    }

    /// The stand-in of the network: a page that lists two releases, tags
    /// of three, and two commits past `abc`.
    struct Stand;

    fn unread(what: &str) -> Unread {
        Unread {
            what: what.to_owned(),
            why: "not served".to_owned(),
        }
    }

    impl Upstreams for Stand {
        fn index(&self, name: &str) -> Result<Option<Vec<Entry>>, Unread> {
            Err(unread(name))
        }

        fn release(&self, name: &str, _version: &str, _checksum: &str) -> Result<Files, Unread> {
            Err(unread(name))
        }

        fn tags(&self, url: &str) -> Result<Vec<Tag>, Unread> {
            let tag = |name: &str, published: Date| Tag {
                name: name.to_owned(),
                commit: "c".to_owned(),
                published,
            };
            match url {
                "https://e.org/t" => Ok(vec![
                    tag("data-2022-01-17", date(2022, 1, 17)),
                    tag("data-2020-01-01", date(2020, 1, 1)),
                    tag("data-2019-01-01", date(2019, 1, 1)),
                    tag("data-preview", date(2023, 1, 1)),
                ]),
                _ => Err(unread(url)),
            }
        }

        fn commits(&self, url: &str, since: &str) -> Result<Vec<Commit>, Unread> {
            let commit = |id: &str, published: Date| Commit {
                id: id.to_owned(),
                published,
                subject: "s".to_owned(),
                paths: Vec::new(),
            };
            match (url, since) {
                ("https://e.org/b", "abc") => Ok(vec![
                    commit("def", date(2099, 1, 20)),
                    commit("bcd", date(2099, 1, 10)),
                ]),
                ("https://e.org/b", _) => Ok(Vec::new()),
                _ => Err(unread(url)),
            }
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
                    Ok("<a href=\"t20130923.tar.gz\"> <a href=\"t20250101.tar.gz\">".to_owned())
                }
                "https://e.org/empty/" => Ok("<p>moved</p>".to_owned()),
                _ => Err(unread(url)),
            }
        }

        fn file(&self, url: &str) -> Result<File, Unread> {
            Err(unread(url))
        }

        fn debian_index(&self, suite: &crate::debian::Suite) -> Result<String, Unread> {
            Err(unread(&suite.index()))
        }
    }

    /// Verifies: REQ-CI-6181. Technique: equivalence partitioning, a way
    /// each. Oracle: decision 0442 -- the newest version a page lists, the
    /// highest release's tag with its day, the default branch's last
    /// commit due from the first commit past the pin; none where the pin
    /// is the newest; a source that cannot be read, or that names no
    /// version pinned, unread.
    #[test]
    fn each_way_names_the_newest_version_and_when_it_is_due() {
        let suites = Suites::read(&table()).expect("the table");
        let named = |name: &str| suites.named(name).expect("a row");
        assert_eq!(
            newer(named("listed"), &Stand, TODAY).expect("read"),
            Some(("20250101".to_owned(), TODAY))
        );
        assert_eq!(
            newer(named("tagged"), &Stand, TODAY).expect("read"),
            Some(("data-2022-01-17".to_owned(), date(2022, 1, 17)))
        );
        assert_eq!(
            newer(named("branch"), &Stand, TODAY).expect("read"),
            Some(("def".to_owned(), date(2099, 1, 10)))
        );
        let pinned = |name: &str, version: &str| {
            let mut suite = named(name).clone();
            suite.version = version.to_owned();
            newer(&suite, &Stand, TODAY).expect("read")
        };
        assert_eq!(pinned("listed", "20250101"), None);
        assert_eq!(pinned("tagged", "data-2022-01-17"), None);
        assert_eq!(pinned("branch", "def"), None);
        let mut away = named("tagged").clone();
        away.newest = atomos_suites::Newest::Listed {
            page: "https://e.org/gone/".to_owned(),
        };
        assert!(newer(&away, &Stand, TODAY).is_err());
        // A source that names no version pinned is read wrong, or the
        // version withdrawn: unread, never "nothing newer".
        let unpinned = |name: &str, version: &str| {
            let mut suite = named(name).clone();
            suite.version = version.to_owned();
            newer(&suite, &Stand, TODAY).expect_err("the pin is not named")
        };
        assert_eq!(
            unpinned("listed", "20200101").to_string(),
            "https://e.org/x/ could not be read: it names no version 20200101, the one pinned: its form is read wrong or the version withdrawn, and a newer one cannot be told"
        );
        assert_eq!(
            unpinned("tagged", "data-2021-01-01").what,
            "https://e.org/t"
        );
        let mut moved = named("listed").clone();
        moved.newest = atomos_suites::Newest::Listed {
            page: "https://e.org/empty/".to_owned(),
        };
        assert_eq!(
            newer(&moved, &Stand, TODAY)
                .expect_err("nothing listed")
                .what,
            "https://e.org/empty/"
        );
        assert_eq!(
            source_name(named("listed")),
            "the public test collection listed"
        );
    }

    /// Verifies: REQ-CI-6181. Technique: equivalence partitioning. Oracle:
    /// decision 0442 -- a newer version is a routine item of the crates
    /// its tests judge, due the day the way names, its work naming the pin
    /// and the proposed table, and the tests' verdict: a pass, or a
    /// failure with what it said; a digest taken over plain HTTP said to be
    /// the server's word alone.
    #[test]
    fn a_trial_s_verdict_is_the_item_s_work() {
        let suites = Suites::read(&table()).expect("the table");
        let suite = suites.named("tagged").expect("a row");
        assert_eq!(
            directory(suite),
            "crates/atomos-yaml and crates/atomos-json"
        );
        let trial = |passed: bool| Trial {
            sha256: "b".repeat(64),
            size: 9,
            proposed: PathBuf::from("/state/suites/tagged-data-2022-01-17.tsv"),
            passed,
            said: if passed {
                String::new()
            } else {
                "atomos-yaml/suite: 2 of 9 cases miss".to_owned()
            },
        };
        let passing = found(suite, ("data-2022-01-17", date(2022, 1, 17)), &trial(true));
        assert_eq!(
            passing.key,
            Key::new(
                "crates/atomos-yaml and crates/atomos-json",
                "tagged",
                "data-2022-01-17"
            )
        );
        assert_eq!(
            (passing.urgency, passing.due),
            (Urgency::Routine, date(2022, 1, 17))
        );
        assert!(passing.what.starts_with(
            "pin the public test collection tagged at data-2022-01-17 (https://e.org/t/data-2022-01-17.tar.gz, SHA-256 bbbb"
        ), "{}", passing.what);
        assert!(
            passing
                .what
                .contains("9 bytes; the table proposed: /state/suites/tagged-data-2022-01-17.tsv")
        );
        assert!(
            passing.what.ends_with("pass against it"),
            "{}",
            passing.what
        );
        assert!(!passing.what.contains("HTTP"), "{}", passing.what);
        // A digest taken over plain HTTP is the server's word alone.
        let mut plain = suite.clone();
        plain.origin = "http://e.org/t/{version}.tar.gz".to_owned();
        let unvouched = found(&plain, ("data-2022-01-17", TODAY), &trial(true));
        assert!(
            unvouched.what.contains(
                "9 bytes; its digest was taken over plain HTTP, which no one vouches for: hold it to the digest the publisher states before pinning it; the table proposed: "
            ),
            "{}",
            unvouched.what
        );
        let failing = found(suite, ("data-2022-01-17", TODAY), &trial(false));
        assert!(
            failing
                .what
                .ends_with("differ: atomos-yaml/suite: 2 of 9 cases miss"),
            "{}",
            failing.what
        );
    }

    /// Verifies: REQ-CI-6181. Technique: decision table. Oracle: decision
    /// 0442 -- an item closes where the table pins its version or a later
    /// one, by the way's own order; an item of no collection is not the
    /// collections' to judge.
    #[test]
    fn an_item_is_reached_where_the_table_pins_its_version_or_later() {
        let suites = Suites::read(&table()).expect("the table");
        let key =
            |directory: &str, upstream: &str, release: &str| Key::new(directory, upstream, release);
        assert_eq!(
            reached(&suites, &key("crates/atomos-xml", "listed", "20130923")),
            Some(true)
        );
        assert_eq!(
            reached(&suites, &key("crates/atomos-xml", "listed", "20120101")),
            Some(true)
        );
        assert_eq!(
            reached(&suites, &key("crates/atomos-xml", "listed", "20250101")),
            Some(false)
        );
        let both = "crates/atomos-yaml and crates/atomos-json";
        assert_eq!(
            reached(&suites, &key(both, "tagged", "data-2019-01-01")),
            Some(true)
        );
        assert_eq!(
            reached(&suites, &key(both, "tagged", "data-2022-01-17")),
            Some(false)
        );
        assert_eq!(
            reached(&suites, &key("crates/atomos-json", "branch", "abc")),
            Some(true)
        );
        assert_eq!(
            reached(&suites, &key("crates/atomos-json", "branch", "def")),
            Some(false)
        );
        assert_eq!(
            reached(&suites, &key("crates/atomos-xml", "lib", "1.0")),
            None
        );
        assert_eq!(
            reached(&suites, &key("crates/atomos-other", "listed", "1")),
            None
        );
    }

    /// Verifies: REQ-CI-6181. Technique: equivalence partitioning. Oracle:
    /// the table's form -- the row named is pinned anew in its version,
    /// digest and size, every other line kept byte for byte, and the
    /// table so written reads.
    #[test]
    fn the_proposed_table_pins_the_row_anew_and_keeps_every_other_line() {
        let table = table();
        let suites = Suites::read(&table).expect("the table");
        let suite = suites.named("listed").expect("a row");
        let written = proposed(&table, suite, ("20250101", &"c".repeat(64), 12)).expect("pinned");
        let read = Suites::read(&written).expect("the proposal reads");
        let pinned = read.named("listed").expect("the row");
        assert_eq!((pinned.version.as_str(), pinned.size), ("20250101", 12));
        assert_eq!(pinned.digest(), "c".repeat(64));
        assert_eq!(read.named("tagged"), suites.named("tagged"));
        assert_eq!(written.lines().count(), table.lines().count());
        assert_eq!(
            written.lines().take(2).collect::<Vec<_>>(),
            table.lines().take(2).collect::<Vec<_>>()
        );
        let refused = proposed(&table, suite, ("2025\t0101", &"c".repeat(64), 12))
            .expect_err("a tab is no column's");
        assert_eq!(refused.what, "listed at 2025\t0101");
        assert!(refused.why.contains("cannot be written"), "{}", refused.why);
    }

    /// Verifies: REQ-CI-6181. Technique: equivalence partitioning. Oracle:
    /// the trial's definition -- a failed run is said by its panic's line
    /// and the one after, or by its last lines.
    #[test]
    fn a_failed_run_is_said_by_its_panic() {
        assert_eq!(
            failure(b"running 1 test\nthread 'x' panicked at tests/a.rs:1:1:\n3 of 9 cases miss\nmore\n"),
            "thread 'x' panicked at tests/a.rs:1:1: 3 of 9 cases miss"
        );
        assert_eq!(
            failure(b"error: could not compile\n\nsecond\nthird\nfourth\n"),
            "second / third / fourth"
        );
    }

    /// A Git repository at `root` holding `table` as atomos-suites' table,
    /// committed.
    fn repository(root: &std::path::Path, table: &str) {
        let path = root.join(super::TABLE);
        std::fs::create_dir_all(path.parent().expect("its directory")).expect("made");
        std::fs::write(&path, table).expect("written");
        for arguments in [
            &["init", "--quiet"][..],
            &["add", "."],
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e.org",
                "commit",
                "--quiet",
                "-m",
                "t",
            ],
        ] {
            let said = atomos_ci::process::Program::new("git")
                .arg("-C")
                .arg(root)
                .args(arguments)
                .output(atomos_testkit::timeout::Timeout::Start.duration())
                .expect("ran");
            assert!(
                said.exit.success(),
                "{}",
                String::from_utf8_lossy(&said.errors)
            );
        }
    }

    /// A Cargo that writes each call's arguments and the store it was
    /// handed beneath `directory`'s `asked`, fails a lay where `directory`
    /// holds `refusing`, and fails a test where it holds `failing`, saying
    /// a panic.
    fn cargo(directory: &std::path::Path) -> atomos_ci::process::Program {
        let here = directory.display();
        let script = format!(
            "#!/bin/sh\n\
             printf '%s ' \"$@\" >> {here}/asked\n\
             printf 'ATOMOS_CORPORA=%s\\n' \"$ATOMOS_CORPORA\" >> {here}/asked\n\
             if [ \"$1\" = xtask ]; then printf 'taken: %s\\n' \"$(cat \"$7\")\" >> {here}/asked; fi\n\
             if [ \"$1\" = xtask ] && [ -e {here}/refusing ]; then echo 'no room' >&2; exit 1; fi\n\
             if [ \"$1\" = test ] && [ -e {here}/failing ]; then\n\
             \x20   echo \"thread 't' panicked at tests/w3c_suite.rs:1:1:\"\n\
             \x20   echo '3 of 9 cases miss their verdict'\n\
             \x20   exit 101\n\
             fi\n\
             if [ \"$1\" = test ] && [ -e {here}/empty ]; then echo 'test result: ok. 0 passed;'; exit 0; fi\n\
             if [ \"$1\" = test ]; then echo 'test result: ok. 1 passed; 0 failed'; fi\n\
             exit 0\n"
        );
        let path = directory.join("cargo");
        atomos_testkit::executable::write(&path, script, 0o755);
        atomos_ci::process::Program::new(path)
    }

    /// A network that serves one archive, `cases`, at any URL.
    struct Serving;

    impl Upstreams for Serving {
        fn index(&self, name: &str) -> Result<Option<Vec<Entry>>, Unread> {
            Err(unread(name))
        }

        fn release(&self, name: &str, _version: &str, _checksum: &str) -> Result<Files, Unread> {
            Err(unread(name))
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
            Err(unread(url))
        }

        fn page(&self, url: &str) -> Result<String, Unread> {
            Err(unread(url))
        }

        fn file(&self, url: &str) -> Result<File, Unread> {
            if url.contains("gone") {
                return Err(unread(url));
            }
            Ok(File {
                digest: "d".repeat(64),
                bytes: b"cases".to_vec(),
            })
        }

        fn debian_index(&self, suite: &crate::debian::Suite) -> Result<String, Unread> {
            Err(unread(&suite.index()))
        }
    }

    /// Verifies: REQ-CI-6181. Technique: scenario, fault-injection. Oracle:
    /// decision 0442 -- a trial fetches the newer version, writes the table
    /// pinning it into the job's own checkout, lays the corpora there with
    /// the archive fetched already handed over, so that it is not fetched
    /// twice, and runs each test but the pinned version's counts with the
    /// store named, keeps the proposed table, puts the checkout's table
    /// back; a failing test is said by its panic, and
    /// an archive that cannot be had leaves the trial unmade.
    #[test]
    fn a_trial_pins_the_version_in_a_checkout_of_its_own_and_runs_the_tests() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (tried, table) = trying(directory.path());
        assert!(format!("{tried:?}").starts_with("Tried { root: "));
        let suites = Suites::read(&table).expect("the table");
        let suite = suites.named("listed").expect("a row");
        let passed = tried
            .trial(suite, "20250101", "https://e.org/x/t20250101.tar.gz")
            .expect("tried");
        assert!(passed.passed && passed.said.is_empty(), "{passed:?}");
        assert_eq!(
            (passed.sha256.as_str(), passed.size),
            ("d".repeat(64).as_str(), 5)
        );
        let proposed = std::fs::read_to_string(&passed.proposed).expect("kept");
        let pinned = Suites::read(&proposed).expect("the proposal reads");
        assert_eq!(
            pinned.named("listed").map(|row| row.version.as_str()),
            Some("20250101")
        );
        let checkout = directory.path().join("state/suites/checkout");
        assert_eq!(
            std::fs::read_to_string(checkout.join(super::TABLE)).expect("put back"),
            table
        );
        let store = directory.path().join("state/suites/store");
        let asked = std::fs::read_to_string(directory.path().join("asked")).expect("asked");
        // The lay is told the run's time left but a minute: 89 minutes and
        // some seconds, however long the test has taken so far.
        let within = asked
            .split_once(" --within ")
            .and_then(|(_, rest)| rest.split_once(' '))
            .and_then(|(seconds, _)| seconds.parse::<u64>().ok())
            .expect("the lay told its bound");
        assert!((60..=89 * 60).contains(&within), "{asked}");
        assert_eq!(
            asked,
            format!(
                "xtask setup corpora --into {store} --taken {taken} --within {within} ATOMOS_CORPORA=\n\
                 taken: cases\n\
                 test --locked -p atomos-xml --features network --test w3c_suite -- --skip pinned_counts ATOMOS_CORPORA={store}\n",
                store = store.display(),
                taken = directory
                    .path()
                    .join("state/suites/listed-20250101.archive")
                    .display(),
            )
        );
        // The archive handed to the lay is not left beside the proposal.
        assert!(
            !directory
                .path()
                .join("state/suites/listed-20250101.archive")
                .exists()
        );
        std::fs::write(directory.path().join("empty"), "").expect("written");
        let empty = tried
            .trial(suite, "20250101", "https://e.org/x/t20250101.tar.gz")
            .expect("tried");
        assert!(!empty.passed);
        assert_eq!(empty.said, "atomos-xml/w3c_suite: it ran no test");
        std::fs::remove_file(directory.path().join("empty")).expect("removed");
        std::fs::write(directory.path().join("failing"), "").expect("written");
        let failed = tried
            .trial(suite, "20250101", "https://e.org/x/t20250101.tar.gz")
            .expect("tried again, in the checkout made before");
        assert!(!failed.passed);
        assert_eq!(
            failed.said,
            "atomos-xml/w3c_suite: thread 't' panicked at tests/w3c_suite.rs:1:1: 3 of 9 cases miss their verdict"
        );
        assert!(
            tried
                .trial(suite, "1", "https://e.org/gone/t1.tar.gz")
                .is_err()
        );
        std::fs::write(directory.path().join("refusing"), "").expect("written");
        let unlaid = tried
            .trial(suite, "20250101", "https://e.org/x/t20250101.tar.gz")
            .expect_err("the lay refused");
        assert_eq!(unlaid.why, "no room");
    }

    /// A repository of [`table`] beneath `directory`, and a trial made in a
    /// place of its own there through [`Serving`] and the stand-in cargo,
    /// with the run's whole time left.
    fn trying(directory: &std::path::Path) -> (Tried<'static>, String) {
        let root = directory.join("checkout");
        let table = table();
        repository(&root, &table);
        let tried = Tried {
            root,
            place: directory.join("state/suites"),
            upstreams: &Serving,
            cargo: cargo(directory),
            until: Instant::now() + super::WITHIN,
        };
        (tried, table)
    }

    /// Verifies: REQ-CI-6181. Technique: fault-injection. Oracle: decision
    /// 0442 -- a trial that cannot be made is a source not read, said:
    /// where the job's repository has no commit to take a checkout of, and
    /// where the run's trials have taken their time.
    #[test]
    fn a_trial_without_a_commit_or_time_left_is_unmade() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (tried, table) = trying(directory.path());
        let suites = Suites::read(&table).expect("the table");
        let suite = suites.named("listed").expect("a row");
        // A repository of no commit: no checkout of it can be taken.
        let empty = directory.path().join("empty");
        std::fs::create_dir_all(empty.join("crates/atomos-suites/data")).expect("made");
        std::fs::write(empty.join(super::TABLE), &table).expect("written");
        let said = atomos_ci::process::Program::new("git")
            .args(["init", "--quiet"])
            .arg(&empty)
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("ran");
        assert!(said.exit.success());
        let plain = Tried {
            root: empty,
            place: directory.path().join("state/other"),
            ..tried
        };
        let unchecked = plain
            .trial(suite, "20250101", "https://e.org/x/t20250101.tar.gz")
            .expect_err("no commit to take a checkout of");
        assert_eq!(unchecked.what, "listed at 20250101");
        let spent = Tried {
            until: Instant::now(),
            ..plain
        };
        let late = spent
            .trial(suite, "20250101", "https://e.org/x/t20250101.tar.gz")
            .expect_err("no time left");
        assert_eq!(
            late.why,
            "the run's trials took their 90 minutes; it is tried on the next run"
        );
    }
}
