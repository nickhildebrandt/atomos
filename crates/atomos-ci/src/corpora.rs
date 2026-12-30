// SPDX-License-Identifier: Apache-2.0

//! The pinned corpora the network's suite reads (decision 0442; for the
//! PDF engine's corpus, decision 0254 section 8, REQ-PDF-247, roadmap
//! M0.608 and the coordinator's ruling of 2026-12-29 on review corpuslaid
//! 2): which of its crates read them, and the one store laid for them
//! once, before the suite's steps run, as a job of the driver's own with a
//! deadline and a time of its own.
//!
//! - **The readers** are the workspace's crates whose tests take
//!   `atomos-corpora` ([`READS`]), which holds the store and its reading,
//!   as Cargo says their manifests -- never a list ([`readers`]): the
//!   crates whose tests read a public test collection, and the PDF
//!   engine's corpus gates (`atomos-pdf-syntax`'s and
//!   `atomos-pdf-interpret`'s `tests/corpus.rs`).
//! - **The lay** is the workspace's task (`cargo xtask setup corpora`, in
//!   `atomos-manual-build`): it fetches through the product's one fetch
//!   scheduler, which the driver does not link (decision 0200), so the
//!   driver hands the task on, in the target directory as Cargo states it
//!   ([`laid`]). It lays into the one store a host keeps across checkouts
//!   (`atomos_suites::STORE` in atomos's own directory of this user's
//!   cache, [`Placed`]), so that a file once had is read from it, held to
//!   its hash, and an outage of a publisher reaches only a file the store
//!   lacks -- the PDF files of the tier the run names. The release tier's
//!   PDF files are 7,177, 3.2 GB, laid cold in 355 to 452 s on a build VM
//!   (measurement 0515), while the bound the bytes give a lay at the
//!   slowest line the fetch scheduler waits out is near seven hours --
//!   longer than the stage the network suite runs in may take. So the lay
//!   is told its share ([`BOUNDS`]): where the line is slower than the
//!   job's deadline allows it says where it stood, and the next run goes on
//!   where it stopped, before the job is ended at the whole. What the lay
//!   says goes to the driver's standard error as it is said, each minute of
//!   a slow one among it. Its time is written down in the run's history as
//!   [`NAME`] and shown, never judged: a run that fetches the corpora and
//!   one that finds them laid take two times by construction.
//!
//! A reading crate's line of the network's suite names the store's place
//! ([`stored`]), which the stage hands its tests as `ATOMOS_CORPORA`,
//! running them in a network of their own: they fetch nothing. Where the
//! store cannot be laid, its readers' lines say so ([`UNLAID`]) and the
//! stage fails their steps, the lay having named the source whose outage
//! it is -- never a skip, and the other crates' steps run all the same. A
//! Cargo that cannot say the readers fails the listing.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_directories::{Base, Directories};

use crate::deps::metadata::{self, Members};
use crate::process::{self, Program};

/// The name the lay's runs are kept under in the run's history.
pub const NAME: &str = "corpora";

/// The crate that holds the store and its reading: a crate whose tests
/// take it reads the store.
pub const READS: &str = "atomos-corpora";

/// The store field of a crate's line that reads no corpus.
pub const UNREAD: &str = "-";

/// The store field of a reading crate's line where the store could not be
/// laid: the stage fails the crate's step.
pub const UNLAID: &str = "!";

/// How long each step of the lay may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// `cargo xtask` building the task before the lay starts: the store and
    /// the manual's builder, from nothing on a loaded build VM.
    pub building: Duration,
    /// The lay itself, which it is told: eight times the slower of the
    /// release tier's cold lays of the PDF corpus on a build VM (452 s,
    /// measurement 0515).
    pub laying: Duration,
    /// What the lay may take past its share to say where it stood and end,
    /// before the job ends it.
    pub ending: Duration,
}

impl Bounds {
    /// The job's deadline: every step's together.
    #[must_use]
    pub fn within(&self) -> Duration {
        self.building
            .saturating_add(self.laying)
            .saturating_add(self.ending)
    }
}

/// The lay's bounds: an hour and three quarters together, below the two
/// hours the stages that run the network suite are given at the least
/// (`crate::deadline::bounds_of`).
pub const BOUNDS: Bounds = Bounds {
    building: Duration::from_mins(30),
    laying: Duration::from_hours(1),
    ending: Duration::from_mins(5),
};

/// Why the corpora the suite's crates read could not be laid.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Cargo could not say the workspace's crates.
    #[error("the crates whose tests read the pinned corpora could not be said")]
    Unlisted(#[source] metadata::Error),
    /// Where this user's cache is, nothing says: the host keeps no store.
    #[error(
        "the store of the pinned corpora has no place: nothing says where this user's cache is"
    )]
    Homeless(#[source] atomos_directories::Error),
    /// The lay could not be run, or ran past its deadline.
    #[error("{program} could not be run within its deadline")]
    Unrun {
        /// The command, as a person would type it.
        program: String,
        /// Why.
        #[source]
        source: process::Error,
    },
    /// The lay failed, and said why: a file a publisher does not give as
    /// pinned, or the lay past its bound.
    #[error(
        "{program} ended with {status}: a publisher's outage where it names a source above, not \
         the tree's"
    )]
    Unlaid {
        /// The command, as a person would type it.
        program: String,
        /// What it ended with.
        status: i32,
    },
    /// The lay's time could not be written down.
    #[error("the time of the lay could not be written down")]
    Unkept(#[source] crate::history::Error),
}

/// The workspace's crates `members` holds whose tests take [`READS`], in
/// Cargo's order.
#[must_use]
pub fn readers(members: &Members) -> Vec<String> {
    members
        .members()
        .filter(|package| {
            package
                .dependencies
                .iter()
                .any(|declared| declared.name == READS && declared.kind.as_deref() == Some("dev"))
        })
        .map(|package| package.name.clone())
        .collect()
}

/// Where a lay lays and what of it the run keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// The store: the host's own.
    pub store: PathBuf,
    /// The history the lay's time is written down in, and the tier it is
    /// kept under: none where the run names none, as a run by hand.
    pub history: Option<(PathBuf, String)>,
    /// The tier whose PDF files are laid: none lays the sample.
    pub tier: Option<String>,
}

impl Placed {
    /// The store of the host `directories` describe --
    /// [`atomos_suites::STORE`] in atomos's own directory of this user's
    /// cache -- and the run's history, its kept tier and the tier it runs
    /// in, as `set` reads `ATOMOS_CI_HISTORY`, `ATOMOS_CI_KEPT` and
    /// `ATOMOS_CI_TIER`: each none where it is not set, or empty.
    ///
    /// # Errors
    ///
    /// [`Error::Homeless`] where nothing says where this user's cache is.
    pub fn of(
        directories: &Directories,
        set: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, Error> {
        let store = directories
            .atomos(Base::Cache)
            .map_err(Error::Homeless)?
            .join(atomos_suites::STORE);
        let set = |name: &str| set(name).filter(|value| !value.is_empty());
        let history = set("ATOMOS_CI_HISTORY")
            .zip(set(crate::inputs::KEPT))
            .map(|(directory, kept)| (Path::new(&directory).join(format!("{NAME}.tsv")), kept));
        Ok(Self {
            store,
            history,
            tier: set("ATOMOS_CI_TIER"),
        })
    }
}

/// The corpora of `placed`'s tier laid into its store by `cargo xtask
/// setup corpora`, run by `cargo` in the repository at `root` and in
/// `target`, the target directory as Cargo states it, within `bounds`;
/// what the lay says on the driver's own standard error as it says it,
/// which the lay inherits; its time written down where the run keeps a
/// history: where the store is.
///
/// # Errors
///
/// The lay could not be run, ran past the job's deadline or failed --
/// having said why -- or its time could not be written down.
pub fn laid(
    (root, cargo): (&Path, &Program),
    placed: &Placed,
    target: &str,
    bounds: Bounds,
) -> Result<PathBuf, Error> {
    let lay = cargo
        .clone()
        .args(["xtask", "setup", "corpora", "--into"])
        .arg(&placed.store)
        .arg("--within")
        .arg(bounds.laying.as_secs().to_string())
        .args(
            placed
                .tier
                .iter()
                .flat_map(|tier| ["--tier", tier.as_str()]),
        )
        .env("CARGO_TARGET_DIR", target)
        .current_dir(root);
    let unrun = |source| Error::Unrun {
        program: lay.said(),
        source,
    };
    let started = Instant::now();
    let exit = lay
        .start_saying_to_the_caller()
        .and_then(|mut running| running.finished(bounds.within(), None))
        .map_err(unrun)?;
    if !exit.success() {
        return Err(Error::Unlaid {
            program: lay.said(),
            status: exit.status(),
        });
    }
    if let Some((history, kept)) = &placed.history {
        let seconds = started.elapsed().as_secs_f64();
        crate::recipes::kept(history, NAME, kept, seconds).map_err(Error::Unkept)?;
    }
    Ok(placed.store.clone())
}

/// The network's suite's lines `listed`, `<crate>\t<features>\t<target>...`,
/// each with its store between its features and its targets: the place
/// `lay` lays where the crate is one of `readers`, [`UNREAD`] where it is
/// not -- the store laid once, and only where a crate listed reads it.
/// Where `lay` fails, why is told to `said` and a reader's store is
/// [`UNLAID`].
pub fn stored(
    listed: &[String],
    readers: &[String],
    lay: impl FnOnce() -> Result<PathBuf, Error>,
    said: &mut dyn FnMut(&Error),
) -> Vec<String> {
    let reads = |line: &str| {
        line.split('\t')
            .next()
            .is_some_and(|krate| readers.iter().any(|reader| reader == krate))
    };
    let store = listed.iter().any(|line| reads(line)).then(|| {
        lay().map_or_else(
            |error| {
                said(&error);
                UNLAID.to_owned()
            },
            |store| store.display().to_string(),
        )
    });
    listed
        .iter()
        .map(|line| {
            let mut fields = line.splitn(3, '\t');
            let (krate, features, targets) = (
                fields.next().unwrap_or_default(),
                fields.next().unwrap_or_default(),
                fields.next().unwrap_or_default(),
            );
            let place = store.as_deref().filter(|_| reads(line)).unwrap_or(UNREAD);
            format!("{krate}\t{features}\t{place}\t{targets}")
        })
        .collect()
}

/// The network's suite's lines `listed` of the workspace at `root`, each
/// with its store ([`stored`]): the readers as `cargo` says them, and the
/// store laid by `cargo` where one is listed, where `placed` says, within
/// [`BOUNDS`] -- why it could not be told to `said`.
///
/// # Errors
///
/// [`Error::Unlisted`] where Cargo cannot say the readers.
pub fn network(
    (root, cargo): (&Path, &Program),
    listed: &[String],
    placed: impl FnOnce() -> Result<Placed, Error>,
    said: &mut dyn FnMut(&Error),
) -> Result<Vec<String>, Error> {
    let members = metadata::members(root, "the workspace", cargo).map_err(Error::Unlisted)?;
    Ok(stored(
        listed,
        &readers(&members),
        || laid((root, cargo), &placed()?, &members.target_directory, BOUNDS),
        said,
    ))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_directories::{Directories, Variable};

    use super::{BOUNDS, Bounds, Error, NAME, Placed, UNLAID, UNREAD, laid, network, stored};
    use crate::process::Program;

    /// A Cargo of the test's own in `directory`: asked `metadata`, it
    /// answers a workspace of three members whose target directory is
    /// `directory`'s `target` -- `reads`, whose tests take the store,
    /// `links`, which links it, and `plain` -- or fails where `directory`
    /// holds `refuse`; asked anything else, it writes its arguments and the
    /// target directory it was handed to `asked`, says `noted` on its
    /// standard error, and sleeps where `directory` holds `sleep`, then
    /// exits with what `directory`'s `exit` holds.
    fn cargo(directory: &Path) -> Program {
        let target = directory.join("target");
        let metadata = format!(
            r#"{{"packages": [
                {{"id": "plain 1", "name": "plain", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/plain/Cargo.toml"}},
                {{"id": "reads 1", "name": "reads", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/reads/Cargo.toml",
                 "dependencies": [{{"name": "atomos-corpora", "req": "*", "kind": "dev"}}]}},
                {{"id": "links 1", "name": "links", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/links/Cargo.toml",
                 "dependencies": [{{"name": "atomos-corpora", "req": "*", "kind": null}}]}}
            ],
            "workspace_members": ["reads 1", "links 1", "plain 1"],
            "workspace_root": "/r",
            "target_directory": "{}"}}"#,
            target.display()
        );
        let here = directory.display();
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = metadata ]; then\n\
             \x20   [ -e {here}/refuse ] && {{ echo 'error: refused' >&2; exit 101; }}\n\
             \x20   cat <<'EOF'\n{metadata}\nEOF\n\
             \x20   exit 0\n\
             fi\n\
             printf '%s\\n' \"$@\" \"CARGO_TARGET_DIR=$CARGO_TARGET_DIR\" > {here}/asked\n\
             echo noted >&2\n\
             [ -e {here}/sleep ] && exec sleep 600\n\
             exit \"$(cat {here}/exit)\"\n"
        );
        let path = directory.join("cargo");
        atomos_testkit::executable::write(&path, script, 0o755);
        std::fs::write(directory.join("exit"), "0").expect("written");
        Program::new(path)
    }

    /// A lay into the store `store` of the tier `release`, its time kept
    /// in `history` under `release`.
    fn placed(store: &Path, history: &Path) -> Placed {
        Placed {
            store: store.to_owned(),
            history: Some((history.to_owned(), "release".to_owned())),
            tier: Some("release".to_owned()),
        }
    }

    /// Verifies: REQ-CI-6180, REQ-PDF-247. Technique: partition -- a crate
    /// whose tests take the store, one that links it, one that does not,
    /// and a Cargo that refuses. Oracle: decision 0442 -- the readers are
    /// the members whose tests take the store; a reader's line names the
    /// store laid where the run places it, or says it unlaid where it has
    /// no place, a line of no reader asks no place at all; a Cargo that
    /// cannot say them fails the listing, never an empty list.
    #[test]
    fn the_readers_are_the_crates_whose_tests_take_the_store() {
        let directory = tempfile::tempdir().expect("a directory");
        let cargo = cargo(directory.path());
        let store = directory.path().join("store");
        let history = directory.path().join("history.tsv");
        let listed = [
            "plain\tnetwork\tnames".to_owned(),
            "reads\tnetwork\tcorpus".to_owned(),
        ];
        let mut unsaid = |error: &Error| panic!("{}", atomos_error::said(error));
        assert_eq!(
            network(
                (directory.path(), &cargo),
                &listed,
                || Ok(placed(&store, &history)),
                &mut unsaid
            )
            .expect("listed"),
            [
                format!("plain\tnetwork\t{UNREAD}\tnames"),
                format!("reads\tnetwork\t{}\tcorpus", store.display()),
            ]
        );
        assert!(directory.path().join("asked").exists());
        // No reader listed: no place asked for, nothing laid.
        assert_eq!(
            network(
                (directory.path(), &cargo),
                &listed[..1],
                || panic!("a place asked for no reader"),
                &mut unsaid
            )
            .expect("listed"),
            [format!("plain\tnetwork\t{UNREAD}\tnames")]
        );
        // A reader listed where the run places no store: its line says the
        // store unlaid, why said, and the other line is as it was.
        let mut why = Vec::new();
        let homeless = network(
            (directory.path(), &cargo),
            &listed,
            || Placed::of(&Directories::of(|_| None), |_| None),
            &mut |error| why.push(atomos_error::said(error)),
        )
        .expect("listed");
        assert_eq!(
            homeless,
            [
                format!("plain\tnetwork\t{UNREAD}\tnames"),
                format!("reads\tnetwork\t{UNLAID}\tcorpus"),
            ]
        );
        assert!(
            matches!(&why[..], [one] if one.starts_with("the store of the pinned corpora has no place")),
            "{why:?}"
        );
        std::fs::write(directory.path().join("refuse"), "").expect("written");
        let refused = network(
            (directory.path(), &cargo),
            &listed,
            || panic!("a place asked for with no readers said"),
            &mut unsaid,
        )
        .expect_err("refused");
        assert!(matches!(refused, Error::Unlisted(_)), "{refused:?}");
        assert!(
            atomos_error::said(&refused)
                .starts_with("the crates whose tests read the pinned corpora could not be said")
        );
    }

    /// Verifies: REQ-CI-6180. Technique: partition -- each variable set,
    /// empty or unset. Oracle: decision 0442 -- the store is the host's,
    /// in atomos's own directory of this user's cache; the time is kept
    /// only where the run names both its history and its kept tier; the
    /// tier is the run's.
    #[test]
    fn a_lay_is_placed_in_the_host_s_store_and_kept_where_the_run_keeps_times() {
        let directories = Directories::of(|variable| match variable {
            Variable::Home => Some(OsString::from("/home/user")),
            _ => None,
        });
        let run = |name: &str| match name {
            "ATOMOS_CI_HISTORY" => Some("/history".to_owned()),
            "ATOMOS_CI_KEPT" => Some("feature".to_owned()),
            "ATOMOS_CI_TIER" => Some("release".to_owned()),
            _ => None,
        };
        assert_eq!(
            Placed::of(&directories, run).expect("placed"),
            Placed {
                store: PathBuf::from("/home/user/.cache/atomos/corpora"),
                history: Some((
                    PathBuf::from(format!("/history/{NAME}.tsv")),
                    "feature".to_owned()
                )),
                tier: Some("release".to_owned()),
            }
        );
        let by_hand = |name: &str| (name == "ATOMOS_CI_HISTORY").then(|| "/history".to_owned());
        let unkept = Placed::of(&directories, by_hand).expect("placed");
        assert_eq!((unkept.history, unkept.tier), (None, None));
        let empty = Placed::of(&directories, |_| Some(String::new())).expect("placed");
        assert_eq!((empty.history, empty.tier), (None, None));
    }

    /// Verifies: REQ-CI-6180. Technique: partition -- a reading crate
    /// among the listed, a lay that fails. Oracle: decision 0442 -- a
    /// reading crate's line names the store, every other line [`UNREAD`];
    /// the store is laid once, and only for a reading crate; where it
    /// fails, why is said and the reader's line says [`UNLAID`].
    #[test]
    fn a_reading_crate_s_line_names_the_store_laid_once_for_it_alone() {
        let listed = [
            "atomos-beta\tnetwork\tbuilt\tnames".to_owned(),
            "atomos-xml\tnetwork\tw3c_suite".to_owned(),
        ];
        let readers = ["atomos-xml".to_owned(), "atomos-pdf-syntax".to_owned()];
        let mut lays = 0;
        let mut unsaid = |error: &Error| panic!("{}", atomos_error::said(error));
        let lines = stored(
            &listed,
            &readers,
            || {
                lays += 1;
                Ok(PathBuf::from("/cache/atomos/corpora"))
            },
            &mut unsaid,
        );
        assert_eq!(lays, 1);
        assert_eq!(
            lines,
            [
                format!("atomos-beta\tnetwork\t{UNREAD}\tbuilt\tnames"),
                "atomos-xml\tnetwork\t/cache/atomos/corpora\tw3c_suite".to_owned(),
            ]
        );
        let mut why = Vec::new();
        let failed = stored(
            &listed,
            &readers,
            || {
                Err(Error::Unlaid {
                    program: "lay".to_owned(),
                    status: 1,
                })
            },
            &mut |error| why.push(atomos_error::said(error)),
        );
        assert_eq!(
            failed,
            [
                format!("atomos-beta\tnetwork\t{UNREAD}\tbuilt\tnames"),
                format!("atomos-xml\tnetwork\t{UNLAID}\tw3c_suite"),
            ]
        );
        assert!(
            matches!(&why[..], [one] if one.contains("a publisher's outage")),
            "{why:?}"
        );
    }

    /// Verifies: REQ-PDF-247, REQ-CI-6180. Technique: scenario. Oracle:
    /// the lay's definition -- the lay is run in the target directory
    /// Cargo states, into the host's store, told the tier and its share of
    /// the deadline, the store's place answered and the time written down
    /// under the lay's name where the run keeps a history; a lay that
    /// fails fails the listing, nothing written down.
    #[test]
    fn a_lay_is_told_its_store_tier_and_share_and_its_time_is_written_down() {
        let directory = tempfile::tempdir().expect("a directory");
        let cargo = cargo(directory.path());
        let history = directory.path().join("history.tsv");
        let target = directory.path().join("target");
        let store = directory.path().join("cache/atomos/corpora");
        let at = (directory.path(), &cargo);
        let target_said = target.display().to_string();
        let release = placed(&store, &history);
        assert_eq!(
            laid(at, &release, &target_said, BOUNDS).expect("laid"),
            store
        );
        let lay = std::fs::read_to_string(directory.path().join("asked")).expect("asked");
        assert_eq!(
            lay,
            format!(
                "xtask\nsetup\ncorpora\n--into\n{}\n--within\n{}\n--tier\nrelease\nCARGO_TARGET_DIR={}\n",
                store.display(),
                BOUNDS.laying.as_secs(),
                target.display()
            )
        );
        let written = std::fs::read_to_string(&history).expect("written down");
        let row: Vec<&str> = written.lines().last().expect("a row").split('\t').collect();
        assert_eq!(
            (row[1], row[4], row[5]),
            ("release", "ok", NAME),
            "{written}"
        );
        // No tier and no history, as a run by hand: the sample, its time
        // unkept.
        let count = || {
            std::fs::read_to_string(&history)
                .expect("written down")
                .lines()
                .count()
        };
        let rows = count();
        let by_hand = Placed {
            history: None,
            tier: None,
            ..release.clone()
        };
        laid(at, &by_hand, &target_said, BOUNDS).expect("laid");
        let lay = std::fs::read_to_string(directory.path().join("asked")).expect("asked");
        assert!(!lay.contains("--tier"), "{lay}");
        assert_eq!(count(), rows);
        // A lay that fails, having said why: the listing fails, its time
        // unkept.
        std::fs::write(directory.path().join("exit"), "3").expect("written");
        let failed = laid(at, &release, &target_said, BOUNDS);
        assert!(
            matches!(&failed, Err(Error::Unlaid { status: 3, .. })),
            "{failed:?}"
        );
        assert_eq!(count(), rows);
    }

    /// Verifies: REQ-PDF-247. Technique: fault injection. Oracle: the lay's
    /// definition -- a lay that outlives the job's deadline is ended and
    /// named, its time unkept; the job's deadline is every step's together.
    #[test]
    fn a_lay_past_the_job_s_deadline_is_ended_and_named() {
        let directory = tempfile::tempdir().expect("a directory");
        let cargo = cargo(directory.path());
        std::fs::write(directory.path().join("sleep"), "").expect("written");
        let history = directory.path().join("history.tsv");
        let none = Bounds {
            building: Duration::ZERO,
            laying: Duration::ZERO,
            ending: Duration::ZERO,
        };
        let overran = laid(
            (directory.path(), &cargo),
            &placed(directory.path(), &history),
            "/target",
            none,
        );
        assert!(
            matches!(
                &overran,
                Err(Error::Unrun {
                    source: crate::process::Error::Overran { .. },
                    ..
                })
            ),
            "{overran:?}"
        );
        assert!(!history.exists());
        assert_eq!(
            BOUNDS.within(),
            BOUNDS.building + BOUNDS.laying + BOUNDS.ending
        );
    }
}
