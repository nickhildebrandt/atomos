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
//!   cache, [`store`]), so that a file once had is read from it, held to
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
//! The tests job of the affected and the mechanism stages lays the store
//! once, before the first step of a reader's tests over the network and
//! only where one runs, and hands it each such step as `ATOMOS_CORPORA`,
//! running it in a network of its own: the tests fetch nothing
//! ([`crate::test_steps::corpus::handed`]). Where the store cannot be laid,
//! those steps are refused, saying why, the lay having named the source
//! whose outage it is -- never a skip, and the other crates' steps run all
//! the same.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_directories::{Base, Directories};

use crate::deps::metadata::{self, Members};
use crate::model::Tier;
use crate::process::Program;

/// The name the lay's runs are kept under in the run's history.
pub const NAME: &str = "corpora";

/// The crate that holds the store and its reading: a crate whose tests
/// take it reads the store.
pub const READS: &str = "atomos-corpora";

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

atomos_error::error! {
    /// Why the corpora the suite's crates read could not be laid.
    #[derive(Debug)]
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
            source: atomos_syscall_process::supervision::Error,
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
    pub tier: Option<Tier>,
}

/// The store of the host `directories` describe: [`atomos_suites::STORE`]
/// in atomos's own directory of this user's cache.
///
/// # Errors
///
/// [`Error::Homeless`] where nothing says where this user's cache is.
pub fn store(directories: &Directories) -> Result<PathBuf, Error> {
    Ok(directories
        .atomos(Base::Cache)
        .map_err(Error::Homeless)?
        .join(atomos_suites::STORE))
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
        .args(placed.tier.iter().flat_map(|tier| ["--tier", tier.word()]))
        .env("CARGO_TARGET_DIR", target)
        .current_dir(root);
    let unrun = |source| Error::Unrun {
        program: lay.said(),
        source,
    };
    let started = Instant::now();
    let exit = lay
        .start_saying_to_the_caller()
        .and_then(|mut running| {
            running.finished(
                &mut atomos_syscall_process::supervision::Deadline::within(bounds.within()),
                None,
            )
        })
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

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_directories::{Directories, Variable};

    use super::{BOUNDS, Bounds, Error, NAME, Placed, laid, readers, store};
    use crate::deps::metadata;
    use crate::model::Tier;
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
            tier: Some(Tier::Release),
        }
    }

    /// Verifies: REQ-CI-6180, REQ-PDF-247. Technique: partition -- a crate
    /// whose tests take the store, one that links it, one that does not.
    /// Oracle: decision 0442 -- the readers are the members whose tests
    /// take the store, as Cargo says them.
    #[test]
    fn the_readers_are_the_crates_whose_tests_take_the_store() {
        let directory = tempfile::tempdir().expect("a directory");
        let cargo = cargo(directory.path());
        let members = metadata::members(directory.path(), "the workspace", &cargo).expect("said");
        assert_eq!(readers(&members), ["reads"]);
    }

    /// Verifies: REQ-CI-6180. Technique: partition -- a home said, none
    /// said. Oracle: decision 0442 -- the store is the host's, in atomos's
    /// own directory of this user's cache; with no place for it, the lay
    /// has none and says so.
    #[test]
    fn the_store_is_the_host_s_in_the_user_s_cache() {
        let directories = Directories::of(|variable| match variable {
            Variable::Home => Some(OsString::from("/home/user")),
            _ => None,
        });
        assert_eq!(
            store(&directories).expect("placed"),
            PathBuf::from("/home/user/.cache/atomos/corpora")
        );
        let homeless = store(&Directories::of(|_| None)).expect_err("no place");
        assert!(matches!(homeless, Error::Homeless(_)), "{homeless:?}");
        assert!(
            atomos_error::said(&homeless)
                .starts_with("the store of the pinned corpora has no place")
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
                    source: atomos_syscall_process::supervision::Error::Overran { .. },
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
