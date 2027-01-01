// SPDX-License-Identifier: Apache-2.0

//! The image steps of a run of the QEMU acceptance tests (D-20261229-1656,
//! amending Q-081): the effect stage makes a directory its tests share the
//! results of steps with the same key in -- each distinct step runs once,
//! its key held hand over hand, and is served to every other test of the run --
//! names it in [`SHARED`], and takes it away as its job ends, saying what
//! its tests ran and were served ([`Shared`]). Two runs, and two hosts,
//! share nothing: each run's directory is its own, under the checkout's
//! `target/` and never under the run's directory, which a gate brings home
//! whole as its evidence.
//!
//! The nightly guard ([`crate::schedule::STEPS_COMPARED`]) runs the stage
//! sharing nothing: it names a directory in [`COMPARED`], where every test
//! keeps each step's result as its own and holds it to the first result
//! the run kept under the same key, and judges what was found there
//! ([`Counted::judged`]) -- a step whose result is not repeatable, which a
//! shared run never runs twice to see.
//!
//! What the tests do with the directory is the acceptance harness's and
//! the engine's (`atomos_engine::store::STEPS_SHARED`): the driver links no
//! crate of the product, so it reads the directory by the names of its
//! folders alone, the engine's ([`RAN`], [`SERVED`], [`DIFFERENCES`],
//! [`ALIKE`]).

use std::path::Path;

use atomos_syscall_process::locked::Locked;

/// The variable naming a run's share of steps to its tests: the test kit's
/// (`atomos_testkit::steps_of_the_run::SHARED`).
pub const SHARED: &str = "ATOMOS_TEST_STEPS_SHARED";

/// The variable naming a run's comparison of steps to its tests: the test
/// kit's (`atomos_testkit::steps_of_the_run::COMPARED`), and an input of
/// the driver's, which the guard sets.
pub const COMPARED: &str = "ATOMOS_TEST_STEPS_COMPARED";

/// The folder where a run notes each step that ran and was kept
/// (`atomos_engine::store::RAN`): a file each, named by the step's address
/// and the build.
pub const RAN: &str = "ran";

/// The folder where a run notes each step served from its share
/// (`atomos_engine::store::SERVED`).
pub const SERVED: &str = "served";

/// The folder where a comparison writes down each result that differs from
/// the first kept under its key (`atomos_engine::store::DIFFERENCES`): a
/// text a file.
pub const DIFFERENCES: &str = "differences";

/// The folder where a comparison notes each result alike to the first kept
/// under its key (`atomos_engine::store::ALIKE`): every later run of a step
/// is in it or in [`DIFFERENCES`].
pub const ALIKE: &str = "alike";

/// Where under the checkout's root a run's share of steps is made.
pub const PLACE: &str = "target/steps-shared";

/// How the name of a run's share begins in [`PLACE`].
const SHARE: &str = "run-";

/// How the name of the guard's comparison begins in [`PLACE`].
const COMPARISON: &str = "compared-";

/// A run's directory of steps -- its share, made for the effect stage's job,
/// or the guard's comparison -- held while it lasts (`flock(2)` on the
/// directory) and taken away with it, however it ends, the driver's end
/// too. One a run left behind -- killed, or its machine stopped, before it
/// could take it away -- is held by nobody, and the next run to make one in
/// the same [`PLACE`] takes it away, saying so ([`Shared::left`]): so that a
/// share of some GiB never stays in a checkout's `target/`.
#[derive(Debug)]
pub struct Shared {
    // Taken away before the hold is let go of, as fields drop in order.
    directory: tempfile::TempDir,
    _held: Locked,
    left: Vec<String>,
}

impl Shared {
    /// A share of its own below `root`'s [`PLACE`], every one there that
    /// nobody holds taken away.
    ///
    /// # Errors
    ///
    /// What the file system answered where it could not be made or held.
    pub fn made(root: &Path) -> Result<Self, std::io::Error> {
        Self::held(root, SHARE)
    }

    /// A comparison's directory of its own below `root`'s [`PLACE`], for
    /// the guard, as [`Shared::made`] makes a share.
    ///
    /// # Errors
    ///
    /// What the file system answered where it could not be made or held.
    pub fn compared(root: &Path) -> Result<Self, std::io::Error> {
        Self::held(root, COMPARISON)
    }

    /// A directory whose name begins with `prefix` made below `root`'s
    /// [`PLACE`] and held, while [`PLACE`] itself is held: those nobody
    /// holds taken away first. So no run takes another's for one left
    /// behind between the moment it is made and the moment it is held; and
    /// as the hold is the directory's own, no file of it stays behind.
    fn held(root: &Path, prefix: &str) -> Result<Self, std::io::Error> {
        let place = root.join(PLACE);
        std::fs::create_dir_all(&place)?;
        let making = Locked::exclusive(std::fs::File::open(&place)?)?;
        let left = swept(&place);
        let directory = tempfile::Builder::new().prefix(prefix).tempdir_in(&place)?;
        let held = Locked::exclusive(std::fs::File::open(directory.path())?)?;
        drop(making);
        Ok(Self {
            directory,
            _held: held,
            left,
        })
    }

    /// Where it is.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.directory.path()
    }

    /// What became of each directory of steps a run left behind, which
    /// this one's making took away: a line each.
    #[must_use]
    pub fn left(&self) -> &[String] {
        &self.left
    }

    /// What its run's tests ran and were served, said, as it is taken away
    /// -- and where it could not be, what the file system answered; then
    /// what became of each directory a run left behind ([`Shared::left`]).
    #[must_use]
    pub fn ended(self) -> String {
        let said = Counted::of(self.path()).said();
        let path = self.path().display().to_string();
        let mut said = match self.directory.close() {
            Ok(()) => said,
            Err(error) => format!(
                "{said}; the share {path} could not be taken away: {}",
                atomos_error::said(&error)
            ),
        };
        for left in &self.left {
            said.push_str("; ");
            said.push_str(left);
        }
        said
    }
}

/// Each directory of a run's steps in `place` that no run holds -- left
/// behind by one that ended before it could take it away -- taken away; a
/// line said of each, and of one that could not be.
fn swept(place: &Path) -> Vec<String> {
    names(place)
        .into_iter()
        .filter(|name| name.starts_with(SHARE) || name.starts_with(COMPARISON))
        .filter_map(|name| {
            let path = place.join(&name);
            let held = std::fs::File::open(&path).and_then(|file| {
                crate::sweep::lock::tried(file, crate::sweep::lock::Kind::Exclusive)
            });
            let what = format!(
                "{}, which a run left behind as it ended without taking it away (D-20261229-1656)",
                path.display()
            );
            match held {
                // Its run holds it: it is running.
                Ok(None) => None,
                Ok(Some(_unheld)) => Some(match std::fs::remove_dir_all(&path) {
                    Ok(()) => format!("{what}, taken away"),
                    Err(error) => format!(
                        "{what}, could not be taken away: {}",
                        atomos_error::said(&error)
                    ),
                }),
                Err(error) => Some(format!(
                    "{what}, could not be held to be taken away: {}",
                    atomos_error::said(&error)
                )),
            }
        })
        .collect()
}

/// What a run's directory of steps holds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Counted {
    /// How many steps ran and were kept, a test each.
    pub ran: usize,
    /// How many distinct steps those were.
    pub distinct: usize,
    /// How many were served from the share.
    pub served: usize,
    /// How many later runs of a step kept a result alike to the first.
    pub alike: usize,
    /// Each result that differs from the first of its key, by its note's
    /// name: what the comparison wrote down.
    pub differences: Vec<(String, String)>,
}

impl Counted {
    /// What the run's directory `directory` holds; a folder that is not
    /// there holds nothing.
    #[must_use]
    pub fn of(directory: &Path) -> Self {
        let ran = names(&directory.join(RAN));
        let mut distinct: Vec<&str> = ran
            .iter()
            .map(|name| {
                name.split_once('.')
                    .map_or(name.as_str(), |(address, _)| address)
            })
            .collect();
        distinct.dedup();
        let differences = names(&directory.join(DIFFERENCES))
            .into_iter()
            .map(|name| {
                let text = std::fs::read_to_string(directory.join(DIFFERENCES).join(&name))
                    .unwrap_or_else(|error| {
                        format!("(not read: {})\n", atomos_error::said(&error))
                    });
                (name, text)
            })
            .collect();
        Self {
            ran: ran.len(),
            distinct: distinct.len(),
            served: names(&directory.join(SERVED)).len(),
            alike: names(&directory.join(ALIKE)).len(),
            differences,
        }
    }

    /// A line of what was counted.
    #[must_use]
    pub fn said(&self) -> String {
        format!(
            "the run's image steps (D-20261229-1656): {} ran, {} distinct, {} run more than \
             once; {} served from the run's share",
            self.ran,
            self.distinct,
            self.ran - self.distinct,
            self.served
        )
    }

    /// The guard's verdict on a comparison: each difference written down, and
    /// failed where there is one, where a later run of a step is neither
    /// alike nor written down as differing -- its note could not be written
    /// -- or where no step ran in more than one test: a guard that compared
    /// nothing judged nothing.
    ///
    /// # Errors
    ///
    /// [`Unrepeatable`] naming how many steps differ, how many later runs
    /// were not accounted for, or none compared.
    pub fn judged(&self) -> Result<String, Unrepeatable> {
        match (self.differences.len(), self.ran - self.distinct) {
            (0, repeated) if repeated != self.alike => Err(Unrepeatable::Unaccounted {
                repeated,
                alike: self.alike,
            }),
            (0, 0) => Err(Unrepeatable::Nothing),
            (0, repeated) => Ok(format!(
                "{}; each of the {repeated} run(s) of a step after its first kept the result \
                 its first kept",
                self.said()
            )),
            (count, _) => Err(Unrepeatable::Differ { count }),
        }
    }
}

atomos_error::error! {
    /// Why the guard of repeatable steps fails.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unrepeatable {
        /// Steps whose results differ between two tests.
        #[error(
            "{count} step(s) kept a result that differs from the one another test of the run kept \
             under the same key, each written down above: a step that is not repeatable \
             (D-20261229-1656)"
        )]
        Differ {
            /// How many.
            count: usize,
        },
        /// The run's notes disagree: as many later runs of a step as `repeated`,
        /// `alike` of them noted alike to the first and none differing.
        #[error(
            "the run noted {repeated} later run(s) of a step and {alike} compared alike, none \
             differing: a note of the comparison could not be written, so it judges nothing \
             (D-20261229-1656)"
        )]
        Unaccounted {
            /// Later runs of a step the run noted.
            repeated: usize,
            /// Of them, noted alike.
            alike: usize,
        },
        /// No step ran in more than one test.
        #[error(
            "no step of the run ran in more than one test, so no result was held to another: the \
             run compared nothing, and judges nothing (D-20261229-1656)"
        )]
        Nothing,
    }
}

/// The names in `directory`, in order; none where it cannot be read.
fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The file of a machine's history the guard keeps a row of each of its
/// runs in, beside its stages' times ([`crate::history`], its one reader
/// and writer), which `cargo xtask validate schedule steps-compared` reads
/// ([`checked`]).
pub const RECORD: &str = "steps-compared.tsv";

/// The name the guard's row is kept under: its job's.
pub const GUARD: &str = "steps-compared";

/// The result a run of the guard is kept with whose comparison found every
/// later run of a step alike to its first ([`Counted::judged`]); any other
/// is kept [`UNCOMPARED`].
pub const COMPARED_ALIKE: &str = "compared";

/// The result a run of the guard is kept with whose comparison did not
/// pass: a difference, a note unwritten, or nothing compared.
pub const UNCOMPARED: &str = "uncompared";

/// How long ago the guard's last run may have ended: 48 hours, so that a
/// guard that did not run, or gave way to landings, two nights in a row is
/// red, never silent (D-20261229-1656's release; stepshare-review
/// finding 3).
pub const WITHIN: std::time::Duration = std::time::Duration::from_hours(48);

/// How far after the check's own time the last run may have ended and
/// still be read, its age none: an hour, as for the budgets' record
/// (`crate::budgets::record::AHEAD`).
pub const AHEAD: std::time::Duration = std::time::Duration::from_hours(1);

/// A run of the guard, as its record keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guard<'a> {
    /// When it ended.
    pub ended: std::time::SystemTime,
    /// What it took of the clock.
    pub took: std::time::Duration,
    /// The tree it ran on, by its name; [`crate::history::UNSAID`] where it
    /// could not be named.
    pub tree: &'a str,
    /// Whether its comparison found every later run of a step alike.
    pub compared: bool,
}

/// The run `run` kept in the record at `path`: a row.
///
/// # Errors
///
/// A record that cannot be made, read or written.
pub fn kept(path: &Path, run: &Guard<'_>) -> Result<(), crate::history::Error> {
    let result = if run.compared {
        COMPARED_ALIKE
    } else {
        UNCOMPARED
    };
    crate::history::append(
        path,
        &crate::history::Row {
            when: crate::history::when(run.ended),
            tier: crate::history::UNSAID.to_owned(),
            tree: run.tree.to_owned(),
            seconds: run.took.as_secs_f64(),
            result: result.to_owned(),
            name: GUARD.to_owned(),
            processor: None,
            work: None,
            load: None,
        },
    )
}

atomos_error::error! {
    /// Why the guard is not found to have compared within [`WITHIN`]: the
    /// share is unguarded.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unguarded {
        /// The machine's history could not be found.
        #[error("the machine's history, where the guard keeps its runs, could not be found: {0}")]
        Unplaced(String),
        /// The record holds no run of the guard.
        #[error(
            "{} holds no run of the guard of repeatable image steps: the share is unguarded \
             (D-20261229-1656)",
            path.display()
        )]
        Unrecorded {
            /// The record.
            path: std::path::PathBuf,
        },
        /// The record cannot be read.
        #[error("{} cannot be read: {why}", path.display())]
        Unread {
            /// The record.
            path: std::path::PathBuf,
            /// Why, said whole.
            why: String,
        },
        /// The guard's last run ended more than [`WITHIN`] ago.
        #[error(
            "the guard of repeatable image steps last ran {} h ago, at {ended} s since the epoch: \
             more than 48 hours, so the share went unguarded (D-20261229-1656)",
            age.as_secs() / 3600
        )]
        Stale {
            /// When it ended, in seconds since the epoch.
            ended: u64,
            /// How long ago.
            age: std::time::Duration,
        },
        /// The guard's last run did not compare every later run of a step
        /// alike.
        #[error(
            "the guard of repeatable image steps did not find every repeated step alike in its last \
             run, at {ended} s since the epoch on the tree {tree}: its own report says why \
             (D-20261229-1656)"
        )]
        Uncompared {
            /// When it ended, in seconds since the epoch.
            ended: u64,
            /// The tree it ran on, by its name.
            tree: String,
        },
    }
}

/// The guard's last run, found to have compared within [`WITHIN`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Last {
    /// When it ended, in seconds since the epoch.
    pub ended: u64,
    /// How long before the check.
    pub age: std::time::Duration,
    /// The tree it ran on, by its name.
    pub tree: String,
}

impl Last {
    /// What the check says of it.
    #[must_use]
    pub fn said(&self) -> String {
        format!(
            "the guard of repeatable image steps found every repeated step alike in its last run, \
             {} h ago (at {} s since the epoch) on the tree {} (D-20261229-1656)",
            self.age.as_secs() / 3600,
            self.ended,
            self.tree
        )
    }
}

/// The guard's last run in the rows `record` of the file `path`, held to
/// have compared alike within [`WITHIN`] of `now`, in seconds since the
/// epoch.
///
/// # Errors
///
/// [`Unguarded`]: no run, a time that does not read or lies ahead, a run
/// too old, or one that did not compare alike.
pub fn found(record: &[crate::history::Row], path: &Path, now: u64) -> Result<Last, Unguarded> {
    let Some(last) = record.iter().rev().find(|row| row.name == GUARD) else {
        return Err(Unguarded::Unrecorded {
            path: path.to_owned(),
        });
    };
    let unread = |why: String| Unguarded::Unread {
        path: path.to_owned(),
        why,
    };
    let Ok(ended) = last.when.parse::<u64>() else {
        return Err(unread(format!(
            "the guard's last run ended at {:?}, no number of seconds since the epoch",
            last.when
        )));
    };
    if ended.saturating_sub(now) > AHEAD.as_secs() {
        return Err(unread(format!(
            "the guard's last run ended at {ended} s since the epoch, more than an hour after \
             now ({now} s): the machine's clock or the record is wrong"
        )));
    }
    let age = std::time::Duration::from_secs(now.saturating_sub(ended));
    if age > WITHIN {
        return Err(Unguarded::Stale { ended, age });
    }
    if last.result != COMPARED_ALIKE {
        return Err(Unguarded::Uncompared {
            ended,
            tree: last.tree.clone(),
        });
    }
    Ok(Last {
        ended,
        age,
        tree: last.tree.clone(),
    })
}

/// [`found`] over the record at `path`, read, at `now`.
///
/// # Errors
///
/// Every [`Unguarded`] [`found`] finds, or a record that cannot be read
/// or is of an older form.
pub fn checked(path: &Path, now: std::time::SystemTime) -> Result<Last, Unguarded> {
    let unread = |why: String| Unguarded::Unread {
        path: path.to_owned(),
        why,
    };
    let record =
        crate::history::read_file(path).map_err(|error| unread(atomos_error::said(&error)))?;
    if record.left_behind {
        return Err(unread(format!(
            "it is of an older form, its first line not the history's header {:?}",
            crate::history::HEADER
        )));
    }
    found(&record.kept, path, crate::history::seconds(now))
}

/// The guard's record in this machine's history: in the directory
/// `ATOMOS_CI_HISTORY` names, or the one the driver keeps for the
/// machine's name ([`crate::history::Places`]).
///
/// # Errors
///
/// [`Unguarded::Unplaced`]: a machine or history that cannot be found.
pub fn record_here() -> Result<std::path::PathBuf, Unguarded> {
    record_of(
        crate::machine::key_of(&crate::machine::Kernel::this()),
        &crate::history::Places::from_environment(),
    )
}

/// [`record_here`]'s record, of the machine keyed `key`, its history kept
/// where `places` say.
///
/// # Errors
///
/// [`Unguarded::Unplaced`]: a machine or history that cannot be found.
fn record_of(
    key: Result<String, crate::machine::Error>,
    places: &crate::history::Places,
) -> Result<std::path::PathBuf, Unguarded> {
    let unplaced = |why: String| Unguarded::Unplaced(why);
    let key = key.map_err(|error| unplaced(atomos_error::said(&error)))?;
    let directory = places
        .directory(&key)
        .map_err(|error| unplaced(atomos_error::said(&error)))?;
    Ok(directory.join(RECORD))
}

/// Whether the job of `stage`, started where the caller names
/// `compared` -- the guard's run -- takes a share of its own: the effect
/// stage's, unless the run compares.
#[must_use]
pub fn shares(stage: crate::model::Stage, compared: Option<&std::ffi::OsStr>) -> bool {
    stage == crate::model::Stage::Effect && compared.is_none_or(std::ffi::OsStr::is_empty)
}

#[cfg(test)]
mod tests {
    use super::{ALIKE, Counted, DIFFERENCES, RAN, SERVED, Shared, Unrepeatable, shares};
    use crate::model::Stage;

    /// A run's directory holding `ran` notes, `served` notes, `alike` notes
    /// and the differences `differences`.
    fn directory(
        (ran, served, alike): (&[&str], &[&str], &[&str]),
        differences: &[(&str, &str)],
    ) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        for (folder, names) in [(RAN, ran), (SERVED, served), (ALIKE, alike)] {
            std::fs::create_dir_all(directory.path().join(folder)).expect("a folder");
            for name in names {
                std::fs::write(directory.path().join(folder).join(name), "a test").expect("noted");
            }
        }
        if !differences.is_empty() {
            std::fs::create_dir_all(directory.path().join(DIFFERENCES)).expect("a folder");
        }
        for (name, text) in differences {
            std::fs::write(directory.path().join(DIFFERENCES).join(name), text).expect("written");
        }
        directory
    }

    /// Verifies: REQ-TEST-225. Technique: partition -- steps run by two
    /// tests alike, each run once, run by two differently, and none.
    /// Oracle: D-20261229-1656: two equal digests pass; a difference fails
    /// naming what was written down; a comparison of nothing -- no step,
    /// or none run twice -- is no pass.
    #[test]
    fn the_guard_passes_equal_results_and_fails_a_difference_or_nothing_compared() {
        let equal = directory((&["aa.1", "aa.2", "bb.1"], &[], &["aa.2"]), &[]);
        let counted = Counted::of(equal.path());
        assert_eq!((counted.ran, counted.distinct, counted.served), (3, 2, 0));
        let judged = counted.judged().expect("equal results pass");
        assert!(judged.ends_with(
            "each of the 1 run(s) of a step after its first kept the result its first kept"
        ));
        assert!(judged.contains("3 ran, 2 distinct, 1 run more than once; 0 served"));
        let once = directory((&["aa.1", "bb.1"], &[], &[]), &[]);
        let unwritten = directory((&["aa.1", "aa.2", "aa.3"], &[], &["aa.2"]), &[]);
        assert_eq!(
            Counted::of(unwritten.path()).judged(),
            Err(Unrepeatable::Unaccounted {
                repeated: 2,
                alike: 1
            }),
            "a comparison whose note is missing judges nothing"
        );
        assert_eq!(
            Counted::of(once.path()).judged(),
            Err(Unrepeatable::Nothing),
            "each step ran once: nothing compared"
        );

        let differing = directory(
            (&["aa.1", "aa.2"], &[], &[]),
            &[(
                "aa.2",
                "the step \"write the time\" of the module clocked ...\n",
            )],
        );
        let counted = Counted::of(differing.path());
        assert_eq!(
            counted.differences,
            [(
                "aa.2".to_owned(),
                "the step \"write the time\" of the module clocked ...\n".to_owned()
            )]
        );
        assert_eq!(counted.judged(), Err(Unrepeatable::Differ { count: 1 }));
        // A difference that cannot be read is counted and said so.
        std::fs::create_dir(differing.path().join(DIFFERENCES).join("bb.2")).expect("made");
        let counted = Counted::of(differing.path());
        assert!(
            counted.differences[1].1.starts_with("(not read: "),
            "{:?}",
            counted.differences
        );
        assert_eq!(counted.judged(), Err(Unrepeatable::Differ { count: 2 }));

        let nothing = tempfile::tempdir().expect("a directory");
        assert_eq!(
            Counted::of(nothing.path()).judged(),
            Err(Unrepeatable::Nothing)
        );
        assert!(
            Unrepeatable::Nothing
                .to_string()
                .contains("compared nothing")
        );
        assert!(
            Unrepeatable::Differ { count: 2 }
                .to_string()
                .starts_with("2 step(s) kept a result that differs")
        );
        assert!(
            Unrepeatable::Unaccounted {
                repeated: 2,
                alike: 1
            }
            .to_string()
            .starts_with("the run noted 2 later run(s) of a step and 1 compared alike")
        );
    }

    /// Verifies: REQ-TEST-225. Technique: error guessing -- a share whose
    /// folder its user may not change, so that it cannot be taken away.
    /// Oracle: D-20261229-1656: the share goes with its run, and where it
    /// cannot, that is said with its counts.
    #[test]
    fn a_share_that_cannot_be_taken_away_is_said() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().expect("a checkout");
        let shared = Shared::made(root.path()).expect("made");
        let locked = shared.path().join(RAN);
        std::fs::create_dir_all(&locked).expect("a folder");
        std::fs::write(locked.join("aa.1"), "a test").expect("noted");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500))
            .expect("made unchangeable");
        let said = shared.ended();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
            .expect("made changeable again");
        assert!(
            said.starts_with("the run's image steps (D-20261229-1656): 1 ran")
                && said.contains("could not be taken away: "),
            "{said}"
        );
    }

    /// Verifies: REQ-TEST-225. Technique: scenario -- a share made, used,
    /// ended. Oracle: D-20261229-1656: the run's share lives in its own
    /// directory, starts empty and goes with the run, its counts said.
    #[test]
    fn a_share_is_made_empty_for_its_run_and_goes_with_it_saying_what_it_held() {
        let root = tempfile::tempdir().expect("a checkout");
        let shared = Shared::made(root.path()).expect("made");
        let path = shared.path().to_path_buf();
        assert!(path.starts_with(root.path().join(super::PLACE)));
        assert_eq!(std::fs::read_dir(&path).expect("there").count(), 0, "empty");
        let next = Shared::made(root.path()).expect("made");
        assert_ne!(next.path(), path, "each run its own");
        for (folder, name) in [(RAN, "aa.1"), (SERVED, "aa.2"), (SERVED, "aa.3")] {
            std::fs::create_dir_all(path.join(folder)).expect("a folder");
            std::fs::write(path.join(folder).join(name), "a test").expect("noted");
        }
        assert_eq!(
            shared.ended(),
            "the run's image steps (D-20261229-1656): 1 ran, 1 distinct, 0 run more than once; \
             2 served from the run's share"
        );
        assert!(!path.exists(), "taken away with its run");
        let compared = Shared::compared(root.path()).expect("made");
        assert!(compared.path().starts_with(root.path().join(super::PLACE)));
    }

    /// Verifies: REQ-TEST-225. Technique: scenario -- beside a share that
    /// runs, the directories a killed run left behind: a share, a
    /// comparison, one that cannot be emptied and one that cannot be
    /// opened; and a name of no run. Oracle: D-20261229-1656 (the share
    /// goes with its run) and stepshare-review finding 4: what nobody holds
    /// is taken away by the next run, said, and what a run holds is never.
    #[test]
    fn a_share_a_killed_run_left_behind_is_taken_away_by_the_next_and_a_held_one_never() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().expect("a checkout");
        let place = root.path().join(super::PLACE);
        let running = Shared::made(root.path()).expect("made");
        assert!(running.left().is_empty(), "{:?}", running.left());
        for name in [
            "run-killed",
            "compared-killed",
            "run-stuck",
            "run-closed",
            "kept",
        ] {
            std::fs::create_dir_all(place.join(name).join(RAN)).expect("a folder");
            std::fs::write(place.join(name).join(RAN).join("aa.1"), "a test").expect("noted");
        }
        let mode = |name: &str, mode: u32| {
            std::fs::set_permissions(place.join(name), std::fs::Permissions::from_mode(mode))
                .expect("its mode");
        };
        std::fs::set_permissions(
            place.join("run-stuck").join(RAN),
            std::fs::Permissions::from_mode(0o500),
        )
        .expect("made unchangeable");
        mode("run-closed", 0o000);
        let next = Shared::compared(root.path()).expect("made");
        std::fs::set_permissions(
            place.join("run-stuck").join(RAN),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("made changeable again");
        mode("run-closed", 0o700);
        assert!(running.path().exists(), "held by its run: kept");
        assert!(!place.join("run-killed").exists() && !place.join("compared-killed").exists());
        assert!(place.join("kept").exists(), "no run's");
        let left = next.left().join("\n");
        for (name, end) in [
            ("run-killed", "taken away"),
            ("compared-killed", "taken away"),
        ] {
            assert!(
                left.contains(&format!(
                    "{}, which a run left behind as it ended without taking it away \
                     (D-20261229-1656), {end}",
                    place.join(name).display()
                )),
                "{left}"
            );
        }
        assert!(
            left.contains("run-stuck, which a run left behind"),
            "{left}"
        );
        assert!(left.contains("could not be taken away: "), "{left}");
        assert!(
            left.contains("could not be held to be taken away: "),
            "{left}"
        );
        assert_eq!(next.left().len(), 4, "{left}");
        let said = next.ended();
        assert!(
            said.contains("compared-killed, which a run left behind"),
            "{said}"
        );
        // The share that ran is ended by its run, and the next made finds
        // nothing left behind but what it could not take away before.
        drop(running);
        let last = Shared::made(root.path()).expect("made");
        assert_eq!(last.left().len(), 2, "{:?}", last.left());
        assert!(
            last.left()
                .iter()
                .all(|left| left.ends_with(", taken away")),
            "{:?}",
            last.left()
        );
    }

    /// Verifies: REQ-TEST-225. Technique: boundary value analysis of the
    /// last run's age around 48 hours and an hour ahead, and partition of
    /// the record (none, the guard's run kept alike or not, another job's
    /// row after it, a time that does not read, a file of an older form, a
    /// machine whose history cannot be found). Oracle: D-20261229-1656's
    /// release and the coordinator's ruling on stepshare-review finding 3:
    /// the guard keeps its last run in the machine's history, and the check
    /// that reads it is red past 48 hours, never silent.
    #[test]
    fn the_guard_s_last_run_is_kept_and_red_past_48_hours_or_where_it_did_not_compare_alike() {
        use std::time::{Duration, UNIX_EPOCH};

        use super::{AHEAD, GUARD, Guard, RECORD, Unguarded, WITHIN, checked, found, kept};
        use crate::history::Row;
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join(RECORD);
        let now = 1_800_000_000;
        let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(seconds);
        assert_eq!(
            checked(&path, at(now)),
            Err(Unguarded::Unrecorded { path: path.clone() }),
            "no record: unguarded"
        );
        let run = |ended: u64, compared: bool| Guard {
            ended: at(ended),
            took: Duration::from_secs(7200),
            tree: "a-tree",
            compared,
        };
        kept(&path, &run(now - 3600, true)).expect("kept");
        let last = checked(&path, at(now)).expect("ran an hour ago");
        assert_eq!(
            (last.ended, last.age, last.tree.as_str()),
            (now - 3600, Duration::from_hours(1), "a-tree")
        );
        assert!(
            last.said().contains("its last run, 1 h ago"),
            "{}",
            last.said()
        );
        let within = WITHIN.as_secs();
        assert!(
            checked(&path, at(now - 3600 + within)).is_ok(),
            "48 hours to the second"
        );
        assert_eq!(
            checked(&path, at(now - 3600 + within + 1)),
            Err(Unguarded::Stale {
                ended: now - 3600,
                age: WITHIN + Duration::from_secs(1)
            }),
            "a second past 48 hours: red"
        );
        assert!(
            atomos_error::said(&Unguarded::Stale {
                ended: 1,
                age: WITHIN + Duration::from_secs(1)
            })
            .starts_with("the guard of repeatable image steps last ran 48 h ago")
        );
        // A clock a little behind reads it as just ended; one far behind
        // is said.
        assert_eq!(
            checked(&path, at(now - 3600 - AHEAD.as_secs())).map(|last| last.age),
            Ok(Duration::ZERO)
        );
        assert!(matches!(
            checked(&path, at(now - 3600 - AHEAD.as_secs() - 1)),
            Err(Unguarded::Unread { why, .. }) if why.contains("more than an hour after now")
        ));
        // A run that did not compare alike is the last, whatever came first.
        kept(&path, &run(now - 60, false)).expect("kept");
        assert_eq!(
            checked(&path, at(now)),
            Err(Unguarded::Uncompared {
                ended: now - 60,
                tree: "a-tree".to_owned()
            })
        );
        assert!(
            atomos_error::said(&Unguarded::Uncompared {
                ended: 1,
                tree: "t".to_owned()
            })
            .contains("did not find every repeated step alike in its last run")
        );
        // Another job's row is not the guard's.
        let row = |when: &str, name: &str| Row {
            when: when.to_owned(),
            tier: "-".to_owned(),
            tree: "a-tree".to_owned(),
            seconds: 1.0,
            result: super::COMPARED_ALIKE.to_owned(),
            name: name.to_owned(),
            processor: None,
            work: None,
            load: None,
        };
        let other = [
            row(&now.to_string(), GUARD),
            row(&now.to_string(), "budgets"),
        ];
        assert_eq!(
            found(&other, &path, now).map(|last| last.age),
            Ok(Duration::ZERO)
        );
        assert!(matches!(
            found(&[row("yesterday", GUARD)], &path, now),
            Err(Unguarded::Unread { why, .. }) if why.contains("\"yesterday\", no number")
        ));
    }

    /// Verifies: REQ-TEST-225. Technique: partition of where the guard's
    /// record is (a history the environment names, none placed, a machine
    /// whose name cannot be read, this one's) and of a record that does
    /// not read (an older form, a directory). Oracle: the coordinator's
    /// ruling on stepshare-review finding 3: the record is the machine's
    /// history's, and one the check cannot read is red, said.
    #[test]
    fn the_guard_s_record_is_the_machine_s_history_s_and_one_unread_is_said() {
        use std::time::{Duration, UNIX_EPOCH};

        use super::{RECORD, Unguarded, checked, record_of};
        use crate::history::Places;
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join(RECORD);
        let now = 1_800_000_000;
        let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(seconds);
        // A file of an older form, or none that reads, is said.
        std::fs::write(&path, "1\t2\n").expect("written");
        assert!(matches!(
            checked(&path, at(now)),
            Err(Unguarded::Unread { why, .. }) if why.starts_with("it is of an older form")
        ));
        assert!(matches!(
            checked(directory.path(), at(now)),
            Err(Unguarded::Unread { .. })
        ));
        assert!(
            atomos_error::said(&Unguarded::Unrecorded { path: path.clone() }).ends_with(
                "holds no run of the guard of repeatable image steps: the share is unguarded \
                 (D-20261229-1656)"
            )
        );
        // Where the record is: the machine's history, or nowhere said.
        let named = Places {
            named: Some(directory.path().join("history")),
            directories: atomos_directories::Directories::of(|_| None),
        };
        assert_eq!(
            record_of(Ok("atomos-build22".to_owned()), &named),
            Ok(directory.path().join("history").join(RECORD))
        );
        let nowhere = Places {
            named: None,
            directories: atomos_directories::Directories::of(|_| None),
        };
        assert!(matches!(
            record_of(Ok("atomos-build22".to_owned()), &nowhere),
            Err(Unguarded::Unplaced(_))
        ));
        let unnamed = Err(crate::machine::Error::NoHostname {
            path: "/proc/sys/kernel/hostname".to_owned(),
            name: "-".to_owned(),
        });
        let said = record_of(unnamed, &named).map_err(|red| atomos_error::said(&red));
        assert!(
            said.as_ref().is_err_and(|said| said.starts_with(
                "the machine's history, where the guard keeps its runs, could not be found: "
            )),
            "{said:?}"
        );
        // This machine's, as the environment places it.
        assert_eq!(
            super::record_here(),
            record_of(
                crate::machine::key_of(&crate::machine::Kernel::this()),
                &Places::from_environment()
            )
        );
    }

    /// Verifies: REQ-TEST-225. Technique: decision table of the stage and
    /// the caller's comparison. Oracle: D-20261229-1656: the effect stage
    /// shares unless the run compares; no other stage does.
    #[test]
    fn the_effect_stage_shares_unless_its_run_compares() {
        assert!(shares(Stage::Effect, None));
        assert!(shares(Stage::Effect, Some("".as_ref())));
        assert!(!shares(Stage::Effect, Some("/srv/work/compared".as_ref())));
        assert!(!shares(Stage::Affected, None));
    }

    /// Verifies: REQ-TEST-225. Technique: equivalence with the test kit's
    /// definition. Oracle: the one name a variable has.
    #[test]
    fn the_variables_are_the_test_kit_s() {
        assert_eq!(super::SHARED, atomos_testkit::steps_of_the_run::SHARED);
        assert_eq!(super::COMPARED, atomos_testkit::steps_of_the_run::COMPARED);
    }
}
