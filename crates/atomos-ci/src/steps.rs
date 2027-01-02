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
//! The run shares, with the steps, the two records a build keeps by what
//! they hold: the tables read of package indexes and the compressed blocks
//! of the images (D-20261230-1927-17), each made once a run.
//!
//! The nightly guard ([`crate::schedule::STEPS_COMPARED`]) runs the stage
//! sharing nothing: it names a directory in [`COMPARED`], where every test
//! keeps each step's result, table and block as its own and holds it to
//! the first the run kept under the same key, and judges what was found
//! there ([`Counted::judged`]) -- a step whose result is not repeatable, a
//! table derived for one test alone, a block compressed otherwise by one,
//! which a shared run never makes twice to see.
//!
//! What the tests do with the directory is the acceptance harness's and
//! the engine's (`atomos_engine::store::STEPS_SHARED`): the driver links no
//! crate of the product, so it reads the directory by the names of its
//! folders and notes alone, the engine's ([`RAN`], [`SERVED`],
//! [`DIFFERENCES`], [`ALIKE`], [`RECORDS_COMPARED`], [`TABLE`], [`BLOCK`],
//! [`TALLY`]).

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

/// The folder where a comparison notes its tally of the tables and blocks
/// each build made (`atomos_engine::store::RECORDS_COMPARED`): a file a
/// table and a file a pack, each a row of [`TALLY`].
pub const RECORDS_COMPARED: &str = "records-compared";

/// What the names of a run's notes of an index's table begin with, a dot
/// after it (`atomos_engine::store::TABLE`).
pub const TABLE: &str = "table";

/// What the names of a run's notes of a compressed block begin with, a dot
/// after it (`atomos_engine::store::BLOCK`).
pub const BLOCK: &str = "block";

/// The row a note of [`RECORDS_COMPARED`] holds
/// (`atomos_engine::store::TALLY`): how many tables or blocks the build
/// made were held to a first, how many of them were alike, how many
/// differed, and how many could not be held to a first at all. A pack's
/// note holds no row until the pack ends.
pub const TALLY: atomos_tsv::Form<4> =
    atomos_tsv::Form::new(["compared", "alike", "differing", "uncompared"]);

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
    /// name: what the comparison wrote down -- a step's, a table's or a
    /// block's.
    pub differences: Vec<(String, String)>,
    /// What the comparison found of the index tables the tests derived.
    pub tables: Tally,
    /// What the comparison found of the compressed blocks the tests made.
    pub blocks: Tally,
    /// How many notes of [`RECORDS_COMPARED`] are of no kind of record
    /// the guard knows, neither [`TABLE`]'s nor [`BLOCK`]'s.
    pub strays: usize,
    /// How many tables or blocks each build's tallies count as differing,
    /// by the kind and the build: what follows the last dot of a note's
    /// name, the engine's `noted_as`.
    pub tallied_differing: std::collections::BTreeMap<(&'static str, String), usize>,
}

/// What a run's comparison found of the records of one kind its tests
/// made, kept by what they hold: the rows of its notes ([`TALLY`]) summed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tally {
    /// How many were held to a first another test kept under the same name.
    pub compared: usize,
    /// How many of those were alike to it.
    pub alike: usize,
    /// How many of those differed.
    pub differing: usize,
    /// How many could not be held to the run's first at all.
    pub uncompared: usize,
    /// How many notes do not read as a row of [`TALLY`] whose counts add
    /// up -- a pack's that began and never ended among them.
    pub unread: usize,
}

impl Tally {
    /// The notes of [`RECORDS_COMPARED`] in `directory` whose names begin
    /// with `kind` and a dot, summed; and the records they count as
    /// differing added to `by_build`, by the kind and each note's build.
    fn of(
        directory: &Path,
        kind: &'static str,
        by_build: &mut std::collections::BTreeMap<(&'static str, String), usize>,
    ) -> Self {
        let folder = directory.join(RECORDS_COMPARED);
        names(&folder)
            .into_iter()
            .filter(|name| of_kind(name, kind))
            .fold(Self::default(), |tally, name| {
                let read = std::fs::read_to_string(folder.join(&name))
                    .ok()
                    .and_then(|text| tallied(&text));
                if let Some([_, _, differing, _]) = read {
                    let count = by_build
                        .entry((kind, build_of(&name).to_owned()))
                        .or_default();
                    *count = count.saturating_add(differing);
                }
                match read {
                    Some([compared, alike, differing, uncompared]) => Self {
                        compared: tally.compared.saturating_add(compared),
                        alike: tally.alike.saturating_add(alike),
                        differing: tally.differing.saturating_add(differing),
                        uncompared: tally.uncompared.saturating_add(uncompared),
                        ..tally
                    },
                    None => Self {
                        unread: tally.unread + 1,
                        ..tally
                    },
                }
            })
    }
}

/// The counts of a note of [`RECORDS_COMPARED`], `text`: one row of
/// [`TALLY`], its line's end after it, whose records compared are those
/// alike and those differing; none where it is not that.
fn tallied(text: &str) -> Option<[usize; 4]> {
    let row = TALLY.row(text.strip_suffix('\n')?).ok()?;
    let [compared, alike, differing, uncompared] = row.map(|count| count.parse::<usize>().ok());
    let counts = [compared?, alike?, differing?, uncompared?];
    let [compared, alike, differing, _] = counts;
    (alike.checked_add(differing) == Some(compared)).then_some(counts)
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
        let mut tallied_differing = std::collections::BTreeMap::new();
        let tables = Tally::of(directory, TABLE, &mut tallied_differing);
        let blocks = Tally::of(directory, BLOCK, &mut tallied_differing);
        Self {
            ran: ran.len(),
            distinct: distinct.len(),
            served: names(&directory.join(SERVED)).len(),
            alike: names(&directory.join(ALIKE)).len(),
            differences,
            tables,
            blocks,
            strays: names(&directory.join(RECORDS_COMPARED))
                .iter()
                .filter(|name| ![TABLE, BLOCK].into_iter().any(|kind| of_kind(name, kind)))
                .count(),
            tallied_differing,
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

    /// How many results differ from the first of their key: each step's
    /// written down, and of each kind of record, build by build, the more
    /// of those it wrote down and those its tallies count -- a pack writes
    /// down its first forty, and a tally that could not be written counts
    /// none; summed over the builds, so that one build's missing tally is
    /// never covered by another's larger one.
    fn differing(&self) -> usize {
        // By the kind and the build: (written down, tallied).
        let mut by_build: std::collections::BTreeMap<(&str, &str), (usize, usize)> =
            std::collections::BTreeMap::new();
        let mut steps = 0_usize;
        for (name, _) in &self.differences {
            match [TABLE, BLOCK].into_iter().find(|kind| of_kind(name, kind)) {
                Some(kind) => by_build.entry((kind, build_of(name))).or_default().0 += 1,
                None => steps += 1,
            }
        }
        for ((kind, build), count) in &self.tallied_differing {
            by_build.entry((*kind, build.as_str())).or_default().1 += count;
        }
        by_build
            .into_values()
            .fold(steps, |sum, (written, tallied)| {
                sum.saturating_add(written.max(tallied))
            })
    }

    /// The guard's verdict on a comparison: each difference written down,
    /// and failed where there is one -- a step's, a table's or a block's --,
    /// where a later run of a step is neither alike nor written down as
    /// differing -- its note could not be written --, where a tally of
    /// tables or blocks does not read or a record could not be held to its
    /// first, where a note is of no kind it knows, or where no step ran in more than
    /// one test, or no table or no block was made by more than one: a
    /// guard that compared nothing judged nothing.
    ///
    /// # Errors
    ///
    /// [`Unrepeatable`] naming how many results differ, how many later
    /// runs were not accounted for, how many tallies do not read, or what
    /// was not compared.
    pub fn judged(&self) -> Result<String, Unrepeatable> {
        let repeated = self.ran - self.distinct;
        match self.differing() {
            0 => {}
            count => return Err(Unrepeatable::Differ { count }),
        }
        if repeated != self.alike {
            return Err(Unrepeatable::Unaccounted {
                repeated,
                alike: self.alike,
            });
        }
        for (what, tally) in [
            ("index tables", self.tables),
            ("compressed blocks", self.blocks),
        ] {
            if tally.unread > 0 {
                return Err(Unrepeatable::Untallied {
                    what,
                    count: tally.unread,
                });
            }
            if tally.uncompared > 0 {
                return Err(Unrepeatable::Uncompared {
                    what,
                    count: tally.uncompared,
                });
            }
        }
        if self.strays > 0 {
            return Err(Unrepeatable::Untallied {
                what: "no kind of record the guard knows",
                count: self.strays,
            });
        }
        if repeated == 0 {
            return Err(Unrepeatable::Nothing);
        }
        for (what, tally) in [
            ("index table", self.tables),
            ("compressed block", self.blocks),
        ] {
            if tally.compared == 0 {
                return Err(Unrepeatable::NothingOf { what });
            }
        }
        Ok(format!(
            "{}; each of the {repeated} run(s) of a step after its first kept the result its \
             first kept, and each of the {} index table(s) and {} compressed block(s) a test \
             made after another was the first's (D-20261230-1927-17)",
            self.said(),
            self.tables.compared,
            self.blocks.compared
        ))
    }
}

atomos_error::error! {
    /// Why the guard of repeatable steps fails.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unrepeatable {
        /// Results -- of steps, index tables or compressed blocks -- that
        /// differ between two tests.
        #[error(
            "{count} result(s) of steps, index tables or compressed blocks differ from the one \
             another test of the run kept under the same key, each written down above but for a \
             pack's blocks past its first forty, which its tally counts: a step that is not \
             repeatable, or a table or block made otherwise for one test (D-20261229-1656, \
             D-20261230-1927-17)"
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
        /// Notes of the run's tally of a kind of record that do not read.
        #[error(
            "{count} note(s) of the run's tally of {what} do not read as what it compared, so it \
             judges nothing of them (D-20261230-1927-17)"
        )]
        Untallied {
            /// The kind of record, in the plural.
            what: &'static str,
            /// How many.
            count: usize,
        },
        /// Records of a kind a test made that could not be held to the run's
        /// first at all.
        #[error(
            "{count} {what} a test made could not be held to the first the run kept under the same \
             name -- its store did not take them -- so it judges nothing of them \
             (D-20261230-1927-17)"
        )]
        Uncompared {
            /// The kind of record, in the plural.
            what: &'static str,
            /// How many.
            count: usize,
        },
        /// No step ran in more than one test.
        #[error(
            "no step of the run ran in more than one test, so no result was held to another: the \
             run compared nothing, and judges nothing (D-20261229-1656)"
        )]
        Nothing,
        /// No record of a kind was made by more than one test.
        #[error(
            "no {what} of the run was made by more than one test, so none was held to another: \
             the run compared none, and judges none (D-20261230-1927-17)"
        )]
        NothingOf {
            /// The kind of record.
            what: &'static str,
        },
    }
}

/// The build a note of a table or block, `name`, is of: what follows its
/// last dot (the engine's `noted_as`), which a difference written down and
/// a tally of the same build share.
fn build_of(name: &str) -> &str {
    name.rsplit_once('.').map_or(name, |(_, build)| build)
}

/// Whether the note `name` is of the kind of record `kind`: it begins with
/// it and a dot.
fn of_kind(name: &str, kind: &str) -> bool {
    name.strip_prefix(kind)
        .is_some_and(|rest| rest.starts_with('.'))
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
        /// The guard's last run did not compare every later run of a step,
        /// and every table and block made again, alike.
        #[error(
            "the guard of repeatable image steps did not find every repeated step, index table and \
             compressed block alike in its last run, at {ended} s since the epoch on the tree \
             {tree}: its own report says why (D-20261229-1656, D-20261230-1927-17)"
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
            "the guard of repeatable image steps found every repeated step, index table and \
             compressed block alike in its last run, {} h ago (at {} s since the epoch) on the \
             tree {} (D-20261229-1656, D-20261230-1927-17)",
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
    use super::{
        ALIKE, Counted, DIFFERENCES, RAN, RECORDS_COMPARED, SERVED, Shared, Tally, Unrepeatable,
        shares,
    };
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

    /// The notes `notes`, each its name and text, written in the run's
    /// directory `directory`'s tally of tables and blocks.
    fn tallied(directory: &tempfile::TempDir, notes: &[(&str, &str)]) {
        let folder = directory.path().join(RECORDS_COMPARED);
        std::fs::create_dir_all(&folder).expect("a folder");
        for (name, text) in notes {
            std::fs::write(folder.join(name), text).expect("noted");
        }
    }

    /// A tally of a table and one of a pack, every record alike.
    const ALIKE_TALLIES: [(&str, &str); 2] = [
        ("table.aa.1", "1\t1\t0\t0\n"),
        ("block.0.1", "12\t12\t0\t0\n"),
    ];

    /// Verifies: REQ-TEST-225. Technique: partition -- steps run by two
    /// tests alike, each run once, run by two differently, and none.
    /// Oracle: D-20261229-1656: two equal digests pass; a difference fails
    /// naming what was written down; a comparison of nothing -- no step,
    /// or none run twice -- is no pass.
    #[test]
    fn the_guard_passes_equal_results_and_fails_a_difference_or_nothing_compared() {
        let equal = directory((&["aa.1", "aa.2", "bb.1"], &[], &["aa.2"]), &[]);
        tallied(&equal, &ALIKE_TALLIES);
        let counted = Counted::of(equal.path());
        assert_eq!((counted.ran, counted.distinct, counted.served), (3, 2, 0));
        let judged = counted.judged().expect("equal results pass");
        assert!(
            judged.ends_with(
                "each of the 1 run(s) of a step after its first kept the result its first kept, \
                 and each of the 1 index table(s) and 12 compressed block(s) a test made after \
                 another was the first's (D-20261230-1927-17)"
            ),
            "{judged}"
        );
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
                .starts_with("2 result(s) of steps, index tables or compressed blocks differ")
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

    /// The guard's verdict on a run whose steps compared alike, its
    /// tallies `notes` and its differences `differences` written down.
    fn judged_with(
        notes: &[(&str, &str)],
        differences: &[(&str, &str)],
    ) -> Result<String, Unrepeatable> {
        let run = directory((&["aa.1", "aa.2"], &[], &["aa.2"]), differences);
        tallied(&run, notes);
        Counted::of(run.path()).judged()
    }

    /// Verifies: REQ-TEST-225. Technique: partition of a run's tallies of
    /// tables and blocks -- alike; differing, written down or only tallied,
    /// or written down with no tally; a note of no kind's name -- the steps
    /// compared alike throughout. Oracle: D-20261230-1927-17: the nightly
    /// comparison is red for a table or a block another test made
    /// otherwise, counted however it was noted; green where every one was
    /// the first's.
    #[test]
    fn the_guard_fails_a_table_or_block_another_test_made_otherwise() {
        let steps = || directory((&["aa.1", "aa.2"], &[], &["aa.2"]), &[]);
        let judged = judged_with;
        assert!(judged(&ALIKE_TALLIES, &[]).is_ok());
        let counted = {
            let run = steps();
            tallied(
                &run,
                &[
                    ("table.aa.1", "1\t1\t0\t0\n"),
                    ("table.bb.1", "1\t0\t1\t0\n"),
                    ("block.0.1", "45\t0\t45\t0\n"),
                    ("block.0.2", "3\t3\t0\t0\n"),
                    ("blocks.0.3", "9\t9\t0\t0\n"),
                ],
            );
            Counted::of(run.path())
        };
        assert_eq!(
            (counted.tables, counted.blocks),
            (
                Tally {
                    compared: 2,
                    alike: 1,
                    differing: 1,
                    uncompared: 0,
                    unread: 0
                },
                Tally {
                    compared: 48,
                    alike: 3,
                    differing: 45,
                    uncompared: 0,
                    unread: 0
                }
            ),
            "each kind by its name, a note of another name in neither"
        );
        assert_eq!(counted.strays, 1, "the note of no kind, counted apart");
        // Forty of a pack's 45 written down, and a table's: 46 differ.
        let forty: Vec<String> = (0..40).map(|at| format!("block.{at:02}.1")).collect();
        let mut written: Vec<(&str, &str)> = forty
            .iter()
            .map(|name| (name.as_str(), "the compressed block ...\n"))
            .collect();
        written.push(("table.bb.1", "the table of the package index ...\n"));
        assert_eq!(
            judged(
                &[
                    ("table.aa.1", "1\t1\t0\t0\n"),
                    ("table.bb.1", "1\t0\t1\t0\n"),
                    ("block.0.1", "45\t0\t45\t0\n"),
                ],
                &written
            ),
            Err(Unrepeatable::Differ { count: 46 })
        );
        // Written down, its tally unwritten: counted all the same.
        assert_eq!(
            judged(
                &ALIKE_TALLIES,
                &[("block.cc.1", "the compressed block ...\n")]
            ),
            Err(Unrepeatable::Differ { count: 1 })
        );
        // Build by build: one build's 45 tallied, forty of them written
        // down; another's three written down, its tally unwritten.
        let mut two_builds = written.clone();
        two_builds.retain(|(name, _)| name.starts_with("block."));
        let three: Vec<String> = (0..3).map(|at| format!("block.{at:02}.2")).collect();
        two_builds.extend(
            three
                .iter()
                .map(|name| (name.as_str(), "the compressed block ...\n")),
        );
        assert_eq!(
            judged(
                &[
                    ("table.aa.1", "1\t1\t0\t0\n"),
                    ("block.0.1", "45\t0\t45\t0\n")
                ],
                &two_builds
            ),
            Err(Unrepeatable::Differ { count: 48 }),
            "the one build's 45 and the other's three"
        );
        assert!(
            Unrepeatable::Differ { count: 45 }
                .to_string()
                .contains("each written down above but for a pack's blocks past its first forty"),
            "a pack writes down forty"
        );
    }

    /// Verifies: REQ-TEST-225. Technique: partition of a run's tallies --
    /// a note that is no row, one whose counts do not add up, one of a
    /// number past what is counted, one without its line's end, a pack's
    /// that began and never ended; records not held to a first; a note of
    /// no kind; none of a kind. Oracle: D-20261230-1927-17: the nightly
    /// comparison is red for a tally it cannot read, for records it could
    /// not compare, for a note it cannot place and for a kind of which it
    /// compared none.
    #[test]
    fn the_guard_fails_an_unread_tally_or_a_kind_it_compared_none_of() {
        let judged = judged_with;
        for unread in [
            "1\t1\n",
            "1\t1\t0\n",
            "2\t1\t0\t0\n",
            "a\t1\t0\t0\n",
            "1\t1\t0\t0",
            "99999999999999999999\t0\t1\t0\n",
            "begun\n",
        ] {
            let mut notes = ALIKE_TALLIES.to_vec();
            notes.push(("block.0.2", unread));
            assert_eq!(
                judged(&notes, &[]),
                Err(Unrepeatable::Untallied {
                    what: "compressed blocks",
                    count: 1
                }),
                "{unread:?}"
            );
        }
        let mut uncompared = ALIKE_TALLIES.to_vec();
        uncompared.push(("table.bb.1", "0\t0\t0\t1\n"));
        assert_eq!(
            judged(&uncompared, &[]),
            Err(Unrepeatable::Uncompared {
                what: "index tables",
                count: 1
            })
        );
        let mut stray = ALIKE_TALLIES.to_vec();
        stray.push(("tables.aa.1", "1\t1\t0\t0\n"));
        assert_eq!(
            judged(&stray, &[]),
            Err(Unrepeatable::Untallied {
                what: "no kind of record the guard knows",
                count: 1
            })
        );
        assert!(
            atomos_error::said(&Unrepeatable::Uncompared {
                what: "index tables",
                count: 1
            })
            .starts_with("1 index tables a test made could not be held to the first")
        );
        assert_eq!(
            judged(&[ALIKE_TALLIES[1]], &[]),
            Err(Unrepeatable::NothingOf {
                what: "index table"
            })
        );
        assert_eq!(
            judged(&[ALIKE_TALLIES[0]], &[]),
            Err(Unrepeatable::NothingOf {
                what: "compressed block"
            })
        );
        assert!(
            atomos_error::said(&Unrepeatable::NothingOf {
                what: "index table"
            })
            .starts_with("no index table of the run was made by more than one test")
        );
        assert!(
            atomos_error::said(&Unrepeatable::Untallied {
                what: "index tables",
                count: 2
            })
            .starts_with("2 note(s) of the run's tally of index tables do not read")
        );
    }

    /// Verifies: REQ-TEST-225. Technique: error guessing -- a share whose
    /// folder its user may not change, so that it cannot be taken away.
    /// Oracle: D-20261229-1656: the share goes with its run, and where it
    /// cannot, that is said with its counts.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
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
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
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
            .contains(
                "did not find every repeated step, index table and compressed block alike in its \
                 last run"
            )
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
