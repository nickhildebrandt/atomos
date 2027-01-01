// SPDX-License-Identifier: Apache-2.0

//! The watch over the CI's long-running jobs (rule C-CONTINUOUS-1, class
//! B; decision 0059 as D-20261223-0803 amends it; archreview-r48 R48-3 and
//! r55 R55-1): each job's last good run said with its age, and a job whose
//! last good run ended more than [`BOUND`] ago -- or that has none -- warned
//! of by name, so that a job that stopped working reads as that within a
//! day, never as a job that found nothing (mutation tested no mutant from
//! 2026-12-13 on, and nothing said so for eleven days).
//!
//! `cargo xtask campaign verify --repository DIRECTORY --revision COMMIT`
//! watches the router's jobs, fuzzing and mutation, by their rows of
//! `ci/continuous-jobs.tsv` as the commit `COMMIT` of the repository at
//! `DIRECTORY` holds it, read by the table's one reader
//! ([`super::tables::jobs`]). The table's form is its own guard: a header
//! that is not the one this program writes is warned of, and a row out of
//! the form this program reads is refused, so that an older program never
//! reads a newer table without saying so. The jobs of times that keep a
//! snapshot are not its: `cargo xtask validate schedule JOB` judges those.
//!
//! It fails no gate: no change of a block can mend a job's age, so it is
//! run beside the gates, by whoever reads the project's state. It answers
//! a line a subject on standard output, a warning's beginning `warning:`,
//! and exits 0 where it warned of nothing, [`WARNED`] where it warned of
//! anything, 1 where what it reads could not be read, and 3 on a command
//! line it does not take.

use std::path::PathBuf;
use std::process::ExitCode;

use atomos_conformance::Class;
use atomos_output::Output;
use jiff::{SignedDuration, Timestamp};

use super::tables;
use super::tables::jobs::{self, Job, State};
use crate::snapshot;

/// The rule the watch holds, beside its paragraph in CONTRIBUTING §10
/// ("Fuzzing and mutation: the server, around the clock").
pub const RULE: &str = "C-CONTINUOUS-1";

/// The watch's class (decision 0279 §2): a budget, the age of a job's last
/// good run held to [`BOUND`].
pub const CLASS: Class = Class::Budget;

/// How long ago a job's last good run may have ended before the job is
/// warned of: a day (01-cirust7's item 6, "warns after 24 hours without a
/// good run").
pub const BOUND: SignedDuration = SignedDuration::from_hours(24);

/// The status of a watch that warned of anything.
pub const WARNED: u8 = 4;

/// What the watch is asked to read the router's jobs from: a commit of a
/// repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The repository.
    pub repository: PathBuf,
    /// The commit, by any name Git takes: `develop`, a hash.
    pub revision: String,
}

/// What the watch says of one subject: a job, or the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// What it is about.
    pub subject: String,
    /// Whether it is a warning.
    pub warned: bool,
    /// What it says.
    pub text: String,
}

impl Said {
    /// The line it is answered as, its end included.
    #[must_use]
    pub fn line(&self) -> String {
        if self.warned {
            format!("warning: {}: {} ({RULE})\n", self.subject, self.text)
        } else {
            format!("{}: {}\n", self.subject, self.text)
        }
    }
}

atomos_error::error! {
    /// Why the watch could not read what it was asked.
    #[derive(Debug)]
    pub enum Failure {
        /// Git could not read the repository.
        #[error("the repository at {} could not be read", repository.display())]
        Repository {
            /// It.
            repository: PathBuf,
            /// What Git answered.
            #[source]
            source: crate::repository::Error,
        },
        /// The revision names no commit.
        #[error("{revision} names no commit of the repository at {}", repository.display())]
        NoCommit {
            /// The repository.
            repository: PathBuf,
            /// The revision.
            revision: String,
        },
        /// The commit holds no table.
        #[error("the commit {revision} holds no {}", jobs::PATH)]
        NoTable {
            /// The revision.
            revision: String,
        },
        /// The table is out of the form this program reads: a newer one, or a
        /// broken one.
        #[error(
            "{} at {revision} is out of the form this program reads; renew this program from \
             {revision} where the table is newer",
            jobs::PATH
        )]
        Misread {
            /// The revision.
            revision: String,
            /// Its first row out of the form.
            #[source]
            source: tables::Misread,
        },
    }
}

/// A duration as the watch says an age: days and hours, hours and minutes,
/// or minutes, whole; a negative one -- a time ahead of the clock -- as
/// nought.
#[must_use]
pub fn age(age: SignedDuration) -> String {
    // Whole hours and minutes of the duration, jiff's; a day of an age is
    // 24 of its hours, not a date's.
    let (hours, minutes) = (age.as_hours().max(0), age.as_mins().max(0));
    let (days, hours, minutes) = (hours / 24, hours % 24, minutes % 60);
    match (days, hours) {
        (0, 0) => format!("{minutes} min"),
        (0, _) => format!("{hours} h {minutes} min"),
        _ => format!("{days} d {hours} h"),
    }
}

/// How a job's last good run stands at a moment, as the watch judges it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// It ended no more than [`BOUND`] before the moment, nor more than
    /// [`snapshot::SKEW`] after it: the one standing not warned of.
    Current,
    /// It ended more than [`BOUND`] before the moment.
    Old,
    /// It ended more than [`snapshot::SKEW`] after the moment: the clock of
    /// the machine that recorded it or this machine's is wrong, and its age
    /// says nothing.
    Ahead,
    /// The job has none.
    Never,
}

impl Standing {
    /// Whether a job of this standing is warned of: all but
    /// [`Standing::Current`].
    #[must_use]
    pub fn warned(self) -> bool {
        self != Self::Current
    }
}

/// How the last good run of a job, ended at `good` -- none: it has none --
/// stands at `now`.
#[must_use]
pub fn standing(good: Option<Timestamp>, now: Timestamp) -> Standing {
    match good {
        None => Standing::Never,
        Some(ended) if now.duration_since(ended) > BOUND => Standing::Old,
        Some(ended) if ended.duration_since(now) > snapshot::SKEW => Standing::Ahead,
        Some(_) => Standing::Current,
    }
}

/// What the watch says of the job of `state` at `now`.
fn of_state(state: &State, now: Timestamp) -> Said {
    let newest = format!(
        "its newest run {}: {}",
        state
            .newest
            .map_or_else(|| "none".to_owned(), |newest| newest.to_string()),
        state.why
    );
    let standing = standing(state.good.as_ref().map(|good| good.ended.instant()), now);
    let bound = BOUND.as_hours();
    let text = match (&state.good, standing) {
        (Some(good), Standing::Ahead) => format!(
            "its last good run is said to have ended {}, more than {} hour ahead of this \
             machine's clock: the clock of the machine that recorded it or this one is wrong, \
             and its age says nothing; at {}: {}; {newest}",
            good.ended,
            snapshot::SKEW.as_hours(),
            good.revision,
            good.done
        ),
        (Some(good), _) => {
            let since = age(now.duration_since(good.ended.instant()));
            let last = format!(
                "its last good run ended {} ({since} ago) at {}: {}",
                good.ended, good.revision, good.done
            );
            if standing == Standing::Old {
                format!(
                    "no good run for {since}, past the bound of {bound} hours; {last}; {newest}"
                )
            } else {
                format!("{last}; {newest}")
            }
        }
        (None, _) => format!("no good run on record, the bound {bound} hours; {newest}"),
    };
    Said {
        subject: state.job.word().to_owned(),
        warned: standing.warned(),
        text,
    }
}

/// What the watch says of the table `text` at `now`: its header, where it
/// is not the one this program writes, and each of the router's jobs, in
/// the order of [`Job::ALL`] -- a job without a row has no good run on
/// record.
///
/// # Errors
///
/// The table's first row out of its form.
pub fn of_table(text: &str, now: Timestamp) -> Result<Vec<Said>, tables::Misread> {
    let states = jobs::read(text)?;
    let mut said = Vec::new();
    if !text.starts_with(jobs::HEADER) {
        said.push(Said {
            subject: jobs::PATH.to_owned(),
            warned: true,
            text: "its header is not the one this program writes: another version of its writer \
                   wrote it, and this program may read it wrongly; renew this program from the \
                   revision read"
                .to_owned(),
        });
    }
    for job in Job::ALL {
        said.push(states.iter().find(|state| state.job == job).map_or_else(
            || Said {
                subject: job.word().to_owned(),
                warned: true,
                text: format!("no row in {}: no good run on record", jobs::PATH),
            },
            |state| of_state(state, now),
        ));
    }
    Ok(said)
}

/// What the watch says at `now` of the router's jobs at the commit
/// `asked` names.
///
/// # Errors
///
/// The commit, or its table, could not be read.
pub fn watched(asked: &Asked, now: Timestamp) -> Result<Vec<Said>, Failure> {
    let Asked {
        repository,
        revision,
    } = asked;
    let unread = |source| Failure::Repository {
        repository: repository.clone(),
        source,
    };
    // A directory of no repository is said as that, not as a revision it
    // has none of.
    crate::repository::root(repository).map_err(unread)?;
    let tree = crate::repository::commit(repository, revision, &[jobs::PATH])
        .map_err(unread)?
        .ok_or_else(|| Failure::NoCommit {
            repository: repository.clone(),
            revision: revision.clone(),
        })?;
    let text = tree
        .under(&[jobs::PATH])
        .find(|(path, _)| *path == jobs::PATH)
        .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
        .ok_or_else(|| Failure::NoTable {
            revision: revision.clone(),
        })?;
    of_table(&text, now).map_err(|source| Failure::Misread {
        revision: revision.clone(),
        source,
    })
}

/// How the watch ends, having said `said`: [`WARNED`] where any of it is a
/// warning, else 0.
pub fn status(said: &[Said]) -> ExitCode {
    if said.iter().any(|said| said.warned) {
        ExitCode::from(WARNED)
    } else {
        ExitCode::SUCCESS
    }
}

/// `cargo xtask campaign verify`, asked `asked`: what the process exits
/// with.
pub fn answered(asked: &Asked, output: &Output) -> ExitCode {
    match watched(asked, Timestamp::now()) {
        Ok(said) => {
            output.answer(&said.iter().map(Said::line).collect::<String>());
            status(&said)
        }
        Err(failure) => {
            output.error(&atomos_error::said(&failure));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::ExitCode;

    use jiff::{SignedDuration, Timestamp};
    use proptest::prelude::*;

    use super::{
        Asked, BOUND, CLASS, Failure, RULE, Said, Standing, WARNED, age, of_table, standing,
        status, watched,
    };
    use crate::continuous::tables::Second;
    use crate::continuous::tables::jobs::{self, Good, Job, State};
    use crate::process::Program;
    use crate::snapshot;

    /// The moment the tests watch at.
    fn now() -> Timestamp {
        "2026-12-24T15:00:00Z".parse().expect("a time")
    }

    /// `seconds` before [`now`].
    fn before(seconds: i64) -> Timestamp {
        now() - SignedDuration::from_secs(seconds)
    }

    /// The table of a job whose last good run ended at `good`, and another
    /// that never had one.
    fn table(job: Job, good: Option<Timestamp>) -> String {
        let other = Job::ALL
            .into_iter()
            .find(|other| *other != job)
            .expect("two jobs");
        jobs::write(&[
            State {
                job,
                good: good.map(|ended| Good {
                    ended: Second::containing(ended),
                    revision: "669a2bc2".to_owned(),
                    done: "shard 27: 752 mutant(s) tested, 39 survived".to_owned(),
                }),
                newest: Some(Second::containing(before(60))),
                why: "shard 0: its baseline passed, and it tested".to_owned(),
            },
            State {
                job: other,
                good: None,
                newest: None,
                why: "the results hold no campaign (fuzzing.tsv)".to_owned(),
            },
        ])
        .expect("written")
    }

    /// The subjects of `said` it warns of.
    fn warned(said: &[Said]) -> Vec<&str> {
        said.iter()
            .filter(|said| said.warned)
            .map(|said| said.subject.as_str())
            .collect()
    }

    /// Verifies: REQ-CI-652, C-CONTINUOUS-1. Technique: boundary value analysis around the
    /// bound -- a good run a second old, exactly 24 hours old, 24 hours and
    /// one second old -- and around the clock's skew -- exactly an hour
    /// ahead, an hour and a second ahead -- and the partition of a job with
    /// no good run. Oracle: the specification, "a job whose last good run
    /// is older than 24 hours is warned of", and the skew of the snapshots'
    /// check, an hour, beyond which a time ahead is a wrong clock.
    #[test]
    fn a_job_is_warned_of_once_its_last_good_run_is_more_than_a_day_old() {
        assert_eq!(BOUND.as_secs(), 86_400);
        assert_eq!(snapshot::SKEW.as_secs(), 3_600);
        for (seconds, expected) in [
            (-3_601, Standing::Ahead),
            (-3_600, Standing::Current),
            (1, Standing::Current),
            (86_400, Standing::Current),
            (86_401, Standing::Old),
        ] {
            assert_eq!(
                standing(Some(before(seconds)), now()),
                expected,
                "{seconds} s"
            );
        }
        assert_eq!(standing(None, now()), Standing::Never);
        assert_eq!(
            [
                Standing::Current,
                Standing::Old,
                Standing::Ahead,
                Standing::Never
            ]
            .map(Standing::warned),
            [false, true, true, true]
        );
        let fresh = of_table(&table(Job::Mutation, Some(before(86_400))), now()).expect("read");
        assert_eq!(warned(&fresh), ["fuzzing", "sanitizers"]);
        let old = of_table(&table(Job::Mutation, Some(before(86_401))), now()).expect("read");
        assert_eq!(warned(&old), ["fuzzing", "mutation", "sanitizers"]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-652, C-CONTINUOUS-1. Technique: property over every age of
        /// each job's last good run, two hours ahead to a month, or none.
        /// Oracle: the bound as specified -- the warned set is exactly the
        /// jobs with no good run, one that ended more than 86,400 seconds
        /// before the watch, or one more than 3,600 seconds after it.
        #[test]
        fn the_warned_jobs_are_exactly_those_past_the_bound(
            ages in proptest::collection::vec(
                proptest::option::of(-7_200_i64..2_678_400),
                Job::ALL.len(),
            ),
        ) {
            let states: Vec<State> = Job::ALL
                .into_iter()
                .zip(&ages)
                .map(|(job, seconds)| State {
                    job,
                    good: seconds.map(|seconds| Good {
                        ended: Second::containing(before(seconds)),
                        revision: "73472ece".to_owned(),
                        done: "w".to_owned(),
                    }),
                    newest: None,
                    why: "w".to_owned(),
                })
                .collect();
            let said = of_table(&jobs::write(&states).expect("written"), now()).expect("read");
            let expected: Vec<&str> = Job::ALL
                .into_iter()
                .zip(&ages)
                .filter(|(_, seconds)| {
                    seconds.is_none_or(|seconds| !(-3_600..=86_400).contains(&seconds))
                })
                .map(|(job, _)| job.word())
                .collect();
            prop_assert_eq!(warned(&said), expected);
        }
    }

    /// Verifies: REQ-CI-652, C-CONTINUOUS-1. Technique: equivalence partitioning of the
    /// rows: a fresh good run, none ever, a newest run whose baseline
    /// failed after an old good one, a good run ahead of the clock, a job
    /// without a row, a header another
    /// writer wrote. Oracle: the specification -- each job said with its
    /// last good run and its age, a warning naming the job, the rule and
    /// why.
    #[test]
    fn each_job_is_said_with_its_last_good_run_and_a_warning_says_why() {
        let row = |good: &str, newest: &str, why: &str| {
            format!("{}mutation\t{good}\t{newest}\t{why}\n", jobs::HEADER)
        };
        let fresh = of_table(
            &row(
                "2026-12-24T12:00:00Z\t669a2bc2\tshard 27",
                "2026-12-24T12:00:00Z",
                "shard 27: its baseline passed, and it tested",
            ),
            now(),
        )
        .expect("read");
        assert_eq!(
            fresh[1].line(),
            "mutation: its last good run ended 2026-12-24T12:00:00Z (3 h 0 min ago) at 669a2bc2: \
             shard 27; its newest run 2026-12-24T12:00:00Z: shard 27: its baseline passed, and it \
             tested\n"
        );
        // The table's own rows of 2026-12-24.
        let failed = of_table(
            &row(
                "2026-12-13T06:47:20Z\t669a2bc2\tshard 27: 752 mutant(s) tested, 39 survived",
                "2026-12-22T12:32:19Z",
                "shard 0: its baseline failed (Failure)",
            ),
            now(),
        )
        .expect("read");
        assert_eq!(
            failed[1].line(),
            format!(
                "warning: mutation: no good run for 11 d 8 h, past the bound of 24 hours; its last \
                 good run ended 2026-12-13T06:47:20Z (11 d 8 h ago) at 669a2bc2: shard 27: 752 \
                 mutant(s) tested, 39 survived; its newest run 2026-12-22T12:32:19Z: shard 0: its \
                 baseline failed (Failure) ({RULE})\n"
            )
        );
        // A good run said to end two hours ahead of the clock.
        let ahead = of_table(
            &row(
                "2026-12-24T17:00:00Z\t669a2bc2\tshard 27",
                "2026-12-24T17:00:00Z",
                "shard 27: its baseline passed, and it tested",
            ),
            now(),
        )
        .expect("read");
        assert_eq!(
            ahead[1].line(),
            format!(
                "warning: mutation: its last good run is said to have ended \
                 2026-12-24T17:00:00Z, more than 1 hour ahead of this machine's clock: the clock \
                 of the machine that recorded it or this one is wrong, and its age says nothing; \
                 at 669a2bc2: shard 27; its newest run 2026-12-24T17:00:00Z: shard 27: its \
                 baseline passed, and it tested ({RULE})\n"
            )
        );
        // No row for fuzzing: no good run on record.
        assert_eq!(
            failed[0].line(),
            format!(
                "warning: fuzzing: no row in ci/continuous-jobs.tsv: no good run on record ({RULE})\n"
            )
        );
        let never = of_table(
            &format!(
                "{}fuzzing\t-\t-\t-\t-\tthe results hold no campaign (fuzzing.tsv)\n",
                jobs::HEADER
            ),
            now(),
        )
        .expect("read");
        assert_eq!(
            never[0].text,
            "no good run on record, the bound 24 hours; its newest run none: the results hold no \
             campaign (fuzzing.tsv)"
        );
        // A header another writer wrote: said first, the rows read all the
        // same.
        let other = of_table(
            &table(Job::Mutation, Some(before(60))).replacen("# What", "# Which", 1),
            now(),
        )
        .expect("read");
        assert_eq!(
            (other[0].subject.as_str(), other[0].warned),
            ("ci/continuous-jobs.tsv", true)
        );
        assert_eq!(
            warned(&other),
            ["ci/continuous-jobs.tsv", "fuzzing", "sanitizers"]
        );
        assert_eq!(
            of_table("mutation\tsoon\t-\t-\t-\tw\n", now())
                .expect_err("out of form")
                .line,
            1
        );
    }

    /// Verifies: REQ-CI-652, C-CONTINUOUS-1. Technique: equivalence partitioning of ages:
    /// minutes, hours, days, and a time ahead of the clock. Oracle: the
    /// specification of the form, whole units, the largest two.
    #[test]
    fn an_age_is_said_in_its_two_largest_whole_units() {
        let said = |seconds: i64| age(SignedDuration::from_secs(seconds));
        assert_eq!(said(59), "0 min");
        assert_eq!(said(3_599), "59 min");
        assert_eq!(said(3_600), "1 h 0 min");
        assert_eq!(said(86_399), "23 h 59 min");
        assert_eq!(said(86_400), "1 d 0 h");
        assert_eq!(said(986_239), "11 d 9 h");
        assert_eq!(said(-5), "0 min");
    }

    /// Verifies: REQ-CI-652, C-CONTINUOUS-1. Technique: equivalence partitioning of
    /// what is said -- nothing, nothing warned of, a warning among it -- and
    /// of a line, warned or not. Oracle: the module's account -- `warning:` and the rule
    /// on a warning, status 4 where anything is warned of, else 0; the rule
    /// a budget (decision 0279 §2).
    #[test]
    fn a_warning_is_marked_and_ends_the_watch_with_its_status() {
        let said = |warned: bool| Said {
            subject: "mutation".to_owned(),
            warned,
            text: "t".to_owned(),
        };
        assert_eq!(said(false).line(), "mutation: t\n");
        assert_eq!(said(true).line(), "warning: mutation: t (C-CONTINUOUS-1)\n");
        let code = |said: &[Said]| format!("{:?}", status(said));
        assert_eq!(code(&[said(false)]), format!("{:?}", ExitCode::SUCCESS));
        assert_eq!(code(&[]), format!("{:?}", ExitCode::SUCCESS));
        assert_eq!(
            code(&[said(false), said(true)]),
            format!("{:?}", ExitCode::from(WARNED))
        );
        assert_eq!(CLASS.letter(), 'B');
    }

    /// Git asked in `root`, which must agree.
    fn git(root: &Path, arguments: &[&str]) {
        let said = Program::new("git")
            .args(arguments)
            .current_dir(root)
            .output(atomos_testkit::timeout::Timeout::Answer.duration())
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
    }

    /// `root` committed as it is.
    fn commit(root: &Path, message: &str) {
        git(root, &["add", "-A"]);
        git(
            root,
            &[
                "-c",
                "user.name=atomos",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                message,
            ],
        );
    }

    /// Verifies: REQ-CI-652, C-CONTINUOUS-1. Technique: scenario through
    /// Git, each way a commit is read: its table; the commit before it; a
    /// revision that names no commit; a commit without the table; a table
    /// out of form, as a newer writer's would be; a directory of no
    /// repository. Oracle: the commit's own files.
    #[test]
    fn the_router_s_jobs_are_read_from_the_table_a_commit_holds() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &[]);
        commit(root, "empty");
        let asked = |revision: &str| Asked {
            repository: root.to_owned(),
            revision: revision.to_owned(),
        };
        let failed = |revision: &str| {
            atomos_error::said(&watched(&asked(revision), now()).expect_err("not watched"))
        };
        assert_eq!(
            failed("HEAD"),
            "the commit HEAD holds no ci/continuous-jobs.tsv"
        );
        assert_eq!(
            failed("no-such-revision"),
            format!(
                "no-such-revision names no commit of the repository at {}",
                root.display()
            )
        );
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(
            root.join(jobs::PATH),
            table(Job::Mutation, Some(before(60))),
        )
        .expect("written");
        commit(root, "the table");
        let said = watched(&asked("HEAD"), now()).expect("watched");
        assert_eq!(warned(&said), ["fuzzing", "sanitizers"]);
        assert_eq!(said.len(), 3);
        std::fs::write(
            root.join(jobs::PATH),
            table(Job::Mutation, Some(before(86_401))),
        )
        .expect("written");
        commit(root, "an old table");
        assert_eq!(
            warned(&watched(&asked("HEAD"), now()).expect("watched")),
            ["fuzzing", "mutation", "sanitizers"]
        );
        // The commit before, by any name Git takes, reads as it was.
        let said = watched(&asked("HEAD~1"), now()).expect("watched");
        assert_eq!(warned(&said), ["fuzzing", "sanitizers"]);
        std::fs::write(
            root.join(jobs::PATH),
            format!("{}mutation\t-\t-\t-\t-\tw\tanother column\n", jobs::HEADER),
        )
        .expect("written");
        commit(root, "a table of a newer writer");
        let failure = watched(&asked("HEAD"), now()).expect_err("misread");
        assert_eq!(
            atomos_error::said(&failure),
            format!(
                "ci/continuous-jobs.tsv at HEAD is out of the form this program reads; renew this \
                 program from HEAD where the table is newer: line {}: has more columns than its 6, \
                 from `another column` on",
                jobs::HEADER.lines().count() + 1
            )
        );
        let failure = watched(
            &Asked {
                repository: root.join("absent"),
                revision: "HEAD".to_owned(),
            },
            now(),
        )
        .expect_err("no repository");
        assert!(matches!(failure, Failure::Repository { .. }), "{failure:?}");
        assert!(
            atomos_error::said(&failure).starts_with(&format!(
                "the repository at {} could not be read: ",
                root.join("absent").display()
            )),
            "{failure:?}"
        );
    }
}
