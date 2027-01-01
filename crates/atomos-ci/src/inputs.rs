// SPDX-License-Identifier: Apache-2.0

//! The caller's variables of the project's own (`ATOMOS_*`) a run's jobs
//! are handed: those [`INPUTS`] names, each with why a caller sets it and
//! what it changes in the run, and no other. Every program the driver
//! starts -- a job above all -- is started with every other `ATOMOS_*`
//! variable of the caller's taken out of its environment, but the two of
//! the driver's own that read them whole
//! ([`crate::process::Program::with_the_caller_s_variables`]), so that what a gate judges
//! depends on no switch of the shell it was started from: `ATOMOS_BLESS`,
//! which makes a test write its golden rather than hold its output to it
//! (CONTRIBUTING §5d rule 32), and `ATOMOS_COVERAGE_GAPS`, which makes the
//! coverage stage write the list it judges by, are no input of a job's --
//! a job that rewrites what it judges passes whatever it found. Writing
//! them is a person's command of its own: `cargo xtask build golden` for
//! a test's goldens, `cargo xtask build coverage-gaps` for the list of gaps
//! ([`crate::plan::gaps_written`]), which hands its one job the variable
//! itself.
//!
//! The run's plan says the caller's variables as the jobs take them --
//! each input set with its value, its effect and why a caller sets it,
//! each other variable but the driver's own ([`of_the_driver`]) as one no
//! job is handed ([`Inputs::said`]) -- and the driver's usage lists its own
//! inputs ([`DRIVER_INPUTS`]) and its jobs' ([`listed`]).

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;

/// The beginning of the names of the project's own variables.
pub const PREFIX: &str = "ATOMOS_";

/// A variable of the caller's a run's jobs are handed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Input {
    /// Its name.
    pub name: &'static str,
    /// Why a caller sets it.
    pub reason: &'static str,
    /// What it changes in the run.
    pub effect: &'static str,
}

/// Every variable of the caller's a run's jobs are handed, by name.
pub const INPUTS: &[Input] = &[
    Input {
        name: "ATOMOS_ACCEPTANCE_JOBS",
        reason: "a machine whose processors the acceptance stage cannot weigh by itself",
        effect: "how many acceptance tests run at once at most, their machines' memory counted \
                 all the same",
    },
    Input {
        name: "ATOMOS_AFFECTED_BASE",
        reason: "a block judged for its own change, from the base its gate names; a release, from \
                 the develop commit it released last",
        effect: "the change's base, a commit HEAD is built on, which every job that compares \
                 with it is handed as the driver resolved it, and which sets the crates the \
                 commit and feature tiers take as affected (default: where HEAD parts from \
                 develop, or on develop its last commit's parent)",
    },
    Input {
        name: crate::base::FINDINGS,
        reason: "a lane on a line whose base's own stage 1 is recorded with findings of the \
                 rules, handed by its gate (D-R42-1 (c))",
        effect: "a file of the findings of the base's recorded stage 1, its first line `base \
                 <commit>`: in the commit tier a finding of a rule that judges file by file the \
                 file holds as often is said as the base's and fails nothing, where the commit \
                 is the change's base (default: none, every finding fails)",
    },
    Input {
        name: "ATOMOS_CANDIDATE_TIER",
        reason: "a candidate of Rust's next release held to more than the feature tier",
        effect: "the tier the candidate stage runs under the candidate: feature or release \
                 (default: feature)",
    },
    Input {
        name: "ATOMOS_CI_BUILD_BASE",
        reason: "a run under the candidate of Rust's next release, which the candidate stage \
                 starts in a home of its own",
        effect: "where coverage's and the replay's own builds go in place of the checkout's root",
    },
    Input {
        name: "ATOMOS_COVERAGE_REACHED",
        reason: "the move's rehearsal, which holds each file's lines reached before the move and \
                 after it (roadmap M3.82, its check V9)",
        effect: "with 1, the coverage stage says each file's lines reached and measured, \
                 `reached <path>: <reached> of <measured>`, beside a verdict it does not change",
    },
    Input {
        name: "ATOMOS_DISTRO_IMAGES",
        reason: "a machine whose /var/tmp has no room for the distributions' images",
        effect: "where the release tier's installations on other distributions keep their \
                 images (default: /var/tmp/atomos-distros/images)",
    },
    Input {
        name: "ATOMOS_DISTRO_WORK",
        reason: "a machine whose /var/tmp has no room for the distributions' machines",
        effect: "where the release tier's installations on other distributions work (default: \
                 /var/tmp/atomos-distros/work)",
    },
    Input {
        name: "ATOMOS_FLAKES_PLACES",
        reason: "a machine whose places of the flakes stage lie elsewhere, or a test of the stage's own",
        effect: "the directory whose tmpfs, xfs and ext4 directories the flakes stage's rows make \
                 their temporary directories on, each held to its kind (default: \
                 /srv/flakes-<kind>, as ci/host-setup.sh lays them)",
    },
    Input {
        name: "ATOMOS_FLAKES_PROGRAMS",
        reason: "a test that failed in a flakes run, run again by itself",
        effect: "the programs the flakes stage runs alone, <crate> <kind>/<name> with a comma \
                 between (default: every program of the scope)",
    },
    Input {
        name: "ATOMOS_FLAKES_ROUNDS",
        reason: "a machine given more time, or less, than a release's run",
        effect: "how many rounds the flakes stage runs (default: 42 in the release tier, 12 \
                 otherwise)",
    },
    Input {
        name: "ATOMOS_FLAKES_ROWS",
        reason: "a flaky test hunted under the conditions it failed in",
        effect: "the rows of its conditions the flakes stage's rounds take, by number (default: \
                 all twelve)",
    },
    Input {
        name: "ATOMOS_FLAKES_SEED",
        reason: "a failure of a flakes run, run again as it ran",
        effect: "the seed a flakes run said, which draws its rounds again (default: drawn anew)",
    },
    Input {
        name: "ATOMOS_FUZZ_SECONDS",
        reason: "a machine given to fuzzing, which no tier runs",
        effect: "how many seconds the fuzz stage's campaign runs, each target its share on a \
                 processor of its own (default: 120)",
    },
    Input {
        name: "ATOMOS_FUZZ_TARGETS",
        reason: "a change's own fuzz targets, fuzzed by themselves",
        effect: "the targets the fuzz stage fuzzes alone, by their names under fuzz/targets/ with \
                 a comma between (default: every target)",
    },
    Input {
        name: crate::base::GREEN,
        reason: "a lane whose base's own stage 1 its gate found recorded green (D-R30-1 (d))",
        effect: "the commit the commit tier's rustfmt and shipped programs' graphs judge the \
                 change against, where it is the change's base; any other names none (default: \
                 none, the change judged against develop's merge base)",
    },
    Input {
        name: "ATOMOS_PACKAGE_WORK",
        reason: "a machine whose build directory has no room for the package's check",
        effect: "where the package stage checks the release's Debian package (default: \
                 target/package-check)",
    },
    Input {
        name: "ATOMOS_PROPTEST_CASES",
        reason: "a machine given more time, or less, for the property tests",
        effect: "how many cases each property test tries in a stage of ci/legacy.sh (default: \
                 256)",
    },
    Input {
        name: KEPT_CASES,
        reason: "a person's run of the tests outside the driver, whose found cases are to stay \
                 out of the checkout",
        effect: "the directory a property test keeps a case it finds in, at its test's file's \
                 path below it -- a run of the driver names its own directory's kept-cases over \
                 it, for every program its jobs start (default: beside the test)",
    },
    Input {
        name: crate::base::SHIPPED_CLEAR,
        reason: "a lane whose gate found develop's merge base clear of an open red of the \
                 shipped programs' job (open-reds.tsv)",
        effect: "the commit of develop the commit tier's shipped programs' graphs may stand on \
                 where the change moved nothing they rest on; any other names none (default: \
                 none, every program judged unless the base is the one recorded green)",
    },
    Input {
        name: "ATOMOS_TEST_PROGRAMS_JOBS",
        reason: "a machine whose test programs contend with other runs",
        effect: "how many test programs run at once (default: a quarter of the cores)",
    },
    Input {
        name: SHALLOW,
        reason: "a person's run of the tests outside the driver, whose sockets are to lie in a \
                 directory of its own",
        effect: "the directory a test's shallow directory -- for a socket reached by its path -- \
                 is made in -- a run of the driver names one of each test job's own under \
                 /dev/shm over it, removed at the job's end (default: /dev/shm)",
    },
    Input {
        name: crate::steps::COMPARED,
        reason: "the nightly guard of repeatable steps, which shares nothing (D-20261229-1656)",
        effect: "the effect stage's tests keep each image step's result as their own and hold \
                 it to the first one the run kept under the same key, in the directory named, \
                 rather than share their steps in one the stage makes",
    },
];

/// The variables of the project's own the driver reads itself, and no job
/// is handed: their effect is the plan's, which says the cores it is made
/// for, and the run's, which keeps its times where they say.
pub const DRIVER_INPUTS: &[Input] = &[
    Input {
        name: "ATOMOS_CI_CORES",
        reason: "a machine shared with other runs",
        effect: "the cores the run is planned on, exactly (default: the machine's, at most \
                 CARGO_BUILD_JOBS)",
    },
    Input {
        name: "ATOMOS_CI_HISTORY",
        reason: "a test or a machine that keeps its times apart",
        effect: "where the times are kept, which the jobs' deadlines are drawn from (default: \
                 $XDG_STATE_HOME/atomos-ci/<machine>)",
    },
    Input {
        name: QUIET_WITHIN,
        reason: "a test of the commit tier's bound, which waits for no machine",
        effect: "how many minutes the driver waits for a loaded machine to be quiet, to run a \
                 whole commit tier above stage 1's bound once more; 0, none (default: 20)",
    },
    Input {
        name: "ATOMOS_MUTATION_RECORD",
        reason: "a gate, which keeps the record where no commit reaches",
        effect: "the gate's record of the mutation stage's verdicts, handed the mutation job \
                 alone, which takes a unit as judged where it holds a verdict the runner \
                 wrote at the unit's key, and writes each verdict that caught every mutant to \
                 (default: none, every unit run)",
    },
];

/// How many minutes the driver waits for a loaded machine to be quiet
/// ([`crate::times::again_quiet`]), which it reads itself.
pub const QUIET_WITHIN: &str = "ATOMOS_CI_QUIET_WITHIN";

/// The tier a run behaves as, which the driver hands every job.
pub const TIER: &str = "ATOMOS_CI_TIER";
/// The tier a run's times are kept under, which the driver hands every job.
pub const KEPT: &str = "ATOMOS_CI_KEPT";
/// Whether a skip fails the run, which the driver hands every job.
pub const STRICT: &str = "ATOMOS_CI_STRICT";
/// The run's own directory, which the driver hands every job.
pub const RUN: &str = "ATOMOS_CI_RUN";
/// The driver's own program, which the driver hands every job.
pub const DRIVER: &str = "ATOMOS_CI_DRIVER";
/// The tree a run gates, by its name, which the driver hands every job:
/// every time the run keeps is kept under it (decision 0358).
pub const TREE: &str = "ATOMOS_CI_TREE";
/// Whether a job makes its builds and runs nothing it built (`1`), which
/// the driver hands each job of a run that builds alone that would run what
/// it built ([`crate::building::BUILT_ONLY`]); no input: a caller's is handed
/// to no job, as a gate whose tests were built and not run would pass.
pub const BUILD_ONLY: &str = "ATOMOS_CI_BUILD_ONLY";
/// The file a legacy stage writes its skips to, which the driver hands it.
pub const SKIPS: &str = "ATOMOS_CI_SKIPS";
/// The file a job that passed writes one line to, where it did not reach
/// all it does -- a stage its budget cut, rows that had no round -- which
/// the driver hands every job of its own and every stage of the shell
/// script, and carries into the job's line of the summary and its end in
/// the run's events ([`crate::run::Done::note`]): what a pass did not do,
/// said beside it, never a failure and never a skip.
pub const NOTE: &str = "ATOMOS_CI_NOTE";

/// `line` said as the note of the job this process is
/// ([`NOTE`]), where its run named the file: one line, the last said
/// standing. Nothing where no run named one -- a job run by hand.
///
/// # Errors
///
/// Where the file its run named cannot be written.
pub fn note_said(line: &str) -> Result<(), std::io::Error> {
    match std::env::var_os(NOTE) {
        Some(file) => std::fs::write(file, format!("{}\n", line.replace('\n', " "))),
        None => Ok(()),
    }
}

/// The file a job of the driver's own writes how many units of work it did
/// to, where its stage counts them ([`crate::model::Stage::counted`]),
/// which the driver hands it.
pub const WORK: &str = "ATOMOS_CI_WORK";
/// The cores the ledger granted a legacy stage, which the driver hands it.
pub const JOB_CORES: &str = "ATOMOS_CI_JOB_CORES";
/// The directory of the index's files Cargo and the tools read, written
/// out once for the run, read-only, which the driver hands the deps
/// stage's jobs, and every other job empty: those jobs read it rather than
/// each write the index out again ([`crate::deps::shared`]), and a test
/// that runs them over a fixture never reads the run's tree for its own.
pub const EXPORTED: &str = "ATOMOS_CI_EXPORTED";
/// Whether a job draws on the run's jobserver, which the driver hands
/// every job as [`DRAWN`]: a job told so that finds none named refuses to
/// admit its programs around it (`crate::flakes`), as the runner of the
/// test steps does where the stage tells it so.
pub const JOBSERVER: &str = "ATOMOS_CI_JOBSERVER";
/// What [`JOBSERVER`] says of a job the driver started: the jobserver the
/// environment names is the run's, which every cargo of it draws on.
pub const DRAWN: &str = "environment";
/// The directory of the run's own where a property test keeps a failing
/// case it finds, never beside the test in the checkout
/// (`atomos_testkit::properties::KEPT`, [`crate::kept_cases::KEPT`]), which
/// the driver hands every job: an input ([`INPUTS`]), so that every
/// program a job starts is handed it too, the flakes rounds' among them.
pub const KEPT_CASES: &str = "ATOMOS_PROPTEST_KEPT";
/// The directory of a test job's own under `/dev/shm` a test makes its
/// shallow directory in -- a socket reached by its path lies there, never
/// below the job's temporary directory, as deep as the host lays the
/// run's (`atomos_testkit::shallow::VARIABLE`, CONTRIBUTING §5d rule 31)
/// --, which the driver hands every test job among its places and removes
/// at its end: an input ([`INPUTS`]), so that every program a job starts is
/// handed it too.
pub const SHALLOW: &str = "ATOMOS_TEST_SHALLOW";

/// The variables of the revision a run builds, which the driver hands every
/// job of a run as `ci/revision.py` states them (decision 0068).
pub const REVISION: [&str; 2] = ["ATOMOS_COMMIT", "ATOMOS_COMMIT_DATE"];

/// Every variable of the driver's own, by name: those it reads itself
/// ([`DRIVER_INPUTS`]), those it hands its jobs itself -- the QEMU tests'
/// records among them ([`crate::run::RECORDS_VARIABLE`]) --, the reaper's
/// ([`crate::process::REAPER`]), the tests a run leaves out
/// ([`crate::obsolete::VARIABLE`], [`crate::obsolete::ROWS_VARIABLE`]),
/// the revision's ([`REVISION`]) and the effect stage's share of its
/// tests' image steps ([`crate::steps::SHARED`]). A
/// driver a job started finds them set by the one that started it, so
/// that a plan does not say them as the caller's.
pub const OF_THE_DRIVER: [&str; 22] = [
    "ATOMOS_CI_CORES",
    "ATOMOS_CI_HISTORY",
    QUIET_WITHIN,
    crate::mutation::recorded::RECORD,
    TIER,
    KEPT,
    STRICT,
    RUN,
    crate::run::RECORDS_VARIABLE,
    DRIVER,
    TREE,
    SKIPS,
    WORK,
    JOB_CORES,
    EXPORTED,
    JOBSERVER,
    crate::process::REAPER,
    crate::obsolete::VARIABLE,
    crate::obsolete::ROWS_VARIABLE,
    REVISION[0],
    REVISION[1],
    crate::steps::SHARED,
];

/// Whether `name` is a variable of the driver's own ([`OF_THE_DRIVER`]).
#[must_use]
pub fn of_the_driver(name: &OsStr) -> bool {
    OF_THE_DRIVER
        .iter()
        .any(|variable| OsStr::new(variable) == name)
}

/// The input named `name`, where it is one.
#[must_use]
pub fn input(name: &OsStr) -> Option<&'static Input> {
    INPUTS.iter().find(|input| OsStr::new(input.name) == name)
}

/// Whether a variable of the caller's named `name` is taken out of a job's
/// environment: a variable of the project's own that is no input.
#[must_use]
pub fn withheld(name: &OsStr) -> bool {
    name.as_encoded_bytes().starts_with(PREFIX.as_bytes()) && input(name).is_none()
}

/// The caller's variables of the project's own, as a run's jobs take them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Inputs {
    /// Each input the caller set, and its value, in the order of [`INPUTS`].
    pub taken: Vec<(&'static Input, String)>,
    /// Each other variable of the project's own the caller set, which no
    /// job is handed, by name -- but the driver's own ([`of_the_driver`]).
    pub withheld: Vec<String>,
}

impl Inputs {
    /// The caller's variables `variables` sorted out: each of the project's
    /// own an input or withheld.
    #[must_use]
    pub fn of(variables: impl IntoIterator<Item = (OsString, OsString)>) -> Self {
        let mut sorted = Self::default();
        for (name, value) in variables {
            if let Some(input) = input(&name) {
                sorted
                    .taken
                    .push((input, value.to_string_lossy().into_owned()));
            } else if withheld(&name) && !of_the_driver(&name) {
                sorted.withheld.push(name.to_string_lossy().into_owned());
            }
        }
        sorted
            .taken
            .sort_by_key(|(input, _)| INPUTS.iter().position(|each| each == *input));
        sorted.withheld.sort();
        sorted
    }

    /// The driver's own environment's.
    #[must_use]
    pub fn from_environment() -> Self {
        Self::of(std::env::vars_os())
    }

    /// The lines the plan says them in: nothing where the caller set none.
    #[must_use]
    pub fn said(&self) -> String {
        let mut said = String::new();
        if self.taken.is_empty() && self.withheld.is_empty() {
            return said;
        }
        let _ = writeln!(said, "\nthe caller's variables, as the jobs take them:");
        for (input, value) in &self.taken {
            let _ = writeln!(said, "  {}={value}  {}", input.name, input.effect);
            let _ = writeln!(said, "      set for {}", input.reason);
        }
        for name in &self.withheld {
            let _ = writeln!(said, "  {name}  {}", why_withheld(name));
        }
        said
    }
}

/// Why a job is not handed the variable `name`, as the plan says it.
fn why_withheld(name: &str) -> &'static str {
    match name {
        "ATOMOS_BLESS" => {
            "handed to no job: a test it reaches would write its golden and pass \
             (cargo xtask build golden writes them)"
        }
        "ATOMOS_COVERAGE_GAPS" => {
            "handed to no job: the coverage stage would write the list it judges by and pass \
             (cargo xtask build coverage-gaps writes it)"
        }
        BUILD_ONLY => {
            "handed to no job: a job would build its tests and pass without running them \
             (cargo xtask test --build-only asks it)"
        }
        _ => "handed to no job: no input of a run's",
    }
}

/// What the driver handed a job in a variable of its own, `named` -- the
/// tree a run gates ([`TREE`]), the tier its times are kept under
/// ([`KEPT`]) -- as every row the job keeps in the machine's history
/// writes it: `-`, nothing named, where it is unset or empty, outside the
/// driver.
#[must_use]
pub fn handed(named: Option<String>) -> String {
    named
        .filter(|named| !named.is_empty())
        .unwrap_or_else(|| crate::history::UNSAID.to_owned())
}

/// The driver's own inputs and its jobs' as its usage lists them: a name
/// and its effect a line, why a caller sets it the next.
#[must_use]
pub fn listed() -> String {
    let mut listed = String::new();
    for input in DRIVER_INPUTS.iter().chain(INPUTS) {
        let _ = writeln!(listed, "{}: {}", input.name, input.effect);
        let _ = writeln!(listed, "  set for {}", input.reason);
    }
    listed
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};

    use super::{
        DRIVER_INPUTS, INPUTS, Inputs, PREFIX, handed, input, listed, of_the_driver, withheld,
    };

    fn variables(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect()
    }

    /// Verifies: REQ-CI-601. Technique: invariant over the whole list.
    /// Oracle: specification (an input is an `ATOMOS_*` name with a reason
    /// and an effect, named once, the list in one order the plan keeps).
    #[test]
    fn every_input_is_a_variable_of_the_project_s_own_named_once_in_order() {
        for input in INPUTS.iter().chain(DRIVER_INPUTS) {
            assert!(input.name.starts_with(PREFIX), "{}", input.name);
            assert!(!input.reason.is_empty() && !input.effect.is_empty());
        }
        let names: Vec<&str> = INPUTS.iter().map(|input| input.name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(names, sorted);
    }

    /// Verifies: REQ-CI-601. Technique: partition (an input, a writer's
    /// mode, another variable of the project's own, a variable of anyone
    /// else's). Oracle: specification ([`INPUTS`]).
    #[test]
    fn a_variable_of_the_project_s_own_is_handed_on_only_where_it_is_an_input() {
        assert!(!withheld(OsStr::new("ATOMOS_AFFECTED_BASE")));
        // The base the gate found recorded green, and its findings: the
        // commit tier's narrow jobs and rules read them (manifestreads).
        assert!(!withheld(OsStr::new("ATOMOS_GREEN_BASE")));
        assert!(!withheld(OsStr::new("ATOMOS_BASE_FINDINGS")));
        assert!(!withheld(OsStr::new("ATOMOS_SHIPPED_CLEAR")));
        assert!(!withheld(OsStr::new("ATOMOS_PROPTEST_CASES")));
        assert!(withheld(OsStr::new("ATOMOS_BLESS")));
        assert!(withheld(OsStr::new("ATOMOS_COVERAGE_GAPS")));
        assert!(withheld(OsStr::new(super::BUILD_ONLY)));
        assert!(!of_the_driver(OsStr::new(super::BUILD_ONLY)));
        assert!(withheld(OsStr::new("ATOMOS_CACHE_SIZE")));
        assert!(!withheld(OsStr::new("PATH")));
        assert!(!withheld(OsStr::new("CARGO_BUILD_JOBS")));
        assert_eq!(
            input(OsStr::new("ATOMOS_FUZZ_SECONDS")).map(|input| input.name),
            Some("ATOMOS_FUZZ_SECONDS")
        );
        assert_eq!(input(OsStr::new("ATOMOS_BLESS")), None);
    }

    /// Verifies: REQ-CI-601. Technique: partition (each kind of variable
    /// the caller sets, the writer's mode's empty value among them).
    /// Oracle: specification (§6a: a variable no job is handed is said).
    #[test]
    fn the_plan_says_each_input_set_by_its_effect_and_each_other_as_handed_to_none() {
        let sorted = Inputs::of(variables(&[
            ("PATH", "/usr/bin"),
            ("ATOMOS_CACHE_SIZE", "80GB"),
            ("ATOMOS_PROPTEST_CASES", "16"),
            ("ATOMOS_COVERAGE_GAPS", "write"),
            ("ATOMOS_CI_BUILD_ONLY", "1"),
            ("ATOMOS_BLESS", ""),
            ("ATOMOS_AFFECTED_BASE", "develop"),
        ]));
        assert_eq!(
            sorted.said(),
            "\nthe caller's variables, as the jobs take them:\n\
             \x20 ATOMOS_AFFECTED_BASE=develop  the change's base, a commit HEAD is built on, \
             which every job that compares with it is handed as the driver resolved it, and \
             which sets the crates the commit and feature tiers take as affected (default: where \
             HEAD parts from develop, or on develop its last commit's parent)\n\
             \x20     set for a block judged for its own change, from the base its gate names; a \
             release, from the develop commit it released last\n\
             \x20 ATOMOS_PROPTEST_CASES=16  how many cases each property test tries in a stage \
             of ci/legacy.sh (default: 256)\n\
             \x20     set for a machine given more time, or less, for the property tests\n\
             \x20 ATOMOS_BLESS  handed to no job: a test it reaches would write its golden and \
             pass (cargo xtask build golden writes them)\n\
             \x20 ATOMOS_CACHE_SIZE  handed to no job: no input of a run's\n\
             \x20 ATOMOS_CI_BUILD_ONLY  handed to no job: a job would build its tests and pass \
             without running them (cargo xtask test --build-only asks it)\n\
             \x20 ATOMOS_COVERAGE_GAPS  handed to no job: the coverage stage would write the \
             list it judges by and pass (cargo xtask build coverage-gaps writes it)\n"
        );
    }

    /// Verifies: REQ-CI-601. Technique: boundary (no variable of the
    /// project's own). Oracle: specification (the plan says nothing then).
    #[test]
    fn a_caller_who_set_none_of_the_project_s_variables_is_said_nothing_of() {
        let sorted = Inputs::of(variables(&[("PATH", "/usr/bin"), ("HOME", "/home/a")]));
        assert_eq!(sorted, Inputs::default());
        assert_eq!(sorted.said(), "");
    }

    /// Verifies: REQ-CI-601. Technique: partition (the variables the
    /// driver reads or hands its jobs itself, which a driver started inside
    /// a job finds set by the one that started it). Oracle: specification
    /// ([`of_the_driver`]).
    #[test]
    fn the_driver_s_own_variables_are_no_caller_s_the_plan_says() {
        let sorted = Inputs::of(variables(&[
            ("ATOMOS_CI_TIER", "feature"),
            ("ATOMOS_CI_CORES", "8"),
            ("ATOMOS_CI_HISTORY", "/var/tmp/history"),
            ("ATOMOS_COMMIT", "0123abc"),
            ("ATOMOS_COMMIT_DATE", "2026-12-23"),
        ]));
        assert_eq!(sorted, Inputs::default());
        assert!(of_the_driver(OsStr::new("ATOMOS_CI_RUN")));
        assert!(of_the_driver(OsStr::new("ATOMOS_CI_REAPER")));
        assert!(of_the_driver(OsStr::new("ATOMOS_COMMIT")));
        for input in DRIVER_INPUTS {
            assert!(of_the_driver(OsStr::new(input.name)), "{}", input.name);
        }
        for input in INPUTS {
            assert!(!of_the_driver(OsStr::new(input.name)), "{}", input.name);
        }
    }

    /// Verifies: REQ-CI-601. Technique: partition (a name of the driver's
    /// prefix that is none of its own, a near miss of one). Oracle:
    /// specification (§6a: a variable no job is handed is said).
    #[test]
    fn a_variable_that_only_looks_like_the_driver_s_is_said_as_handed_to_no_job() {
        let sorted = Inputs::of(variables(&[
            ("ATOMOS_CI_HISTROY", "/x"),
            ("ATOMOS_CI_UNWAITED", "1"),
            ("ATOMOS_COMMITTED", "0123abc"),
        ]));
        assert_eq!(
            sorted.withheld,
            [
                "ATOMOS_CI_HISTROY",
                "ATOMOS_CI_UNWAITED",
                "ATOMOS_COMMITTED"
            ]
        );
        assert!(
            sorted
                .said()
                .contains("  ATOMOS_CI_HISTROY  handed to no job: no input of a run's\n"),
            "{}",
            sorted.said()
        );
    }

    /// Verifies: REQ-CI-601. Technique: invariant (each input two lines,
    /// its effect and its reason). Oracle: specification ([`INPUTS`],
    /// [`DRIVER_INPUTS`]).
    #[test]
    fn the_usage_lists_the_driver_s_inputs_and_every_job_s_by_effect_and_reason() {
        let listed = listed();
        assert_eq!(
            listed.lines().count(),
            2 * (DRIVER_INPUTS.len() + INPUTS.len())
        );
        assert!(listed.starts_with(
            "ATOMOS_CI_CORES: the cores the run is planned on, exactly (default: the machine's, \
             at most CARGO_BUILD_JOBS)\n  set for a machine shared with other runs\n"
        ));
        assert!(listed.contains(
            "\nATOMOS_ACCEPTANCE_JOBS: how many acceptance tests run at once at most, their \
             machines' memory counted all the same\n  set for a machine whose processors the \
             acceptance stage cannot weigh by itself\n"
        ));
    }

    #[test]
    fn a_run_is_kept_on_the_tree_the_driver_named() {
        // Technique: partition -- a name, none, an empty one. Oracle: the
        // history's rows, which say the driver's name, and `-` outside it.
        assert_eq!(handed(Some("4b825dc6".to_owned())), "4b825dc6");
        assert_eq!(handed(None), "-");
        assert_eq!(handed(Some(String::new())), "-");
    }
}
