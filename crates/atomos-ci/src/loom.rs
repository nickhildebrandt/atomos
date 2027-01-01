// SPDX-License-Identifier: Apache-2.0

//! The loom models of the lock-free protocols run (decision 0435,
//! CONTRIBUTING §7a rule 13): a job of stage 2's `affected` and of stage
//! 3's `mechanism`.
//!
//! A crate holds its models in modules `interleavings` of its library's
//! tests, compiled only with `--cfg loom`, where its atomics are loom's.
//! Without the flag nothing of them is built, and a run of the crate's
//! tests filtered to them runs none and passes -- so the job holds a pass
//! to a model run, as the lists' job does (decision 0270):
//!
//! - **Linted.** The libraries' tests of the crates it is handed are held
//!   to clippy first, with the lints the clippy stage asks
//!   ([`LINTS`]): that stage compiles no line under `cfg(loom)`, so the
//!   models, their fixtures and the loom side of each import are linted
//!   here alone.
//! - **Built.** They are built with `--cfg loom` and every warning an
//!   error, the flags joined to those `.cargo/config.toml` gives the
//!   target, into a build directory of their own: every crate of a build
//!   so compiled differs from the workspace's. `RUSTFLAGS`,
//!   `CARGO_ENCODED_RUSTFLAGS` and `CARGO_BUILD_RUSTFLAGS` are taken out of
//!   cargo's environment, since each would take the configuration's flags'
//!   place and build no model; and every variable of loom's own (`LOOM_`),
//!   which `loom::model` reads its bounds from -- one on permutations or
//!   time ends an exploration as a pass -- so that every model is explored
//!   whole, whatever the machine's environment holds. A model bounds
//!   itself only through `loom::model::Builder`, which `clippy.toml`
//!   refuses.
//! - **Run.** Each crate's models are run, the modules `interleavings`
//!   alone -- every other test of the crate compiled so would meet loom's
//!   atomics outside a model -- libtest writing what it ran to a log of the
//!   crate's own. The job passes where every crate's run passed and its log
//!   names at least one model that passed; a crate whose log names none
//!   fails it, as a crate of models built without the flag, or that lost
//!   them, would.
//!
//! Both with the run's jobserver, saying what they say into the job's log.
//! A job asked to end ends what it runs, and is cancelled.

use std::fs::File;
use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use atomos_syscall_process::supervision::{Deadline, Error};

use crate::process::Program;
use crate::replay::Setting;
use crate::run::Outcome;

/// What a failure of the job names.
const DECISION: &str = "decision 0435, CONTRIBUTING \u{a7}7a rule 13";

/// The flags the models are compiled with, the target's in cargo's
/// configuration, which cargo joins to `.cargo/config.toml`'s.
pub const FLAGS: &str =
    r#"target.x86_64-unknown-linux-gnu.rustflags=["--cfg", "loom", "-D", "warnings"]"#;

/// The lints the models are held to, as the clippy stage asks them of the
/// workspace's tests (`ci/legacy.sh`'s `stage_clippy`).
pub const LINTS: [&str; 10] = [
    "-D",
    "warnings",
    "-D",
    "clippy::pedantic",
    "-D",
    "clippy::disallowed_methods",
    "-D",
    "clippy::disallowed_types",
    "-D",
    "clippy::disallowed_macros",
];

/// The variables of cargo's environment that would take the place of the
/// configuration's flags (the Cargo Book, "build.rustflags").
pub const REPLACING: [&str; 3] = [
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
];

/// The start of the names of loom's own variables, which bound an
/// exploration or resume it from a checkpoint.
pub const LOOM_VARIABLES: &str = "LOOM_";

/// The tests a crate's run is filtered to: its modules of models,
/// [`crate::suites::MODELS`], wherever they lie in its library.
#[must_use]
pub fn filter() -> String {
    format!("::{}::", crate::suites::MODELS)
}

/// Whether the variable `name` is one the job takes out of cargo's
/// environment: one that would replace the models' flags, or one of
/// loom's own.
#[must_use]
pub fn withheld(name: &str) -> bool {
    REPLACING.contains(&name) || name.starts_with(LOOM_VARIABLES)
}

/// How long each step may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The libraries' tests linted from nothing: 30 s on a build VM of 64
    /// cores on 2026-12-28.
    pub checking: Duration,
    /// The libraries' tests built from nothing: 76 s on a build VM of 64
    /// cores on 2026-12-28, ten times that on a machine of eight under the
    /// load of other jobs. Every bound together, each crate's run once,
    /// lies below the stage's floor, so that a step that hangs is named by
    /// its own bound first (docs/ci.md, "Every job has a deadline").
    pub building: Duration,
    /// One crate's models run: `atomos-scand`'s, the longest, 43 s there.
    pub running: Duration,
}

/// The job's bounds.
pub const BOUNDS: Bounds = Bounds {
    checking: Duration::from_mins(20),
    building: Duration::from_mins(30),
    running: Duration::from_mins(10),
};

/// The models of [`crate::plan::LOOM_CRATES`] in the repository `setting`
/// names, built into the build directory it names, what it did written to
/// `log`: how the job came out.
#[must_use]
pub fn run(setting: &Setting, log: File) -> Outcome {
    judged(
        setting,
        &crate::plan::LOOM_CRATES,
        &setting.build,
        log,
        BOUNDS,
    )
}

/// The models of [`crate::plan::LOOM_CRATES`] built as [`run`] builds
/// them, into the build directory `setting` names, and none linted or run
/// -- a run that builds alone ([`crate::building::Building::Stopped`]) --
/// what it did written to `log`: how the job came out.
#[must_use]
pub fn built_alone(setting: &Setting, mut log: File) -> Outcome {
    let crates = crate::plan::LOOM_CRATES;
    let built = program_of(setting, "test", &setting.build)
        .args(crates.iter().flat_map(|name| ["--package", *name]))
        .args(["--lib", "--no-run"])
        .start(&log, setting.jobserver.as_ref())
        .and_then(|mut started| {
            started.finished(&mut Deadline::within(BOUNDS.building), Some(&setting.stop))
        });
    match built {
        Ok(exit) if exit.success() => Outcome::Passed,
        Ok(exit) => failed(
            &mut log,
            format!(
                "the loom models of {} did not build: cargo ended with status {}; what it said \
                 is above ({DECISION})",
                crates.join(", "),
                exit.status()
            ),
        ),
        Err(error) => ended(&mut log, &error),
    }
}

/// The models of `crates` linted, built into `build` and run, within
/// `bounds`, what it did written to `log`: how the job came out.
#[must_use]
pub fn judged(
    setting: &Setting,
    crates: &[&str],
    build: &Path,
    mut log: File,
    bounds: Bounds,
) -> Outcome {
    let log = &mut log;
    let cargo = |command: &str, arguments: Vec<String>, within: Duration| {
        program_of(setting, command, build)
            .args(arguments)
            .start(log, setting.jobserver.as_ref())
            .and_then(|mut started| {
                started.finished(&mut Deadline::within(within), Some(&setting.stop))
            })
    };
    let packages: Vec<String> = crates
        .iter()
        .flat_map(|name| ["--package".to_owned(), (*name).to_owned()])
        .collect();
    let steps = [
        (
            "clippy",
            ["--profile", "test", "--lib", "--"]
                .into_iter()
                .chain(LINTS)
                .collect::<Vec<_>>(),
            bounds.checking,
            "pass clippy",
        ),
        ("test", vec!["--lib", "--no-run"], bounds.building, "build"),
    ];
    for (command, arguments, within, did) in steps {
        let arguments = packages
            .iter()
            .cloned()
            .chain(arguments.into_iter().map(str::to_owned))
            .collect();
        match cargo(command, arguments, within) {
            Ok(exit) if exit.success() => {}
            Ok(exit) => {
                return failed(
                    log,
                    format!(
                        "the loom models of {} did not {did}: cargo ended with status {}; what it \
                         said is above ({DECISION})",
                        crates.join(", "),
                        exit.status()
                    ),
                );
            }
            Err(error) => return ended(log, &error),
        }
    }
    let filter = filter();
    let mut counted = 0;
    for name in crates {
        let logged = build.join(format!("{name}.models"));
        let _ = std::fs::remove_file(&logged);
        let arguments = ["--package", name, "--lib", "--", &filter, "--logfile"]
            .map(str::to_owned)
            .into_iter()
            .chain([logged.display().to_string()])
            .collect();
        match cargo("test", arguments, bounds.running) {
            Ok(exit) if exit.success() => {}
            Ok(exit) => {
                return failed(
                    log,
                    format!(
                        "{name}'s loom models failed: cargo ended with status {}; what they said \
                         is above ({DECISION})",
                        exit.status()
                    ),
                );
            }
            Err(error) => return ended(log, &error),
        }
        let passed = models(&std::fs::read_to_string(&logged).unwrap_or_default());
        if passed == 0 {
            return failed(
                log,
                format!(
                    "{name} ran no loom model: its library holds no module `interleavings` of \
                     tests built with `--cfg loom` ({DECISION})"
                ),
            );
        }
        counted += passed;
    }
    let _ = writeln!(
        log,
        "        {counted} loom model(s) of {} crate(s) explored every interleaving and passed",
        crates.len()
    );
    Outcome::Passed
}

/// Cargo's `command` in the repository `setting` names, with the models'
/// flags and into `build`: in the setting's environment, every variable
/// [`withheld`] taken out of it and out of the caller's.
fn program_of(setting: &Setting, command: &str, build: &Path) -> Program {
    let caller: Vec<String> = std::env::vars_os()
        .filter_map(|(name, _)| name.into_string().ok())
        .filter(|name| withheld(name))
        .collect();
    REPLACING
        .iter()
        .copied()
        .chain(caller.iter().map(String::as_str))
        .fold(
            setting
                .environment
                .iter()
                .filter(|(name, _)| !withheld(name))
                .fold(
                    Program::cargo().current_dir(&setting.root),
                    |program, (name, value)| program.env(name, value),
                ),
            Program::env_remove,
        )
        .args([command, "--locked", "--config", FLAGS, "--target-dir"])
        .arg(build)
}

/// The models libtest's log `logged` names passed.
#[must_use]
pub fn models(logged: &str) -> usize {
    let filter = filter();
    logged
        .lines()
        .filter_map(|line| line.strip_prefix("ok "))
        .filter(|name| name.contains(&filter))
        .count()
}

/// How the job comes out where `error` ended its program: cancelled where
/// the job or the driver was asked to end, failed, saying why, otherwise.
fn ended(log: &mut File, error: &Error) -> Outcome {
    if matches!(error, Error::Stopped { .. } | Error::Interrupted { .. }) {
        return Outcome::Cancelled;
    }
    failed(log, format!("{} ({DECISION})", atomos_error::said(error)))
}

/// `why` written to `log` as the job's failure, and the failure.
fn failed(log: &mut File, why: String) -> Outcome {
    let _ = writeln!(log, "  FAIL  {why}");
    Outcome::Failed(why)
}

#[cfg(test)]
mod tests {
    use super::{BOUNDS, filter, models, withheld};
    use crate::deadline::{Work, bounds_of};
    use crate::model::{Stage, Tier};
    use crate::plan::{Asked, Job, LOOM_CRATES, Tests, own, plan};

    /// Verifies: REQ-CI-6142. Technique: specification-based -- the module
    /// name the suites job places a crate's models by. Oracle: the one
    /// constant both read, so that renaming it moves the job's filter too.
    #[test]
    fn the_runs_are_filtered_to_the_module_the_suites_job_names() {
        assert_eq!(filter(), format!("::{}::", crate::suites::MODELS));
        assert_eq!(filter(), "::interleavings::");
    }

    /// Verifies: REQ-CI-6142. Technique: partition of variable names -- a
    /// replacing one, one of loom's, one of cargo's that is neither, and a
    /// name that holds `LOOM_` past its start. Oracle: the Cargo Book's
    /// `build.rustflags` and loom 0.7's `model::Builder::new`, which reads
    /// `LOOM_MAX_PERMUTATIONS`, `LOOM_MAX_DURATION`,
    /// `LOOM_MAX_PREEMPTIONS`, `LOOM_MAX_BRANCHES` and the checkpoint's.
    #[test]
    fn the_replacing_variables_and_loom_s_own_are_withheld() {
        for name in [
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
            "LOOM_MAX_PERMUTATIONS",
            "LOOM_MAX_DURATION",
            "LOOM_MAX_PREEMPTIONS",
            "LOOM_MAX_BRANCHES",
            "LOOM_CHECKPOINT_FILE",
        ] {
            assert!(withheld(name), "{name}");
        }
        for name in ["CARGO_TARGET_DIR", "NOT_LOOM_MAX_DURATION", "PATH"] {
            assert!(!withheld(name), "{name}");
        }
    }

    /// Verifies: REQ-CI-6142. Technique: boundary value analysis -- the
    /// longest the job's steps may take together. Oracle: docs/ci.md --
    /// the lint, the build and each crate's run lie below the floor of
    /// either stage that runs the job, so that a step that hangs is named
    /// by its own bound.
    #[test]
    fn the_job_s_bounds_together_lie_below_its_stages_floor() {
        let crates = u32::try_from(LOOM_CRATES.len()).expect("a few");
        let longest = BOUNDS.checking + BOUNDS.building + BOUNDS.running * crates;
        for stage in [Stage::Affected, Stage::Mechanism] {
            let floor = bounds_of(stage, &Work::default()).floor;
            assert!(longest < floor, "{longest:?} is not below {floor:?}");
        }
    }

    /// Verifies: REQ-CI-6142. Technique: specification-based. Oracle:
    /// `clippy.toml` -- the one way a model could bound its exploration,
    /// loom's `model::Builder`, is a type the job's clippy refuses.
    #[test]
    fn a_model_cannot_bound_its_own_exploration() {
        let configuration = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../clippy.toml"));
        assert!(
            configuration.lines().any(|line| line
                .trim_start()
                .starts_with("{ path = \"loom::model::Builder\"")),
            "clippy.toml refuses loom::model::Builder"
        );
    }

    /// Verifies: REQ-CI-6142. Technique: partition of libtest's log lines --
    /// a model passed, another test passed, a model failed or ignored.
    /// Oracle: libtest's log format -- `ok`, `failed` or `ignored`, a
    /// space, the test's path.
    #[test]
    fn a_log_counts_the_models_that_passed_alone() {
        let logged = "ok tests::interleavings::a_model\nok tests::a_plain_test\nfailed \
                      io::tests::interleavings::another\nignored tests::interleavings::a_third\n\
                      ok io::tests::interleavings::a_fourth\n";
        assert_eq!(models(logged), 2);
        assert_eq!(models(""), 0);
    }

    /// Verifies: REQ-CI-6142. Technique: partition (by tier). Oracle:
    /// specification -- stage 2's `affected`, the after-landing tier's as
    /// stage 2's, and stage 3's `mechanism` each run the loom models once,
    /// compiled with `--cfg loom` into a build directory of their own in
    /// the tests' turn, and stage 1 none.
    #[test]
    fn stages_2_and_3_run_the_loom_models_in_a_build_of_their_own() {
        let large = crate::machine::Machine {
            cores: 64,
            memory: 128 * crate::plan::GIB,
            key: "0123456789ab".to_owned(),
        };
        let loom_jobs = |tier| -> Vec<Job> {
            plan(
                &Asked {
                    tier: Some(tier),
                    ..Asked::default()
                },
                &large,
                crate::inputs::Inputs::default(),
            )
            .jobs
            .into_iter()
            .filter(|job| job.name == "loom")
            .collect()
        };
        assert!(
            loom_jobs(Tier::Commit).is_empty(),
            "stage 1 compiles nothing"
        );
        for (tier, stage) in [
            (Tier::Feature, Stage::Affected),
            (Tier::AfterLanding, Stage::Affected),
            (Tier::Release, Stage::Mechanism),
        ] {
            let jobs = loom_jobs(tier);
            assert_eq!(jobs.len(), 1, "{tier:?} plans one loom job");
            let job = jobs.first().expect("one");
            assert_eq!(job.stage, stage, "{tier:?}");
            assert_eq!(
                job.does(),
                format!(
                    "the loom models of atomos-engine, atomos-giac, atomos-scand, atomos-testkit \
                     built with --cfg loom into target/loom and run, each crate's at least one, \
                     the driver's own program: cargo xtask __job {stage}/loom"
                )
            );
            assert_eq!(
                job.need.tests,
                Tests::Threaded,
                "the models run on libtest's threads, in the tests' turn"
            );
            assert_eq!(job.need.build, Some("target/loom"));
            // The driver's own program finds the job's work by its id, as
            // the run starts it (decision 0200: every job a program).
            assert_eq!(own(&job.id(), &[]), Some(crate::plan::Work::Loom));
        }
    }
}
