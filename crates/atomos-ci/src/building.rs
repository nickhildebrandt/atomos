// SPDX-License-Identifier: Apache-2.0

//! A run that builds alone (`cargo xtask test --build-only <stage>...`,
//! roadmap M0.817): what each job of the plan does there
//! ([`Building`]), told by the driver itself ([`BUILT_ONLY`]), and which
//! stages such a run refuses -- one that holds a job with no form that
//! builds apart from its checks ([`unseparated`]), or one that builds
//! nothing ([`builds_nothing`]). The plan keeps the jobs that build, each
//! told to end after its builds ([`Job::built_only`]).

use crate::machine::Machine;
use crate::model::{Stage, Tier};
use crate::plan::{GIB, Job, Tests, Work, jobs_of};

/// What a job of a stage that builds alone (`--build-only`,
/// [`crate::plan::Asked::built_only`]) is handed by the driver itself: it ends after its
/// builds, having run nothing it built. An input of no caller's
/// ([`crate::inputs::BUILD_ONLY`]), so that no variable of a shell turns a
/// gate's tests into builds that pass.
pub const BUILT_ONLY: &[(&str, &str)] = &[(crate::inputs::BUILD_ONLY, "1")];

/// What a job does in a run that builds alone (`--build-only`): the
/// builds its stage makes in the stage's own directories, with the stage's
/// own arguments and features, so that a later run of the stage at the
/// same path finds its builds made -- a build machine's seed of a target
/// (roadmap M0.817) -- and nothing it built run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Building {
    /// It builds and runs nothing it built -- clippy's passes, rustdoc, the
    /// refusals' and the sanitizers' targets -- and runs as it is.
    Whole,
    /// It builds, then runs what it built -- test programs, fuzz targets,
    /// loom models, a program asked its version -- and ends after its
    /// builds, told so
    /// ([`BUILT_ONLY`]); the doc tests' cargo stops so by its arguments.
    Stopped,
    /// It builds nothing -- it reads the tree, Git or what cargo resolved
    /// -- and is left out.
    Nothing,
    /// It builds where its checks run, and has no form that builds apart
    /// from them: a stage of the shell script's but clippy's, the
    /// dependencies' tools, the bindings' generator, the budgets, the
    /// candidate's, mutation's and the sanitizers' runs. A run that builds
    /// alone refuses its stage.
    Unseparated,
}

impl Job {
    /// What it does in a run that builds alone ([`Building`]).
    #[must_use]
    pub fn building(&self) -> Building {
        match &self.work {
            Work::Legacy { .. } if self.stage == Stage::Clippy => Building::Whole,
            // Only the doc tests stop by `--list` before any test runs: any
            // other `cargo test` would run its programs to list them, and a
            // target without libtest's harness would run whole.
            Work::Cargo { arguments } => match arguments.first().map(String::as_str) {
                Some("clippy") => Building::Whole,
                Some("test")
                    if arguments
                        .iter()
                        .take_while(|word| *word != "--")
                        .any(|word| word == "--doc") =>
                {
                    Building::Stopped
                }
                _ => Building::Unseparated,
            },
            Work::Refusals
            | Work::SanitizerTargets
            // The release set's repetition builds the set twice and compares
            // the two, running nothing it built; a run that builds alone
            // builds no set twice, and its plan leaves the repetition out
            // ([`crate::plan`]).
            | Work::Repeated => Building::Whole,
            Work::Docbuild(job) => job.building(),
            Work::Replay | Work::Tests { .. } | Work::Loom => Building::Stopped,
            Work::Rules(_)
            | Work::Commits { .. }
            | Work::Format
            | Work::Secrets
            | Work::Style
            | Work::Cryptography
            | Work::Toolchain
            | Work::Suites
            | Work::Obsolete
            | Work::Models
            | Work::Selection
            | Work::Outstanding
            | Work::Looks => Building::Nothing,
            Work::Legacy { .. }
            | Work::Deps(_)
            | Work::Binding
            | Work::PasswordLists
            | Work::Flakes
            | Work::Budgets
            | Work::Counts
            | Work::Candidate
            | Work::Mutation
            | Work::Fuzz
            | Work::Sanitizer(_) => Building::Unseparated,
        }
    }

    /// The job as a run that builds alone runs it: told to end after its
    /// builds where it runs what it built -- the doc tests' `cargo test
    /// --doc` by its arguments, listing them rather than running them
    /// (cargo refuses `--no-run` beside `--doc`; no other `cargo test` is
    /// stopped so, [`Job::building`]), any other by [`BUILT_ONLY`] -- and
    /// running no test program in either case.
    #[must_use]
    pub fn built_only(mut self) -> Self {
        if self.building() == Building::Stopped {
            match &mut self.work {
                Work::Cargo { arguments } => {
                    if !arguments.iter().any(|word| word == "--") {
                        arguments.push("--".to_owned());
                    }
                    arguments.push("--list".to_owned());
                }
                _ => self.handed = BUILT_ONLY,
            }
        }
        self.need.tests = Tests::None;
        self
    }
}

/// The first job of `stages` that has no form that builds alone
/// ([`Building::Unseparated`]), by its name, in any tier: a run that builds
/// alone refuses its stage, as it would leave out a build the stage makes.
/// None where every job of them builds alone or builds nothing.
#[must_use]
pub fn unseparated(stages: &[Stage]) -> Option<String> {
    stages
        .iter()
        .flat_map(|stage| in_any_tier(*stage))
        .find(|job| job.building() == Building::Unseparated)
        .map(|job| job.id())
}

/// Whether every job of `stage`, in any tier, builds nothing
/// ([`Building::Nothing`]): a run that builds alone refuses it, as it would
/// run nothing of it.
#[must_use]
pub fn builds_nothing(stage: Stage) -> bool {
    in_any_tier(stage).all(|job| job.building() == Building::Nothing)
}

/// The jobs of `stage` in each tier, the work alone read, as [`crate::plan`] reads
/// it.
fn in_any_tier(stage: Stage) -> impl Iterator<Item = Job> {
    let machine = Machine {
        cores: 1,
        memory: GIB,
        key: String::new(),
    };
    Tier::ALL
        .into_iter()
        .flat_map(move |tier| jobs_of(stage, tier, &machine, Vec::new(), ""))
}

#[cfg(test)]
mod tests {
    use super::{BUILT_ONLY, Building, builds_nothing, unseparated};
    use crate::inputs::Inputs;
    use crate::machine::Machine;
    use crate::model::{Stage, Tier};
    use crate::plan::{Asked, DOC_TESTS, GIB, Job, Tests, Work, jobs_of, plan};

    /// A machine of `cores` and `gibibytes` of memory.
    fn machine_of(cores: usize, gibibytes: u64) -> Machine {
        Machine {
            cores,
            memory: gibibytes * GIB,
            key: "0123456789ab".to_owned(),
        }
    }

    /// The stages of a block's stage 2 that build alone: all but the
    /// contract, whose script's checks build what they check.
    const BUILT: [Stage; 4] = [
        Stage::Clippy,
        Stage::Docbuild,
        Stage::Replay,
        Stage::Affected,
    ];

    /// Verifies: REQ-CI-6274. Technique: partition -- the same stages
    /// planned to build alone and to run. Oracle: specification (docs/ci.md,
    /// "A run that builds alone"): each job that builds is kept, in the
    /// stages' order, and runs no test program; each that runs what it
    /// built is handed the word that stops it after its builds, the doc
    /// tests' cargo told to list its tests rather than run them; the
    /// revision's cases and what reads the manual's build, which build
    /// nothing, left out and named; the run
    /// is no tier's, its times kept under none -- and the same stages run
    /// whole are handed nothing of it.
    #[test]
    fn a_run_that_builds_alone_keeps_each_job_that_builds_and_stops_each_after_its_builds() {
        let mut asked = Asked {
            built_only: true,
            stages: BUILT.to_vec(),
            ..Asked::default()
        };
        let built = plan(&asked, &machine_of(48, 192), Inputs::default());
        assert_eq!((built.tier, built.kept), (Tier::Commit, None));
        let left = [
            "docbuild/revision",
            "docbuild/manual-browser",
            "docbuild/manual-style",
            "docbuild/website",
            "affected/looks",
        ];
        assert_eq!(
            built.built_only,
            Some(left.iter().map(|id| (*id).to_owned()).collect())
        );
        let ids: Vec<String> = built.jobs.iter().map(Job::id).collect();
        assert_eq!(
            ids,
            [
                "clippy/wayland-panics",
                "clippy/sanitizer-targets",
                "clippy/refusals",
                "clippy/legacy",
                "docbuild/examples",
                "docbuild/transcripts",
                "docbuild/identity",
                "docbuild/manual",
                "docbuild/manual-examples",
                "docbuild/rustdoc",
                "docbuild/doctests",
                "replay/corpus",
                "affected/tests",
            ]
        );
        let stopped = built.jobs.iter().filter(|job| job.handed == BUILT_ONLY);
        assert_eq!(
            stopped.map(Job::id).collect::<Vec<_>>(),
            [
                "docbuild/examples",
                "docbuild/transcripts",
                "docbuild/identity",
                "docbuild/manual",
                "docbuild/manual-examples",
                "replay/corpus",
                "affected/tests",
            ]
        );
        assert!(built.jobs.iter().all(|job| job.need.tests == Tests::None));
        let doctests = built.jobs.iter().find(|job| job.name == "doctests");
        let listed = [&DOC_TESTS[..], &["--", "--list"]].concat();
        let listed = listed.iter().map(|word| (*word).to_owned()).collect();
        assert_eq!(
            doctests.map(|job| job.work.clone()),
            Some(Work::Cargo { arguments: listed })
        );
        let said = built.said();
        let left_out = format!("\nleft out, building nothing:\n  {}\n", left.join("\n  "));
        for text in [
            "building alone: each job makes its builds and runs nothing it built, told so by \
             ATOMOS_CI_BUILD_ONLY=1 or by its arguments\n",
            left_out.as_str(),
            "ATOMOS_CI_BUILD_ONLY=1 every fuzz target built",
            "cargo xtask __job replay/corpus; here built alone: nothing it built run\n",
        ] {
            assert!(said.contains(text), "{text:?} in {said}");
        }
        // Run whole, the same stages are handed nothing of it.
        asked.built_only = false;
        let whole = plan(&asked, &machine_of(48, 192), Inputs::default());
        assert_eq!(whole.built_only, None);
        assert_eq!(whole.kept, Some(Tier::Feature));
        assert!(whole.jobs.iter().all(|job| job.handed.is_empty()));
        assert!(!whole.said().contains("building alone"));
    }

    /// Verifies: REQ-CI-6274. Technique: exhaustive over every job of every
    /// stage in every tier. Oracle: the plan's own word of where each job
    /// builds ([`Need::build`]): a job that builds alone, whole or stopped,
    /// is one the plan gives a build directory, and one that builds nothing
    /// is given none but where it reads another job's builds; and a stage that holds a job with no form that
    /// builds alone is refused by that job's name, the block's stage 2's
    /// but the contract refused by none.
    #[test]
    fn each_job_s_way_of_building_alone_agrees_with_where_the_plan_says_it_builds() {
        let machine = machine_of(48, 192);
        for stage in Stage::ALL {
            for tier in Tier::ALL {
                for job in jobs_of(stage, tier, &machine, Vec::new(), "") {
                    match job.building() {
                        Building::Whole | Building::Stopped => {
                            assert!(job.need.build.is_some(), "{}", job.id());
                        }
                        // One that reads what its stage's job before it built
                        // builds only in that job's place.
                        Building::Nothing => assert!(
                            job.need.build.is_none() || job.after.is_some(),
                            "{}",
                            job.id()
                        ),
                        Building::Unseparated => {}
                    }
                }
            }
        }
        // A cargo asked neither for clippy nor for the doc tests builds
        // only as it checks: no run builds it apart. A `cargo test` of
        // other programs is one of them, as listing its tests runs its
        // programs, and a target without libtest's harness runs whole.
        let any = jobs_of(Stage::Clippy, Tier::Commit, &machine, Vec::new(), "")
            .into_iter()
            .next()
            .expect("a clippy job");
        let asked = |words: &[&str]| Job {
            work: Work::Cargo {
                arguments: words.iter().map(|word| (*word).to_owned()).collect(),
            },
            ..any.clone()
        };
        for words in [
            &["build"][..],
            &["doc"],
            &[],
            &["test", "-p", "atomos-ci"],
            &["test", "--workspace", "--", "--doc"],
        ] {
            assert_eq!(asked(words).building(), Building::Unseparated, "{words:?}");
        }
        for words in [&DOC_TESTS[..], &["test", "--doc", "-p", "atomos-ci"]] {
            assert_eq!(asked(words).building(), Building::Stopped, "{words:?}");
        }
        // Built alone, the doc tests list theirs behind the one `--`.
        let listed = asked(&["test", "--doc", "--", "-q"]).built_only().work;
        assert_eq!(listed, asked(&["test", "--doc", "--", "-q", "--list"]).work);
        assert_eq!(unseparated(&BUILT), None);
        assert_eq!(
            unseparated(&[Stage::Clippy, Stage::Contract]),
            Some("contract/legacy".to_owned())
        );
        assert_eq!(
            unseparated(&[Stage::Mechanism]),
            Some("mechanism/password-lists".to_owned())
        );
        assert_eq!(unseparated(&[Stage::Deps]), Some("deps/legacy".to_owned()));
        assert_eq!(unseparated(&[Stage::Commit, Stage::Lint]), None);
        // A stage all of whose jobs build nothing is refused whole.
        let nothing: Vec<Stage> = Stage::ALL
            .into_iter()
            .filter(|stage| builds_nothing(*stage))
            .collect();
        assert!(
            nothing.contains(&Stage::Commit) && nothing.contains(&Stage::Lint),
            "{nothing:?}"
        );
        assert!(BUILT.iter().all(|stage| !nothing.contains(stage)));
        // Every stage a run that builds alone takes compiles, and so is
        // never run again for its time (`crate::times::again`).
        for stage in Stage::ALL {
            if !builds_nothing(stage) && unseparated(&[stage]).is_none() {
                assert!(stage.compiles(), "{stage}");
            }
        }
    }
}
