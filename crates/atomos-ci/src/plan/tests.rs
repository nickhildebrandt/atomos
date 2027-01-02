// SPDX-License-Identifier: Apache-2.0

//! The tests of the plan of a run: every job a tier and its stages take,
//! what each needs of the machine, and why it is in the run.

use proptest::prelude::*;

use super::{
    Asked, CLIPPY_FUZZ, CLIPPY_PANICS, CLIPPY_PANICS_SYSCALL, CLIPPY_PRODUCT, CORES, COVERAGE,
    FLAKES, GIB, Job, MANUAL_BROWSER, Need, OWN, PANIC_FREE, RUSTDOC_EDITED, Set, TARGET, TESTS,
    Tests, Work, deps, gaps_written, jobs_of, listed, need_of, needed, own, plan, rules_need,
    rules_threads,
};
use crate::allotment::Allotment;
use crate::commits::Messages;
use crate::inputs::Inputs;
use crate::machine::Machine;
use crate::model::{Stage, Tier};

fn machine(cores: usize, gibibytes: u64) -> Machine {
    Machine {
        cores,
        memory: gibibytes * GIB,
        key: "0123456789ab".to_owned(),
    }
}

#[test]
fn a_whole_run_plans_its_tier_s_stages_and_names_the_rest() {
    let planned = plan(&Asked::default(), &machine(16, 64), Inputs::default());
    let ids: Vec<String> = planned.jobs.iter().map(super::Job::id).collect();
    assert_eq!(
        ids,
        [
            "commit/messages",
            "format/rustfmt",
            "lint/rules",
            "lint/selection",
            "unsafe/rules",
            "deps/legacy",
            "deps/rules",
            "deps/graph",
            "deps/shipped",
            "deps/deny",
            "deps/deny-fuzz",
            "deps/audit",
            "deps/derived",
            "deps/binding",
            "secrets/scan",
            "docs/rules",
            "docs/style"
        ]
    );
    assert!(planned.whole && !planned.strict);
    assert_eq!(planned.kept, Some(Tier::Commit));
    assert_eq!(planned.left_out.len(), 21);
    assert_eq!(planned.left_out.last(), Some(&Stage::Sanitizers));
}

/// Verifies: REQ-CI-6198. Technique: equivalence partitioning by tier --
/// stage 1, the feature tier, the release tier. Oracle: specification
/// (assurance-a1-2) -- stages 2 and 3 check the sanitizers' targets in
/// the clippy stage, in their jobs' directory, judging the change since
/// its base, by the driver's own program; stage 1 does not.
#[test]
fn stages_2_and_3_check_the_sanitizers_targets_where_the_change_could_break_them() {
    let large = machine(64, 128);
    for tier in [Tier::Commit, Tier::Feature, Tier::Release] {
        let planned = plan(
            &Asked {
                tier: Some(tier),
                ..Asked::default()
            },
            &large,
            Inputs::default(),
        );
        let targets = planned
            .jobs
            .iter()
            .find(|job| job.id() == "clippy/sanitizer-targets");
        let Some(targets) = targets else {
            assert_eq!(tier, Tier::Commit, "planned in {tier:?}");
            continue;
        };
        assert_eq!(targets.work, Work::SanitizerTargets);
        assert_eq!(
            targets.does(),
            "where a manifest, a build script, a lock, Cargo's configuration or the \
             toolchain's pin changed since the base, the crates each sanitizer's job tests \
             and the fuzz targets checked for its target, x86_64-unknown-linux-gnuasan and \
             x86_64-unknown-linux-gnutsan, the driver's own program: cargo xtask __job \
             clippy/sanitizer-targets"
        );
        assert_eq!(targets.need.build, Some(crate::sanitizers::BUILD));
        assert_eq!(targets.need.tests, Tests::None);
        assert!(targets.work.is_own() && targets.compares(tier));
    }
    assert_eq!(
        own("clippy/sanitizer-targets", &[]),
        Some(Work::SanitizerTargets)
    );
    assert_eq!(own("clippy/refusals", &[]), Some(Work::Refusals));
}

/// Verifies: REQ-CI-6264. Technique: exhaustive over the tiers and
/// stages. Oracle: specification (decision 0200 as amended
/// 2027-01-01): every job that reads another's work names a job of its
/// own stage the plan holds before it, so that the run can start it --
/// a name no job has would leave it waiting for ever; the manual's
/// browser, style and website are docbuild's three, each after the
/// manual's build, the plan saying so; the browser and the style build
/// nothing and hold no build directory, the website builds in the
/// target directory.
#[test]
fn a_job_that_reads_another_s_work_is_planned_after_it() {
    let large = machine(64, 128);
    for tier in Tier::ALL {
        let planned = plan(
            &Asked {
                tier: Some(tier),
                ..Asked::default()
            },
            &large,
            Inputs::default(),
        );
        let mut reading: Vec<(String, String)> = Vec::new();
        for (index, job) in planned.jobs.iter().enumerate() {
            let Some(after) = job.after else {
                continue;
            };
            assert!(
                planned.jobs[..index]
                    .iter()
                    .any(|before| before.stage == job.stage && before.name == after),
                "{} after {after} in {tier:?}",
                job.id()
            );
            reading.push((job.id(), format!("{}/{after}", job.stage)));
        }
        let expected: Vec<(String, String)> = if Stage::Docbuild.runs_in(tier) {
            ["manual-browser", "manual-style", "website"]
                .map(|name| (format!("docbuild/{name}"), "docbuild/manual".to_owned()))
                .to_vec()
        } else {
            Vec::new()
        };
        assert_eq!(reading, expected, "{tier:?}");
    }
    let jobs = jobs_of(Stage::Docbuild, Tier::Feature, &large, Vec::new(), "named");
    let of = |name: &str| {
        jobs.iter()
            .find(|job| job.name == name)
            .unwrap_or_else(|| panic!("docbuild/{name}"))
    };
    assert_eq!(of("manual-browser").need, MANUAL_BROWSER);
    assert_eq!(of("manual-style").need, OWN);
    assert_eq!(of("website").need.build, Some(TARGET));
    assert_eq!(of("manual").need.build, Some(TARGET));
    assert_eq!(MANUAL_BROWSER.build, None);
    let said = plan(
        &Asked {
            stages: vec![Stage::Docbuild],
            ..Asked::default()
        },
        &large,
        Inputs::default(),
    )
    .said();
    assert!(
        said.contains(
            "docbuild/manual-browser   1 core, 2\u{a0}GiB, once docbuild/manual passed; named"
        ),
        "{said}"
    );
}

/// Verifies: REQ-CI-6265. Technique: partition over the tiers.
/// Oracle: specification (docs/ci.md, "rustdoc"): the rustdoc stage's
/// one job, the packages a change edits documented, is the feature
/// tier's, planned before every other stage that builds, in a directory
/// of its own, so that it runs beside them, compares the tree with
/// the change's base, and is the driver's own program, found by its
/// id; no other tier plans it.
#[test]
fn the_packages_a_change_edits_are_planned_first_in_a_directory_of_their_own() {
    let large = machine(64, 128);
    for tier in Tier::ALL {
        let planned = plan(
            &Asked {
                tier: Some(tier),
                ..Asked::default()
            },
            &large,
            Inputs::default(),
        );
        let position = |id: &str| planned.jobs.iter().position(|job| job.id() == id);
        let changed = position("rustdoc/changed");
        assert_eq!(changed.is_some(), tier == Tier::Feature, "{tier:?}");
        if let Some(changed) = changed {
            let job = &planned.jobs[changed];
            assert_eq!(job.need.build, Some(RUSTDOC_EDITED));
            assert_eq!(job.need.builds(), ", builds in target/rustdoc-edited");
            assert!(job.compares(tier) && job.work.is_own());
            assert!(
                planned.jobs[..changed]
                    .iter()
                    .all(|before| before.need.build.is_none()),
                "nothing builds before it"
            );
            assert_eq!(
                job.does(),
                "cargo doc --no-deps over each package a path the change made differ from \
                 its base lies in, every warning of rustdoc's an error, the driver's own \
                 program: cargo xtask __job rustdoc/changed"
            );
        }
    }
    assert_eq!(
        own("rustdoc/changed", &[]),
        Some(Work::Docbuild(crate::docbuild::Job::Changed))
    );
}

/// Verifies: REQ-CI-774. Technique: equivalence partitioning by tier.
/// Oracle: the table of the crates held free of reachable panics
/// (archreview-r104 R104-18 item 5) -- each row a job of the clippy
/// stage over its own crates with its own lints, in a directory of its
/// own, first in the stage in the table's order.
#[test]
fn each_row_of_the_panic_free_crates_is_a_job_of_its_own() {
    let large = machine(64, 128);
    for tier in [Tier::Feature, Tier::Release] {
        let planned = plan(
            &Asked {
                tier: Some(tier),
                ..Asked::default()
            },
            &large,
            Inputs::default(),
        );
        let job = |id: &str| {
            planned
                .jobs
                .iter()
                .find(|job| job.id() == id)
                .unwrap_or_else(|| panic!("{id} planned in {tier:?}"))
        };
        // The crates held free of reachable panics, a job a row of the
        // table, its own crates alone, each in a directory of its own:
        // the compositor's protocol code, and the kernel's interface,
        // held to overflow besides.
        for (id, does, build) in [
            (
                "clippy/wayland-panics",
                "cargo --locked clippy -p atomos-wayland -p atomos-wayland-server --no-deps \
                 --lib -- -D clippy::indexing_slicing -D clippy::panic, started by the driver",
                CLIPPY_PANICS,
            ),
            (
                "clippy/syscall-panics",
                "cargo --locked clippy -p atomos-syscall -p atomos-syscall-process --no-deps \
                 --lib -- -D clippy::indexing_slicing -D clippy::panic -D \
                 clippy::arithmetic_side_effects, started by the driver",
                CLIPPY_PANICS_SYSCALL,
            ),
        ] {
            let panics = job(id);
            assert_eq!(panics.does(), does);
            assert_eq!(panics.need.build, Some(build));
            assert_eq!(panics.need.builds(), format!(", builds in {build}"));
            // A gibibyte, not the workspace passes' 8.
            assert_eq!(
                (panics.need.cores, panics.need.memory),
                (1, GIB),
                "{id} in {tier:?}"
            );
            assert_eq!(panics.need.tests, Tests::None);
        }
        // In the table's order, first in the stage.
        let clippy: Vec<&str> = planned
            .jobs
            .iter()
            .filter(|job| job.stage == Stage::Clippy)
            .map(|job| job.name)
            .collect();
        assert_eq!(
            clippy.get(..PANIC_FREE.len()),
            Some(&["wayland-panics", "syscall-panics"][..]),
            "{tier:?}"
        );
    }
}

/// Verifies: REQ-CI-8, REQ-CI-9. Technique: equivalence partitioning by
/// tier. Oracle: the stage table of CONTRIBUTING §10 -- stages 2 and 3 run
/// the doc tests and replay the fuzz targets' corpora, stage 1 neither, and
/// the replay is the driver's own, never a stage of the shell script.
#[test]
fn stages_2_and_3_run_the_doc_tests_and_replay_the_corpora() {
    let large = machine(64, 128);
    for tier in [Tier::Feature, Tier::Release] {
        let planned = plan(
            &Asked {
                tier: Some(tier),
                ..Asked::default()
            },
            &large,
            Inputs::default(),
        );
        let job = |id: &str| {
            planned
                .jobs
                .iter()
                .find(|job| job.id() == id)
                .unwrap_or_else(|| panic!("{id} planned in {tier:?}"))
        };
        let doctests = job("docbuild/doctests");
        assert_eq!(
            doctests.does(),
            "cargo --locked test --doc --workspace, started by the driver"
        );
        assert_eq!(
            doctests.work,
            Work::Cargo {
                arguments: ["test", "--doc", "--workspace"].map(str::to_owned).to_vec()
            }
        );
        assert_eq!(
            (doctests.need.tests, doctests.need.cores),
            (Tests::Threaded, 8),
            "rustdoc's tests on an eighth of the machine's cores"
        );
        assert_eq!(doctests.need.build, Some(TARGET));
        let replay = job("replay/corpus");
        assert_eq!(replay.work, Work::Replay);
        assert_eq!(
            replay.does(),
            "every fuzz target built, and run once over each committed input of its corpus, \
             the driver's own program: cargo xtask __job replay/corpus"
        );
        assert_eq!(replay.need.build, Some("fuzz/target"));
        assert_eq!(
            replay.need.tests,
            Tests::None,
            "its targets run one at a time"
        );
        // The replay's one job is the driver's.
        let replays: Vec<String> = planned
            .jobs
            .iter()
            .filter(|job| job.stage == Stage::Replay)
            .map(super::Job::id)
            .collect();
        assert_eq!(replays, ["replay/corpus"]);
    }
    let commit = plan(&Asked::default(), &large, Inputs::default());
    assert!(commit.left_out.contains(&Stage::Replay));
    // The candidate's one job, named alone: the driver's own, in a
    // target directory of its own, and a program of its own.
    let candidate = plan(
        &Asked {
            stages: vec![Stage::Candidate],
            ..Asked::default()
        },
        &large,
        Inputs::default(),
    );
    let [tree] = candidate.jobs.as_slice() else {
        panic!("{:?}", candidate.jobs);
    };
    assert_eq!(
        (tree.id(), &tree.work),
        ("candidate/tree".to_owned(), &Work::Candidate)
    );
    assert_eq!(
        tree.does(),
        "the candidate of Rust's next release installed in a toolchain home of its own and \
         held to its record, and the feature tier, or the one ATOMOS_CANDIDATE_TIER names, run \
         under it, the driver's own program: cargo xtask __job candidate/tree"
    );
    // Run as a job of its own by the driver's own program.
    assert!(tree.work.is_own());
    assert_eq!(own("candidate/tree", &[]), Some(Work::Candidate));
    assert_eq!(tree.need.build, Some(crate::candidate::HOME));
}

#[test]
fn a_stage_named_twice_runs_once_where_it_was_first_named() {
    let asked = Asked {
        stages: vec![Stage::Docs, Stage::Format, Stage::Docs],
        ..Asked::default()
    };
    let ids: Vec<String> = plan(&asked, &machine(8, 16), Inputs::default())
        .jobs
        .iter()
        .map(super::Job::id)
        .collect();
    assert_eq!(ids, ["docs/rules", "docs/style", "format/rustfmt"]);
}

/// Verifies: REQ-CI-6186. Technique: partition -- each tier whole, and a
/// stage named alone that compiles, that holds the generated bindings,
/// and that does neither. Oracle: specification -- the sysroot is laid
/// before a job that compiles against it, and before the bindings' job
/// only where that job says it reads it; its question is asked only of
/// a plan that holds that job, and only where no job compiles.
#[test]
fn a_plan_reads_the_sysroot_where_a_job_compiles_or_the_bindings_read_it() {
    let planned = |tier, stages: &[Stage]| {
        let asked = Asked {
            tier: Some(tier),
            stages: stages.to_vec(),
            ..Asked::default()
        };
        plan(&asked, &machine(8, 16), Inputs::default())
    };
    for (plan, compiles, binding) in [
        (planned(Tier::Commit, &[]), false, true),
        (planned(Tier::Feature, &[]), true, true),
        (planned(Tier::Release, &[]), true, true),
        (planned(Tier::Commit, &[Stage::Deps]), false, true),
        (planned(Tier::Commit, &[Stage::Clippy]), true, false),
        (
            planned(Tier::Commit, &[Stage::Format, Stage::Lint]),
            false,
            false,
        ),
    ] {
        for reads in [false, true] {
            let asked = std::cell::Cell::new(false);
            let said = plan.reads_the_sysroot(|| {
                asked.set(true);
                reads
            });
            let ids: Vec<String> = plan.jobs.iter().map(super::Job::id).collect();
            assert_eq!(said, compiles || (binding && reads), "{ids:?}");
            assert_eq!(asked.get(), !compiles && binding, "{ids:?}");
        }
    }
}

/// Verifies: REQ-CI-34. Technique: equivalence partitioning -- a whole
/// tier's run, named stages one of which builds into a build directory,
/// named stages none of which does. Oracle: specification (CONTRIBUTING
/// §10, the sweep): a whole run sweeps, whether its tier builds or not,
/// and so does every named run one of whose jobs builds -- QA's
/// `affected`, `coverage` and `docbuild`, a block's stage 2 -- and a
/// named run that builds nothing does not.
#[test]
fn a_run_sweeps_where_it_is_whole_or_one_of_its_jobs_builds() {
    let planned = |tier, stages: &[Stage]| {
        let asked = Asked {
            tier: Some(tier),
            stages: stages.to_vec(),
            ..Asked::default()
        };
        plan(&asked, &machine(8, 16), Inputs::default())
    };
    for (plan, sweeps) in [
        (planned(Tier::Commit, &[]), true),
        (planned(Tier::Feature, &[]), true),
        (planned(Tier::Commit, &[Stage::Affected]), true),
        (planned(Tier::Feature, &[Stage::Coverage]), true),
        (planned(Tier::Commit, &[Stage::Docbuild]), true),
        (
            planned(
                Tier::Commit,
                &[Stage::Contract, Stage::Clippy, Stage::Docbuild],
            ),
            true,
        ),
        (planned(Tier::Commit, &[Stage::Format, Stage::Deps]), false),
        (planned(Tier::Commit, &[Stage::Models]), false),
    ] {
        let ids: Vec<String> = plan.jobs.iter().map(super::Job::id).collect();
        assert_eq!(plan.sweeps(), sweeps, "{ids:?}");
    }
}

/// Verifies: REQ-CI-601. Technique: partition (strict or not).
/// Oracle: specification (the list of gaps is written by the coverage
/// stage alone, in no tier, its job handed the writer's mode by the
/// driver itself).
#[test]
fn the_plan_that_writes_the_gaps_is_the_coverage_stage_alone_handed_the_writer_s_mode() {
    for strict in [false, true] {
        let writing = gaps_written(strict, &machine(16, 64), Inputs::default());
        assert_eq!(writing.tier, Tier::Commit);
        assert_eq!((writing.strict, writing.whole), (strict, false));
        assert_eq!(writing.jobs.len(), 1);
        assert_eq!(writing.jobs[0].stage, Stage::Coverage);
        assert_eq!(writing.jobs[0].handed, [("ATOMOS_COVERAGE_GAPS", "write")]);
        assert_eq!(
            writing.jobs[0].does(),
            "ATOMOS_COVERAGE_GAPS=write bash ci/legacy.sh coverage"
        );
        assert!(
            writing
                .said()
                .contains("named, to write the list of gaps it judges by (build coverage-gaps)"),
            "{}",
            writing.said()
        );
    }
}

#[test]
fn named_stages_run_in_the_order_named_and_only_the_first_takes_arguments() {
    let asked = Asked {
        strict: true,
        keep_going: false,
        tier: None,
        stages: vec![Stage::Commit, Stage::Deps],
        messages: Messages::File("message".into()),
        part: None,
        built_only: false,
    };
    let planned = plan(&asked, &machine(8, 16), Inputs::default());
    assert_eq!(
        planned.jobs[0].work,
        Work::Commits {
            arguments: Messages::File("message".into()).words()
        }
    );
    assert_eq!(
        planned.jobs[0].does(),
        "the commit message in message, read with git, the driver's own program: cargo \
         xtask __job commit/messages"
    );
    assert_eq!(planned.jobs[1].does(), "bash ci/legacy.sh deps");
    // Words of neither form, which no plan hands, are said as they are.
    let mut odd = planned.jobs[0].clone();
    odd.work = Work::Commits {
        arguments: vec!["HEAD~2..HEAD".to_owned()],
    };
    assert!(
        odd.does()
            .starts_with("the commit messages of HEAD~2..HEAD, read with git"),
        "{}",
        odd.does()
    );
    assert!(planned.left_out.is_empty() && !planned.whole && planned.strict);
    assert_eq!(planned.tier, Tier::Commit);
}

/// Verifies: REQ-CI-6245. Technique: partition by tier. Oracle:
/// specification -- the lint stage asks the affected stage's reading
/// of the crates in every tier that runs it, stage 1's among them,
/// beside its rules, as the driver's own job, which compares with no
/// base.
#[test]
fn the_lint_stage_asks_the_selection_s_reading_in_every_tier() {
    let linting: Vec<Tier> = Tier::ALL
        .into_iter()
        .filter(|tier| Stage::Lint.runs_in(*tier))
        .collect();
    assert!(linting.contains(&Tier::Commit), "{linting:?}");
    for tier in linting {
        let planned = plan(
            &Asked {
                tier: Some(tier),
                ..Asked::default()
            },
            &machine(8, 16),
            Inputs::default(),
        );
        let ids: Vec<String> = planned.jobs.iter().map(super::Job::id).collect();
        let at = ids.iter().position(|id| id == "lint/selection");
        assert!(at.is_some(), "{tier:?}: {ids:?}");
        let selection = &planned.jobs[at.unwrap_or_default()];
        assert_eq!(selection.work, Work::Selection);
        assert_eq!(selection.need, OWN);
        assert!(!selection.compares(tier));
        assert_eq!(
            selection.does(),
            "the affected stage's reading of the crates over the index: every place that \
             names the repository's root, the driver's own program: cargo xtask __job \
             lint/selection"
        );
        assert!(ids.iter().any(|id| id == "lint/rules"), "{tier:?}: {ids:?}");
    }
    assert_eq!(super::own("lint/selection", &[]), Some(Work::Selection));
}

/// Verifies: REQ-CI-587. Technique: partition by tier. Oracle:
/// specification -- the contract stage of stages 2 and 3 holds every
/// test target to the stages of its suite as the driver's own job, and
/// stage 1, which compiles nothing and runs no contract, does not.
#[test]
fn the_contract_stage_holds_every_test_target_to_its_stages() {
    let large = machine(64, 128);
    for tier in Tier::ALL {
        let planned = plan(
            &Asked {
                tier: Some(tier),
                ..Asked::default()
            },
            &large,
            Inputs::default(),
        );
        let suites = planned
            .jobs
            .iter()
            .find(|job| job.id() == "contract/suites");
        if !Stage::Contract.runs_in(tier) {
            assert!(suites.is_none());
            continue;
        }
        let suites = suites.unwrap_or_else(|| panic!("contract/suites planned in {tier:?}"));
        assert_eq!(suites.work, Work::Suites);
        assert_eq!(suites.need, OWN);
        assert_eq!(
            suites.does(),
            "cargo metadata of both workspaces, every test target in the stages of its \
             suite, the driver's own program: cargo xtask __job contract/suites"
        );
        assert!(planned.jobs.iter().any(|job| job.id() == "contract/legacy"));
        let obsolete = planned
            .jobs
            .iter()
            .find(|job| job.id() == "contract/obsolete")
            .unwrap_or_else(|| panic!("contract/obsolete planned in {tier:?}"));
        assert_eq!(obsolete.work, Work::Obsolete);
        assert_eq!(obsolete.need, OWN);
        assert_eq!(
            obsolete.does(),
            "the rows of ci/obsolete.tsv against the index, its base and the list's history, \
             the driver's own program: cargo xtask __job contract/obsolete"
        );
    }
}

/// Verifies: REQ-CI-22. Technique: partition. Oracle: specification.
/// Each set of the rules is run by its own stage's job, and by no other:
/// a rule names its set, and the set its stage.
#[test]
fn each_set_of_the_rules_is_run_by_its_own_stage_alone() {
    for (stage, set) in [
        (Stage::Lint, Set::Lint),
        (Stage::Unsafe, Set::Unsafe),
        (Stage::Docs, Set::Docs),
        (Stage::Deps, Set::Deps),
    ] {
        let of = |stage| jobs_of(stage, Tier::Release, &machine(8, 16), Vec::new(), "named");
        let runs: Vec<Stage> = Stage::ALL
            .into_iter()
            .filter(|other| of(*other).iter().any(|job| job.work == Work::Rules(set)))
            .collect();
        assert_eq!(runs, [stage], "{set:?}");
        assert!(of(stage).iter().any(|job| job.name == "rules"));
    }
}

/// What the deps stage's graph job says it does.
const GRAPH: &str = "what Cargo resolved for both workspaces: licences, sources, C libraries, \
                     the dependency tables' page";

/// Verifies: REQ-CI-22. Technique: partition. Oracle: specification.
/// Decision 0200, CI-3: stage 1's stages are the driver's own, one case for
/// each kind of work, each job saying what it does.
#[test]
fn each_work_says_what_it_does_and_the_driver_s_own_need_little() {
    let job = |stage, work| Job {
        stage,
        name: "job",
        work,
        need: OWN,
        why: "named".to_owned(),
        handed: &[],
        after: None,
    };
    let said = [
        job(
            Stage::Commit,
            Work::Commits {
                arguments: Vec::new(),
            },
        ),
        job(Stage::Format, Work::Format),
        job(Stage::Lint, Work::Rules(Set::Lint)),
        job(Stage::Secrets, Work::Secrets),
        job(Stage::Docs, Work::Style),
        job(
            Stage::Deps,
            Work::Legacy {
                arguments: vec!["one".to_owned()],
            },
        ),
        job(Stage::Deps, Work::Deps(deps::Job::Graph)),
        job(Stage::Deps, Work::Deps(deps::Job::Shipped)),
        job(Stage::Deps, Work::Deps(deps::Job::Deny { fuzz: false })),
        job(Stage::Deps, Work::Deps(deps::Job::Deny { fuzz: true })),
        job(Stage::Deps, Work::Deps(deps::Job::Audit)),
        job(Stage::Deps, Work::Deps(deps::Job::Machete)),
        job(Stage::Deps, Work::Deps(deps::Job::Derived)),
        job(Stage::Deps, Work::Binding),
        job(Stage::Contract, Work::Cryptography),
        job(Stage::Contract, Work::Toolchain),
    ]
    .map(|job| job.does());
    // The driver's own work says the job of its own program that runs it.
    let own = |what: &str, stage: &str| {
        format!("{what}, the driver's own program: cargo xtask __job {stage}/job")
    };
    assert_eq!(
        said,
        [
            own("the block's commit messages, read with git", "commit"),
            own(
                "cargo fmt -- --check; the commit tier's over what a change touched",
                "format"
            ),
            own("the repository's rules over the index", "lint"),
            own(
                "the scope's files and every version its commits wrote, read with git",
                "secrets"
            ),
            own("vale over manual/src, in manual/", "docs"),
            "bash ci/legacy.sh deps one".to_owned(),
            own(GRAPH, "deps"),
            own(
                "cargo deny over each shipped program's graph (ci/deny-shipped.toml)",
                "deps"
            ),
            own("cargo deny over the workspace's graph", "deps"),
            own("cargo deny over the fuzz targets' graph", "deps"),
            own("cargo audit against the advisory snapshot", "deps"),
            own("cargo machete over the crates and the fuzz targets", "deps"),
            own(
                "the files derived where a tree is put together held to their derivation, \
                 byte for byte",
                "deps"
            ),
            own(
                "the C libraries' bindings generated again and compared byte for byte",
                "deps"
            ),
            own(
                "cargo metadata of both workspaces, and the cryptography audit over it and \
                 the index",
                "contract"
            ),
            own(
                "the index's toolchain pin against the toolchain snapshot",
                "contract"
            ),
        ]
    );
}

/// Verifies: REQ-CI-22. Technique: scenario. Oracle: specification.
/// Decision 0200, CI-3: a stage of the shell takes the arguments a
/// named run hands it.
#[test]
fn a_stage_of_the_shell_is_handed_its_arguments() {
    let deps = jobs_of(
        Stage::Deps,
        Tier::Commit,
        &machine(8, 16),
        vec!["one".to_owned()],
        "named",
    );
    assert_eq!(
        deps[0].work,
        Work::Legacy {
            arguments: vec!["one".to_owned()]
        }
    );
}

/// Verifies: REQ-CI-6148. Technique: example -- the affected stage's
/// jobs in the feature tier. Oracle: specification -- its first job is
/// the driver's own `looks`, which needs little, compares with the
/// change's base and says what it does, and the workspace's tests after
/// it.
#[test]
fn the_affected_stage_tells_the_apps_looks_before_its_tests() {
    let jobs = jobs_of(
        Stage::Affected,
        Tier::Feature,
        &machine(8, 16),
        Vec::new(),
        "named",
    );
    let [looks, tests, ..] = jobs.as_slice() else {
        panic!("{jobs:?}");
    };
    assert_eq!(
        (looks.id(), tests.id()),
        ("affected/looks".to_owned(), "affected/tests".to_owned())
    );
    assert_eq!((&looks.work, looks.need), (&Work::Looks, OWN));
    assert!(looks.work.is_own() && looks.compares(Tier::Feature));
    assert_eq!(own("affected/looks", &[]), Some(Work::Looks));
    assert_eq!(
        looks.does(),
        "the apps whose look the change touched while their pictures stayed as they were, \
         against its base, read with git, the driver's own program: cargo xtask __job \
         affected/looks"
    );
}

/// Verifies: REQ-CI-654. Technique: exhaustive over every stage's
/// jobs, in the release tier and the commit tier. Oracle: specification
/// -- the jobs that compare the tree with the change's base are the
/// ones `crate::base` names, in the commit tier with them every set of
/// rules that reads the files a change touched, and the commit stage
/// handed a message's file, the hook's, compares with none.
#[test]
fn the_jobs_that_compare_with_the_change_s_base_are_known() {
    let compares = |tier: Tier| {
        Stage::ALL
            .into_iter()
            .flat_map(|stage| jobs_of(stage, tier, &machine(8, 16), Vec::new(), "named"))
            .filter(|job| job.compares(tier))
            .map(|job| job.id())
            .collect::<std::collections::BTreeSet<String>>()
    };
    // Every stage's jobs as a tier would make them, the rustdoc
    // stage's among them, which the feature tier alone plans.
    let release = [
        "affected/looks",
        "affected/tests",
        "clippy/sanitizer-targets",
        "commit/messages",
        "contract/obsolete",
        "coverage/legacy",
        "deps/binding",
        "lint/rules",
        "mechanism/tests",
        "rustdoc/changed",
        "secrets/scan",
    ];
    assert_eq!(
        compares(Tier::Release)
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        release
    );
    let by_file: Vec<String> = [Set::Unsafe, Set::Docs]
        .into_iter()
        .filter(|set| {
            atomos_conformance::of(*set)
                .iter()
                .any(|rule| matches!(rule.reach, atomos_conformance::Reach::File { .. }))
        })
        .map(|set| format!("{set:?}").to_lowercase() + "/rules")
        .collect();
    assert!(by_file.contains(&"unsafe/rules".to_owned()), "{by_file:?}");
    let mut commit: std::collections::BTreeSet<String> =
        release.iter().map(|id| (*id).to_owned()).collect();
    commit.extend(by_file);
    assert_eq!(compares(Tier::Commit), commit);
    let hook = jobs_of(
        Stage::Commit,
        Tier::Commit,
        &machine(8, 16),
        vec!["message".to_owned()],
        "named",
    );
    assert!(!hook.is_empty() && hook.iter().all(|job| !job.compares(Tier::Commit)));
}

/// Verifies: REQ-CI-436. Technique: equivalence partitioning -- each
/// sanitizer -- and the whole tier's run. Oracle: decision 0259 §10 and
/// Q-642: a job a sanitizer, the driver's own, in no tier.
#[test]
fn the_sanitizers_stage_is_a_job_a_sanitizer_of_the_driver_s_own_in_no_tier() {
    let jobs = jobs_of(
        Stage::Sanitizers,
        Tier::Release,
        &machine(6, 44),
        Vec::new(),
        "named",
    );
    let ids: Vec<String> = jobs.iter().map(Job::id).collect();
    assert_eq!(ids, ["sanitizers/address", "sanitizers/thread"]);
    for (job, target) in jobs.iter().zip(["gnuasan", "gnutsan"]) {
        assert!(job.work.is_own());
        assert_eq!(super::own(&job.id(), &[]), Some(job.work.clone()));
        assert_eq!(job.need.build, Some("target/sanitizers"));
        assert_eq!(job.need.tests, Tests::Whole);
        assert!(
            job.does()
                .contains(&format!("x86_64-unknown-linux-{target} and run"))
        );
    }
    for tier in Tier::ALL {
        let whole = Asked {
            tier: Some(tier),
            ..Asked::default()
        };
        assert!(
            plan(&whole, &machine(16, 64), Inputs::default())
                .jobs
                .iter()
                .all(|job| job.stage != Stage::Sanitizers)
        );
    }
}

/// Verifies: REQ-CI-22. Technique: partition. Oracle: specification.
/// Decision 0200, CI-3: each set of the rules is its own stage's, and
/// the driver's own jobs of stage 1 need little.
#[test]
fn each_set_of_the_rules_is_its_stage_s_and_the_driver_s_own_need_little() {
    // Each set of the rules is run by its own stage's job, and by no
    // other: a rule names its set, and the set its stage.
    for (stage, set) in [
        (Stage::Lint, Set::Lint),
        (Stage::Unsafe, Set::Unsafe),
        (Stage::Docs, Set::Docs),
        (Stage::Deps, Set::Deps),
    ] {
        let of = |stage| jobs_of(stage, Tier::Release, &machine(8, 16), Vec::new(), "named");
        let runs: Vec<Stage> = Stage::ALL
            .into_iter()
            .filter(|other| of(*other).iter().any(|job| job.work == Work::Rules(set)))
            .collect();
        assert_eq!(runs, [stage], "{set:?}");
        assert!(of(stage).iter().any(|job| job.name == "rules"));
    }
    // The driver's own jobs over the tree need little -- stage 1's, the
    // deps stage's and the generated binding's -- but the rules', which
    // keep the whole run's reading; a cargo, the replay and the shell's
    // stages need what their stage needs.
    let asked = Asked {
        tier: Some(Tier::Release),
        ..Asked::default()
    };
    for job in &plan(&asked, &machine(16, 64), Inputs::default()).jobs {
        if let Work::Rules(set) = job.work {
            assert_eq!(job.need, rules_need(set), "{}", job.id());
            continue;
        }
        let light = matches!(
            job.work,
            Work::Commits { .. }
                | Work::Format
                | Work::Secrets
                | Work::Style
                | Work::Deps(_)
                | Work::Binding
                | Work::Cryptography
                | Work::Toolchain
                | Work::Suites
                | Work::Obsolete
                | Work::Selection
                | Work::Docbuild(
                    crate::docbuild::Job::Revision | crate::docbuild::Job::ManualStyle
                )
                | Work::Outstanding
                | Work::Looks
        );
        assert_eq!(light, job.need == OWN, "{}", job.id());
    }
}

/// Verifies: REQ-CI-22. Technique: partition over the sets of the
/// rules. Oracle: measurement 0220, "The reading's cost": each set's
/// job is allotted the most its process held -- 7.05 GiB the lint
/// set's, 1.88 and 1.90 GiB the unsafe and docs sets', 0.45 GiB the
/// deps set's -- so that the allotment never starts beside it more than
/// the machine holds.
#[test]
fn a_set_of_the_rules_is_allotted_the_most_its_job_was_measured_to_hold() {
    let held = |gibibytes: f64| (gibibytes * 1024.0 * 1024.0 * 1024.0).ceil();
    for (set, most, said) in [
        (Set::Lint, 7.05, "7.3\u{a0}GiB"),
        (Set::Unsafe, 1.88, "2\u{a0}GiB"),
        (Set::Docs, 1.90, "2\u{a0}GiB"),
        (Set::Deps, 0.45, "512\u{a0}MiB"),
    ] {
        let need = rules_need(set);
        #[expect(
            clippy::cast_precision_loss,
            reason = "a few gibibytes, exact in a double"
        )]
        let allotted = need.memory as f64;
        assert!(allotted >= held(most), "{set:?}");
        assert_eq!(needed(need.memory), said, "{set:?}");
        // A core for each of the set's threads.
        assert_eq!(
            (need.cores, need.tests, need.build),
            (rules_threads(set).get(), Tests::None, None)
        );
    }
    assert!(rules_need(Set::Lint).memory > OWN.memory);
}

#[test]
fn the_needs_follow_the_machine() {
    let small = machine(8, 16);
    let large = machine(64, 128);
    assert_eq!(need_of(Stage::Contract, Tier::Feature, &small).cores, 2);
    assert_eq!(need_of(Stage::Contract, Tier::Feature, &large).cores, 16);
    assert_eq!(
        need_of(Stage::Contract, Tier::Feature, &machine(2, 4)).cores,
        1
    );
    assert_eq!(
        need_of(Stage::Effect, Tier::Feature, &small).memory,
        16 * GIB
    );
    assert_eq!(need_of(Stage::Effect, Tier::Feature, &large).cores, 64);
    assert_eq!(
        need_of(Stage::Clippy, Tier::Feature, &large).tests,
        Tests::None
    );
    // The release tier's coverage boots machines, and takes the
    // machine as the acceptance tests do; the feature tier's runs its
    // tests on a quarter of the machine's cores.
    let measured = need_of(Stage::Coverage, Tier::Release, &large);
    assert_eq!(
        (measured.cores, measured.memory, measured.tests),
        (64, 128 * GIB, Tests::Whole)
    );
    assert_eq!(measured.build, Some(COVERAGE));
    let fixed = need_of(Stage::Coverage, Tier::Feature, &large);
    assert_eq!((fixed.cores, fixed.tests), (16, Tests::Threaded));
    // Two threads at the least, as many as the machine has at the most.
    assert_eq!(
        need_of(Stage::Coverage, Tier::Feature, &machine(2, 4)).cores,
        2
    );
    assert_eq!(
        need_of(Stage::Coverage, Tier::Feature, &machine(1, 4)).cores,
        1
    );
    // The workspace's tests are admitted program by program, and so
    // are a change's flakes rounds in stage 2.
    for stage in [Stage::Affected, Stage::Mechanism, Stage::Flakes] {
        let need = need_of(stage, Tier::Feature, &large);
        assert_eq!((need.cores, need.tests), (1, Tests::Admitted), "{stage}");
    }
    // The release tier's flakes stage runs a quarter of the processors'
    // programs at once, each with its threads: the machine's.
    let release = need_of(Stage::Flakes, Tier::Release, &large);
    assert_eq!((release.cores, release.tests), (64, Tests::Whole));
    for stage in Stage::ALL {
        let need = need_of(stage, Tier::Feature, &small);
        assert!(need.cores >= 1 && need.memory > 0, "{stage}");
    }
}

/// Verifies: REQ-CI-666, REQ-CI-357. Technique: partition of the stages by the
/// directory they build in. Oracle: specification -- docs/ci.md, "The
/// allotment": the checks build in cargo's target directory, the test
/// programs and each configuration of their own in a directory of
/// their own, so that the tests wait for no check's build.
#[test]
fn stages_that_build_into_one_directory_hold_it_as_legacy_sh_builds() {
    let large = machine(64, 128);
    let build = |stage| need_of(stage, Tier::Feature, &large).build;
    // cargo's own target directory: clippy, cargo doc and the manual,
    // the README's test of the contract, the release's programs and the
    // package made of them.
    for stage in [
        Stage::Contract,
        Stage::Clippy,
        Stage::Docbuild,
        Stage::Effect,
        Stage::Package,
        Stage::Bench,
    ] {
        assert_eq!(build(stage), Some(TARGET), "{stage}");
    }
    // Directories of their own: the test programs', and a change's
    // flakes rounds' in stage 2 -- in the release tier the test
    // programs' of the mechanism stage before them.
    for stage in [Stage::Affected, Stage::Mechanism] {
        assert_eq!(build(stage), Some(TESTS), "{stage}");
    }
    assert_eq!(build(Stage::Flakes), Some(FLAKES));
    assert_eq!(
        need_of(Stage::Flakes, Tier::Release, &large).build,
        Some(TESTS)
    );
    assert_eq!(build(Stage::Coverage), Some(COVERAGE));
    assert_eq!(build(Stage::Replay), Some("fuzz/target"));
    assert_eq!(build(Stage::Fuzz), Some(crate::fuzzing::BUILD));
    // AFL's runs, no test programs: the run's home, where cargo-afl's
    // runtime is, not places of the job's own.
    assert_eq!(
        need_of(Stage::Fuzz, Tier::Feature, &large).tests,
        Tests::None
    );
    // The mutants' copies, each its own clone with its own build under
    // the stage's own directory: no directory of the run's is held.
    assert_eq!(build(Stage::Mutation), None, "copies of their own");
    assert_eq!(build(Stage::Sanitizers), Some("target/sanitizers"));
    // Nothing compiled here.
    for stage in Stage::ALL.into_iter().filter(|stage| !stage.compiles()) {
        assert_eq!(build(stage), None, "{stage}");
    }
    assert_eq!(build(Stage::Readme), None, "built on a machine of its own");
    // So the affected tests start beside docbuild's build and
    // coverage's, and clippy waits for docbuild's.
    let mut allotment = Allotment::new(large.cores, large.memory);
    allotment.take(&need_of(Stage::Docbuild, Tier::Feature, &large));
    allotment.take(&need_of(Stage::Coverage, Tier::Feature, &large));
    assert!(allotment.fits(&need_of(Stage::Affected, Tier::Feature, &large)));
    assert!(!allotment.fits(&need_of(Stage::Clippy, Tier::Feature, &large)));
    let planned = plan(
        &Asked {
            tier: Some(Tier::Feature),
            ..Asked::default()
        },
        &large,
        Inputs::default(),
    )
    .said();
    assert!(
        planned.contains("8\u{a0}GiB, builds in target; the feature tier runs it"),
        "{planned}"
    );
    assert!(
        planned.contains(
            "16\u{a0}GiB, its tests admitted from the jobserver, builds in target/tests; the \
             feature tier runs it"
        ),
        "{planned}"
    );
}

/// Verifies: REQ-CI-774. Technique: partition by how many directories a
/// job builds in -- none, one, one and its own, its own alone. Oracle:
/// specification -- the plan names every directory a stage's cargo
/// writes: clippy's passes over the product's code, the fuzz workspace
/// and the compositor's protocol code in directories of their own,
/// each of clippy's four configurations in its own, which no other
/// stage builds in.
#[test]
fn the_plan_names_every_directory_a_stage_builds_in() {
    let machine = machine(64, 128);
    assert_eq!(need_of(Stage::Lint, Tier::Feature, &machine).builds(), "");
    assert_eq!(
        need_of(Stage::Docbuild, Tier::Feature, &machine).builds(),
        ", builds in target"
    );
    assert_eq!(
        need_of(Stage::Clippy, Tier::Feature, &machine).builds(),
        ", builds in target, target/clippy-product and target/clippy-fuzz"
    );
    let own = Need {
        build: None,
        own: &[CLIPPY_FUZZ],
        ..need_of(Stage::Lint, Tier::Feature, &machine)
    };
    assert_eq!(own.builds(), ", builds in target/clippy-fuzz");
    assert_eq!(
        need_of(Stage::Mutation, Tier::Feature, &machine).builds(),
        ", builds in target/mutation-copies"
    );
    // Each of clippy's configurations -- the workspace's pass, the
    // product's, the fuzz workspace's and each row's of the crates held
    // free of reachable panics -- builds in a directory no other of
    // them writes, so that none checks a crate again after another, the
    // sanitizers' targets in theirs and the products' refusals in
    // theirs; no other stage builds in clippy's, nor in the mutants'
    // copies.
    let clippy_own = [
        CLIPPY_PRODUCT,
        CLIPPY_FUZZ,
        CLIPPY_PANICS,
        CLIPPY_PANICS_SYSCALL,
    ];
    for tier in Tier::ALL {
        for stage in Stage::ALL {
            let need = need_of(stage, tier, &machine);
            let jobs = jobs_of(stage, tier, &machine, Vec::new(), "");
            let mut written: Vec<&str> = jobs
                .iter()
                .flat_map(|job| job.need.build.iter().chain(job.need.own))
                .copied()
                .collect();
            if stage == Stage::Clippy {
                written.sort_unstable();
                assert_eq!(
                    written,
                    [
                        "target",
                        "target/clippy-fuzz",
                        "target/clippy-panics",
                        "target/clippy-panics-syscall",
                        "target/clippy-product",
                        "target/clippy-refusals",
                        "target/sanitizers"
                    ],
                    "{tier:?}: seven directories, each another"
                );
            } else {
                if stage == Stage::Mutation {
                    assert_eq!(need.own, [crate::mutation::COPIES], "{stage}");
                } else {
                    assert!(need.own.is_empty(), "{stage}");
                    assert!(
                        !written.contains(&crate::mutation::COPIES),
                        "{stage} in {tier:?}: {written:?}"
                    );
                }
                assert!(
                    written.iter().all(|build| !clippy_own.contains(build)),
                    "{stage} in {tier:?}: {written:?}"
                );
            }
        }
    }
}

/// Verifies: REQ-CI-774. Technique: partition by clippy's jobs. Oracle:
/// specification -- the plan says of each job the directories its
/// cargo writes, each of clippy's configurations its own.
#[test]
fn each_of_clippy_s_jobs_says_the_directory_it_builds_in() {
    let machine = machine(64, 128);
    let planned = plan(
        &Asked {
            tier: Some(Tier::Feature),
            stages: vec![Stage::Clippy],
            ..Asked::default()
        },
        &machine,
        Inputs::default(),
    )
    .said();
    let line = |id: &str| {
        planned
            .lines()
            .find(|line| line.split_whitespace().nth(1) == Some(id))
            .and_then(|line| line.split_once(id))
            .map_or("", |(_, said)| said.trim())
            .to_owned()
    };
    assert_eq!(
        line("clippy/legacy"),
        "1 core, 8\u{a0}GiB, builds in target, target/clippy-product and target/clippy-fuzz; named",
        "{planned}"
    );
    assert_eq!(
        line("clippy/wayland-panics"),
        "1 core, 1\u{a0}GiB, builds in target/clippy-panics; named",
        "{planned}"
    );
    assert_eq!(
        line("clippy/syscall-panics"),
        "1 core, 1\u{a0}GiB, builds in target/clippy-panics-syscall; named",
        "{planned}"
    );
    assert_eq!(
        line("clippy/sanitizer-targets"),
        "1 core, 8\u{a0}GiB, builds in target/sanitizers; named",
        "{planned}"
    );
    assert_eq!(
        line("clippy/refusals"),
        "1 core, 8\u{a0}GiB, builds in target/clippy-refusals; named",
        "{planned}"
    );
}

/// Verifies: REQ-CI-351. Technique: partition by test kind. Oracle:
/// specification -- the plan says of each job how its tests share the
/// machine, nothing for one that runs none, and the events a word each.
#[test]
fn each_kind_of_test_job_is_said_in_the_plan_and_the_events() {
    let said: Vec<(&str, &str)> = [Tests::None, Tests::Admitted, Tests::Threaded, Tests::Whole]
        .iter()
        .map(|tests| (tests.said(), tests.word()))
        .collect();
    assert_eq!(
        said,
        [
            ("", "none"),
            (", its tests admitted from the jobserver", "admitted"),
            (", its tests on as many threads", "threaded"),
            (", its tests beside no other job's", "whole"),
        ]
    );
}

// Requirement: M0.306, a part's plan says which part it runs and what
// divides it, and a plan of no part says none; the repetition of the
// release programs' build is the release tier's whole stage's and the
// feature tier's affected stage's (M2.36).
// Technique: partition, a part and none. Oracle: the plan's text.
#[test]
fn a_part_s_plan_says_its_part_and_what_divides_it() {
    let machine = machine(48, 256);
    let part = crate::partition::Part::new(2, 3).expect("a part");
    let planned = plan(
        &Asked {
            stages: vec![Stage::Effect],
            part: Some(part),
            ..Asked::default()
        },
        &machine,
        Inputs::default(),
    );
    assert_eq!(planned.part, Some(part));
    assert!(
        planned.said().contains(
            "\npart 2 of 3 of the effect stage's tests, divided by ci/effect-times.tsv\n"
        ),
        "{}",
        planned.said()
    );
    let whole = plan(
        &Asked {
            stages: vec![Stage::Effect],
            ..Asked::default()
        },
        &machine,
        Inputs::default(),
    );
    assert_eq!(whole.part, None);
    // The repetition of the release programs' build is the release
    // tier's, and a part of it runs the stage's tests alone.
    let works = |asked: &Asked| {
        plan(asked, &machine, Inputs::default())
            .jobs
            .into_iter()
            .map(|job| job.work)
            .collect::<Vec<_>>()
    };
    let release = |part| Asked {
        stages: vec![Stage::Effect],
        tier: Some(Tier::Release),
        part,
        ..Asked::default()
    };
    assert!(works(&release(None)).contains(&Work::Repeated));
    // In the feature tier, beside the affected tests.
    let feature = plan(
        &Asked {
            tier: Some(Tier::Feature),
            ..Asked::default()
        },
        &machine,
        Inputs::default(),
    );
    assert_eq!(
        feature
            .jobs
            .iter()
            .filter(|job| job.work == Work::Repeated)
            .map(Job::id)
            .collect::<Vec<_>>(),
        ["affected/repeated"]
    );
    assert!(!works(&release(Some(part))).contains(&Work::Repeated));
    assert!(!whole.jobs.iter().any(|job| job.work == Work::Repeated));
    // The machine's line follows the run's own at once.
    assert!(
        whole
            .said()
            .lines()
            .nth(1)
            .is_some_and(|line| line.starts_with("on 48 cores")),
        "{}",
        whole.said()
    );
}

/// Verifies: REQ-CI-676. Technique: equivalence partitioning by tier.
/// Oracle: specification -- the models are stage 3's alone, one job of
/// the driver's own that compiles nothing.
#[test]
fn the_models_job_is_stage_3_s_and_the_driver_s_own() {
    let models = jobs_of(
        Stage::Models,
        Tier::Release,
        &machine(8, 16),
        Vec::new(),
        "named",
    );
    assert_eq!(models.len(), 1);
    assert_eq!(models[0].work, Work::Models);
    assert_eq!(
        models[0].does(),
        "every formal model proven by ProVerif as written and without each of its guards, \
         the driver's own program: cargo xtask __job models/proverif"
    );
    assert_eq!(models[0].need.memory, 8 * GIB);
    assert_eq!(models[0].need.build, None);
    let ids = |tier| -> Vec<String> {
        plan(
            &Asked {
                tier: Some(tier),
                ..Asked::default()
            },
            &machine(64, 128),
            Inputs::default(),
        )
        .jobs
        .iter()
        .map(super::Job::id)
        .collect()
    };
    assert!(ids(Tier::Release).contains(&"models/proverif".to_owned()));
    assert!(!ids(Tier::Feature).contains(&"models/proverif".to_owned()));
}

#[test]
fn a_need_of_memory_is_said_in_binary_units_rounded_up_and_cores_counted() {
    assert_eq!(needed(16 * GIB), "16\u{a0}GiB");
    assert_eq!(needed(GIB / 4), "256\u{a0}MiB");
    assert_eq!(needed(GIB + 1), "1.1\u{a0}GiB");
    // A remainder past 0.99 of a gibibyte is the next tenth up, never
    // "N.100".
    assert_eq!(needed(2 * GIB - 1), "2.0\u{a0}GiB");
    assert_eq!(CORES.english_counted(1), "1 core");
    assert_eq!(CORES.english_counted(64), "64 cores");
}

#[test]
fn the_list_names_every_stage_and_its_tiers() {
    let list = listed();
    assert!(
        list.contains("  commit       commit feature release\n"),
        "{list}"
    );
    assert!(
        list.contains("  affected     feature after-landing\n"),
        "{list}"
    );
    assert!(
        list.contains("  fuzz         none: the router's VM runs it, by its name\n"),
        "{list}"
    );
    assert!(
        list.contains("  flakes       feature after-landing release\n"),
        "{list}"
    );
    assert!(list.contains("  measurements release\n"), "{list}");
    assert!(
        list.contains("  replay       feature after-landing release\n"),
        "{list}"
    );
    assert!(list.contains("  models       release\n"), "{list}");
    assert!(list.contains("  bench        release\n"), "{list}");
    assert_eq!(list.lines().count(), 1 + Stage::ALL.len());
}

fn any_stages() -> impl Strategy<Value = Vec<Stage>> {
    proptest::collection::vec(proptest::sample::select(Stage::ALL.to_vec()), 0..6)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_plan_is_a_pure_function_of_what_it_is_handed(
        stages in any_stages(),
        strict in any::<bool>(),
        tier in proptest::option::of(proptest::sample::select(Tier::ALL.to_vec())),
        cores in 1usize..128,
        memory in 1u64..512,
    ) {
        let asked = Asked { strict, tier, stages: stages.clone(), ..Asked::default() };
        let first = plan(&asked, &machine(cores, memory), Inputs::default());
        let second = plan(&asked, &machine(cores, memory), Inputs::default());
        prop_assert_eq!(first.said(), second.said());
        prop_assert_eq!(&first, &second);
        // Every stage named, or every stage of the tier, has a job, in
        // order; nothing else does.
        let mut planned: Vec<Stage> = first.jobs.iter().map(|job| job.stage).collect();
        planned.dedup();
        if stages.is_empty() {
            let tier = tier.unwrap_or(Tier::Commit);
            let expected: Vec<Stage> = Stage::ALL.into_iter().filter(|stage| stage.runs_in(tier)).collect();
            prop_assert_eq!(planned, expected);
        } else {
            let mut named: Vec<Stage> = Vec::new();
            for stage in stages {
                if !named.contains(&stage) {
                    named.push(stage);
                }
            }
            prop_assert_eq!(planned, named);
        }
    }
}

// Requirement: the driver's own program finds the work of a job of the
// driver's own by the id the plan names it with, and nothing else (every
// job a program; decision 0200). Technique: equivalence partitions
// (a job of its own, one handed arguments, one of the shell script, an
// unknown stage, name or form). Oracle: the plan's jobs.
#[test]
fn a_job_of_the_driver_s_own_is_found_by_its_id_and_no_other() {
    assert_eq!(super::own("lint/rules", &[]), Some(Work::Rules(Set::Lint)));
    assert_eq!(
        super::own("deps/deny-fuzz", &[]),
        Some(Work::Deps(deps::Job::Deny { fuzz: true }))
    );
    assert_eq!(super::own("format/rustfmt", &[]), Some(Work::Format));
    assert_eq!(
        super::own("commit/messages", &Messages::File("message".into()).words()),
        Some(Work::Commits {
            arguments: Messages::File("message".into()).words()
        })
    );
    // Words the commit stage cannot be handed find no job.
    assert_eq!(super::own("commit/messages", &["message".to_owned()]), None);
    for id in ["deps/legacy", "lint/none", "nothing/rules", "lint"] {
        assert_eq!(super::own(id, &[]), None, "{id}");
    }
    // Every job of the driver's own of a whole release tier is found.
    let planned = plan(
        &Asked {
            tier: Some(Tier::Release),
            ..Asked::default()
        },
        &machine(8, 16),
        Inputs::default(),
    );
    for job in planned.jobs.iter().filter(|job| job.work.is_own()) {
        assert_eq!(
            super::own(&job.id(), job.work.handed()).as_ref(),
            Some(&job.work),
            "{}",
            job.id()
        );
    }
}

/// Verifies: REQ-CI-6111. Technique: partition of the feature tier's
/// test jobs by what they hold. Oracle: specification -- archreview-r93
/// R93-8: a change's flakes rounds start beside the affected tests and
/// coverage, holding one core, the memory their group was measured to
/// hold at the most (9.03 GiB, 2026-12-28) rounded up to whole GiB,
/// and a directory no other job builds in, rather than the machine once
/// the affected tests have ended; the release tier's still take the
/// machine.
#[test]
fn stage_2_s_flakes_rounds_start_beside_the_affected_tests() {
    let large = machine(64, 128);
    let need = |stage| need_of(stage, Tier::Feature, &large);
    let mut allotment = crate::allotment::Allotment::new(64, 128 * GIB);
    allotment.take(&need(Stage::Affected));
    allotment.take(&need(Stage::Coverage));
    assert!(allotment.fits(&need(Stage::Flakes)));
    allotment.take(&need(Stage::Flakes));
    assert_eq!(need(Stage::Flakes).memory, 10 * GIB);
    assert!(
        ![
            Stage::Affected,
            Stage::Mechanism,
            Stage::Coverage,
            Stage::Docbuild
        ]
        .into_iter()
        .any(|stage| need(stage).build == Some(FLAKES)),
        "the change's flakes build in a directory of their own"
    );
    let mut whole = crate::allotment::Allotment::new(64, 128 * GIB);
    whole.take(&need(Stage::Affected));
    assert!(!whole.fits(&need_of(Stage::Flakes, Tier::Release, &large)));
}
