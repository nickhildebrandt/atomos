// SPDX-License-Identifier: Apache-2.0

//! A simulation's seeds as a person meets them: a failing run names its
//! seed, its test and the commit, and the variable that names a seed runs
//! that seed alone, the same way again. Each test runs itself anew as a
//! child, the simulation in it, so that the variable is the child's own and
//! never this process's.

use std::process::Output;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_simulation::{SEED_VARIABLE, Seed};

/// The variable that makes a test of this binary the child: the seeds whose
/// runs fail, separated by commas, a seed after `p` panicking.
const CHILD: &str = "ATOMOS_TESTKIT_SIMULATION_CHILD";

/// Why a planted seed's run fails.
#[derive(Debug, thiserror::Error)]
#[error("seed {0} was planted to fail")]
struct Planted(Seed);

/// The test running, as the harness names it.
fn this_test() -> String {
    std::thread::current()
        .name()
        .expect("the harness names a test's thread")
        .to_owned()
}

/// Whether this process is a test's child, which runs seeds 0 to 63 --
/// the share of them the build measured for coverage runs, and the planted
/// ones kept beside it ([`atomos_testkit_simulation::simulate`]) -- saying each, those the
/// variable plants failing or panicking, and panics with the failure said
/// whole.
#[expect(
    clippy::print_stdout,
    reason = "the child's words to the test that started it, which reads them back from its standard output"
)]
fn is_the_child() -> bool {
    let Some(planted) = std::env::var_os(CHILD) else {
        return false;
    };
    let planted = planted.to_string_lossy().into_owned();
    let planted: Vec<&str> = planted.split(',').filter(|seed| !seed.is_empty()).collect();
    let kept: Vec<Seed> = planted
        .iter()
        .map(|seed| {
            Seed(
                seed.trim_start_matches('p')
                    .parse()
                    .expect("a planted seed"),
            )
        })
        .collect();
    let counted = atomos_testkit_simulation::simulate(0..64, &kept, |seed| {
        println!("simulated seed {seed}");
        assert!(
            !planted.contains(&format!("p{seed}").as_str()),
            "seed {seed} was planted to panic"
        );
        if planted.contains(&seed.to_string().as_str()) {
            Err(Planted(seed))
        } else {
            Ok(1)
        }
    })
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    println!("counted {counted}");
    true
}

/// What the test running said, run anew as the child with `planted`
/// failing and the seed variable set to `stated`, or unset: its end, the
/// seeds it ran and all it said.
fn child(planted: &str, stated: Option<&str>) -> (Output, Vec<u64>, String) {
    let mut run = Run::new(std::env::current_exe().expect("this test"))
        .args(["--exact", &this_test(), "--nocapture", "--test-threads=1"])
        .env(CHILD, planted)
        .env_remove(SEED_VARIABLE)
        .timeout(Timeout::Start);
    if let Some(stated) = stated {
        run = run.env(SEED_VARIABLE, stated);
    }
    let output = run
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let ran = stdout
        .lines()
        // The harness says the test's name on the line its first output
        // continues.
        .filter_map(|line| {
            line.split_once("simulated seed ")
                .map(|(_, seed)| seed.parse().expect("a seed"))
        })
        .collect();
    let said = format!("{stdout}{}", String::from_utf8_lossy(&output.stderr));
    (output, ran, said)
}

/// The words a failure of `seed` in this test begins with, `failed` or
/// `panicked`.
fn named(seed: u64, ended: &str) -> String {
    format!(
        "seed {seed} of {test} {ended}, at commit {}",
        atomos_testkit_simulation::commit(),
        test = this_test()
    )
}

/// The words that say how to run `seed` of this test alone again.
fn again(seed: u64) -> String {
    format!(
        "{SEED_VARIABLE}={seed} runs it alone again, the test named exactly (`-- --exact {}`)",
        this_test()
    )
}

/// Verifies: REQ-SIMULATION-2. Technique: scenario, fault-injection. Oracle: specification.
#[test]
fn a_failing_seed_is_named_with_its_test_and_the_commit_and_runs_alone_again_the_same_way() {
    if is_the_child() {
        return;
    }
    let (output, ran, said) = child("41,37", None);
    assert!(!output.status.success(), "{said}");
    assert!(said.contains(&named(37, "failed")), "{said}");
    assert!(said.contains(&again(37)), "{said}");
    assert!(said.contains("seed 37 was planted to fail"), "{said}");
    assert!(ran.contains(&37), "{ran:?}");
    let (alone, ran, said_alone) = child("41,37", Some("37"));
    assert!(!alone.status.success(), "{said_alone}");
    assert_eq!(ran, [37]);
    assert!(said_alone.contains(&named(37, "failed")), "{said_alone}");
    assert!(
        said_alone.contains("seed 37 was planted to fail"),
        "{said_alone}"
    );
}

/// Verifies: REQ-SIMULATION-2. Technique: scenario, fault-injection. Oracle: specification.
#[test]
fn a_panicking_seed_is_named_as_a_failing_one_is() {
    if is_the_child() {
        return;
    }
    let (output, ran, said) = child("p13,20", None);
    assert!(!output.status.success(), "{said}");
    assert!(said.contains(&named(13, "panicked")), "{said}");
    assert!(said.contains(": seed 13 was planted to panic;"), "{said}");
    assert!(said.contains(&again(13)), "{said}");
    assert!(ran.contains(&13), "{ran:?}");
}

/// Verifies: REQ-SIMULATION-2. Technique: partition. Oracle: specification.
#[test]
fn every_seed_runs_unless_the_variable_names_one() {
    if is_the_child() {
        return;
    }
    let (output, mut ran, said) = child("", None);
    assert!(output.status.success(), "{said}");
    ran.sort_unstable();
    // Every seed, or the share the build measured for coverage runs.
    let every: Vec<u64> = atomos_testkit_simulation::seeds_run(0..64).collect();
    assert_eq!(ran, every);
    assert!(said.contains(&format!("counted {}", every.len())), "{said}");
    let (alone, ran, said) = child("", Some("5"));
    assert!(alone.status.success(), "{said}");
    assert_eq!(ran, [5]);
    assert!(said.contains("counted 1"), "{said}");
}

/// Verifies: REQ-SIMULATION-2. Technique: partition. Oracle: specification.
#[test]
fn a_variable_that_names_no_seed_runs_none_and_says_why() {
    if is_the_child() {
        return;
    }
    let (output, ran, said) = child("", Some("five"));
    assert!(!output.status.success(), "{said}");
    assert_eq!(ran, Vec::<u64>::new());
    assert!(
        said.contains(
            "ATOMOS_SIMULATION_SEED is \"five\", which names no seed: a seed is a decimal number below 2^64"
        ),
        "{said}"
    );
}
