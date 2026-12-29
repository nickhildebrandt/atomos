// SPDX-License-Identifier: Apache-2.0

//! A run's QEMU tests' records kept and compared by the program the driver
//! hands the job to (`cargo xtask records`, roadmap M0.518), and a test's
//! split against the landed run as the time judge asks it (`records
//! against`), end to end. Technique: scenario tests over the requirement,
//! one cause each; the oracle is the job's rule.

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-manual-build");

/// The program's records task run with `arguments`: its exit code, and
/// what it said on its output and on its errors.
fn records(arguments: &[&str]) -> (Option<i32>, String, String) {
    let ran = Run::new(PROGRAM)
        .args(["records"])
        .args(arguments)
        .timeout(Timeout::Start)
        .output()
        .expect("the program ran");
    (
        ran.status.code(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
        String::from_utf8_lossy(&ran.stderr).into_owned(),
    )
}

/// Verifies: REQ-CI-6104, REQ-CI-6105. Technique: partition. Oracle: specification.
// `records` reached by its name: a comparison of two runs that kept no
// record says nothing and passes; the task with no verb, or a verb short
// of its arguments, is a misused command line, which ends in two as every
// task of the program's does.
#[test]
fn the_records_task_is_reached_by_its_name() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (landed, now) = (
        directory.path().join("landed"),
        directory.path().join("now"),
    );
    std::fs::create_dir_all(&landed).expect("a run of no record");
    std::fs::create_dir_all(&now).expect("a run of no record");
    let (landed, now) = (landed.display().to_string(), now.display().to_string());
    let (code, _, errors) = records(&["compare", &landed, &now]);
    assert_eq!(code, Some(0), "{errors}");
    for misused in [&[][..], &["keep", "a", "b"][..], &["against", "a", "b"][..]] {
        let (code, _, errors) = records(misused);
        assert_eq!(code, Some(2), "{misused:?}: {errors}");
    }
}

/// Verifies: REQ-CI-6106. Technique: partition. Oracle: specification.
// The time judge's question of a store that holds no landed run: each test
// asked a line, the test, a tab, and why it has no split, after which the
// program ends well, so that the judge says it beside the verdict.
#[test]
fn a_test_against_a_store_of_no_landed_run_is_said_why_it_has_no_split() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let store = directory.path().join("landed");
    std::fs::create_dir_all(&store).expect("an empty store");
    let (store, records_of) = (
        store.display().to_string(),
        directory.path().join("records").display().to_string(),
    );
    let (code, output, errors) = records(&["against", &store, &records_of, "t", "u"]);
    assert_eq!(code, Some(0), "{errors}");
    let why = format!(
        "against no landed run: {store} holds 0 landed runs' records, where it keeps one: `cargo \
         xtask records keep` keeps it"
    );
    assert_eq!(output, format!("t\t{why}\nu\t{why}\n"));
}
