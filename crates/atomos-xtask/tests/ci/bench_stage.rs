// SPDX-License-Identifier: Apache-2.0

//! The release tier's `bench` stage as the repository's own
//! `ci/legacy.sh` runs it under the driver, in a file of its own beside the
//! driver's tests (C-LENGTH-1): where it finds no base to compare with.

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use crate::PROGRAM;
use crate::common::Said;

/// Verifies: REQ-CI-6116. Technique: fault-injection. Oracle: specification.
///
/// The release tier's `bench` stage, run by the repository's own
/// `ci/legacy.sh` under the driver, on a checkout with neither `main` nor a
/// pin, cloned from nowhere: it fails before it builds anything. The fault
/// aimed at is the stage's own arm -- a refusal turned into a skip, or the
/// stage going on without a base; docs/ci.md's base says that with neither
/// the stage fails, the driver saying why and where it looked, with status
/// 1, a finding, and no skip said.
#[test]
fn the_bench_stage_fails_where_neither_main_nor_a_pin_names_its_base() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().join("repository");
    std::fs::create_dir_all(root.join("ci")).expect("made");
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh"),
        root.join("ci/legacy.sh"),
    )
    .expect("ci/legacy.sh copied");
    // A workspace, which the stage asks for first.
    std::fs::write(root.join("Cargo.toml"), "[workspace]\n").expect("written");
    let git = |arguments: &[&str]| {
        let said = Run::new("git")
            .args(arguments)
            .current_dir(&root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_AUTHOR_NAME", "atomos")
            .env("GIT_AUTHOR_EMAIL", "tests@atomos.invalid")
            .env("GIT_COMMITTER_NAME", "atomos")
            .env("GIT_COMMITTER_EMAIL", "tests@atomos.invalid")
            .output()
            .expect("git ran");
        assert!(said.status.success(), "git {arguments:?}: {said:?}");
    };
    git(&["init", "--quiet", "--initial-branch=develop"]);
    git(&["add", "--all"]);
    git(&["commit", "--quiet", "--message", "the candidate"]);
    let skips = directory.path().join("skips");
    let said: Said = Run::new("bash")
        .args([
            root.join("ci/legacy.sh").as_os_str(),
            std::ffi::OsStr::new("bench"),
        ])
        .current_dir(&root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("ATOMOS_CI_DRIVER", PROGRAM)
        .env("ATOMOS_CI_HISTORY", directory.path().join("history"))
        .env("ATOMOS_CI_KEPT", "release")
        .env("ATOMOS_CI_TIER", "release")
        .env("ATOMOS_CI_SKIPS", &skips)
        .timeout(Timeout::Start)
        .output()
        .expect("ci/legacy.sh ran")
        .into();
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains(
            "FAIL  bench: no base to compare the candidate with (the driver said why above)"
        ) && said.errors.contains(
            "main names no commit, and the release before is what the candidate is compared with"
        ) && said.errors.contains("1 finding(s) in stage bench"),
        "{said:?}"
    );
    assert!(!skips.exists(), "no skip said: {said:?}");
}
