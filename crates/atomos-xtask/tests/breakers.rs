// SPDX-License-Identifier: Apache-2.0

//! The breakers of `ci/legacy.sh` (CONTRIBUTING §10) in the environment a
//! gate runs them in: a breaker lays a tree of its own, a Git repository of
//! its own, and is handed of the run's environment only what
//! `BREAKER_ENVIRONMENT` names, and what its row sets. A variable of the
//! gate's that points a check at the gate's own tree -- the base the
//! `affected` stage compares with, a commit the breaker's repository does
//! not hold -- stopped `check_machine_figures` before the fault each of
//! four breakers planted, and the contract stage of seven lanes said the
//! check could not fail (2026-12-23). The script is asked under this
//! crate's program, the driver, as every stage of it is.

use std::path::Path;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The script of this checkout whose breakers the test asks: it runs in the
/// checkout it is part of, wherever it is started.
const PIPELINE_SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh");

/// The driver, which the script asks as a stage does.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// What `git` said in `directory`, asked with `arguments`, where it ended 0.
fn git(directory: &Path, arguments: &[&str]) -> String {
    let said = Run::new("git")
        .args(arguments)
        .current_dir(directory)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_WORK_TREE")
        .timeout(Timeout::Answer)
        .output()
        .expect("git ran");
    assert!(said.status.success(), "git {arguments:?}: {said:?}");
    String::from_utf8(said.stdout)
        .expect("git says text")
        .trim()
        .to_owned()
}

/// A real commit, as a gate's base is, of a repository in `directory`,
/// which no breaker's repository holds.
fn a_commit_elsewhere(directory: &Path) -> String {
    atomos_testkit::repository::made(directory, &[]);
    git(
        directory,
        &[
            "-c",
            "user.name=gate",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--allow-empty",
            "--no-verify",
            "-m",
            "the gate's base",
        ],
    );
    git(directory, &["rev-parse", "--verify", "HEAD^{commit}"])
}

/// Verifies: REQ-CI-586. Technique: equivalence partitioning of the run's
/// variables -- those `BREAKER_ENVIRONMENT` names and the gate's, each kind
/// a stray no name-by-name unset covers at once: the
/// base `affected` compares with, a real commit of another repository;
/// Git's repository, index and work tree, as a hook runs with them, at that
/// repository; Git's global configuration, a file Git cannot read; and the
/// script's own mark of a breaker's run, which would skip every breaker.
/// Oracle: the breakers' own failures, each as its row says it -- each
/// reading the files of the breaker's repository by Git -- and their count,
/// every row asked.
#[test]
fn each_breaker_is_seen_where_the_gate_s_variables_name_a_repository_of_its_own() {
    let gate =
        tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory of the test's own");
    let base = a_commit_elsewhere(gate.path());
    let broken = gate.path().join("broken.gitconfig");
    std::fs::write(&broken, "[[[ no configuration of Git's\n").expect("written");
    let said = Run::new("bash")
        .args([PIPELINE_SCRIPT, "--breakers", "check_one_power_writer"])
        .current_dir(gate.path())
        .env("ATOMOS_CI_DRIVER", PROGRAM)
        .env("ATOMOS_AFFECTED_BASE", base)
        .env("GIT_DIR", gate.path().join(".git"))
        .env("GIT_INDEX_FILE", gate.path().join(".git/index"))
        .env("GIT_WORK_TREE", gate.path())
        .env("GIT_CONFIG_GLOBAL", &broken)
        .env("ASKING_BREAKER", "1")
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("ci/legacy.sh ran");
    let text = String::from_utf8_lossy(&said.stdout);
    assert!(said.status.success(), "{text}");
    assert!(
        text.contains("check_one_power_writer: its 4 breaker(s) asked, each seen"),
        "{text}"
    );
}

/// Verifies: REQ-CI-586. Technique: error guessing -- the clippy stage's
/// passes stopping at the first crate with findings, which left another's
/// unread until the next round (2026-12-27), and the stage stopping at its
/// first pass's findings, which left a fuzz target that no longer compiled
/// unread (2026-12-30). Oracle: the stage's breakers -- two crates each
/// with a finding, built one at a time, each of its two rows asking one
/// crate's findings named in the one run; and a crate with a finding of the
/// first pass beside a fuzz target that does not compile, its two rows
/// asking both named.
#[test]
fn the_clippy_stage_names_every_crate_s_and_every_pass_s_findings_in_one_run() {
    let gate =
        tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory of the test's own");
    let said = Run::new("bash")
        .args([PIPELINE_SCRIPT, "--breakers", "stage_clippy"])
        .current_dir(gate.path())
        .env("ATOMOS_CI_DRIVER", PROGRAM)
        .stderr_to_stdout()
        .timeout(Timeout::Build)
        .output()
        .expect("ci/legacy.sh ran");
    let text = String::from_utf8_lossy(&said.stdout);
    assert!(said.status.success(), "{text}");
    assert!(
        text.contains("stage_clippy: its 4 breaker(s) asked, each seen"),
        "{text}"
    );
}

/// Verifies: REQ-CI-586. Technique: partition (the invalid class, no
/// driver named). Oracle: specification -- the usage error's status, 3,
/// and its reason. The script refuses to ask a check's breakers outside the
/// driver, as a stage refuses to run: the test steps' breakers ask the
/// driver, and would otherwise say their check cannot fail.
#[test]
fn the_breakers_are_asked_under_the_driver_alone() {
    let said = Run::new("bash")
        .args([PIPELINE_SCRIPT, "--breakers", "check_one_power_writer"])
        .env_remove("ATOMOS_CI_DRIVER")
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("ci/legacy.sh ran");
    let text = String::from_utf8_lossy(&said.stdout);
    assert_eq!(said.status.code(), Some(3), "{text}");
    assert!(text.contains("ATOMOS_CI_DRIVER names no driver"), "{text}");
}
