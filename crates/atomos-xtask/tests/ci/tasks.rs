// SPDX-License-Identifier: Apache-2.0

//! The driver's tasks beside its runs, each handed its arguments and
//! saying what it did or why it could not: a run's control groups ended,
//! the profiles settled, the records read off the machines' shares, and
//! the manual's tasks handed to their own program.

use crate::{Fixture, TOOLS};

#[test]
fn the_control_groups_of_a_run_are_the_driver_s_task() {
    // A test's groups are ended by the acceptance runner itself
    // (atomos_ci::admission, its tests); the command line lays the tree and
    // bears a test into it, and says so where it is asked anything else.
    let fixture = Fixture::new(TOOLS);
    let said = fixture.xtask(&["control-groups", "lay"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.errors.contains("control-groups takes lay <shell>"),
        "{said:?}"
    );
}

#[test]
fn the_conservation_task_says_what_it_settled_or_why_it_could_not() {
    let fixture = Fixture::new(TOOLS);
    // A run with no program and no profile: nothing to settle.
    let run = fixture.directory.path().join("measured");
    std::fs::create_dir_all(run.join("debug")).expect("made");
    let run = run.display().to_string();
    let said = fixture.xtask(&["conservation", &run], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output,
        "0 profile(s) settled against the mappings of 0 program(s): 0 function count(s) read, 0 of them \
         set aside in 0 process(es), each with a region its own counters put below zero -- a function the \
         process never left (settled.tsv); 0 unmapped and 0 of too few counters, which llvm-cov passes over too\n"
    );
    let missing = format!("{run}-none");
    let said = fixture.xtask(&["conservation", &missing], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("could not be read, written, made or moved"),
        "{said:?}"
    );
}

#[test]
fn the_shares_task_says_how_many_records_it_read_or_why_it_could_not() {
    let fixture = Fixture::new(TOOLS);
    // No share: no record, and debugfs never started.
    let shares = fixture.directory.path().join("shares");
    let run = fixture.directory.path().join("measured");
    std::fs::create_dir_all(&shares).expect("made");
    let (listed, run) = (shares.display().to_string(), run.display().to_string());
    let said = fixture.xtask(&["shares", &listed, &run], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "0 record(s) read off the machines' shares\n");
    // Shares that are a file, not a directory.
    let file = fixture.directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    let file = file.display().to_string();
    let said = fixture.xtask(&["shares", &file, &run], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("could not be read, written or removed"),
        "{said:?}"
    );
}

#[test]
fn the_manual_s_tasks_are_handed_to_their_own_program() {
    let fixture = Fixture::new(TOOLS);
    // Outside the workspace cargo finds no such package: its status is the
    // task's.
    let said = fixture.xtask(&["manual", "check"], &[]);
    assert_eq!(said.code, Some(101), "{said:?}");
    for task in ["oracles", "wayland", "pdf-lab", "rust"] {
        let said = fixture.xtask(&[task], &[("CARGO", "/nonexistent/cargo")]);
        assert_eq!(said.code, Some(1), "{task}: {said:?}");
        assert!(
            said.errors.contains("/nonexistent/cargo"),
            "{task}: {said:?}"
        );
    }
}

/// What `cargo xtask affected` said in a repository of the test's own at
/// `root` -- a workspace of no crate -- `base` the base named, where one
/// is: its status, what it answered and what it said of why not.
fn affected_in(root: &std::path::Path, base: Option<&str>) -> (Option<i32>, String, String) {
    let run = atomos_testkit::run::Run::new(crate::PROGRAM)
        .args(["affected", root.to_str().expect("a path")])
        .current_dir(root)
        .env_remove(atomos_ci::base::VARIABLE)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_WORK_TREE")
        .timeout(atomos_testkit::timeout::Timeout::Start);
    let run = match base {
        Some(base) => run.env(atomos_ci::base::VARIABLE, base),
        None => run,
    };
    let said = run.output().expect("the driver ran");
    (
        said.status.code(),
        String::from_utf8_lossy(&said.stdout).into_owned(),
        String::from_utf8_lossy(&said.stderr).into_owned(),
    )
}

/// `git` asked `arguments` in `directory`, where it ended 0: what it said.
fn git_in(directory: &std::path::Path, arguments: &[&str]) -> String {
    let said = atomos_testkit::run::Run::new("git")
        .args(arguments)
        .current_dir(directory)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_WORK_TREE")
        .timeout(atomos_testkit::timeout::Timeout::Answer)
        .output()
        .expect("git ran");
    assert!(said.status.success(), "git {arguments:?}: {said:?}");
    String::from_utf8_lossy(&said.stdout).trim().to_owned()
}

/// Verifies: REQ-CI-654. Technique: state transition of the repository --
/// develop's first commit, develop gone, a base named. Oracle: REQ-CI-654
/// -- the selection asks the driver's one resolver: at the history's start
/// it compares with nothing, and the whole tree is the change, every
/// crate's; without develop and a base named it refuses, saying why and how
/// to give one, never taking every crate; a base named is compared with.
#[test]
fn the_affected_selection_has_its_base_from_the_driver_and_is_refused_without_one() {
    let directory =
        tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory of the test's own");
    let root = directory.path();
    std::fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = []\n").expect("written");
    std::fs::write(root.join(".gitignore"), "/Cargo.lock\n/target\n").expect("written");
    git_in(root, &["init", "-q", "-b", "develop"]);
    git_in(root, &["add", "-A"]);
    git_in(
        root,
        &[
            "-c",
            "user.name=test",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--no-verify",
            "-m",
            "first",
        ],
    );
    // Develop's first commit, nothing changed: all of it is the change --
    // the workspace's manifest among it, every crate's.
    let (status, answered, said) = affected_in(root, None);
    assert_eq!(status, Some(0), "{said}");
    assert_eq!(answered, "*\n", "{said}");
    // Develop gone, no base named: refused, why and how, and no crate.
    git_in(root, &["branch", "-q", "-m", "develop", "elsewhere"]);
    let (status, answered, said) = affected_in(root, None);
    assert_eq!(status, Some(1), "{said}");
    assert_eq!(answered, "", "{said}");
    assert!(
        said.contains(
            "the change has no base to compare with: ATOMOS_AFFECTED_BASE is not set, and the \
             repository has no branch develop to part from"
        ) && said.contains("git fetch <remote> develop:develop"),
        "{said}"
    );
    // A base named: compared with, and nothing changed since.
    let head = git_in(root, &["rev-parse", "HEAD"]);
    let (status, answered, said) = affected_in(root, Some(&head));
    assert_eq!(status, Some(0), "{said}");
    assert_eq!(answered, "", "{said}");
    // A use of the task it does not take.
    let misused = atomos_testkit::run::Run::new(crate::PROGRAM)
        .args(["affected", ".", "more"])
        .current_dir(root)
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("the driver ran");
    let (status, said) = (
        misused.status.code(),
        String::from_utf8_lossy(&misused.stderr).into_owned(),
    );
    assert_eq!(status, Some(3), "{said}");
    assert!(
        said.contains("affected takes the repository at most: cargo xtask affected [<root>]"),
        "{said}"
    );
}
