// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask bench` as the release tier's `bench` stage and a person run
//! it: handed to the performance gate by the workspace's task program, what
//! it says and the exit status it ends with (roadmap M15.49; its runs and
//! verdicts are atomos-ci's own tests').

use atomos_testkit::run::Run;

/// The program cargo built for these tests.
const XTASK: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// Run `cargo xtask bench` with `arguments`: its exit status, and what it
/// said on standard output and standard error.
fn bench(arguments: &[&str]) -> (Option<i32>, String, String) {
    let output = Run::new(XTASK)
        .args(["bench"])
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn the_task_program_hands_bench_its_command_line() {
    // Technique: example, one command line of each class -- the list, a
    // count below the fewest that give 99 %. Oracle: the bench's usage
    // (docs/ci.md, "The performance gate") -- every scenario listed, what
    // waits for a row of the roadmap said as not measured until it, a usage
    // error ending in 3 with the usage after it.
    let (code, listed, _) = bench(&["--list"]);
    assert_eq!(code, Some(0));
    for scenario in ["office-cold", "laptop-warm", "lobby-test", "studio-cold"] {
        assert!(listed.contains(scenario), "{scenario} in\n{listed}");
    }
    assert!(
        listed.contains("not measured until M") && listed.contains("pool-io"),
        "{listed}"
    );
    let (code, _, said) = bench(&["--rounds", "7"]);
    assert_eq!(code, Some(3));
    assert!(
        said.contains("--rounds takes an even count from 6 to 50, not 7")
            && said.contains("usage:"),
        "{said}"
    );
}

/// Verifies: REQ-CI-6116. Technique: partition. Oracle: specification.
///
/// One of each class -- a repository with neither main nor a pin, the same
/// with main, and `base` without its checkout -- held to docs/ci.md's base:
/// written alone on its line on standard output, why on standard error, and
/// the statuses 0 a base said, 1 none, with the stage's sentence, 3 a usage
/// error.
#[test]
fn the_task_program_says_the_bench_s_base_and_why_or_refuses_without_one() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let git = |arguments: &[&str]| {
        let said = Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_AUTHOR_NAME", "atomos")
            .env("GIT_AUTHOR_EMAIL", "tests@atomos.invalid")
            .env("GIT_COMMITTER_NAME", "atomos")
            .env("GIT_COMMITTER_EMAIL", "tests@atomos.invalid")
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(said.status.success(), "git {arguments:?}: {said:?}");
        String::from_utf8_lossy(&said.stdout).into_owned()
    };
    git(&["init", "--quiet", "--initial-branch=develop"]);
    // A task program whose help names the entry point a release is built
    // by: the commit is a release.
    let task = root.join("crates/atomos-ci/src/task");
    std::fs::create_dir_all(&task).expect("made");
    std::fs::write(
        task.join("mod.rs"),
        "    \\x20 release programs [--measured]\\n\\\n",
    )
    .expect("written");
    git(&["add", "--all"]);
    git(&["commit", "--quiet", "--message", "the one"]);
    let checkout = root.to_str().expect("a path of UTF-8");
    let (code, answer, said) = bench(&["base", checkout]);
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(answer, "");
    assert!(
        said.contains(
            "main names no commit, and the release before is what the candidate is compared with"
        ),
        "{said}"
    );
    git(&["branch", "main"]);
    let commit = git(&["rev-parse", "HEAD"]);
    let (code, answer, said) = bench(&["base", checkout]);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(answer, commit);
    assert!(
        said.contains(&format!(
            "the base is {}, the release before: main of this checkout",
            commit.trim()
        )),
        "{said}"
    );
    let (code, _, said) = bench(&["base"]);
    assert_eq!(code, Some(3));
    assert!(
        said.contains("base names one checkout, and nothing else") && said.contains("usage:"),
        "{said}"
    );
}
