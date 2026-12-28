// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask scenario verify` and `scenario list` as the release tier's
//! `bench` stage and a person run them: handed to the performance gate by the
//! workspace's task program, what it says and the exit status it ends with
//! (roadmap M15.49; its runs and verdicts are atomos-ci's own tests').

use atomos_testkit::run::Run;

/// The program cargo built for these tests.
const XTASK: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// Run `cargo xtask` with `arguments`: its exit status, and what it said on
/// standard output and standard error.
fn xtask(arguments: &[&str]) -> (Option<i32>, String, String) {
    let output = Run::new(XTASK)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Verifies: REQ-ARG-2, the tree of `scenario` (decision
/// 0285). Technique: example, one command line of each class -- the list,
/// a count below the fewest that give 99 %, a required flag left out, the
/// former spelling. Oracle: the bench's help (docs/ci.md, "The
/// performance gate") -- every scenario listed, what waits for a row of
/// the roadmap said as not measured until it, a usage error ending in 3
/// with the pointer to the command's help after it.
#[test]
fn the_task_program_hands_the_bench_its_command_line() {
    let (code, listed, _) = xtask(&["scenario", "list"]);
    assert_eq!(code, Some(0));
    for scenario in ["office-cold", "laptop-warm", "lobby-test", "studio-cold"] {
        assert!(listed.contains(scenario), "{scenario} in\n{listed}");
    }
    assert!(
        listed.contains("not measured until M") && listed.contains("pool-io"),
        "{listed}"
    );
    let (code, _, said) = xtask(&[
        "scenario",
        "verify",
        "--before",
        "/b",
        "--candidate",
        "/c",
        "--into",
        "/i",
        "--rounds",
        "7",
    ]);
    assert_eq!(code, Some(3));
    assert!(
        said.contains(
            "cargo xtask scenario verify: --rounds takes an even count from 6 to 50, not 7"
        ),
        "{said}"
    );
    let (code, _, said) = xtask(&["scenario", "verify", "--before", "/b", "--candidate", "/c"]);
    assert_eq!(code, Some(3));
    assert!(
        said.contains("missing option '--into'")
            && said.contains("Try 'cargo xtask scenario verify --help' for more information."),
        "{said}"
    );
    let (code, _, said) = xtask(&["bench", "--list"]);
    assert_eq!(code, Some(3));
    // A former word, refused as any unknown word (decision 0082).
    assert!(
        said.contains("unknown command 'bench'") && !said.contains("decision 0082"),
        "{said}"
    );
}

/// The CI's stages not yet ported, whose bench reads whether the version
/// before has the entry point before it builds it.
const LEGACY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh");

/// Verifies: REQ-CI-735, the bench's version before built by the one entry
/// point, `cargo xtask build programs`, where its own driver has it, and
/// not compared by a cause of docs/ci.md where it has not (roadmap M3.221,
/// the coordinator's ruling (b) on the review's finding 1). Technique:
/// partition, one driver of each class -- this one, the built program
/// itself; one from before decision 0285's grammar, which answers `build`
/// with a usage error and names `release programs` in its help; one whose
/// `build` names no `programs`; no `cargo xtask` at all. Oracle:
/// specification -- status 0 for the first, 3 for each other.
#[test]
fn the_version_before_is_built_by_the_entry_point_where_its_driver_has_it() {
    let legacy = std::fs::read_to_string(LEGACY)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The bench's two lines that ask the version before's driver for its
    // entry point, which end its subshell with 3 where it has none.
    let start = legacy
        .find("help=\"$(cargo xtask build --help")
        .unwrap_or_else(|| panic!("ci/legacy.sh asks the driver's help"));
    let asked = &legacy[start..];
    let end = asked
        .find("\n      release_built ")
        .unwrap_or_else(|| panic!("the bench builds the version before after asking"));
    let asked = &asked[..end];
    for (driver, cargo, status) in [
        ("this one", "cargo() { shift; \"$XTASK\" \"$@\"; }", Some(0)),
        (
            "one from before the grammar",
            "cargo() { [ \"$2\" = --help ] || return 3; \
             printf '  release programs [--measured] [--target-dir <directory>]\\n'; }",
            Some(3),
        ),
        (
            "one whose build names no programs",
            "cargo() { printf 'Commands:\\n  derived  Write the derived files\\n'; }",
            Some(3),
        ),
        (
            "none",
            "cargo() { printf 'error: no such command: xtask\\n' >&2; return 101; }",
            Some(3),
        ),
    ] {
        let script = format!("{cargo}\n( {asked}\n)\n");
        let said = Run::new("bash")
            .args(["-c", script.as_str()])
            .env("XTASK", XTASK)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            said.status.code(),
            status,
            "{driver}: {}{}",
            String::from_utf8_lossy(&said.stdout),
            String::from_utf8_lossy(&said.stderr)
        );
    }
}

/// Verifies: REQ-CI-6116. Technique: partition. Oracle: specification.
///
/// One of each class -- a repository with neither main nor a pin, the same
/// with main, and `scenario base` without its checkout -- held to
/// docs/ci.md's base: written alone on its line on standard output, why on
/// standard error, and the statuses 0 a base said, 1 none, with the stage's
/// sentence, 3 a usage error.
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
    let (code, answer, said) = xtask(&["scenario", "base", "--candidate", checkout]);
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
    let (code, answer, said) = xtask(&["scenario", "base", "--candidate", checkout]);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(answer, commit);
    assert!(
        said.contains(&format!(
            "the base is {}, the release before: main of this checkout",
            commit.trim()
        )),
        "{said}"
    );
    let (code, _, said) = xtask(&["scenario", "base"]);
    assert_eq!(code, Some(3));
    assert!(said.contains("--candidate"), "{said}");
}
