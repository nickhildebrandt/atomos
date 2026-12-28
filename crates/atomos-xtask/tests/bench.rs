// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask measure` and `scenario list` as the release tier's `bench`
//! stage and a person run them: handed to the performance gate by the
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

/// Verifies: REQ-ARG-2, the tree of `measure` and `scenario` (decision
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
    assert!(listed.contains("not measured until M3.198: "), "{listed}");
    let (code, _, said) = xtask(&[
        "measure",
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
        said.contains("cargo xtask measure: --rounds takes an even count from 6 to 50, not 7"),
        "{said}"
    );
    let (code, _, said) = xtask(&["measure", "--before", "/b", "--candidate", "/c"]);
    assert_eq!(code, Some(3));
    assert!(
        said.contains("missing option '--into'")
            && said.contains("Try 'cargo xtask measure --help' for more information."),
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
