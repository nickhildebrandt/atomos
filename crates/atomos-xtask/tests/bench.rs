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
