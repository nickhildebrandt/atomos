// SPDX-License-Identifier: Apache-2.0

//! The program `jq` as a person and a script run it: its standard streams
//! and its environment handed to the run, on a thread of its own stack
//! (`atomos_jq::STACK`), and its status the process's.

use atomos_testkit::run::Run;

/// Runs the built `jq` with `words` on `input`: its status, standard output
/// and standard error.
fn ran(words: &[&str], input: &str) -> (Option<i32>, String, String) {
    let out = Run::new(env!("CARGO_BIN_EXE_jq"))
        .args(words)
        .env_remove("NO_COLOR")
        .env_remove("JQ_COLORS")
        .stdin(input)
        .output()
        .unwrap_or_else(|error| panic!("jq runs: {}", atomos_error::said(&error)));
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Verifies: REQ-JQ-1, REQ-JQ-2. Technique: scenario. Oracle: specification
/// (jq's manual: the filter on each input read from standard input, each
/// output a line; `--exit-status`; a raised error said on standard error).
#[test]
fn the_program_runs_its_filter_on_standard_input_and_exits_with_jq_s_status() {
    assert_eq!(
        ran(&["-c", ".a, $ENV.PATH != null"], "{\"a\": [1]} {\"a\": 2}"),
        (Some(0), "[1]\ntrue\n2\ntrue\n".to_owned(), String::new())
    );
    assert_eq!(
        ran(&["-e", "."], "false"),
        (Some(1), "false\n".to_owned(), String::new())
    );
    assert_eq!(
        ran(&["error(\"no\")"], "1"),
        (
            Some(5),
            String::new(),
            "jq: error (at <stdin>): no\n".to_owned()
        )
    );
}

/// Verifies: REQ-JQ-2. Technique: scenario. Oracle: specification (decision
/// 0068's line, `atomos_version::Identity`, and jaq's version beside it).
#[test]
fn the_program_says_its_version() {
    assert_eq!(
        ran(&["--version"], ""),
        (
            Some(0),
            format!("{}, from jaq 3.2.0\n", atomos_version::Identity::of("jq")),
            String::new()
        )
    );
}
