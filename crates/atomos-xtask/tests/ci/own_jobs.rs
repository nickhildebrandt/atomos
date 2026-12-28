// SPDX-License-Identifier: Apache-2.0

//! The jobs of the driver's own that took the shell script's stages in
//! slice CI-6's piece 6b, end to end: the tests job, one build and every
//! program of it run, each an event of the run.

use crate::{Fixture, TOOLS, said_run_events};

/// Verifies: REQ-CI-6156, REQ-CI-6158. Technique: scenario -- the
/// fixture's workspace, one crate's unit test passing, then failing.
/// Oracle: the verdicts of the stage of the shell script it replaces --
/// the L1-L2 step passed with the tests it counted, then failed, the job
/// and the run with it -- and REQ-CI-6158: each run's events hold the
/// program of the crate with its test, its crate and its outcome.
#[test]
fn the_tests_job_builds_once_runs_each_program_and_says_it_as_an_event() {
    let fixture = Fixture::new(TOOLS);
    let library = "crates/atomos-alpha/src/lib.rs";
    let tested = |sum: &str| {
        format!(
            "// SPDX-License-Identifier: Apache-2.0\n\n//! The library.\n\n\
             #![forbid(unsafe_code)]\n\n#[cfg(test)]\nmod tests {{\n    #[test]\n    \
             fn adds() {{\n        assert_eq!(1 + 1, {sum});\n    }}\n}}\n"
        )
    };
    fixture.write(library, &tested("2"));
    fixture.write(
        "ci/machine-bound.tsv",
        "# No test bound to the machine.\n# kind: data\n# columns:\tcrate\ttarget\ttest\twhy\n",
    );
    fixture.write(
        "ci/forking-tests.tsv",
        "# No test that starts a process.\n# kind: data\n# columns:\tcrate\ttarget\ttest\tfeatures\twhy\n",
    );
    fixture.git(&["add", "."]);
    // The fixture's build, never instrumented by a coverage run the test
    // may be part of, at the processor's level its configuration names:
    // cargo takes flags from the environment alone where it names any, and
    // the fixture's `atomos-hardware` refuses a build below the level.
    let environment = [
        ("RUSTC_WRAPPER", ""),
        ("RUSTC_WORKSPACE_WRAPPER", ""),
        ("RUSTFLAGS", ""),
        ("CARGO_ENCODED_RUSTFLAGS", "-C\u{1f}target-cpu=x86-64-v3"),
    ];
    let said = fixture.xtask(&["test", "affected"], &environment);
    let all = said.all();
    assert_eq!(said.code, Some(0), "{all}");
    assert!(all.contains("L1-L2 tests passed (1 tests in "), "{all}");
    assert!(all.contains("built and recorded"), "one build: {all}");
    let program = |events: &[atomos_json::Value]| {
        events
            .iter()
            .find(|event| event["event"] == "program" && event["crate"] == "atomos-alpha")
            .cloned()
            .unwrap_or_else(|| panic!("the library's program among {events:?}"))
    };
    let passed = program(&said_run_events(&said));
    assert_eq!(
        (
            &passed["job"],
            &passed["tests"],
            &passed["outcome"],
            &passed["target"]
        ),
        (
            &atomos_json::json!("affected/tests"),
            &atomos_json::json!(1),
            &atomos_json::json!("ok"),
            &atomos_json::json!("lib/atomos_alpha")
        )
    );
    fixture.write(library, &tested("3"));
    fixture.git(&["add", "."]);
    let said = fixture.xtask(&["test", "affected"], &environment);
    let all = said.all();
    assert_eq!(said.code, Some(1), "{all}");
    assert!(all.contains("L1-L2 tests failed"), "{all}");
    let failed = program(&said_run_events(&said));
    assert_eq!(failed["outcome"], "failed", "{failed}");
}

/// Verifies: REQ-CI-663. Technique: scenario -- the fixture's workspace
/// built by the tests job, one crate's build script refusing to build
/// unless the jobserver cargo hands it is named by a path. Oracle: GNU
/// make's manual, "Sharing Job Slots with GNU make" -- a client is named
/// the jobserver it draws on in `CARGO_MAKEFLAGS`, a named pipe by
/// `--jobserver-auth=fifo:PATH`; the engine's job server binds one by its
/// path and refuses a pipe named by its descriptors (roadmap M15.122), so
/// the run's must be the former for a recipe's build to find it. Red on
/// 295aebe752d, where the driver made a pipe by its descriptors: every
/// effect part's `atomos build` ended at OpenZFS's recipe.
#[test]
fn a_job_s_cargo_is_named_the_run_s_jobserver_by_its_path() {
    let fixture = Fixture::new(TOOLS);
    fixture.write(
        "crates/atomos-alpha/src/lib.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The library.\n\n\
         #![forbid(unsafe_code)]\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    \
         fn adds() {\n        assert_eq!(1 + 1, 2);\n    }\n}\n",
    );
    fixture.write(
        "crates/atomos-alpha/build.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! Builds only where cargo names the \
         jobserver by a path.\n\nfn main() {\n    let flags = \
         std::env::var(\"CARGO_MAKEFLAGS\").unwrap_or_default();\n    assert!(\n        \
         flags.contains(\"--jobserver-auth=fifo:/\"),\n        \"the jobserver cargo names: \
         {flags:?}\"\n    );\n}\n",
    );
    fixture.write(
        "ci/machine-bound.tsv",
        "# No test bound to the machine.\n# kind: data\n# columns:\tcrate\ttarget\ttest\twhy\n",
    );
    fixture.write(
        "ci/forking-tests.tsv",
        "# No test that starts a process.\n# kind: data\n# columns:\tcrate\ttarget\ttest\tfeatures\twhy\n",
    );
    fixture.git(&["add", "."]);
    let environment = [
        ("RUSTC_WRAPPER", ""),
        ("RUSTC_WORKSPACE_WRAPPER", ""),
        ("RUSTFLAGS", ""),
        ("CARGO_ENCODED_RUSTFLAGS", "-C\u{1f}target-cpu=x86-64-v3"),
    ];
    let said = fixture.xtask(&["test", "affected"], &environment);
    let all = said.all();
    assert_eq!(said.code, Some(0), "{all}");
    assert!(all.contains("L1-L2 tests passed (1 tests in "), "{all}");
}
