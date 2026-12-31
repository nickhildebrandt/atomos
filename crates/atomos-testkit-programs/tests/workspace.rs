// SPDX-License-Identifier: Apache-2.0

//! A program of the workspace built for a test
//! (`atomos_testkit_programs::workspace`),
//! as a test of another package's builds one: beneath its own
//! `CARGO_TARGET_TMPDIR`, the program run where the testkit says it is.

use atomos_testkit::run::Run;
use atomos_testkit_programs::workspace::program;

#[test]
fn a_program_of_another_package_is_built_and_runs_where_it_is_said_to_be() {
    // Requirement: a test runs a program of a package it does not belong to
    // as built from the checkout alone. Technique: a program of few crates,
    // the wake broker's, built twice -- the second time cargo finds it
    // built, at the same place. Oracle: the program's own `--version`
    // line, every atomos program's (decision 0068).
    let scratch = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let built = program("atomos-wake", "atomos-wake", scratch);
    assert!(built.starts_with(scratch), "{}", built.display());
    assert_eq!(program("atomos-wake", "atomos-wake", scratch), built);
    let out = Run::new(&built)
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("atomos-wake "),
        "{out:?}"
    );
}
