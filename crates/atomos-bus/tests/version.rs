// SPDX-License-Identifier: Apache-2.0

//! What `atomos-bus` says to `--version`, its one argument: the one line
//! every atomos program says, through `atomos_version::Identity` (decision
//! 0068) -- before it takes its controller or confines itself.

use atomos_testkit::run::Run;

/// Requirement: every program names its exact version and commit
/// (decision 0068). Technique: one run of the built program. Oracle: the
/// decision's line, as `atomos_version::Identity` writes it for the name.
#[test]
fn the_broker_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-bus"))
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-bus"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}
