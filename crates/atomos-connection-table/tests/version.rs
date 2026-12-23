// SPDX-License-Identifier: Apache-2.0

//! What `atomos-connection-table --version` says: the one line every atomos
//! program says, through `atomos_version::Identity` (decision 0068).

use atomos_testkit::run::Run;

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-connection-table"))
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "{}\n",
            atomos_version::Identity::of("atomos-connection-table")
        )
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}
