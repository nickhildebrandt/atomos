// SPDX-License-Identifier: Apache-2.0

//! What `atomos --version` says: the one line every atomos program says,
//! through `atomos_version::Identity` (decision 0068).

#[expect(
    dead_code,
    reason = "the one way a test starts atomos: this target asks only its version"
)]
mod common;

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = common::atomos(env!("CARGO_BIN_EXE_atomos"))
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_short_flag_says_the_same_line() {
    let short = common::atomos(env!("CARGO_BIN_EXE_atomos"))
        .args(["-V"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(short.status.success(), "{short:?}");
    assert_eq!(
        String::from_utf8_lossy(&short.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos"))
    );
}
