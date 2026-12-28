// SPDX-License-Identifier: Apache-2.0

//! What `atomos-feeds` says run as a program: to `--version`, the one line
//! every atomos program says, through `atomos_version::Identity` (decision
//! 0068); to anything but `fetch`, `load`, `settle` or `take` of a request,
//! that its units start it so.

use atomos_testkit::run::Run;

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-feeds"))
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-feeds"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_program_asked_anything_but_what_its_units_ask_says_so_and_does_nothing() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-feeds"))
        .args(["prepare"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains(
            "atomos-feeds is started as `fetch`, `load`, `settle`, `metrics`, `take changed`, \
             `take listed`, `reload` and the zones it names, or `data` and the program it fetches \
             for, by its units"
        ),
        "{said}"
    );
}
