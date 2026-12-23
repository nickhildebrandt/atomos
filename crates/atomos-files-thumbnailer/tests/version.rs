// SPDX-License-Identifier: GPL-3.0-or-later

//! What `atomos-files-thumbnailer` says to `--version`, its one argument: the one line
//! every atomos program says, through `atomos_version::Identity` (decision
//! 0068) -- before it does anything else.

use atomos_testkit::run::Run;

/// Requirement: every program names its exact version and commit
/// (decision 0068). Technique: one run of the built program. Oracle: the
/// decision's line, as `atomos_version::Identity` writes it for the name.
#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-files-thumbnailer"))
        .args(["--version"])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "{}\n",
            atomos_version::Identity::of("atomos-files-thumbnailer")
        )
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}
