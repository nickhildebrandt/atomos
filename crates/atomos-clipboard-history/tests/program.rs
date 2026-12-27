// SPDX-License-Identifier: Apache-2.0

//! The program as its unit starts it: `--version`, its one argument; any
//! other refused; and, with no compositor to connect to, ended with the
//! reason said, as its unit's restart then starts it again.

use atomos_testkit::run::Run;

/// The built program, its environment without a compositor's socket.
fn program() -> Run {
    Run::new(env!("CARGO_BIN_EXE_atomos-clipboard-history"))
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WAYLAND_SOCKET")
        .env_remove("XDG_RUNTIME_DIR")
}

/// Requirement: every program names its exact version and commit
/// (decision 0068). Technique: one run of the built program. Oracle: the
/// decision's line, as `atomos_version::Identity` writes it for the name.
#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = program()
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "{}\n",
            atomos_version::Identity::of("atomos-clipboard-history")
        )
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

/// Requirement: the program takes no argument but `--version`, and a
/// failure is said, never silent (§5d rule 27). Technique: equivalence
/// partitioning -- an argument, and no compositor. Oracle: the program's
/// `Refused`, said on its standard error, and exit 1.
#[test]
fn an_argument_or_no_compositor_ends_it_with_the_reason_said() {
    for (arguments, said) in [
        (
            &["--frobnicate"][..],
            "usage: atomos-clipboard-history takes no argument but --version",
        ),
        (&[][..], "the compositor's socket could not be connected to"),
    ] {
        let out = program()
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(said),
            "{arguments:?}: {out:?}"
        );
    }
}
