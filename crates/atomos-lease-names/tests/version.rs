// SPDX-License-Identifier: Apache-2.0

//! What `atomos-lease-names` says run as a program: to `--version`, the
//! one line every atomos program says, through `atomos_version::Identity`
//! (decision 0068); asked wrongly, or by a unit that names no state
//! directory, that it is so and nothing more.

use atomos_testkit::run::Run;

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-lease-names"))
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-lease-names"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_program_asked_wrongly_says_so_and_does_nothing() {
    for (arguments, said) in [
        (&[][..], "usage: atomos-lease-names <network>..."),
        (
            &["lan", "lan"][..],
            "\"lan\" is no network to name the leases of, or one named twice",
        ),
        (&["a/b"][..], "\"a/b\" is no network to name the leases of"),
    ] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-lease-names"))
            .env("STATE_DIRECTORY", env!("CARGO_TARGET_TMPDIR"))
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(said), "{arguments:?}: {stderr}");
    }
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-lease-names"))
        .env_remove("STATE_DIRECTORY")
        .args(["lan"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("its unit names no state directory (STATE_DIRECTORY)"),
        "{out:?}"
    );
}
