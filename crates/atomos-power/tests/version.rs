// SPDX-License-Identifier: Apache-2.0

//! What `atomos-power` says to its arguments: to `--version` the one line
//! every atomos program says, through `atomos_version::Identity` (decision
//! 0068); to any other, that it takes none, with exit code 2; and to none,
//! where it serves, that its socket's directory is not there -- in a user
//! and mount namespace of its own whose sysfs is an empty tmpfs, so that
//! it finds no knob of the machine the test runs on, writes none, and
//! offers no profile.

use atomos_testkit::run::Run;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-power");

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(PROGRAM)
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-power"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_program_takes_no_other_argument() {
    let out = Run::new(PROGRAM)
        .args(["run"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-power: it takes no argument but --version, and was given run\n"
    );
}

#[test]
fn the_program_serves_where_its_runtime_directory_is_and_says_where_it_is_not() {
    let out = Run::new("unshare")
        .args([
            "--map-root-user",
            "--mount",
            "sh",
            "-c",
            "mount -t tmpfs tmpfs /sys && mount -t tmpfs tmpfs /run && exec \"$0\"",
            PROGRAM,
        ])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<6>atomos-power: 0 frequency policies (no driver), 0 processors with a bias, a platform \
         profile none; it offers no profile\n<3>atomos-power: the socket \
         /run/atomos-power/org.atomos.Power could not be bound: No such file or directory (os \
         error 2)\n"
    );
}
