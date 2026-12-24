// SPDX-License-Identifier: Apache-2.0

//! What `atomos-network-manager` says to its arguments: to `--version` the
//! one line every atomos program says, through `atomos_version::Identity`
//! (decision 0068); to any other, that it takes none, with exit code 2;
//! and to none, in a network namespace of its own, where it serves, that
//! the plan the image holds is not there, after what systemd handed and it
//! could not take.

use atomos_testkit::run::Run;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-network-manager");

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(PROGRAM)
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "{}\n",
            atomos_version::Identity::of("atomos-network-manager")
        )
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_program_takes_no_other_argument() {
    let out = Run::new(PROGRAM)
        .args(["run"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-network-manager: it takes no argument but --version, and was given run\n"
    );
}

#[test]
fn the_program_serves_the_plan_the_image_holds_and_says_where_it_is_not() {
    // In a namespace of its own: were the plan there, the links it wrote
    // would be the namespace's, and gone with it.
    let out = Run::new("unshare")
        .args(["--map-root-user", "--net", PROGRAM])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-network-manager: the network plan /etc/atomos/network-plan.json cannot be \
         read: No such file or directory (os error 2)\n"
    );
}

/// Technique: scenario (systemd's count of one with nothing at 3, the
/// program its own process as systemd starts it); oracle: `inherited`'s
/// contract and CONTRIBUTING §6a -- what was handed and could not be taken
/// is said, as not known, and the program goes on to its plan.
#[test]
fn a_hand_over_it_cannot_take_is_said_and_it_serves_on() {
    let out = Run::new("unshare")
        .args([
            "--map-root-user",
            "--net",
            "sh",
            "-c",
            "LISTEN_PID=$$; LISTEN_FDS=1; export LISTEN_PID LISTEN_FDS; exec \"$0\"",
            PROGRAM,
        ])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<4>atomos-network-manager: what systemd handed it could not be taken, and what it \
         keeps is not known: descriptor 3 is not open\n\
         <3>atomos-network-manager: the network plan /etc/atomos/network-plan.json cannot be \
         read: No such file or directory (os error 2)\n"
    );
}
