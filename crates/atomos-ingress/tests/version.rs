// SPDX-License-Identifier: Apache-2.0

//! What `atomos-ingress` says run as a program: to `--version`, the one line
//! every atomos program says, through `atomos_version::Identity` (decision
//! 0068); and to anything but the ways its units and Kea's start it, or to
//! one of those ways given nothing to work on, the ways it is started.

use atomos_testkit::run::Run;

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-ingress"))
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-ingress"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

/// The program run with `words`, which it refuses as asked wrongly: exit 2,
/// nothing on its output, and on its journal the ways it is started.
fn refuses(words: &[&str]) {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-ingress"))
        .args(words)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains(
            "atomos-ingress is started by its units as `load`, `unload`, `attach <attachment> \
             [<socket>...]`, `detach <attachment> [<socket>...]`, `attach-card <socket> \
             <attachment>...`, `detach-card <socket> <attachment>...`, `clients <attachment>...` or \
             `assess <attachment>...`"
        ),
        "{said}"
    );
}

#[test]
fn the_program_asked_anything_but_its_ways_says_them_and_does_nothing() {
    refuses(&[]);
    refuses(&["census"]);
    refuses(&["attach"]);
}

#[test]
fn the_program_asked_to_assess_feed_or_judge_a_card_for_nothing_says_its_ways_and_does_nothing() {
    refuses(&["assess"]);
    refuses(&["clients"]);
    refuses(&["attach-card", "52:54:00:00:00:01"]);
    refuses(&["detach-card"]);
}
