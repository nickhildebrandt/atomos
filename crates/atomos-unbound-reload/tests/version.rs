// SPDX-License-Identifier: Apache-2.0

//! What `atomos-unbound-reload` says run as a program: to `--version`, the
//! one line every atomos program says, through `atomos_version::Identity`
//! (decision 0068); given any other argument, that it takes none, and
//! nothing told.

use atomos_testkit::run::Run;

/// Verifies: decision 0068. Technique: partition. Oracle: specification.
#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-unbound-reload"))
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "{}\n",
            atomos_version::Identity::of("atomos-unbound-reload")
        )
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

/// Verifies: REQ-UNBOUND-20. Technique: partition. Oracle: specification.
#[test]
fn the_program_asked_wrongly_says_so_and_tells_nothing() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-unbound-reload"))
        .args(["now"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(
            "usage: atomos-unbound-reload (it takes no arguments: the resolver's unit runs it as \
             its reload)"
        ),
        "{out:?}"
    );
}
