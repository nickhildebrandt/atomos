// SPDX-License-Identifier: Apache-2.0

//! `atomos-newgidmap` run as a tool runs `newgidmap`: what it says and the status it
//! ends with where it maps nothing -- arguments that are not newgidmap(1)'s,
//! and no map service at its socket, as on a machine that is no atomos
//! image. The map written is claimed on an image (the workflow suite's
//! `user-namespace` case, decision 0325 point 7).

use atomos_testkit::run::Run;

/// The program, run with `arguments`: its status and what it said on
/// standard error.
fn ran(arguments: &[&str]) -> (Option<i32>, String) {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-newgidmap"))
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Verifies: REQ-ENV-41. Technique: partition. Oracle: specification.
///
/// A refusal is one line on standard error, an entry of the journal's
/// catalogue as every atomos program says its last word, the command's
/// name first in its text, and status 1, as newgidmap(1)'s callers read
/// it: arguments of no extent; a process of the test's own asked of a
/// service that is not there.
#[test]
fn a_map_not_written_is_said_on_one_line_with_status_one() {
    let (status, said) = ran(&["4242"]);
    assert_eq!(status, Some(1));
    assert_eq!(
        said,
        "<3>[map-not-written] newgidmap: no extent follows the process; usage: newgidmap \
         <pid> <inside> <outside> <count> [<inside> <outside> <count>]...\n"
    );
    let own = std::process::id().to_string();
    let (status, said) = ran(&[&own, "0", "1000", "1"]);
    assert_eq!(status, Some(1));
    assert!(
        said.starts_with(
            "<3>[map-not-written] newgidmap: the map service at \
             /run/atomos-idmap/de.ts13.atomos.IdMap cannot be reached"
        ),
        "{said}"
    );
    assert_eq!(said.lines().count(), 1, "{said}");
}
