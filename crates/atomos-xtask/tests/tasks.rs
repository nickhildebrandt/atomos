// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask` as a person runs it: the program, its exit status and what
//! it says.

use std::path::Path;
use std::process::Command;

/// The program cargo built for these tests.
const XTASK: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The manual's sources, which no build may empty.
const MANUAL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../manual");

#[test]
fn the_manual_is_built_where_asked_from_the_working_directory() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let ran = Command::new(XTASK)
        .args(["manual", "build", "--into", "html"])
        .current_dir(directory.path())
        .output()
        .expect("it runs");
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(directory.path().join("html/index.html").is_file());
}

#[test]
fn the_manual_is_never_built_over_its_own_sources() {
    // From the manual's directory: above it, it, in it, and a directory in
    // it a build would make.
    for into in ["..", ".", "src", "out"] {
        let ran = Command::new(XTASK)
            .args(["manual", "build", "--into", into])
            .current_dir(MANUAL)
            .output()
            .expect("it runs");
        assert_eq!(ran.status.code(), Some(1), "{into}");
        let said = String::from_utf8_lossy(&ran.stderr);
        assert!(
            said.contains(&format!("the manual is not built into {into}: ")),
            "{into}: {said}"
        );
    }
    let sources = Path::new(MANUAL);
    assert!(sources.join("book.toml").is_file(), "nothing was emptied");
    assert!(
        sources.join("src/SUMMARY.md").is_file(),
        "nothing was emptied"
    );
    assert!(!sources.join("out").exists(), "nothing was written");
}
