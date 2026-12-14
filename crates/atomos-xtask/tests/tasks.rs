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

/// The program, where cargo would have laid it out in a target directory
/// of the test's own -- `<target>/debug/atomos-xtask` beside cargo's lock
/// -- and no `CACHEDIR.TAG` anywhere, as in a target directory that
/// was there before cargo first built into it.
fn laid_out(directory: &Path) -> std::path::PathBuf {
    let program = directory.join("target/debug/atomos-xtask");
    std::fs::create_dir_all(program.parent().expect("its directory")).expect("made");
    std::fs::hard_link(XTASK, &program).expect("linked");
    std::fs::write(program.with_file_name(".cargo-lock"), "").expect("written");
    program
}

#[test]
fn the_manual_is_built_into_a_target_directory_without_a_tag() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let program = laid_out(directory.path());
    let ran = Command::new(&program)
        .args(["manual", "build"])
        .env_remove("CARGO_TARGET_DIR")
        .current_dir(directory.path())
        .output()
        .expect("it runs");
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let target = directory.path().join("target");
    assert!(target.join("manual/html/index.html").is_file());
    assert!(!target.join("CACHEDIR.TAG").exists(), "no tag was needed");
}

#[test]
fn nothing_is_emptied_outside_the_target_directory_cargo_states() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let program = laid_out(directory.path());
    let mine = directory.path().join("mine");
    std::fs::create_dir(&mine).expect("made");
    std::fs::write(mine.join("notes.txt"), "mine").expect("written");
    let ran = Command::new(&program)
        .args(["manual", "build", "--into", "mine"])
        .env_remove("CARGO_TARGET_DIR")
        .current_dir(directory.path())
        .output()
        .expect("it runs");
    assert_eq!(ran.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&ran.stderr).contains("the manual is not built into mine: "),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(mine.join("notes.txt").is_file(), "nothing was emptied");

    // A program not in the target directory CARGO_TARGET_DIR names builds
    // nothing anywhere.
    let ran = Command::new(&program)
        .args(["manual", "build"])
        .env("CARGO_TARGET_DIR", "mine")
        .current_dir(directory.path())
        .output()
        .expect("it runs");
    assert_eq!(ran.status.code(), Some(1));
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(
        said.contains("it is not in mine, the target directory CARGO_TARGET_DIR names"),
        "{said}"
    );
    assert!(!mine.join("manual").exists(), "nothing was built");
    assert!(
        !directory.path().join("target/manual").exists(),
        "nothing was built"
    );
}
