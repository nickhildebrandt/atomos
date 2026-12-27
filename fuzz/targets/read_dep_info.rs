// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CI-6094. Technique: property. Oracle: invariant.
//!
//! The dep-info file cargo writes beside a program it builds
//! (`<program>.d`), as the `package` stage's job of the programs a release
//! ships reads it to tell whether a program is as the tree is
//! (`atomos_ci::hardening::fresh`): whatever the bytes, the files are read
//! or the line that is no `<artefact>: <file>...` is named; files read are
//! each named once, none empty, and written again as a dep-info line --
//! a space and a backslash escaped -- they are read back the same.

use atomos_ci::hardening::fresh::read;

/// A path as a dep-info line writes it: a space and a backslash escaped.
fn escaped(path: &str) -> String {
    path.replace('\\', "\\\\").replace(' ', "\\ ")
}

/// One run: the input as a dep-info file.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    match read(&text) {
        Ok(files) => {
            let mut seen = std::collections::BTreeSet::new();
            let mut line = String::from("/t/release/program:");
            for file in &files {
                let named = file.to_string_lossy();
                assert!(!named.is_empty());
                assert!(seen.insert(named.clone().into_owned()), "{named:?} twice");
                line.push(' ');
                line.push_str(&escaped(&named));
            }
            assert_eq!(read(&line), Ok(files));
        }
        Err(error) => {
            assert!(error.line >= 1 && error.line <= text.lines().count());
            let _ = error.to_string();
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_dep_info: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
