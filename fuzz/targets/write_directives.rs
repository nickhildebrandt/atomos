// SPDX-License-Identifier: Apache-2.0

//! What the build script of atomos-version says to Cargo (decision 0068),
//! on whatever a repository could name: a path of its working tree, which is
//! refused or named as it is -- as Cargo reads it, its value trimmed of the
//! white space around it -- and a reason, which is said escaped. Whatever
//! comes out is one line, Cargo's, with no control character in it.

use std::os::unix::ffi::OsStrExt as _;

/// The input, whole: a path's bytes, and the same bytes as a reason's text.
fn exercise(data: &[u8]) {
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(data));
    let mut lines = vec![atomos_revision::directive::warning(
        &String::from_utf8_lossy(data),
    )];
    match atomos_revision::directive::rerun_if_changed(path) {
        Ok(line) => {
            assert_eq!(
                line.strip_prefix("cargo:rerun-if-changed=")
                    .map(|value| value.trim().as_bytes()),
                Some(data),
                "a path named otherwise than it is"
            );
            lines.push(line);
        }
        Err(refused) => lines.push(atomos_revision::directive::warning(&refused.to_string())),
    }
    for line in lines {
        assert!(
            line.starts_with("cargo:"),
            "a line that is no directive: {line:?}"
        );
        assert!(
            !line.chars().any(char::is_control),
            "a control character in a directive: {line:?}"
        );
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("write_directives: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
