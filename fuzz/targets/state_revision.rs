// SPDX-License-Identifier: Apache-2.0

//! What the build script of atomos-version says to Cargo of a revision
//! stated (decision 0068): `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE`, as
//! whoever starts a build sets them, each set or not. Whatever they hold,
//! they are refused, or said as four lines of Cargo's, none with a control
//! character in it, and what they state is said as written -- the commit
//! and its time, whole (decision 0068 as amended 2026-12-24).

/// The input, whole: the first byte says which of the two are set, and the
/// rest, cut at its first NUL, is the commit and the date.
fn exercise(data: &[u8]) {
    let Some((&set, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    let (commit, date) = text.split_once('\0').unwrap_or((&text, ""));
    let commit = (set & 1 != 0).then_some(commit);
    let date = (set & 2 != 0).then_some(date);
    let Ok(built_from) = atomos_revision::stated(commit, date) else {
        return;
    };
    let lines = built_from.directives("0.1.0");
    for line in &lines {
        assert!(
            line.starts_with("cargo:rustc-env=ATOMOS_VERSION_"),
            "a line that is no directive: {line:?}"
        );
        assert!(
            !line.chars().any(char::is_control),
            "a control character in a directive: {line:?}"
        );
    }
    let inside = match (commit, date) {
        (Some(commit), Some(date)) => format!("{commit} {date}"),
        _ => "unknown".to_owned(),
    };
    assert_eq!(
        lines[0],
        format!("cargo:rustc-env=ATOMOS_VERSION_STATED=0.1.0 ({inside})")
    );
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
        eprintln!("state_revision: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
