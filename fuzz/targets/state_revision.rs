// SPDX-License-Identifier: Apache-2.0

//! What the build script of atomos-version says to Cargo of a revision
//! stated (decision 0068): `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE`, as
//! whoever starts a build sets them, each set or not. Whatever they hold,
//! they are refused, or said as three lines of Cargo's, none with a control
//! character in it, and what they state is said as written.
//!
//! Checksums: none.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
