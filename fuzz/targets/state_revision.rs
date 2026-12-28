// SPDX-License-Identifier: Apache-2.0

//! What the build script of atomos-version says to Cargo of a revision
//! stated (decision 0068, Q-328): `ATOMOS_COMMIT`, `ATOMOS_COMMIT_DATE` and
//! `ATOMOS_TOOLCHAIN`, as whoever starts a build sets them, each set or
//! not. Whatever they hold, they are refused, or said as five lines of
//! Cargo's, none with a control character in it, and what they state is
//! said as written -- the commit and its time, whole (decision 0068 as
//! amended 2026-12-27).
//!
//! Checksums: none.

/// The input, whole: the first byte's three low bits say which of the three
/// are set, and the rest, cut at its NULs, is the commit, the date and the
/// toolchain.
fn exercise(data: &[u8]) {
    let Some((&set, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    let mut parts = text.splitn(3, '\0');
    let mut next = |bit: u8| {
        let part = parts.next().unwrap_or_default();
        (set & bit != 0).then_some(part)
    };
    let statement = atomos_revision::Statement {
        commit: next(1),
        date: next(2),
        toolchain: next(4),
    };
    let Ok(stated) = atomos_revision::stated(statement) else {
        return;
    };
    let lines = stated.directives("0.1.0");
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
    let inside = match (statement.commit, statement.date) {
        (Some(commit), Some(date)) => format!("{commit} {date}"),
        _ => "unknown".to_owned(),
    };
    assert_eq!(
        lines[0],
        format!("cargo:rustc-env=ATOMOS_VERSION_STATED=0.1.0 ({inside})")
    );
    let said = |line: &str, name: &str| {
        line.strip_prefix(&format!("cargo:rustc-env={name}="))
            .unwrap_or_else(|| panic!("{line:?} sets no {name}"))
            .to_owned()
    };
    let release = said(&lines[2], atomos_revision::STATED_TOOLCHAIN_RELEASE);
    let compiler = said(&lines[3], atomos_revision::STATED_TOOLCHAIN_COMMIT);
    match statement.toolchain {
        Some(toolchain) => assert_eq!(format!("{release} {compiler}"), toolchain),
        None => assert!(release.is_empty() && compiler.is_empty(), "{lines:?}"),
    }
    let committed = said(&lines[4], atomos_revision::STATED_COMMITTED);
    assert_eq!(committed, statement.date.unwrap_or_default(), "{lines:?}");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
