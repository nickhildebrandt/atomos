// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SETTINGLINES-1, REQ-SETTINGLINES-2, REQ-SETTINGLINES-3, REQ-SETTINGLINES-5, REQ-SETTINGLINES-6. Technique: property. Oracle: relation.
//!
//! The settings a program is handed in a file, a line each, as every
//! service of atomos reads them (decision 0367, §7: every parser boundary):
//! whatever the bytes are, the reader refuses them or reads settings the
//! writer writes again -- never a crash -- and what is written reads back
//! as the same names and values in the same order. A setting asked for
//! once is refused where a second line says it, and the lines no program
//! asks for are refused at the first.

use atomos_setting_lines::{Error, Writer, read};

/// One run: read the bytes, write what was read, and read it again.
fn exercise(data: &[u8]) {
    let Ok(lines) = read(data) else {
        return;
    };
    let first: Vec<(usize, &str, &str)> = lines
        .settings()
        .map(|setting| (setting.line, setting.name, setting.value))
        .collect();
    assert!(
        first
            .windows(2)
            .all(|pair| matches!(pair, [earlier, later] if earlier.0 < later.0))
    );
    let mut writer = Writer::default();
    for (_, name, value) in &first {
        assert!(writer.setting(name, value).is_ok(), "{name} {value:?}");
    }
    let text = writer.finish();
    let again = read(text.as_bytes()).expect("what was written reads back");
    let read_again: Vec<(&str, &str)> = again
        .settings()
        .map(|setting| (setting.name, setting.value))
        .collect();
    let read_first: Vec<(&str, &str)> = first
        .iter()
        .map(|(_, name, value)| (*name, *value))
        .collect();
    assert_eq!(read_again, read_first);
    // Asked once, `a` is handed over where one line says it and refused
    // where two do, every line of it asked for either way; whatever else
    // the file says is no setting asked for.
    let mut asked = again;
    let said: Vec<&str> = first
        .iter()
        .filter(|(_, name, _)| *name == "a")
        .map(|(_, _, value)| *value)
        .collect();
    match asked.optional("a") {
        Ok(Some(setting)) => assert_eq!([setting.value], said.as_slice()),
        Ok(None) => assert!(said.is_empty()),
        Err(Error::Repeated { name: "a", .. }) => assert!(said.len() > 1),
        Err(error) => panic!("{error}"),
    }
    let others = first.iter().any(|(_, name, _)| *name != "a");
    assert_eq!(asked.end().is_err(), others);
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
        eprintln!("read_setting_lines: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
