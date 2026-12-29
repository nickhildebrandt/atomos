// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-TERMINAL-2, REQ-TERMINAL-4. Technique: fuzz. Oracle:
//! round trip and invariant. The terminal properties a program sets by OSC
//! 666 (`atomos_terminal_emulator::termprops`, VTE 0.80.1's termprops
//! translated): the text read as a value of each kind, read or refused,
//! never a panic, and a value read written and read again as the same
//! text; then the text taken as OSC 666's statements, each applied to the
//! built-in properties within their bounds. Its seeds are VTE's
//! termprops-test's values of each kind, UUIDs, URIs, and statements that
//! set, reset, query and signal.
//!
//! Checksums: none.

use atomos_terminal_emulator::termprops::{Kind, Properties, parse_value, unparse_value};

/// Every kind of value a property holds.
const KINDS: [Kind; 12] = [
    Kind::Valueless,
    Kind::Bool,
    Kind::Int,
    Kind::Uint,
    Kind::Double,
    Kind::Rgb,
    Kind::Rgba,
    Kind::String,
    Kind::Data,
    Kind::Uuid,
    Kind::Uri,
    Kind::Image,
];

/// One run.
fn exercise(data: &[u8]) {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    for kind in KINDS {
        let Some(value) = parse_value(kind, text) else {
            continue;
        };
        let written = unparse_value(kind, &value);
        assert!(written.is_some(), "a value read is written");
        let Some(written) = written else {
            continue;
        };
        let again = parse_value(kind, &written);
        assert!(again.is_some(), "what is written reads");
        if let Some(again) = again {
            assert_eq!(
                unparse_value(kind, &again).as_deref(),
                Some(written.as_str())
            );
        }
    }
    let mut properties = Properties::default();
    for statement in text.split(';') {
        let _ = properties.statement(statement);
    }
    let _ = properties.take_changes();
}

fn main() {
    atomos_fuzz::run(exercise);
}
