// SPDX-License-Identifier: Apache-2.0

//! A unit file's command lines as the one reader of systemd's unit syntax
//! reads them (§7: every parser boundary; `atomos-unit-syntax`): the
//! file's lines ended and joined, and every `Exec*=` value split,
//! unescaped, prefixed and specified, for a system unit of a template's
//! instance and for a unit whose name is not known. A package's unit is
//! anybody's text; the reading ends in commands or in an error, and every
//! command read has its program first.
//!
//! Checksums: none.

use atomos_unit_syntax::{Unit, unit_commands, unit_lines};

/// One run: the bytes as a unit file's text.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let units = [
        Unit {
            name: Some("atomos-fuzz@instance.service".to_owned()),
            system: true,
        },
        Unit {
            name: None,
            system: false,
        },
    ];
    for line in unit_lines(&text) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if !key.trim().starts_with("Exec") {
            continue;
        }
        for unit in &units {
            if let Ok(commands) = unit_commands(value.trim(), unit) {
                for command in commands {
                    assert!(!command.words.is_empty(), "a command without its program");
                }
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
