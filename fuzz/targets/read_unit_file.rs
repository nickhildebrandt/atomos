// SPDX-License-Identifier: Apache-2.0

//! A unit file, a drop-in or a manager's configuration, read by the one
//! reader of systemd's unit files, `atomos-unit-file` (§7: every parser
//! boundary; roadmap M3.340): every unit a package ships, and every one the
//! build writes, is read with it. What is checked:
//!
//! - the reading ends in a unit file or a refusal placed inside the text,
//!   never in a panic, and every statement is placed inside the text;
//! - a unit file read and written again from its typed form, where its
//!   text can say it, reads back to the same sections and assignments;
//! - each value read as a command line ends in words or a refusal, its
//!   first word's prefixes the longest run systemd.service(5)'s rule
//!   allows, as a second statement of the rule counts them;
//! - each value read as a command line's commands, for a system unit of a
//!   template's instance and for a unit whose name is not known -- its
//!   specifiers resolved by the unit's table and its variables expanded --,
//!   ends in commands or a refusal, and every command read has its program
//!   first.
//!
//! Its seeds are units the build and packages ship and the lines systemd
//! 257 was measured reading.
//!
//! Checksums: none.

use atomos_unit_file::written::{Part, Unit};
use atomos_unit_file::{Statement, UnitFile, command, statements};

/// One run: the input as text, its statements and its unit file, written
/// again and read back, and each value read as a command line.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    for statement in statements(&text) {
        let at = match statement {
            Statement::Header { at, .. } => at,
            Statement::Assigned(assignment) => assignment.at,
            Statement::PassedOver(line) => line.at,
            Statement::Refused(refused) => refused.at,
        };
        assert!(at.offset() <= text.len(), "a place past the text");
    }
    let Ok(file) = UnitFile::read(&text) else {
        return;
    };
    let units = [
        atomos_unit_file::specifier::Unit {
            name: Some("atomos-fuzz@instance.service".to_owned()),
            system: true,
        },
        atomos_unit_file::specifier::Unit {
            name: None,
            system: false,
        },
    ];
    let mut unit = Unit::new();
    for section in file.sections() {
        let mut part = Part::new(section.name.clone());
        for assignment in &section.assignments {
            part.directive(assignment.key.clone(), assignment.value.clone());
            let mut rest = assignment.value.as_str();
            if let Ok(Some(first)) = command::word(&mut rest) {
                // The prefixes taken are the longest run systemd takes:
                // allowed, and one more character not.
                let taken = command::prefixes(&first);
                assert!(allowed(taken), "{taken:?} breaks systemd's rule");
                if let Some(next) = first[taken.len()..].chars().next() {
                    assert!(
                        !allowed(&format!("{taken}{next}")),
                        "{first:?}: stopped short"
                    );
                }
            }
            while let Ok(Some(_)) = command::word(&mut rest) {}
            for of in &units {
                let read = command::commands(&assignment.value, of);
                for command in read.into_iter().flatten() {
                    assert!(!command.words.is_empty(), "a command without its program");
                }
            }
        }
        unit.push(part);
    }
    if let Ok(written) = unit.text() {
        let back = UnitFile::read(&written).expect("what is written is read");
        assert_eq!(said(&back), said(&file), "written and read back");
    }
}

/// Whether `prefixes` are prefixes of a command's first word as
/// systemd.service(5) counts them, a second statement of the rule
/// [`command::prefixes`] follows in order: `-`, `@`, `:`, `|` and `+` once
/// each at most, `!` twice at most, and `+` and `!` never together.
fn allowed(prefixes: &str) -> bool {
    let count = |character: char| prefixes.matches(character).count();
    prefixes
        .chars()
        .all(|character| "-@:|+!".contains(character))
        && ['-', '@', ':', '|', '+']
            .iter()
            .all(|once| count(*once) <= 1)
        && count('!') <= 2
        && !(count('+') > 0 && count('!') > 0)
}

/// The sections of `file`, each its name and its assignments' keys and
/// values, without their places.
fn said(file: &UnitFile) -> Vec<(&str, Vec<(&str, &str)>)> {
    file.sections()
        .iter()
        .map(|section| {
            (
                section.name.as_str(),
                section
                    .assignments
                    .iter()
                    .map(|assignment| (assignment.key.as_str(), assignment.value.as_str()))
                    .collect(),
            )
        })
        .collect()
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
