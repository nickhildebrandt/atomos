// SPDX-License-Identifier: Apache-2.0

//! An app's whole key table -- the kit's common rows and the app's own
//! (`atomos_desktop_kit::shortcuts::table`) -- held to the desktop's
//! rulebook (R7.3, R23.9), so that a table that breaks it fails a test:
//!
//! - every key of the table is the application's key for its action, and
//!   GTK reads every key;
//! - and what the desktop's one vocabulary holds every table to, without a
//!   toolkit (`atomos_desktop_vocabulary::table::violations`): no key the
//!   system reserves, no key for two actions, one action in one row, and a
//!   key the desktop gives an act only in that act's row, a terminal's
//!   with `Shift` (R7.1).

use atomos_desktop_kit::program::{Keyboard, Program};
use atomos_desktop_kit::shortcuts::{self, Shortcut};
use atomos_desktop_vocabulary::table::{self as vocabulary, Row};
use gtk::prelude::*;

/// The rows of `table` as the vocabulary's check reads them: the action
/// the application binds, else none, its title and its keys.
#[must_use]
pub fn rows(table: &[Shortcut]) -> Vec<Row<'_>> {
    table
        .iter()
        .map(|row| Row {
            action: row.accelerated(),
            title: row.title.message(),
            keys: row.keys,
        })
        .collect()
}

/// What breaks the rulebook in `program`'s whole key table, which
/// `application` was made with. One sentence each; empty where nothing
/// does.
#[must_use]
pub fn violations(application: &impl IsA<gtk::Application>, program: &Program) -> Vec<String> {
    let whole = shortcuts::table(program);
    let table = rows(&whole);
    let mut found = held(application, &table);
    let terminal = program.keyboard == Keyboard::Terminal;
    found.extend(vocabulary::violations(program.domain, terminal, &table));
    found
}

/// What breaks the part of the rulebook GTK holds in `table`: each key the
/// application binds is its action's key, and each key is one GTK reads.
#[must_use]
pub fn held(application: &impl IsA<gtk::Application>, table: &[Row<'_>]) -> Vec<String> {
    let mut found = Vec::new();
    for row in table {
        let name = row.action.unwrap_or("a key without an action");
        let keys = shortcuts::accelerators(row.keys);
        if let Some(action) = row.action {
            let set: Vec<String> = application
                .accels_for_action(action)
                .iter()
                .map(ToString::to_string)
                .collect();
            if set != keys {
                found.push(format!(
                    "{action} has the keys {set:?}, and the table says {keys:?}"
                ));
            }
        }
        for key in &keys {
            // GTK parses what it cannot read as a key with no name.
            if gtk::accelerator_parse(key.as_str()).is_none_or(|(value, _)| value.name().is_none())
            {
                found.push(format!("{name}: {key:?} is no key"));
            }
        }
    }
    found
}
