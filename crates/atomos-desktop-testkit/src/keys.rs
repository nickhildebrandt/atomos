// SPDX-License-Identifier: Apache-2.0

//! An app's key table held to the desktop's rulebook (R7.3, R23.9), so
//! that a table that breaks it fails a test:
//!
//! - every common key the kit gives is in the table, with the kit's key, so
//!   that the shortcuts dialog shows it;
//! - every key of the table is the application's key for its action, and
//!   every key can be read;
//! - no key stands for two actions, or for an action and a widget's own
//!   key, and none is a key the system reserves.

use gtk::prelude::*;

/// The keys the system reserves, which no app takes (the HIG, "Keyboard"),
/// beside every key held with Super, which is the system's.
pub const RESERVED: [&str; 3] = ["<Alt>Tab", "<Alt>F4", "<Alt>space"];

/// One row of a key table, as the test reads it: the detailed action, where
/// one carries the keys, and the keys.
pub type Row<'a> = (Option<&'a str>, &'a [&'a str]);

/// What breaks the rulebook in `table`, `application`'s key table, given
/// the kit's `common` keys (an action and its key each). One sentence
/// each; empty where nothing does.
#[must_use]
pub fn violations(
    application: &impl IsA<gtk::Application>,
    table: &[Row<'_>],
    common: &[(&str, &str)],
) -> Vec<String> {
    let mut found = Vec::new();
    for (action, key) in common {
        let listed = table
            .iter()
            .any(|(row, keys)| *row == Some(*action) && keys.first() == Some(key));
        if !listed {
            found.push(format!(
                "the table does not list {action} with its key {key}"
            ));
        }
    }
    let mut taken: Vec<(gtk::gdk::Key, gtk::gdk::ModifierType, &str)> = Vec::new();
    for (row, keys) in table {
        let name = row.unwrap_or("a key without an action");
        if let Some(action) = row {
            let set: Vec<String> = application
                .accels_for_action(action)
                .iter()
                .map(ToString::to_string)
                .collect();
            if set != *keys {
                found.push(format!(
                    "{action} has the keys {set:?}, and the table says {keys:?}"
                ));
            }
        }
        for key in *keys {
            // GTK parses what it cannot read as a key with no name.
            let Some((value, modifiers)) =
                gtk::accelerator_parse(*key).filter(|(value, _)| value.name().is_some())
            else {
                found.push(format!("{name}: {key:?} is no key"));
                continue;
            };
            let reserved = RESERVED
                .iter()
                .filter_map(|reserved| gtk::accelerator_parse(*reserved))
                .any(|reserved| reserved == (value, modifiers));
            if reserved || modifiers.contains(gtk::gdk::ModifierType::SUPER_MASK) {
                found.push(format!("{name}: {key:?} is a key the system reserves"));
            }
            // One key may stand in several rows for one action (Ctrl+N in
            // every section it creates in), and for keys a widget handles
            // where it has the focus (Escape in two pages); it may not
            // stand for two actions, or for an action and a widget's key.
            match taken
                .iter()
                .find(|(other, others, _)| *other == value && *others == modifiers)
            {
                Some((_, _, first)) if *first != name => {
                    found.push(format!("{key:?} is taken by {first} and {name}"));
                }
                Some(_) => {}
                None => taken.push((value, modifiers, name)),
            }
        }
    }
    found
}
