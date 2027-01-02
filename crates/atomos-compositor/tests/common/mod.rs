// SPDX-License-Identifier: GPL-3.0-or-later

//! What the compositor's integration tests share, a topic a file of its own
//! (§5d rule 30).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod captures;
pub(crate) mod child;
pub(crate) mod clock;
pub(crate) mod constraints;
pub(crate) mod desktop;
pub(crate) mod devices;
pub(crate) mod gestures;
pub(crate) mod globals;
pub(crate) mod golden;
pub(crate) mod keyboard;
pub(crate) mod launcher;
pub(crate) mod lock;
pub(crate) mod logind;
pub(crate) mod manager;
pub(crate) mod menu;
pub(crate) mod motion;
pub(crate) mod program;
pub(crate) mod protected;
pub(crate) mod readable;
pub(crate) mod record;
pub(crate) mod returns;
pub(crate) mod screen;
pub(crate) mod session_loop;
pub(crate) mod shell;
pub(crate) mod socket;
pub(crate) mod transfer;
pub(crate) mod world;

use atomos_journal::entry::Entry;
use atomos_journal::{Priority, Said};
use atomos_wayland_protocols::WireString;

/// Each entry of `said` as its priority, the name of the catalogue's
/// message it is an instance of and its text: what a test compares, by the
/// message first, never by its prose alone (decision 0256).
pub(crate) fn named(said: Vec<Said>) -> Vec<(Priority, &'static str, String)> {
    said.into_iter()
        .map(|(priority, message, text)| (priority, message.id, text))
        .collect()
}

/// `entry` as the tests compare it: its priority, the name of its message
/// and its text.
pub(crate) fn entry_named(entry: &Entry<'_>) -> Named {
    (
        entry.priority,
        entry.identity.map_or("", |message| message.id),
        entry.message.to_owned(),
    )
}

/// An entry as the tests compare it ([`entry_named`]).
pub(crate) type Named = (Priority, &'static str, String);

/// An entry's fields of its own, each a name and its value.
pub(crate) type Fields = Vec<(String, String)>;

/// `entry` as [`entry_named`] gives it, and its fields of its own.
pub(crate) fn entry_named_with_fields(entry: &Entry<'_>) -> (Named, Fields) {
    let fields = entry
        .fields
        .iter()
        .map(|field| (field.name().word().to_owned(), field.value().to_owned()))
        .collect();
    (entry_named(entry), fields)
}

/// `text` as a message sends it: a test's text, which holds no NUL.
pub(crate) fn wire(text: &str) -> WireString {
    WireString::new(text).expect("no NUL")
}
