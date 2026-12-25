// SPDX-License-Identifier: Apache-2.0

//! A list's sorter of names: the desktop's one order of names
//! ([`atomos_matching::compare_names`], decision 0205) for a list model,
//! where GTK's own `gtk::StringSorter` would collate by the C library's
//! collation of the person's language -- so that a column of names, a
//! folder's entries and a process's files are ordered as every other list
//! of the desktop orders them: `file2` before `file10`, `\u{E9}` beside
//! `e`.
//!
//! The sorter is GTK's string sorter over each name's collation key
//! ([`atomos_matching::collation_key`]), compared as bytes: GTK makes the
//! key once for each item of a sort and compares keys alone, where a
//! sorter that compared the names would read both items' names and weigh
//! them again for every comparison (measurement 0393).

use gtk::prelude::*;

/// A sorter that orders the items of a list by the text `expression`
/// gives of each, in the one order of names; an item the expression gives
/// no text of -- none, or a value of another type -- is ordered as an
/// empty text, and one it cannot be evaluated for at all -- a property
/// expression of another type than the item's -- as GTK's string sorter
/// orders an item without a string, apart from the texts.
#[must_use]
pub fn names(expression: impl AsRef<gtk::Expression>) -> gtk::Sorter {
    let key = gtk::ClosureExpression::with_callback(
        [expression.as_ref().clone()],
        |values: &[glib::Value]| {
            // The item, then the text: none, or no text, is an empty one.
            let text = values
                .get(1)
                .and_then(|value| value.get::<Option<String>>().ok().flatten())
                .unwrap_or_default();
            atomos_matching::collation_key(&text)
        },
    );
    gtk::StringSorter::builder()
        .expression(&key)
        .collation(gtk::Collation::None)
        .ignore_case(false)
        .build()
        .upcast()
}
