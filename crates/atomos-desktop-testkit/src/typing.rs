// SPDX-License-Identifier: Apache-2.0

//! A person's keys in a text entry, as they reach it.

use gtk::prelude::*;

use crate::widgets;

/// Presses Enter in `entry` as the key reaches it, and whether it had a
/// text to press it in: Enter is bound to the `activate` of the entry's
/// `GtkText`, which a search entry passes on as its own `activate`. The
/// entry's own `activate`, emitted, would pass over what GTK does between
/// the two.
pub fn enter(entry: &impl IsA<gtk::Widget>) -> bool {
    widgets::all::<gtk::Text>(entry)
        .first()
        .map(|text| text.emit_by_name::<()>("activate", &[]))
        .is_some()
}
