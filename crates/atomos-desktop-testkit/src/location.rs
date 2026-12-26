// SPDX-License-Identifier: Apache-2.0

//! An app of locations held to the desktop's rulebook (R23.4), so that a
//! template that breaks it fails a test. Where a window has the kit's path
//! bar (`atomos_desktop_kit::location::PathBar`):
//!
//! - the path bar is a header bar's, in its centre, as GNOME Files has it;
//! - search is the path bar's: the window has no search bar and no search
//!   entry of its own beside it -- a tab overview's own, which libadwaita
//!   builds whether or not it searches, only where its search is on;
//! - `Ctrl+F` searches and `Ctrl+L` edits the location: the application
//!   gives both keys to an action.

use atomos_desktop_kit::location::PathBar;
use gtk::prelude::*;

use crate::widgets::{all, within};

/// The keys an app of locations gives its path bar: search, and the
/// location typed.
pub const KEYS: [&str; 2] = ["<Control>f", "<Control>l"];

/// What breaks the rulebook in `window`, an app of locations' window of
/// `application`, one sentence each; empty where nothing does, and for a
/// window without a path bar.
#[must_use]
pub fn violations(
    application: &impl IsA<gtk::Application>,
    window: &impl IsA<gtk::Window>,
) -> Vec<String> {
    let window = window.as_ref();
    let bars = all::<PathBar>(window);
    if bars.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    if bars.iter().any(|bar| !centred(bar)) {
        found.push("the path bar is not in a header bar's centre".to_owned());
    }
    if all::<gtk::SearchBar>(window)
        .iter()
        .any(|bar| !in_overview_not_searching(bar))
    {
        found
            .push("the window has a search bar beside its path bar, whose search it is".to_owned());
    }
    if all::<gtk::SearchEntry>(window)
        .iter()
        .any(|entry| !within::<PathBar>(entry) && !in_overview_not_searching(entry))
    {
        found.push(
            "the window has a search entry beside its path bar, whose search it is".to_owned(),
        );
    }
    for key in KEYS {
        if application.as_ref().actions_for_accel(key).is_empty() {
            found.push(format!("no action has the path bar's key {key}"));
        }
    }
    found
}

/// Whether `widget` is a tab overview's own -- in its bars, not in the
/// content it shows when closed -- and the overview's search is off, so
/// that it is never shown.
fn in_overview_not_searching(widget: &impl IsA<gtk::Widget>) -> bool {
    widget
        .ancestor(adw::TabOverview::static_type())
        .and_downcast::<adw::TabOverview>()
        .is_some_and(|overview| {
            !overview.enables_search()
                && overview
                    .child()
                    .is_none_or(|content| !widget.is_ancestor(&content))
        })
}

/// Whether `bar` is a header bar's title widget, or lies inside it.
fn centred(bar: &PathBar) -> bool {
    bar.ancestor(adw::HeaderBar::static_type())
        .and_downcast::<adw::HeaderBar>()
        .and_then(|header| header.title_widget())
        .is_some_and(|title| title == *bar.upcast_ref::<gtk::Widget>() || bar.is_ancestor(&title))
}
