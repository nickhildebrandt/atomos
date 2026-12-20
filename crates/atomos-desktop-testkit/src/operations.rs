// SPDX-License-Identifier: Apache-2.0

//! Long work held to the desktop's rulebook (R23.1, R23.5), so that a
//! template that breaks it fails a test:
//!
//! - long work is the kit's operations indicator's: a progress bar of the
//!   window's own is an overlay on the view the work is for (`.osd`),
//!   never a progress window or bar of its own;
//! - an indicator sits where its placement says: a header bar's, at its
//!   end; a sidebar's, at the bottom of a split view's sidebar.

use atomos_desktop_kit::operations::{Indicator, Placement};
use gtk::prelude::*;

use crate::widgets::{descendants, named, sidebar_of, within};

/// What breaks the rulebook's long work in `window`, one sentence each;
/// empty where nothing does.
#[must_use]
pub fn violations(window: &impl IsA<gtk::Window>) -> Vec<String> {
    let mut found = Vec::new();
    for widget in descendants(window.as_ref().upcast_ref()) {
        if let Some(bar) = widget.downcast_ref::<gtk::ProgressBar>()
            && !bar.has_css_class("osd")
            && !within::<Indicator>(&widget)
        {
            found.push(format!(
                "a progress bar ({}) is the window's own: long work is the operations indicator's, and the view shows it as an overlay (.osd)",
                named(&widget)
            ));
        }
        if let Some(indicator) = widget.downcast_ref::<Indicator>() {
            found.extend(misplaced(indicator));
        }
    }
    found
}

/// Where `indicator` is not where its placement says.
fn misplaced(indicator: &Indicator) -> Option<String> {
    let widget = indicator.upcast_ref::<gtk::Widget>();
    match indicator.placement() {
        Placement::Header if !within::<adw::HeaderBar>(widget) => {
            Some("an operations indicator placed in a header bar is in none".to_owned())
        }
        Placement::Sidebar if !in_sidebar(widget) || within::<adw::HeaderBar>(widget) => Some(
            "an operations indicator placed at a sidebar's bottom is not in a split view's sidebar"
                .to_owned(),
        ),
        _ => None,
    }
}

/// Whether `widget` is inside the sidebar of the split view nearest it.
fn in_sidebar(widget: &gtk::Widget) -> bool {
    let mut child = widget.clone();
    while let Some(parent) = child.parent() {
        if let Some(sidebar) = sidebar_of(&parent) {
            return widget.is_ancestor(&sidebar);
        }
        child = parent;
    }
    false
}
