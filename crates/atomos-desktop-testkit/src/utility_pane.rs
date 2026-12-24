// SPDX-License-Identifier: Apache-2.0

//! A window's panes beside its content held to the desktop's rulebook
//! (R23.7), so that a split view an app makes of its own fails a test: a
//! pane that works on the content -- a history, a folder, a document's
//! properties -- is the kit's utility pane
//! (`atomos_desktop_kit::utility_pane::UtilityPane`), which lays itself out
//! at the kit's widths, and navigation beside the content is the kit's
//! sidebar (`atomos_desktop_kit::sidebar::Sidebar`, K9) in a split view.
//! Every `AdwOverlaySplitView` the window holds is one of the two.

use atomos_desktop_kit::sidebar::Sidebar;
use atomos_desktop_kit::utility_pane::UtilityPane;
use gtk::prelude::*;

use crate::widgets::{all, named};

/// What breaks the rulebook in the split views `window` holds, shown or
/// not, one sentence each; empty where each is a utility pane's or holds
/// the kit's sidebar.
#[must_use]
pub fn violations(window: &impl IsA<gtk::Window>) -> Vec<String> {
    all::<adw::OverlaySplitView>(window.as_ref())
        .into_iter()
        .filter(|split| !of_a_utility_pane(split) && !navigation(split))
        .map(|split| {
            format!(
                "{} is a split view of the app's own: a pane that works on the content is the kit's utility pane, and navigation beside it the kit's sidebar",
                named(&split)
            )
        })
        .collect()
}

/// Whether `split` is the split view of the utility pane nearest above it.
fn of_a_utility_pane(split: &adw::OverlaySplitView) -> bool {
    split
        .ancestor(UtilityPane::static_type())
        .and_downcast::<UtilityPane>()
        .is_some_and(|pane| pane.split_view() == *split)
}

/// Whether the sidebar of `split` holds the kit's sidebar.
fn navigation(split: &adw::OverlaySplitView) -> bool {
    split
        .sidebar()
        .is_some_and(|sidebar| sidebar.is::<Sidebar>() || !all::<Sidebar>(&sidebar).is_empty())
}
