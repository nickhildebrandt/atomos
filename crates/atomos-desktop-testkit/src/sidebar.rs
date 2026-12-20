// SPDX-License-Identifier: Apache-2.0

//! A window's sidebar held to the desktop's rulebook (R23.1, R23.7), so
//! that a template that breaks it fails a test. For each split view the
//! window shows:
//!
//! - a sidebar with a header bar holds the primary menu, as GNOME Files'
//!   does: a sidebar is navigation that meets the header bar, and the
//!   menu sits above it;
//! - at the narrow width the split view is collapsed, one pane at a time;
//! - a sidebar of the kit's (`atomos_desktop_kit::sidebar::Sidebar`) in a
//!   collapsed split view is in its page mode, boxed lists as libadwaita's
//!   `AdwSidebar` turns into.
//!
//! The conformance check makes it with the window at the smallest size,
//! where every split view is collapsed by the rule.

use atomos_desktop_kit::sidebar::{Sidebar, SidebarMode};
use gtk::prelude::*;

use crate::widgets::{all, descendants, named, sidebar_of};

/// What breaks the rulebook in the sidebars `window` shows, one sentence
/// each; empty where nothing does. `narrow` says whether the window is at
/// or below the narrow width now, where every split view is collapsed.
#[must_use]
pub fn violations(window: &impl IsA<gtk::Window>, narrow: bool) -> Vec<String> {
    let mut found = Vec::new();
    for split in descendants(window.as_ref().upcast_ref()) {
        let Some(sidebar) = sidebar_of(&split).filter(|_| split.is_mapped()) else {
            continue;
        };
        let name = named(&split);
        let collapsed = collapsed(&split);
        let headed = !all::<adw::HeaderBar>(&sidebar).is_empty();
        let menu = all::<gtk::MenuButton>(&sidebar)
            .iter()
            .any(gtk::MenuButton::is_primary);
        if headed && !menu {
            found.push(format!(
                "the sidebar of {name} has a header bar without the primary menu, which sits above a sidebar"
            ));
        }
        if narrow && !collapsed {
            found.push(format!(
                "{name} is not collapsed at the narrow width, where a window shows one pane"
            ));
        }
        for list in all::<Sidebar>(&sidebar) {
            if collapsed && list.mode() != SidebarMode::Page {
                found.push(format!(
                    "{} in the collapsed {name} is not in its page mode",
                    named(&list)
                ));
            }
        }
    }
    found
}

/// Whether the split view `split` is collapsed.
fn collapsed(split: &gtk::Widget) -> bool {
    split.downcast_ref::<adw::OverlaySplitView>().map_or_else(
        || {
            split
                .downcast_ref::<adw::NavigationSplitView>()
                .is_some_and(adw::NavigationSplitView::is_collapsed)
        },
        adw::OverlaySplitView::is_collapsed,
    )
}
