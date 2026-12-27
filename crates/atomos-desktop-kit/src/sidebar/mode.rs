// SPDX-License-Identifier: Apache-2.0

//! How a sidebar looks and behaves, as libadwaita 1.9's `AdwSidebarMode`
//! says it.

/// How a [`Sidebar`](super::Sidebar) looks and behaves:
/// `AdwSidebarMode`'s stand-in, with its nicks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosKitSidebarMode")]
pub enum SidebarMode {
    /// A sidebar: a navigation list whose selection stays drawn. What an
    /// `adw::OverlaySplitView` shows, collapsed or not, and an
    /// `adw::NavigationSplitView` beside its content.
    #[default]
    #[enum_value(name = "sidebar", nick = "sidebar")]
    Sidebar,
    /// A page of boxed lists, each row leading on, the selection kept but
    /// not drawn: what an `adw::NavigationSplitView` shows collapsed, where
    /// the sidebar becomes a page.
    #[enum_value(name = "page", nick = "page")]
    Page,
}

impl SidebarMode {
    /// The mode for a split view collapsed or not: a page where an
    /// `adw::NavigationSplitView` has collapsed, a sidebar otherwise --
    /// the transform an app binds the split view's `collapsed` to the
    /// sidebar's `mode` with.
    #[must_use]
    pub const fn collapsed(collapsed: bool) -> Self {
        if collapsed { Self::Page } else { Self::Sidebar }
    }
}

#[cfg(test)]
mod tests {
    use glib::prelude::*;

    use super::SidebarMode;

    #[test]
    fn a_collapsed_split_view_shows_a_page() {
        assert_eq!(SidebarMode::collapsed(true), SidebarMode::Page);
        assert_eq!(SidebarMode::collapsed(false), SidebarMode::Sidebar);
    }

    /// Verifies: R2.3.
    #[test]
    fn the_modes_carry_libadwaita_s_nicks() {
        let class = glib::EnumClass::new::<SidebarMode>();
        let nicks: Vec<(i32, &str)> = class
            .values()
            .iter()
            .map(|value| (value.value(), value.nick()))
            .collect();
        assert_eq!(nicks, [(0, "sidebar"), (1, "page")]);
        assert_eq!(SidebarMode::default(), SidebarMode::Sidebar);
        assert_eq!(SidebarMode::static_type().name(), "AtomosKitSidebarMode");
    }
}
