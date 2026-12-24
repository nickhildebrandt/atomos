// SPDX-License-Identifier: Apache-2.0

//! One set of widths for every app of the atomos Desktop (the desktop's
//! rulebook, R23.7): a window works down to the HIG's phone size, and
//! rearranges only at three named widths, in `sp`, so that large text moves
//! them with the text. A template's `AdwBreakpoint` names one of
//! [`CONDITIONS`] and nothing else, which a test holds every interface
//! definition to (`atomos_desktop_testkit::layout`).

/// The smallest width every window works at (the HIG, "Adaptive Design").
pub const MINIMUM_WIDTH: i32 = 360;

/// The smallest height every window works at.
pub const MINIMUM_HEIGHT: i32 = 294;

/// Phone width: button labels become icons, a row's secondary actions fold
/// into a menu, the header keeps its start action, title and menu.
pub const COMPACT: &str = "max-width: 400sp";

/// One pane: sidebars collapse, utility panes become bottom sheets, the
/// view switcher moves to the bottom bar, the tab bar gives way to the tab
/// button.
pub const NARROW: &str = "max-width: 600sp";

/// Content set in two columns side by side reflows into one.
pub const TWO_COLUMN: &str = "max-width: 720sp";

/// Every condition a breakpoint may have.
pub const CONDITIONS: [&str; 3] = [COMPACT, NARROW, TWO_COLUMN];

/// The narrowest a utility pane is drawn beside the content, in `sp`
/// (`crate::utility_pane`): libadwaita's own widest sidebar by default,
/// which a list of results or a folder's tree needs to show names
/// unclipped. An app's pane asks for no more; one that did would be
/// scrolled sideways, as a pane libadwaita lays out narrower to draw a
/// change is (the rulebook, R23.7).
pub const PANE_MINIMUM_WIDTH: f64 = 280.0;

/// The widest a utility pane is drawn beside the content, in `sp`: the
/// narrowest window's width, so that a pane is never wider than the
/// smallest window it serves.
pub const PANE_MAXIMUM_WIDTH: f64 = 360.0;

/// The share of the width a utility pane takes beside the content, within
/// [`PANE_MINIMUM_WIDTH`] and [`PANE_MAXIMUM_WIDTH`]: libadwaita's own
/// share of a sidebar.
pub const PANE_WIDTH_FRACTION: f64 = 0.25;
