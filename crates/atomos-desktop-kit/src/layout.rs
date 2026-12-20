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
