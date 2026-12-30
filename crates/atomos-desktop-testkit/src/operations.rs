// SPDX-License-Identifier: Apache-2.0

//! Long work held to the desktop's rulebook (R23.1, R23.5), so that a
//! template that breaks it fails a test:
//!
//! - long work is the kit's operations indicator's: a progress bar of the
//!   window's own is an overlay on the view the work is for (`.osd`),
//!   never a progress window or bar of its own;
//! - an indicator sits where its placement says: a header bar's, at its
//!   end; a sidebar's, at the bottom of a split view's sidebar;
//! - the window fits its smallest size while the indicator shows work
//!   (R23.7: every view and mode), whether or not the window's own work
//!   lasted long enough to be shown.

use atomos_desktop_kit::operations::{Indicator, Operation, Placement, Scope};
use gtk::prelude::*;

use crate::layout;
use crate::wait;
use crate::widgets::{all, descendants, named, sidebar_of, within};

/// The title of the work [`fits_while_working`] runs: words of the check's
/// own, which the indicator's lists of operations show.
const TITLE: &str = "Work the rulebook's check shows";

/// The fraction of the work [`fits_while_working`] runs that is done: a
/// known part, so that the indicator draws its pie still, never a spinner,
/// and the window settles to be laid out.
const FRACTION: f64 = 0.5;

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

/// What breaks the rulebook (R23.5, R23.7) when `window` is given `width`
/// by `height` pixels while its operations indicator shows work: what
/// [`layout::fits`] says then. Work shows only once it has run for the
/// kit's `DELAY` and stays its `LINGER` after it ends, so that a window
/// test whose own work -- an archive opened -- ends sooner sees the
/// indicator only where the machine is slow (2026-12-26: the Archive
/// Manager's header, with the indicator and GTK's three window controls,
/// asked 384 pixels at 360 in the coverage stage of five lanes, and
/// nowhere else). The check runs work of its own in the window's
/// application, waits until the indicator shows it, lays the window out,
/// ends the work and waits until the indicator no longer shows it, so that
/// the window is left as it was; work of the app's that the indicator
/// shows meanwhile is neither waited for nor changed. Empty for a window
/// without an indicator.
///
/// # Panics
///
/// Where the indicator does not show the work, or does not let it go,
/// within an answer's bound: the test fails where it waited, as
/// [`wait::until`] fails it.
#[must_use]
pub fn fits_while_working(window: &impl IsA<gtk::Window>, width: i32, height: i32) -> Vec<String> {
    let window = window.as_ref();
    let Some(indicator) = all::<Indicator>(window).into_iter().next() else {
        return Vec::new();
    };
    let Some(operations) = indicator.operations() else {
        return vec!["the operations indicator shows the work of no application".to_owned()];
    };
    let work = operations.start(TITLE, Scope::View);
    work.progress(FRACTION);
    let shown = || {
        operations
            .model()
            .iter::<Operation>()
            .flatten()
            .any(|operation| operation == work)
    };
    wait::until("the indicator shows the check's work", shown);
    let found = layout::fits(window, width, height);
    work.finish();
    wait::until("the indicator no longer shows the check's work", || {
        !shown()
    });
    found
}

/// Runs the main context until the operations indicator of `window` shows
/// no work that has ended, the liveness bound at most: the state a
/// window's picture is of. Work of the window's own -- an archive opened, a
/// folder read, a copy -- shows once it has run for the kit's `DELAY` and
/// stays its `LINGER` after it ends, so that a picture taken as soon as the
/// work ends shows it only where the machine is slow (2026-12-30, the
/// flakes stage's starved row: the Archive Manager's opened archive drawn
/// with "Loading" ended at the sidebar's bottom, 726 pixels unlike its
/// reference). The wait is on the indicator's own list, which the linger's
/// end changes; work that still runs is left shown, for a test that draws
/// it. Returns at once for a window without an indicator, or where none
/// shows ended work.
///
/// # Panics
///
/// Where ended work is still shown at the liveness bound, as
/// [`wait::until`] fails a test.
#[track_caller]
pub fn settled(window: &impl IsA<gtk::Window>) {
    let window = window.as_ref();
    let indicators = all::<Indicator>(window).into_iter();
    for operations in indicators.filter_map(|indicator| indicator.operations()) {
        let shown = operations.model();
        wait::until(
            "the work that ended leaves the operations indicator",
            || {
                shown
                    .iter::<Operation>()
                    .flatten()
                    .all(|operation| operation.running())
            },
        );
    }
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
