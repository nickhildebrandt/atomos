// SPDX-License-Identifier: Apache-2.0

//! An app held to the rulebook's interaction patterns (§23) in one call,
//! which every app's window tests make -- the contract stage of
//! `ci/legacy.sh` fails an app whose tests do not -- so that no app picks
//! the checks it passes:
//!
//! - its main window's primary [`menu`];
//! - every command's [`label`] its interface definitions declare and its
//!   main window holds, and every entry of every menu either names;
//! - its whole key table, the kit's common rows and its own
//!   (`shortcuts::table`, [`keys`]);
//! - the widths its templates' breakpoints name, and no breakpoint made in
//!   its code ([`layout`]);
//! - its page of the [`manual`];
//! - its long work's [`operations`] indicator, and in an app of locations
//!   its path bar ([`location`]);
//! - its panes beside the content, each the kit's utility pane or a split
//!   view of the kit's sidebar ([`utility_pane`]);
//! - the one [`motion`] of every stack and revealer in its main window, and
//!   none of its templates or code giving one of its own;
//! - its [`activation`]: its desktop entry and its application as every
//!   launcher reaches them on the bus;
//! - its [`command_line`]: every start line of its desktop entry and its
//!   D-Bus service files read by its tree;
//! - its window at the smallest size, 360 by 294, with nothing GTK warns
//!   of, and its [`sidebar`] there, collapsed;
//! - and, last, as they change the window's state, the [`properties`] its
//!   live objects declare, each change told (R6.6).
//!
//! An app whose departure waits for a later step asserts the exact list
//! this returns, and says why beside it.

use std::path::Path;

use atomos_desktop_kit::program::Program;
use atomos_desktop_kit::shortcuts;
use atomos_layout::{Breakpoint, MINIMUM_SIZE};
use gtk::prelude::*;

use crate::{
    activation, command_line, keys, label, layout, location, manual, menu, motion, operations,
    properties, sidebar, utility_pane,
};

/// What breaks the rulebook in the app `program` describes: `application`
/// made of it, `window` its main window as it first opens, and
/// `crate_directory` its crate's (`env!("CARGO_MANIFEST_DIR")`), under
/// which its templates are `data/ui` and its code `src`, and two levels
/// above which the manual's sources are `manual/src`. One sentence each;
/// empty where nothing does. The window is left at the smallest size.
#[must_use]
pub fn violations(
    program: &Program,
    application: &impl IsA<gtk::Application>,
    window: &impl IsA<gtk::Window>,
    crate_directory: &Path,
) -> Vec<String> {
    let whole = shortcuts::table(program);
    let table: Vec<keys::Row<'_>> = whole
        .iter()
        .map(|row| (row.accelerated(), row.keys))
        .collect();
    let mut found = menu::violations(window);
    found.extend(label::declared(&crate_directory.join("data/ui")));
    found.extend(label::violations(window));
    found.extend(keys::violations(application, &table));
    found.extend(layout::conditions(
        &crate_directory.join("data/ui"),
        &Breakpoint::ALL,
    ));
    found.extend(layout::coded(&crate_directory.join("src")));
    found.extend(manual::missing(
        &crate_directory.join("../../manual/src"),
        program.manual,
    ));
    found.extend(motion::templates(&crate_directory.join("data/ui")));
    found.extend(motion::coded(&crate_directory.join("src")));
    found.extend(motion::declared(
        &crate_directory.join("data/ui"),
        &crate_directory.join("src"),
    ));
    found.extend(motion::violations(window.upcast_ref::<gtk::Window>()));
    found.extend(operations::violations(window));
    found.extend(utility_pane::violations(window));
    found.extend(location::violations(application, window));
    found.extend(activation::violations(
        program,
        application.as_ref().upcast_ref::<gtk::gio::Application>(),
        crate_directory,
    ));
    found.extend(command_line::unread(program.command_line, crate_directory));
    found.extend(command_line::unserved(program.command_line));
    found.extend(layout::fits(
        window,
        MINIMUM_SIZE.width,
        MINIMUM_SIZE.height,
    ));
    found.extend(sidebar::violations(window, true));
    found.extend(properties::violations(window));
    found
}
