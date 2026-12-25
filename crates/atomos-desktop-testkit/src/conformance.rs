// SPDX-License-Identifier: Apache-2.0

//! An app held to the rulebook's interaction patterns (§23) in one call,
//! which every app's window tests make -- the contract stage of
//! `ci/legacy.sh` fails an app whose tests do not -- so that no app picks
//! the checks it passes:
//!
//! - its main window's primary [`menu`];
//! - its key table against the common keys its program gives
//!   (`Program::common_keys`, [`keys`]);
//! - the widths its templates' breakpoints name, and no breakpoint made in
//!   its code ([`layout`]);
//! - its page of the [`manual`];
//! - its long work's [`operations`] indicator, and in an app of locations
//!   its path bar ([`location`]);
//! - the one [`motion`] of every stack and revealer in its main window, and
//!   none of its templates or code giving one of its own;
//! - its [`activation`]: its desktop entry and its application as every
//!   launcher reaches them on the bus;
//! - its window at the smallest size, 360 by 294, with nothing GTK warns
//!   of, and its [`sidebar`] there, collapsed;
//! - its window made in the two [`pseudolocale`]s first, nothing cut, no
//!   message left in English, and laid out mirrored from right to left;
//! - and, last, as they change the window's state, the [`properties`] its
//!   live objects declare, each change told (R6.6).
//!
//! An app whose departure waits for a later step asserts the exact list
//! this returns, and says why beside it.

use std::path::Path;

use atomos_desktop_kit::layout::{CONDITIONS, MINIMUM_HEIGHT, MINIMUM_WIDTH};
use atomos_desktop_kit::program::Program;
use gtk::prelude::*;

use crate::{
    activation, keys, layout, location, manual, menu, motion, operations, properties, pseudolocale,
    sidebar,
};

/// What breaks the rulebook in the app `program` describes: `application`
/// made of it, `made` what makes its main window as it first opens, and
/// `crate_directory` its crate's (`env!("CARGO_MANIFEST_DIR")`), under
/// which its templates are `data/ui`, its code `src` and its translations'
/// template `po`, and two levels above which the manual's sources are
/// `manual/src`. One sentence each; empty where nothing does.
///
/// The window is made first in each [`pseudolocale`], each drawing closed
/// before the next is made -- an app that holds a device holds it for one
/// window at a time -- and then once more for every other check; that
/// window is returned with what they found, left at the smallest size.
#[must_use]
pub fn violations<W: IsA<gtk::Window>>(
    program: &Program,
    application: &impl IsA<gtk::Application>,
    made: &dyn Fn() -> W,
    crate_directory: &Path,
) -> (W, Vec<String>) {
    let mut found = pseudolocale::violations(program.domain, crate_directory, &|| {
        made().upcast::<gtk::Window>()
    });
    let window = made();
    let window = &window;
    let table: Vec<keys::Row<'_>> = program
        .keys
        .iter()
        .map(|row| (row.action, row.keys))
        .collect();
    found.extend(menu::violations(window));
    found.extend(keys::violations(
        application,
        &table,
        &program.common_keys(),
    ));
    found.extend(layout::conditions(
        &crate_directory.join("data/ui"),
        &CONDITIONS,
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
    found.extend(location::violations(application, window));
    found.extend(activation::violations(
        program,
        application.as_ref().upcast_ref::<gtk::gio::Application>(),
        crate_directory,
    ));
    found.extend(layout::fits(window, MINIMUM_WIDTH, MINIMUM_HEIGHT));
    found.extend(sidebar::violations(window, true));
    found.extend(properties::violations(window));
    (window.clone(), found)
}
