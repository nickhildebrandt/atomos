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
//!   of, without and with work shown in its operations indicator, and its
//!   [`sidebar`] there, collapsed;
//! - its window made in the two [`pseudolocale`]s first, nothing cut, no
//!   message left in English, and laid out mirrored from right to left;
//! - and, last, as they change the window's state, the [`properties`] its
//!   live objects declare, each change told (R6.6).
//!
//! An app whose departure waits for a later step asserts the exact list
//! this returns, and says why beside it.
//!
//! Its second call, [`every_language`], which every app's window tests
//! make as well -- the contract stage asks it as it asks the first -- holds
//! the app's main views at the smallest size in each language it ships:
//! words differ in length from language to language, and a row of them
//! that fits in English may be wider than the window in another (R23.7).

use std::path::Path;

use atomos_desktop_kit::program::{LOCALE_DIRECTORY, Program};
use atomos_desktop_kit::{shortcuts, translation};
use atomos_layout::{Breakpoint, MINIMUM_SIZE};
use gtk::prelude::*;

use crate::{
    activation, command_line, keys, label, layout, location, manual, menu, motion, operations,
    properties, pseudolocale, sidebar, translations, utility_pane,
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
    let whole = shortcuts::table(program);
    let table: Vec<keys::Row<'_>> = whole
        .iter()
        .map(|row| (row.accelerated(), row.keys))
        .collect();
    found.extend(menu::violations(window));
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
    found.extend(operations::fits_while_working(
        window,
        MINIMUM_SIZE.width,
        MINIMUM_SIZE.height,
    ));
    found.extend(sidebar::violations(window, true));
    found.extend(properties::violations(window));
    (window.clone(), found)
}

/// A view of an app as [`every_language`] takes it where its views are
/// made in different ways: the view's name, and what makes its window.
pub type View<'a, W> = (&'a str, &'a dyn Fn() -> W);

/// What breaks the rulebook's smallest size in the languages the app
/// `program` describes ships -- those its crate's `po/LINGUAS` names under
/// `crate_directory` (`env!("CARGO_MANIFEST_DIR")`), in its order: for
/// each, its catalogue compiled under `under` (the test's
/// `CARGO_TARGET_TMPDIR`, §5d rule 31) and bound to the program's domain,
/// each of `views`, a view's name and what makes its window, is made,
/// given 360 by 294 ([`layout::fits`]) and destroyed before the next is
/// made, so that no two windows of the app share what they show. A view
/// is the app's window as a person meets it, its long work over: the
/// indicator's own mode is [`violations`]'. One sentence each, the
/// language and the view before it, once however often GTK warned of it,
/// and without the addresses of the objects a warning names, which differ
/// from run to run; no view given, a list or a catalogue that cannot be
/// read, or a binding refused, said as well. The program's domain is bound to the
/// image's catalogues again at the end.
#[must_use]
pub fn every_language<W: IsA<gtk::Window>, F: Fn() -> W>(
    program: &Program,
    crate_directory: &Path,
    under: &Path,
    views: &[(&str, F)],
) -> Vec<String> {
    if views.is_empty() {
        return vec!["no view was given: name the app's main views".to_owned()];
    }
    let po = crate_directory.join("po");
    let languages = match translations::shipped(&po) {
        Ok(languages) => languages,
        Err(error) => return vec![atomos_error::said(&error)],
    };
    let mut found = Vec::new();
    for language in &languages {
        let path = po.join(format!("{language}.po"));
        let compiled = match translations::compiled(&path, program.domain, under) {
            Ok(compiled) => compiled,
            Err(error) => {
                found.push(format!("{language}: {}", atomos_error::said(&error)));
                continue;
            }
        };
        if let Err(error) = translation::bind(program.domain, compiled.path()) {
            found.push(format!("{language}: {}", atomos_error::said(&error)));
            continue;
        }
        for (view, made) in views {
            let window = made();
            for broken in layout::fits(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height) {
                let said = format!("{language}, {view}: {}", without_addresses(&broken));
                if !found.contains(&said) {
                    found.push(said);
                }
            }
            window.destroy();
        }
    }
    found.extend(
        translation::bind(program.domain, Path::new(LOCALE_DIRECTORY))
            .err()
            .map(|error| format!("the image's catalogues: {}", atomos_error::said(&error))),
    );
    found
}

/// `warning` without the addresses of the objects it names, which differ
/// from run to run: a departure an app asserts is the same in each.
fn without_addresses(warning: &str) -> String {
    warning
        .split(' ')
        .filter(|word| {
            word.strip_prefix("0x").is_none_or(|digits| {
                digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        })
        .collect::<Vec<_>>()
        .join(" ")
}
