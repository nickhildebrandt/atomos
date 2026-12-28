// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell held to the rulebook's interaction patterns (§23) by the test
//! kit's one call, as every app's window tests are. The shell is no app: it
//! has no primary menu, no key table, no about dialog and no manual page of
//! its own yet, and its windows are the compositor's to size. The test
//! asserts the exact departures, each said beside it.

use std::path::Path;

use adw::prelude::*;
use atomos_attribution::{Licence, Origin, Point, Upstream};
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::program::{CLOSE_WINDOW, Keyboard, Program};
use atomos_desktop_testkit::conformance;
use atomos_desktop_testkit::harness::Test;
use atomos_shell::application;
use atomos_shell::messages::DOMAIN;

use crate::panel::panel;
use crate::{registered, state, test};

pub(crate) fn conformance_tests() -> Vec<Test> {
    vec![
        test(
            "conformance::the_shell_s_departures",
            the_shell_s_departures,
        ),
        test(
            "conformance::the_top_bar_at_its_narrowest_fits_in_every_shipped_language",
            every_language,
        ),
    ]
}

/// The shell described as the kit describes an app: what the checks read.
static PROGRAM: Program = Program {
    identifier: application::IDENTIFIER,
    name: "Shell",
    summary: "The top bar, the overview and the window switcher",
    about: Label::new(""),
    domain: DOMAIN,
    stylesheet: application::STYLESHEET,
    licence: Licence::Gpl3OrLater,
    origin: Origin {
        upstream: Upstream {
            title: "GNOME Shell",
            point: Point::Release("48.7"),
            licence: Licence::Gpl2OrLater,
        },
        copyright: "",
        authors: &[],
    },
    sources: &[],
    manual: "desktop/shell",
    preferences: None,
    close: CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
    command_line: &atomos_shell::command_line::COMMAND_LINE,
};

/// Verifies: R23.7. Technique: partition. Oracle: specification.
/// The top bar at 360 by 294 in every language the shell ships fits and
/// draws nothing GTK or libadwaita warns of (the test kit's
/// `conformance::every_language`), as it does in English among its
/// departures above, where the narrow check is none of them. Each bar's
/// state and clock are kept until the test ends.
fn every_language() {
    let kept = std::cell::RefCell::new(Vec::new());
    let bar = || {
        let (state, _) = state();
        let (panel, clock, calendar) = panel(&state);
        kept.borrow_mut().push((state, clock, calendar));
        panel
    };
    let found = conformance::every_language(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &[("the top bar", bar)],
    );
    assert_eq!(found, Vec::<String>::new());
}

fn the_shell_s_departures() {
    let (state, _) = state();
    // Each panel made keeps its clock and calendar until the check ends.
    let kept = std::cell::RefCell::new(Vec::new());
    let made = || {
        let (panel, clock, calendar) = panel(&state);
        kept.borrow_mut().push((clock, calendar));
        panel
    };
    let (panel, found) = conformance::violations(
        &PROGRAM,
        &registered(),
        &made,
        Path::new(env!("CARGO_MANIFEST_DIR")),
    );
    panel.destroy();
    let no_entry = format!(
        "the app has no desktop entry {}: {}",
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("data/de.ts13.atomos.DesktopShell.desktop.in")
            .display(),
        atomos_error::said(&std::io::Error::from_raw_os_error(2))
    );
    assert_eq!(
        found,
        [
            // The top bar is gnome-shell's: its menus are the clock's date
            // menu and, later, the system menu, never an app's primary menu.
            "the window shows 0 primary menu buttons, and shows one",
            // The shell is no app a person quits, closes, asks for its keys
            // or its commands, or opens a manual page from: the compositor
            // starts it again when it ends (R22.38), and its keys -- Super,
            // Alt+Tab -- are the compositor's to bind.
            // The kit's common rows are every app's table's first; the
            // shell's application, no kit's, sets none of their keys.
            "app.shortcuts has the keys [], and the table says [\"<Control>question\"]",
            "app.commands has the keys [], and the table says [\"<Shift><Control>p\"]",
            "app.help has the keys [], and the table says [\"F1\"]",
            "window.close has the keys [], and the table says [\"<Control>w\"]",
            "app.quit has the keys [], and the table says [\"<Control>q\"]",
            // Nor is it an app a launcher starts (decision 0239): the
            // compositor starts it, apart from the session bus's names, and
            // no desktop entry offers it in the dock or the search.
            "the application runs apart: it registers no name on the bus, and no launcher \
             reaches it",
            no_entry.as_str(),
            // Nor does an app's unit start it with the session bus's
            // switch: each component's unit names its role, the one word
            // its tree takes (`atomos_programs::SHELL_PARTS`).
            "--gapplication-service, the switch the app's unit starts it with: the tree \
             refuses it: unrecognized option '--gapplication-service'",
        ]
    );
}
