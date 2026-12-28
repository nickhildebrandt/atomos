// SPDX-License-Identifier: Apache-2.0

//! GDK's value transformations in a process of its own: not there before
//! the kit makes an application, there once it has, and the GTK that runs
//! of the series the list was read from. One test, since the table is the
//! process's; nothing but the application's making names a GDK type, so
//! that what the test finds is what the kit registered.

#[path = "common/line.rs"]
mod line;

use atomos_attribution::{Licence, Origin, Point, Upstream};
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::program::{self, Keyboard, Program, WindowState};

/// A program of the kit's, made and never run.
static PROGRAM: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Transformations"),
    name: "Kit Test",
    summary: "Tests the kit",
    about: Label::new("_About Kit Test"),
    domain: "atomos-kit-test",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        upstream: Upstream {
            title: "Upstream",
            point: Point::Release("1.0"),
            licence: Licence::Gpl2OrLater,
        },
        copyright: "Copyright The Upstream Authors",
        authors: &["First Author"],
    },
    sources: &[],
    manual: "desktop/kit-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
    command_line: &line::LINE,
};

/// The transformations GDK registers as its types are first used, by the
/// names of the types each goes from and to (`gdkpaintable.c`,
/// `gdkrectangle.c`; measurement 0347).
const TRANSFORMATIONS: [(&str, &str); 3] = [
    ("GObject", "GdkPaintable"),
    ("CairoRectangleInt", "GdkRectangle"),
    ("GdkRectangle", "CairoRectangleInt"),
];

/// Whether a value of the type named `from` transforms into one of the
/// type named `to`: not where either type is not registered yet.
fn transformable(from: &str, to: &str) -> bool {
    match (glib::Type::from_name(from), glib::Type::from_name(to)) {
        (Some(from), Some(to)) => glib::Value::type_transformable(from, to),
        _ => false,
    }
}

/// Verifies: R12.4. Technique: state transition -- the table read before
/// the kit makes an application and after. Oracle: specification -- GDK's
/// three transformations of the list are absent before and present after,
/// read by the types' names alone, and GTK's series is the list's.
#[test]
fn gdk_s_value_transformations_are_registered_as_the_application_is_made() {
    for (from, to) in TRANSFORMATIONS {
        assert!(!transformable(from, to), "{from} to {to} before");
    }
    let _application = program::application(&PROGRAM, gio::ApplicationFlags::empty());
    for (from, to) in TRANSFORMATIONS {
        assert!(transformable(from, to), "{from} to {to} after");
    }
    assert_eq!(
        (gtk::major_version(), gtk::minor_version()),
        program::TRANSFORMATIONS_READ_FROM
    );
}
