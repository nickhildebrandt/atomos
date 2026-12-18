// SPDX-License-Identifier: Apache-2.0

//! What an app is, and the `adw::Application` made of it: the actions every
//! app of the atomos Desktop has, with the keys the GNOME HIG gives them,
//! and the app's stylesheet on every display it opens.

use adw::prelude::*;

use crate::{about, shortcuts, translation};

/// The upstream project an app ports, as its about dialog names it
/// (decision 0110).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    /// The project's name: `GNOME Calculator`.
    pub project: &'static str,
    /// The version ported: `51.1`.
    pub version: &'static str,
    /// Where the project lives.
    pub website: &'static str,
    /// Its copyright line, as upstream writes it.
    pub copyright: &'static str,
    /// Its licence.
    pub licence: gtk::License,
}

/// What an app is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Program {
    /// Its application identifier, under atomos's namespace (Q-417):
    /// `de.ts13.atomos.Calculator`. It names the app on the bus, its
    /// settings' schema, its desktop file and its icon.
    pub identifier: &'static str,
    /// Its name, untranslated: a message of its domain (`Calculator`).
    pub name: &'static str,
    /// One sentence of what it does, untranslated: a message of its domain.
    pub summary: &'static str,
    /// Its translation domain (`atomos-calculator`).
    pub domain: &'static str,
    /// Its stylesheet, compiled in: what libadwaita does not draw.
    pub stylesheet: &'static str,
    /// Its own licence.
    pub licence: gtk::License,
    /// What it ports.
    pub origin: Origin,
}

/// Where the C library finds an app's translations in an image: its default
/// directory, said so that a test can name another.
pub const LOCALE_DIRECTORY: &str = "/usr/share/locale";

/// The keys every app gives its common actions (the GNOME HIG, "Keyboard"):
/// quit, close the window, show the shortcuts.
pub const COMMON_KEYS: [(&str, &str); 3] = [
    ("app.quit", "<Control>q"),
    ("window.close", "<Control>w"),
    ("app.shortcuts", "<Control>question"),
];

/// The application of `program`, with the actions every app has --
/// `app.quit`, `app.about`, `app.shortcuts` (showing `sections`) and GTK's
/// own `window.close` -- and their keys, and the program's stylesheet put on
/// the display when it starts. The program's window is its own to make, in
/// `activate`.
#[must_use]
pub fn application(
    program: &'static Program,
    flags: gio::ApplicationFlags,
    sections: fn() -> Vec<shortcuts::Section>,
) -> adw::Application {
    let application = adw::Application::builder()
        .application_id(program.identifier)
        .flags(flags)
        .build();
    let quit = gio::ActionEntry::builder("quit")
        .activate(|application: &adw::Application, _, _| application.quit())
        .build();
    let about = gio::ActionEntry::builder("about")
        .activate(move |application: &adw::Application, _, _| {
            about::dialog(program).present(application.active_window().as_ref());
        })
        .build();
    let keys = gio::ActionEntry::builder("shortcuts")
        .activate(move |application: &adw::Application, _, _| {
            let title = translation::text(program.domain, translation::SHORTCUTS);
            shortcuts::dialog(&title, &sections(), application)
                .present(application.active_window().as_ref());
        })
        .build();
    application.add_action_entries([quit, about, keys]);
    for (action, key) in COMMON_KEYS {
        application.set_accels_for_action(action, &[key]);
    }
    application.connect_startup(move |_| styled(program));
    application
}

/// The kit's own stylesheet: what the widgets it draws need of libadwaita
/// 1.7 that libadwaita styles only inside a deprecated widget.
pub const STYLESHEET: &str = include_str!("../data/kit.css");

/// The kit's stylesheet and then the program's put on every display the
/// program has open -- the one GTK opened when it started -- above
/// libadwaita's and below the user's.
pub fn styled(program: &Program) {
    let provider = gtk::CssProvider::new();
    provider.load_from_string(&format!("{STYLESHEET}\n{}", program.stylesheet));
    for display in gtk::gdk::DisplayManager::get().list_displays() {
        gtk::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}
