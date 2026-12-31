// SPDX-License-Identifier: Apache-2.0

//! The path bar: a location's crumbs, the location as text, or a search of
//! the location and below it, one at a time, with the search's toggle at
//! its end -- GNOME Files's header (`nautilus-toolbar.blp`: a stack of the
//! path bar, the location entry and the search), drawn of GTK's widgets.
//!
//! The app owns where it is: a crumb clicked and a location typed are
//! asked of it by [`navigate`](PathBar::connect_navigate), and it sets
//! [`location`](PathBar::set_location) itself once it went there. What is
//! searched is [`query`](PathBar::set_query), which the app binds to its
//! `ViewModel`.
//!
//! A crumb has a context menu where the app gives the bar one
//! ([`menu-model`](PathBar::set_menu_model)): on a secondary click, a long
//! press, the Menu key and Shift+F10, as GNOME Files's path bar has its
//! buttons'. The app hears which crumb's location the menu is for by
//! [`setup-menu`](PathBar::connect_setup_menu), before it opens, and that
//! it is for none once it has closed, as the kit's sidebar says its
//! items'.

mod imp;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

/// What the path bar shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosKitPathBarMode")]
pub enum Mode {
    /// The location's crumbs.
    #[default]
    #[enum_value(nick = "path")]
    Path,
    /// The location as text, to be edited.
    #[enum_value(nick = "location")]
    Location,
    /// A search of the location and below it.
    #[enum_value(nick = "search")]
    Search,
}

impl Mode {
    /// The name of the template's stack page the mode shows.
    const fn page(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Location => "location",
            Self::Search => "search",
        }
    }
}

glib::wrapper! {
    /// An app of locations' path bar, which becomes its search (R23.4).
    pub struct PathBar(ObjectSubclass<imp::PathBar>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Default for PathBar {
    fn default() -> Self {
        Self::new()
    }
}

impl PathBar {
    /// A path bar at the root, showing the crumbs.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Searches: the search entry shown and focused, what it holds
    /// selected, so that typing replaces it. The app's `Ctrl+F` calls it.
    pub fn search(&self) {
        self.set_mode(Mode::Search);
        let entry = &self.imp().search_entry;
        entry.grab_focus();
        entry.select_region(0, -1);
    }

    /// Goes on with the search the bar shows: the search entry shown and
    /// focused, the cursor after what it holds and nothing selected, so
    /// that what the person types next refines it -- for a search another
    /// place began, as the desktop shell's "search in Files" begins one
    /// (the review of the block searchfocus, finding 4).
    pub fn search_on(&self) {
        self.set_mode(Mode::Search);
        let entry = &self.imp().search_entry;
        entry.grab_focus();
        entry.set_position(-1);
    }

    /// Edits the location as text: the location entry shown and focused,
    /// all of it selected. The app's `Ctrl+L` calls it.
    pub fn edit_location(&self) {
        self.set_mode(Mode::Location);
        let entry = &self.imp().location_entry;
        entry.grab_focus();
        entry.select_region(0, -1);
    }

    /// Returns to the crumbs, the search ended: [`query`](Self::query)
    /// is empty. Escape in either entry calls it. Where one of its entries
    /// had the focus, the focus goes to the content its typing comes from
    /// ([`set_key_capture_widget`](Self::set_key_capture_widget)), as GNOME
    /// Files returns it to its view, rather than to nowhere with the entry.
    pub fn leave(&self) {
        let focused = self
            .root()
            .and_then(|root| root.focus())
            .is_some_and(|focus| focus.is_ancestor(self));
        let content = self
            .imp()
            .search_entry
            .key_capture_widget()
            .filter(|_| focused);
        self.set_mode(Mode::Path);
        self.set_query("");
        if let Some(content) = content {
            content.grab_focus();
        }
    }

    /// Searches what is typed while `widget` -- the app's content -- has
    /// the focus, by `GtkSearchEntry`'s own key capture: the first key
    /// typed there shows the search with it, the cursor after it. None
    /// stops it.
    pub fn set_key_capture_widget(&self, widget: Option<&impl IsA<gtk::Widget>>) {
        self.imp().search_entry.set_key_capture_widget(widget);
    }

    /// Calls `handler` with the location a person asks for -- a crumb's,
    /// `/` for the root's, or the text typed in the location entry -- which
    /// answers whether the app went there. Where it did, the path bar
    /// returns to the crumbs; where it did not, the location entry stays,
    /// marked as an error until it is edited. A path bar nobody handles
    /// goes nowhere.
    pub fn connect_navigate(
        &self,
        handler: impl Fn(&Self, &str) -> bool + 'static,
    ) -> glib::SignalHandlerId {
        self.connect_closure(
            "navigate",
            false,
            glib::closure_local!(move |bar: &Self, location: String| handler(bar, &location)),
        )
    }

    /// Calls `setup_menu` with the location of the crumb whose context
    /// menu is about to open, and with none once it has closed and what it
    /// did is done.
    pub fn connect_setup_menu(
        &self,
        setup_menu: impl Fn(&Self, Option<&str>) + 'static,
    ) -> glib::SignalHandlerId {
        self.connect_closure(
            "setup-menu",
            false,
            glib::closure_local!(move |bar: &Self, location: Option<String>| {
                setup_menu(bar, location.as_deref());
            }),
        )
    }
}

/// The crumbs of `location` after the root's: each component's name and
/// the location it stands for, `/` and the names up to it joined by `/`.
/// Empty components -- a trailing slash, two slashes in a row, the root
/// alone -- are no crumb, and a location without its leading slash is read
/// from the root all the same.
fn crumbs(location: &str) -> Vec<(&str, String)> {
    let mut reached = String::new();
    location
        .split('/')
        .filter(|name| !name.is_empty())
        .map(|name| {
            reached.push('/');
            reached.push_str(name);
            (name, reached.clone())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Mode, crumbs};

    /// A location and the crumbs it has after the root's.
    const CASES: [(&str, &[(&str, &str)]); 9] = [
        ("/", &[]),
        ("", &[]),
        ("//", &[]),
        ("/docs", &[("docs", "/docs")]),
        ("/docs/", &[("docs", "/docs")]),
        (
            "/docs/guide/intro.txt",
            &[
                ("docs", "/docs"),
                ("guide", "/docs/guide"),
                ("intro.txt", "/docs/guide/intro.txt"),
            ],
        ),
        ("docs/guide", &[("docs", "/docs"), ("guide", "/docs/guide")]),
        (
            "/docs//guide",
            &[("docs", "/docs"), ("guide", "/docs/guide")],
        ),
        (
            "/\u{e4}rger/ \u{fc}ber ",
            &[
                ("\u{e4}rger", "/\u{e4}rger"),
                (" \u{fc}ber ", "/\u{e4}rger/ \u{fc}ber "),
            ],
        ),
    ];

    #[test]
    fn a_location_s_components_are_its_crumbs() {
        for (location, expected) in CASES {
            let found = crumbs(location);
            let found: Vec<(&str, &str)> = found
                .iter()
                .map(|(name, reached)| (*name, reached.as_str()))
                .collect();
            assert_eq!(found, expected, "{location:?}");
        }
    }

    #[test]
    fn each_crumb_s_location_is_the_one_before_and_its_name() {
        // What every crumb of every case holds: the crumb before's location
        // ("" before the first), a slash, the crumb's name; no name holds a
        // slash or is empty.
        for (location, _) in CASES {
            let mut before = String::new();
            for (name, reached) in crumbs(location) {
                assert!(!name.is_empty() && !name.contains('/'), "{location:?}");
                assert_eq!(reached, format!("{before}/{name}"), "{location:?}");
                before = reached;
            }
        }
    }

    #[test]
    fn each_mode_shows_its_own_page() {
        assert_eq!(
            [Mode::Path, Mode::Location, Mode::Search].map(Mode::page),
            ["path", "location", "search"]
        );
        assert_eq!(Mode::default(), Mode::Path);
    }
}
