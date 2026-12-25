// SPDX-License-Identifier: GPL-3.0-or-later

//! The dock's items: every app, as the atomos Desktop has no app grid (the
//! owner, 2026-12-20) -- the person's favourites first, in their order, then
//! every other app by its name, then the running windows of no installed
//! app.
//!
//! gnome-shell's dash (`js/ui/dash.js`, `_redisplay`, main at 9f080c59)
//! showed the favourites (`org.gnome.shell favorite-apps`), then the
//! running apps that are no favourite, and left the rest to the app grid
//! (`js/ui/appDisplay.js`, sorted by name with `localeCompare`). Here the
//! grid's apps join the dash after the favourites, by their names in the
//! desktop's one order of names ([`atomos_matching::compare_names`],
//! decision 0205) where the grid had the language's collation; a running
//! app is marked by its dot, as in the dash, and not moved.
//!
//! A window's application is matched to a desktop entry as gnome-shell's
//! `ShellWindowTracker` does first: the window's app identifier with
//! `.desktop` added is the entry's desktop identifier.

use atomos_matching::compare_names;

use crate::desktop::Desktop;
use crate::launcher::{Entry, Launchers};

/// An app installed: its desktop identifier and its name in the person's
/// language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    /// Its desktop identifier, `org.gnome.Calculator.desktop`.
    pub id: String,
    /// Its name as shown.
    pub name: String,
}

/// One item of the dock.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    /// The desktop identifier where the app is installed, else the running
    /// window's app identifier.
    pub id: String,
    /// Whether a desktop entry is behind it.
    pub installed: bool,
    /// Its name: the entry's, or the app identifier of a window without
    /// one.
    pub name: String,
    /// Whether a window of it is open.
    pub running: bool,
    /// Whether the window with the focus is one of its.
    pub focused: bool,
    /// What it reported through the launcher API.
    pub entry: Entry,
}

/// The window's app identifier an entry's desktop identifier stands for:
/// the identifier without its `.desktop`.
#[must_use]
pub fn app_id(desktop_id: &str) -> &str {
    desktop_id.strip_suffix(".desktop").unwrap_or(desktop_id)
}

/// The dock's items from the apps installed, the favourites' desktop
/// identifiers, the desktop's windows and the launcher entries.
///
/// A favourite that is not installed is left out, as the dash leaves out a
/// favourite whose app is gone; one named twice is shown once.
#[must_use]
pub fn items(
    installed: &[App],
    favourites: &[String],
    desktop: &Desktop,
    launchers: &Launchers,
) -> Vec<Item> {
    let mut first: Vec<&App> = Vec::new();
    for favourite in favourites {
        if let Some(app) = installed.iter().find(|app| &app.id == favourite)
            && !first.iter().any(|known| known.id == app.id)
        {
            first.push(app);
        }
    }
    let mut rest: Vec<&App> = installed
        .iter()
        .filter(|app| !first.iter().any(|known| known.id == app.id))
        .collect();
    rest.sort_by(|one, other| {
        compare_names(&one.name, &other.name).then_with(|| one.id.cmp(&other.id))
    });
    let focused = desktop.focused_application();
    let mut items: Vec<Item> = first
        .into_iter()
        .chain(rest)
        .map(|app| {
            let id = app_id(&app.id);
            Item {
                id: app.id.clone(),
                installed: true,
                name: app.name.clone(),
                running: desktop.is_running(id),
                focused: focused == Some(id),
                entry: launchers.entry(&app.id),
            }
        })
        .collect();
    for running in desktop.applications() {
        if !installed.iter().any(|app| app_id(&app.id) == running) {
            items.push(Item {
                id: running.to_owned(),
                installed: false,
                name: running.to_owned(),
                running: true,
                focused: focused == Some(running),
                entry: Entry::default(),
            });
        }
    }
    items
}

#[cfg(test)]
mod tests {
    use super::{App, Item, app_id, items};
    use crate::desktop::{Client, Event};
    use crate::launcher::{Heard, Identity, Launchers, Value};

    fn app(id: &str, name: &str) -> App {
        App {
            id: id.to_owned(),
            name: name.to_owned(),
        }
    }

    fn desktop(windows: &[(u32, &str)], focus: u32) -> Client {
        let mut client = Client::new();
        for (window, app_id) in windows {
            client
                .receive(Event::Window {
                    window: *window,
                    app_id: (*app_id).to_owned(),
                    title: String::new(),
                    workspace: 0,
                })
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        client
            .receive(Event::Focus { window: focus })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let _ = client.done();
        client
    }

    fn named(items: &[Item]) -> Vec<(&str, bool, bool)> {
        items
            .iter()
            .map(|item| (item.name.as_str(), item.running, item.focused))
            .collect()
    }

    #[test]
    fn favourites_first_then_every_app_by_name_then_windows_of_no_app() {
        let installed = [
            app("org.gnome.Nautilus.desktop", "Files"),
            app("de.ts13.atomos.Clocks.desktop", "Clocks"),
            app("de.ts13.atomos.Calculator.desktop", "calculator"),
            app("b.desktop", "Same"),
            app("a.desktop", "Same"),
        ];
        let favourites = [
            "org.gnome.Nautilus.desktop".to_owned(),
            "gone.desktop".to_owned(),
            "org.gnome.Nautilus.desktop".to_owned(),
        ];
        let client = desktop(&[(1, "de.ts13.atomos.Clocks"), (2, "xterm"), (3, "")], 2);
        let mut launchers = Launchers::new();
        assert_eq!(
            launchers.heard(
                ":1.42",
                "application://de.ts13.atomos.Clocks.desktop",
                &[
                    ("progress", Value::Double(0.5)),
                    ("progress-visible", Value::Boolean(true)),
                ],
            ),
            Heard::Ask
        );
        assert_eq!(
            launchers.told(":1.42", Identity::App("de.ts13.atomos.Clocks".to_owned())),
            [Ok("de.ts13.atomos.Clocks.desktop".to_owned())]
        );
        let shown = items(&installed, &favourites, client.desktop(), &launchers);
        assert_eq!(
            named(&shown),
            vec![
                ("Files", false, false),
                ("calculator", false, false),
                ("Clocks", true, false),
                ("Same", false, false),
                ("Same", false, false),
                ("xterm", true, true),
            ]
        );
        assert_eq!(shown[3].id, "a.desktop");
        assert_eq!(shown[2].entry.progress(), Some(0.5));
        assert!(shown[2].installed && !shown[5].installed);
    }

    /// Verifies: R23.4. Technique: partition. Oracle: specification (the
    /// one order of names, decision 0205).
    #[test]
    fn the_apps_are_in_the_desktops_one_order_of_names() {
        let installed = [
            app("ten.desktop", "Player 10"),
            app("two.desktop", "Player 2"),
            app("e.desktop", "\u{C9}diteur"),
            app("d.desktop", "editor"),
            app("f.desktop", "Fichiers"),
        ];
        let shown = items(&installed, &[], Client::new().desktop(), &Launchers::new());
        let names: Vec<&str> = shown.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "\u{C9}diteur",
                "editor",
                "Fichiers",
                "Player 2",
                "Player 10"
            ]
        );
    }

    #[test]
    fn the_focused_installed_app_is_marked() {
        let client = desktop(&[(1, "a")], 1);
        let shown = items(
            &[app("a.desktop", "A")],
            &[],
            client.desktop(),
            &Launchers::new(),
        );
        assert_eq!(named(&shown), vec![("A", true, true)]);
        assert_eq!(app_id("a.desktop"), "a");
        assert_eq!(app_id("a"), "a");
    }
}
