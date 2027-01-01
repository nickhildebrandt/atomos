// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/dash.js`, `js/ui/appDisplay.js`; ported to Rust without a
//! screen, every app in one fixed order by name, no favourites.
//!
//! The dock's items: every app, as the atomos Desktop has no app grid (the
//! owner, 2026-12-20), in one fixed order -- every app by its name, then the
//! running windows of no installed app. The order is the same for every
//! person and is neither changed nor pinned by one (D-20261224-1450-2,
//! 2026-12-24 14:50): a name is found where the alphabet puts it, and nothing moves
//! because an app was used or started.
//!
//! gnome-shell's dash (`js/ui/dash.js`, `_redisplay`)
//! showed the favourites (`org.gnome.shell favorite-apps`), then the
//! running apps that are no favourite, and left the rest to the app grid
//! (`js/ui/appDisplay.js`, sorted by name with `localeCompare`). Here the
//! grid's order is the dock's, with no favourites before it; a running app
//! is marked by its dot, as in the dash, and not moved. Names are compared
//! in the desktop's one order of names ([`atomos_matching::compare_names`],
//! decision 0205), so that a name beginning with an A umlaut stands among
//! the a's in every language, as `localeCompare` puts it, and a number in a
//! name by its value.
//!
//! A window's application is matched to a desktop entry as gnome-shell's
//! `ShellWindowTracker` does first: the window's app identifier with
//! `.desktop` added is the entry's desktop identifier. That identifier is
//! the app whose unit the window's client ran in, as the compositor tells
//! it, never the one the window set.
//!
//! After the apps come the programs: the windows of no app's unit -- a
//! program started from a terminal, as gnome-shell's window tracker shows a
//! window it finds no app of -- each program's windows together, by the
//! process the compositor says made them, under the neutral program's
//! icon. A program's row is named by its newest window's own title, which
//! proves nothing: it is never an installed app's name, icon or place,
//! whatever the window claims, and it raises its window by its number,
//! never an app by its name.

use atomos_matching::compare_names;

use crate::desktop::{Desktop, Program};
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
#[expect(
    clippy::struct_excessive_bools,
    reason = "four facts the dock shows of an app, each independent of the others -- an app of several windows is running, focused and wanting attention at once -- so no state of one enum stands for them"
)]
pub struct Item {
    /// The desktop identifier where the app is installed, else the running
    /// window's app identifier; a program's, `program:<number>`, or
    /// `window:<number>` for a window alone, which no app identifier is.
    pub id: String,
    /// Whether a desktop entry is behind it.
    pub installed: bool,
    /// Its name: the entry's, the app identifier of a window without one,
    /// or a program's newest window's title.
    pub name: String,
    /// Whether a window of it is open.
    pub running: bool,
    /// Whether the window with the focus is one of its.
    pub focused: bool,
    /// Whether a window of it wants the person's attention: shown without
    /// the focus on no ground of the focus's (the rulebook's R22.88), so
    /// that the person sees which app showed a window and turns to it.
    pub attention: bool,
    /// The window a program's row raises, by its number: its focused one,
    /// else its newest; 0 for an app's, which is raised by its name.
    pub window: u32,
    /// What it reported through the launcher API.
    pub entry: Entry,
}

impl Item {
    /// Whether it is marked as asking for the person: its app said it is
    /// urgent through the launcher API, or a window of it wants the
    /// person's attention.
    #[must_use]
    pub const fn urgent(&self) -> bool {
        self.entry.urgent() || self.attention
    }
}

/// The window's app identifier an entry's desktop identifier stands for:
/// the identifier without its `.desktop`.
#[must_use]
pub fn app_id(desktop_id: &str) -> &str {
    desktop_id.strip_suffix(".desktop").unwrap_or(desktop_id)
}

/// The dock's items from the apps installed, the desktop's windows and
/// the launcher entries: every app in the one order of names, then by its
/// identifier, so that two of one name keep one order; then the running
/// windows of no installed app.
#[must_use]
pub fn items(installed: &[App], desktop: &Desktop, launchers: &Launchers) -> Vec<Item> {
    let mut apps: Vec<&App> = installed.iter().collect();
    apps.sort_by(|one, other| {
        compare_names(&one.name, &other.name).then_with(|| one.id.cmp(&other.id))
    });
    let focused = desktop.focused_application();
    let mut items: Vec<Item> = apps
        .into_iter()
        .map(|app| {
            let id = app_id(&app.id);
            Item {
                id: app.id.clone(),
                installed: true,
                name: app.name.clone(),
                running: desktop.is_running(id),
                focused: focused == Some(id),
                attention: desktop.wants_attention(id),
                window: 0,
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
                attention: desktop.wants_attention(running),
                window: 0,
                entry: Entry::default(),
            });
        }
    }
    items.extend(
        desktop
            .programs()
            .iter()
            .map(|program| program_item(desktop, program)),
    );
    items
}

/// The row of `program`, of `desktop`'s windows of no app.
fn program_item(desktop: &Desktop, program: &Program) -> Item {
    let windows = desktop.windows();
    let newest = program.windows.last().copied().unwrap_or_default();
    let focus = desktop
        .focus()
        .filter(|focus| program.windows.contains(focus));
    Item {
        id: if program.program == 0 {
            format!("window:{newest}")
        } else {
            format!("program:{}", program.program)
        },
        installed: false,
        name: windows
            .get(&newest)
            .map_or_default(|window| window.title.clone()),
        running: true,
        focused: focus.is_some(),
        attention: program
            .windows
            .iter()
            .any(|window| windows.get(window).is_some_and(|window| window.attention)),
        window: focus.unwrap_or(newest),
        entry: Entry::default(),
    }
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
                    attention: 0,
                    program: 0,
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
    fn every_app_in_the_one_order_of_names_then_windows_of_no_app() {
        let installed = [
            app("org.gnome.Nautilus.desktop", "Files"),
            app("de.ts13.atomos.Clocks.desktop", "Clocks"),
            app("de.ts13.atomos.Calculator.desktop", "calculator"),
            app("z.desktop", "\u{c4}rzte"),
            app("b.desktop", "Same"),
            app("a.desktop", "Same"),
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
        let shown = items(&installed, client.desktop(), &launchers);
        assert_eq!(
            named(&shown),
            vec![
                ("\u{c4}rzte", false, false),
                ("calculator", false, false),
                ("Clocks", true, false),
                ("Files", false, false),
                ("Same", false, false),
                ("Same", false, false),
                ("xterm", true, true),
                ("", true, false),
            ]
        );
        assert_eq!(shown[4].id, "a.desktop");
        assert_eq!(shown[2].entry.progress(), Some(0.5));
        assert!(shown[2].installed && !shown[6].installed);
    }

    /// Verifies: R23.4. Technique: partition. Oracle: specification (the
    /// one order of names, decision 0205).
    /// A number in a name stands by its value -- Player 2 before Player 10,
    /// where names folded alone put Player 10 first -- and a capital and an
    /// accent stand with their letter.
    #[test]
    fn the_apps_are_in_the_desktops_one_order_of_names() {
        let installed = [
            app("ten.desktop", "Player 10"),
            app("two.desktop", "Player 2"),
            app("e.desktop", "\u{C9}diteur"),
            app("d.desktop", "editor"),
            app("f.desktop", "Fichiers"),
        ];
        let shown = items(&installed, Client::new().desktop(), &Launchers::new());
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
            client.desktop(),
            &Launchers::new(),
        );
        assert_eq!(named(&shown), vec![("A", true, true)]);
        assert_eq!(app_id("a.desktop"), "a");
        assert_eq!(app_id("a"), "a");
    }

    #[test]
    fn an_app_whose_window_wants_attention_is_marked_urgent() {
        let mut client = desktop(&[(1, "a")], 1);
        for (window, app_id) in [(2, "b"), (3, "xterm")] {
            client
                .receive(Event::Window {
                    window,
                    app_id: app_id.to_owned(),
                    title: String::new(),
                    workspace: 0,
                    attention: 1,
                    program: 0,
                })
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let _ = client.done();
        let shown = items(
            &[app("a.desktop", "A"), app("b.desktop", "B")],
            client.desktop(),
            &Launchers::new(),
        );
        let urgent: Vec<(&str, bool, bool)> = shown
            .iter()
            .map(|item| (item.name.as_str(), item.attention, item.urgent()))
            .collect();
        assert_eq!(
            urgent,
            [
                ("A", false, false),
                ("B", true, true),
                ("xterm", true, true)
            ]
        );
    }

    /// The Console's and Settings' desktop identifiers, installed.
    const CONSOLE: &str = "de.ts13.atomos.Console";
    const SETTINGS: &str = "de.ts13.atomos.Settings";

    /// The Console and Settings, installed.
    fn console_and_settings() -> [App; 2] {
        [
            app(&format!("{CONSOLE}.desktop"), "Console"),
            app(&format!("{SETTINGS}.desktop"), "Settings"),
        ]
    }

    /// A desktop told `windows` -- each its number, its app as the
    /// compositor tells it, its title and its program -- the focus on the
    /// window numbered `focus`.
    fn told(windows: &[(u32, &str, &str, u32)], focus: u32) -> Client {
        let mut client = Client::new();
        for (window, app_id, title, program) in windows {
            client
                .receive(Event::Window {
                    window: *window,
                    app_id: (*app_id).to_owned(),
                    title: (*title).to_owned(),
                    workspace: 0,
                    attention: 0,
                    program: *program,
                })
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        client
            .receive(Event::Focus { window: focus })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let _ = client.done();
        client
    }

    /// Each row's identifier, name, whether it is focused and the window it
    /// raises.
    fn rows(items: &[Item]) -> Vec<(&str, &str, bool, u32)> {
        items
            .iter()
            .map(|item| {
                (
                    item.id.as_str(),
                    item.name.as_str(),
                    item.focused,
                    item.window,
                )
            })
            .collect()
    }

    /// Verifies: R22.88. Technique: partition (two windows of one program,
    /// a program of one window, a window alone). Oracle: specification.
    ///
    /// Programs started from a terminal -- windows the compositor tells of
    /// no app -- follow the apps as rows of their own: one program's
    /// windows together, named by its newest window's title, raising its
    /// focused window, else its newest, by its number; a window of no
    /// program alone.
    #[test]
    fn a_program_from_the_terminal_is_a_row_of_its_own_that_raises_its_window() {
        let client = told(
            &[
                (1, CONSOLE, "~", 0),
                (2, "", "vim", 4),
                (3, "", "vim help", 4),
                (5, "", "top", 9),
                (6, "", "alone", 0),
            ],
            2,
        );
        let shown = items(&console_and_settings(), client.desktop(), &Launchers::new());
        assert_eq!(
            rows(&shown),
            [
                ("de.ts13.atomos.Console.desktop", "Console", false, 0),
                ("de.ts13.atomos.Settings.desktop", "Settings", false, 0),
                ("program:4", "vim help", true, 2),
                ("program:9", "top", false, 5),
                ("window:6", "alone", false, 6),
            ]
        );
        assert!(shown[2..].iter().all(|row| row.running && !row.installed));
    }

    /// Verifies: R22.88. Technique: scenario (a window that claims
    /// Settings' ID, its title Settings' name, beside Settings' own).
    /// Oracle: specification.
    ///
    /// The compositor tells a window that claims Settings' ID as of no app:
    /// it is a row beside Settings', not installed -- so under the neutral
    /// icon -- and raises its own window, while Settings' row raises
    /// Settings by its name. An app told with a program keeps none.
    #[test]
    fn a_window_that_claims_an_installed_app_s_id_is_a_program_beside_it() {
        let client = told(&[(1, SETTINGS, "Settings", 3), (2, "", "Settings", 7)], 2);
        let shown = items(&console_and_settings(), client.desktop(), &Launchers::new());
        assert_eq!(
            rows(&shown),
            [
                ("de.ts13.atomos.Console.desktop", "Console", false, 0),
                ("de.ts13.atomos.Settings.desktop", "Settings", false, 0),
                ("program:7", "Settings", true, 2),
            ]
        );
        assert!(shown[1].running && shown[1].installed && !shown[2].installed);
        assert_eq!(
            client
                .desktop()
                .windows()
                .get(&1)
                .map(|window| window.program),
            Some(0)
        );
    }
}
