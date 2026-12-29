// SPDX-License-Identifier: Apache-2.0

//! The overview's dock, where a claim clicks an app open as the person
//! does (the coordinator's word of 2026-12-29: no search, whose providers
//! start whole apps as a name is typed, runs beside a measured start).
//!
//! **Its items**: the atomos Desktop has no app grid, and its dock holds
//! every app the shell shows, in one fixed order -- the desktop's one order
//! of names ([`atomos_matching::compare_names`]), then by desktop ID --,
//! the same for every person, and moved by nothing she does (the shell's
//! model, `atomos_shell_model::dock::items`, D-20261224-1450-2). The shell,
//! GPL as it ports gnome-shell, is not linked by the harness; its order is
//! the matching's, which both link. What the shell shows is what gio's
//! `g_app_info_get_all` reads and its `should_show` keeps, of the entries
//! D-Bus activatable alone -- the shell neither offers nor starts another
//! (`atomos_shell::state::Installed::of`, decision 0239) -- ([`shown`]).
//!
//! **Its places**: each item [`ITEM`] logical pixels wide, the row centred
//! on the screen, each icon's centre [`ICON_ABOVE`] logical pixels above
//! the screen's bottom -- the shell's style (`data/style.css`):
//! `.dash-background`'s margin of 12 and padding of 12 below, the icon's
//! tile's padding of 6 around its 48 pixels, `.dash-item`'s margin of 2 at
//! each side. A place reckoned wrong is no silent error: what proves a
//! click is the window that comes, which must be the app's own
//! ([`crate::launcher`]).

use std::cmp::Ordering;

use atomos_desktop_entry::entry::{Entry, Flag, GROUP, Kind};
use atomos_matching::compare_names;

use crate::launcher::{Named, Opening, Way};
use crate::machine::Machine;
use crate::starts::App;

/// The width of a dock item, in logical pixels: the icon's 48, its tile's
/// padding of 6 at each side, the item's margin of 2 at each side.
pub const ITEM: u32 = 64;

/// How far an icon's centre lies above the screen's bottom, in logical
/// pixels: the dock's margin of 12 and padding of 12, the tile's padding
/// of 6, half the icon's 48.
pub const ICON_ABOVE: u32 = 54;

/// The dock's padding at each side, in logical pixels: what a row of items
/// needs of the screen's width beside the items.
pub const PADDING: u32 = 10;

/// Where programs are looked for where the person's manager names no
/// `PATH`: systemd's default for a user's manager.
pub const PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// The desktops the session names, `XDG_CURRENT_DESKTOP` of the person's
/// manager's `environment`, each of its `:`-separated names; none where it
/// names none.
#[must_use]
pub fn desktops(environment: &[String]) -> Vec<String> {
    environment
        .iter()
        .find_map(|line| line.strip_prefix("XDG_CURRENT_DESKTOP="))
        .into_iter()
        .flat_map(|names| names.split(':'))
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Where the person's programs are looked for: `PATH` of her manager's
/// `environment`, else [`PATH`].
#[must_use]
pub fn path(environment: &[String]) -> String {
    environment
        .iter()
        .find_map(|line| line.strip_prefix("PATH="))
        .filter(|path| !path.is_empty())
        .unwrap_or(PATH)
        .to_owned()
}

/// Whether the shell shows `entry` in its dock, as gio reads and keeps an
/// app and the shell takes it: an application, D-Bus activatable, not
/// `NoDisplay`; where `OnlyShowIn` is there, one
/// of `desktops` in it, and none of them in `NotShowIn`; its `TryExec`
/// program, where it names one, found on `machine` -- as written where it
/// is a path, else in a directory of `path`.
#[must_use]
pub fn shown(machine: &Machine, entry: &Entry, desktops: &[String], path: &str) -> bool {
    // A list there, as read; one GLib would refuse reads as none.
    let named = |key: &str| {
        entry
            .key_file()
            .value(GROUP, key)
            .and_then(|value| value.list().ok())
    };
    let among = |names: &[String]| names.iter().any(|name| desktops.contains(name));
    let found = |program: &str| {
        if program.contains('/') {
            machine.path(program).is_file()
        } else {
            path.split(':')
                .filter(|directory| !directory.is_empty())
                .any(|directory| machine.path(&format!("{directory}/{program}")).is_file())
        }
    };
    entry.kind() == Kind::Application
        && entry.is(Flag::DBusActivatable)
        && !entry.is(Flag::NoDisplay)
        && named("OnlyShowIn").is_none_or(|only| among(&only))
        && !named("NotShowIn").is_some_and(|not| among(&not))
        && entry
            .string("TryExec", None)
            .is_none_or(|program| found(&program))
}

/// The dock's items: the entries of `named` that `shows` keeps, in the
/// desktop's one order of names, then by desktop ID.
#[must_use]
pub fn items(named: &[Named], shows: impl Fn(&Entry) -> bool) -> Vec<&Named> {
    let mut items: Vec<&Named> = named.iter().filter(|one| shows(&one.entry)).collect();
    items.sort_by(|one, other| order(one, other));
    items
}

/// The order of two dock items: by their names, then their desktop IDs.
fn order(one: &Named, other: &Named) -> Ordering {
    compare_names(&one.name, &other.name).then_with(|| one.id.cmp(&other.id))
}

/// The centre of the item `index` of `count` on a logical screen `width`
/// by `height`; none where the row does not fit its width, or the screen
/// is lower than an icon's place.
#[must_use]
pub fn centre(index: usize, count: usize, (width, height): (u32, u32)) -> Option<(i32, i32)> {
    let count = u32::try_from(count).ok()?;
    let index = u32::try_from(index).ok().filter(|index| *index < count)?;
    let row = count.checked_mul(ITEM)?.checked_add(2 * PADDING)?;
    if row > width || height <= ICON_ABOVE {
        return None;
    }
    // The row starts at half of what is left of the width; an item's
    // centre is half an item into its own.
    let x = (width - count * ITEM) / 2 + index * ITEM + ITEM / 2;
    Some((
        i32::try_from(x).ok()?,
        i32::try_from(height - ICON_ABOVE).ok()?,
    ))
}

/// Each app of `apps` with its dock item's place among `items` on a
/// logical screen `size`; and a sentence for each app that is not opened:
/// no item, or a row the screen does not hold.
#[must_use]
pub fn placed(apps: &[App], items: &[&Named], size: (u32, u32)) -> (Vec<Opening>, Vec<String>) {
    let mut openings = Vec::new();
    let mut unopened = Vec::new();
    for app in apps {
        let Some((index, item)) = items.iter().enumerate().find(|(_, item)| item.id == app.id)
        else {
            unopened.push(format!(
                "{}: not measured, no item in the dock (no desktop entry {}.desktop the shell \
                 shows)",
                app.name, app.id
            ));
            continue;
        };
        match centre(index, items.len(), size) {
            Some((x, y)) => openings.push(Opening {
                id: app.id.clone(),
                name: item.name.clone(),
                way: Way::Docked { x, y },
            }),
            None => unopened.push(format!(
                "{} ({}): not measured, the dock's {} items do not fit a screen {} by {} \
                 logical pixels",
                app.name,
                item.name,
                items.len(),
                size.0,
                size.1
            )),
        }
    }
    (openings, unopened)
}

#[cfg(test)]
mod tests {
    use atomos_desktop_entry::entry::{self, Entry};

    use super::{ICON_ABOVE, ITEM, PATH, centre, desktops, items, path, placed, shown};
    use crate::launcher::{Named, Opening, Way};
    use crate::machine::Machine;
    use crate::starts::App;

    fn entry(more: &str) -> Entry {
        entry::read(&format!(
            "[Desktop Entry]\nType=Application\nName=One\nExec=one\nDBusActivatable=true\n{more}"
        ))
        .expect("an entry")
    }

    fn named(id: &str, name: &str) -> Named {
        Named {
            id: id.to_owned(),
            name: name.to_owned(),
            entry: entry(""),
        }
    }

    fn app(name: &str, id: &str) -> App {
        App {
            name: name.to_owned(),
            id: id.to_owned(),
            unit: atomos_peer::unit::app_unit(id),
            program: format!("/usr/bin/{name}"),
            needs: Vec::new(),
            helpers: Vec::new(),
        }
    }

    fn lines(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|line| (*line).to_owned()).collect()
    }

    /// Verifies: the session's desktops and programs' path are its
    /// manager's, each desktop of the `:`-separated list, systemd's path
    /// where none is named. Technique: partition. Oracle: specification --
    /// the Desktop Entry Specification's `XDG_CURRENT_DESKTOP`,
    /// systemd.exec(5)'s `PATH`.
    #[test]
    fn the_session_s_desktops_and_path_are_its_manager_s() {
        assert_eq!(
            desktops(&lines(&["LANG=C", "XDG_CURRENT_DESKTOP=atomos:GNOME:"])),
            ["atomos", "GNOME"]
        );
        assert_eq!(desktops(&lines(&["LANG=C"])), Vec::<String>::new());
        assert_eq!(path(&lines(&["PATH=/opt/bin"])), "/opt/bin");
        assert_eq!(path(&lines(&["PATH="])), PATH);
        assert_eq!(path(&[]), PATH);
    }

    /// Verifies: the shell shows a D-Bus activatable application gio keeps,
    /// and none it does not: one started by its `Exec` alone -- the
    /// guest's Chromium, which a reckoning that kept it put every item a
    /// place to the left (2026-12-29) --, no display, another desktop's
    /// alone, one this desktop is not shown in, one whose `TryExec` program
    /// is not there, a link.
    /// Technique: partition (each key there and not, met and not). Oracle:
    /// specification -- the Desktop Entry Specification's `NoDisplay`,
    /// `OnlyShowIn`, `NotShowIn` and `TryExec`; gio's `should_show`.
    #[test]
    fn the_shell_shows_what_gio_keeps() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/usr/bin")).expect("made");
        std::fs::write(machine.path("/usr/bin/one"), "").expect("written");
        let ours = lines(&["atomos"]);
        let shows = |more: &str| shown(&machine, &entry(more), &ours, "/usr/local/bin:/usr/bin");
        assert!(shows(""));
        assert!(shows("OnlyShowIn=atomos;GNOME;\n"));
        assert!(shows("NotShowIn=KDE;\n"));
        assert!(shows("TryExec=one\n"));
        assert!(shows("TryExec=/usr/bin/one\n"));
        assert!(!shows("NoDisplay=true\n"));
        let started_by_exec =
            entry::read("[Desktop Entry]\nType=Application\nName=Web\nExec=web\n")
                .expect("an entry");
        assert!(!shown(&machine, &started_by_exec, &ours, PATH));
        assert!(!shows("OnlyShowIn=KDE;\n"));
        assert!(!shows("NotShowIn=atomos;\n"));
        assert!(!shows("TryExec=two\n"));
        assert!(!shows("TryExec=/usr/bin/two\n"));
        let link = entry::read("[Desktop Entry]\nType=Link\nName=Site\nURL=https://example.org\n")
            .expect("a link");
        assert!(!shown(&machine, &link, &ours, PATH));
        assert!(!shown(&machine, &entry("TryExec=one\n"), &ours, ":"));
    }

    /// Verifies: the dock's items are the entries shown, in the desktop's
    /// one order of names -- an umlaut among its letter, a number by its
    /// value -- then by ID. Technique: partition. Oracle: specification --
    /// the shell's dock (D-20261224-1450-2), decision 0205's order.
    #[test]
    fn the_dock_holds_what_is_shown_in_the_order_of_names() {
        let all = [
            named("org.example.Files", "Files"),
            named("org.example.Hidden", "Archive"),
            named("org.example.Aerzte", "\u{c4}rzte"),
            named("org.example.Ten", "App 10"),
            named("org.example.Two", "App 2"),
            named("org.example.Clock2", "Clock"),
            named("org.example.Clock1", "Clock"),
        ];
        let order: Vec<&str> = items(&all, |one| one.string("Name", None).is_some())
            .iter()
            .filter(|item| item.id != "org.example.Hidden")
            .map(|item| item.id.as_str())
            .collect();
        assert_eq!(
            order,
            [
                "org.example.Two",
                "org.example.Ten",
                "org.example.Aerzte",
                "org.example.Clock1",
                "org.example.Clock2",
                "org.example.Files",
            ]
        );
        assert_eq!(items(&all, |_| false), Vec::<&Named>::new());
    }

    /// Verifies: an item's centre is its place in the centred row, the
    /// icon's row above the screen's bottom -- as the guest's screen showed
    /// ten items on 1280 by 800, the first at 352, 746 -- and none where the
    /// row does not fit, the screen is too low, or there is no such item.
    /// Technique: boundary (the first and last item, a row just fitting and
    /// one too wide). Oracle: specification -- the shell's style; the
    /// guest's screen of 2026-12-29.
    #[test]
    fn an_item_s_centre_is_its_place_in_the_centred_row() {
        assert_eq!(centre(0, 10, (1280, 800)), Some((352, 746)));
        assert_eq!(centre(9, 10, (1280, 800)), Some((928, 746)));
        assert_eq!(centre(0, 1, (1280, 800)), Some((640, 746)));
        assert_eq!(centre(10, 10, (1280, 800)), None);
        assert_eq!(centre(0, 0, (1280, 800)), None);
        let fits = 10 * ITEM + 20;
        assert_eq!(centre(0, 10, (fits, 800)), Some((42, 746)));
        assert_eq!(centre(0, 10, (fits - 1, 800)), None);
        assert_eq!(centre(0, 10, (1280, ICON_ABOVE)), None);
        assert_eq!(centre(0, usize::MAX, (1280, 800)), None);
    }

    /// Verifies: each app is opened by its item's place, and one with no
    /// item, or a row the screen does not hold, is said not measured.
    /// Technique: partition. Oracle: specification -- the coordinator's
    /// word of 2026-12-29.
    #[test]
    fn each_app_is_placed_by_its_item_or_said_not_measured() {
        let all = [
            named("org.example.Clock", "Uhr"),
            named("org.example.Files", "Dateien"),
        ];
        let dock: Vec<&Named> = all.iter().collect();
        let (openings, unopened) = placed(
            &[
                app("clock", "org.example.Clock"),
                app("maps", "org.example.Maps"),
            ],
            &dock,
            (1280, 800),
        );
        assert_eq!(
            openings,
            [Opening {
                id: "org.example.Clock".to_owned(),
                name: "Uhr".to_owned(),
                way: Way::Docked { x: 608, y: 746 },
            }]
        );
        assert_eq!(
            unopened,
            [
                "maps: not measured, no item in the dock (no desktop entry org.example.Maps.desktop \
              the shell shows)"
            ]
        );
        let (openings, unopened) = placed(&[app("clock", "org.example.Clock")], &dock, (100, 800));
        assert_eq!(openings, []);
        assert_eq!(
            unopened,
            [
                "clock (Uhr): not measured, the dock's 2 items do not fit a screen 100 by 800 \
              logical pixels"
            ]
        );
    }
}
