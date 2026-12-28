// SPDX-License-Identifier: GPL-3.0-or-later

//! The Processes page: the person's own processes by default, sorted by
//! their share of the processors; whose are shown chosen in the menu; the
//! search; the columns' order; and the selection kept across tables.

use std::cmp::Ordering;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_system_monitor::file_system::FileSystem;
use atomos_system_monitor::process::Process;
use atomos_system_monitor::processes_page::order;
use atomos_system_monitor::window::Window;
use atomos_system_monitor_model::processes::Column;

use super::source::CARGO;
use super::{drained, read, said, scripted};

/// The tests of this module.
pub(crate) fn processes_tests() -> Vec<Test> {
    vec![
        Test::new("the_person_s_own_processes_are_listed_busiest_first", own),
        Test::new("the_menu_chooses_whose_processes_are_listed", whose),
        Test::new("the_search_finds_names_users_and_ids", search),
        Test::new("each_column_sorts_the_list", columns),
        Test::new("the_selection_follows_its_process_across_tables", selection),
        Test::new("a_process_that_ended_leaves_the_list", ended),
        Test::new("the_search_opens_on_the_processes_page", search_action),
        Test::new("an_item_without_its_process_sorts_first", valueless),
        Test::new("a_word_the_schema_lacks_shows_one_s_own", unknown_whose),
    ]
}

/// Every process of the scripted machine, as the list shows them all: the
/// busiest first, equal shares in the order of their IDs, reversed with the
/// order.
const ALL: [&str; 8] = [
    "firefox",
    "gnome-shell",
    "sshd",
    "cargo",
    "kworker/0:1",
    "bash",
    "kthreadd",
    "systemd",
];

/// The rows' names, in the order shown.
fn names(window: &Window) -> Vec<String> {
    window
        .processes_page()
        .rows()
        .iter()
        .map(|row| row.text(Column::Name))
        .collect()
}

/// Shows whose processes `word` names.
fn show_whose(window: &Window, word: &str) {
    WidgetExt::activate_action(window, "win.show-whose-processes", Some(&word.to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
}

/// Ada's processes, the busiest first, each column written by the one
/// writer of its kind (§5d rule 55): the share of all four processors, the
/// memory beyond what is shared in binary units, the disks a second in
/// decimal bytes, a measured nought as nought.
fn own() {
    let window = scripted();
    assert_eq!(names(&window), ["firefox", "gnome-shell", "cargo"]);
    let rows = window.processes_page().rows();
    let firefox = &rows[0];
    assert_eq!(firefox.pid(), 1290);
    assert_eq!(firefox.text(Column::Pid), "1290");
    assert_eq!(firefox.text(Column::Cpu), "15.0%");
    assert_eq!(firefox.text(Column::Memory), "1\u{a0}GiB");
    assert_eq!(firefox.text(Column::DiskRead), "0\u{a0}B/s");
    assert_eq!(firefox.text(Column::DiskWrite), "0\u{a0}B/s");
    assert_eq!(rows[1].text(Column::DiskRead), "2\u{a0}MB/s");
    assert_eq!(rows[2].text(Column::DiskWrite), "250\u{a0}kB/s");
    assert_eq!(firefox.arguments(), "/usr/bin/firefox --scripted");
    // 1.25 %, rounded half up as the one writer rounds (§5d rule 55).
    assert_eq!(rows[2].text(Column::Cpu), "1.3%");
    window.destroy();
}

/// All processes, the active ones, and the person's own again.
fn whose() {
    let window = scripted();
    show_whose(&window, "all");
    assert_eq!(names(&window), ALL);
    show_whose(&window, "active");
    assert_eq!(
        names(&window),
        ["firefox", "gnome-shell", "sshd", "cargo", "kworker/0:1"]
    );
    show_whose(&window, "user");
    assert_eq!(names(&window), ["firefox", "gnome-shell", "cargo"]);
    window.destroy();
}

/// The search matches a name, a user and an ID, and nothing else.
fn search() {
    let window = scripted();
    show_whose(&window, "all");
    let entry = window.processes_page().search_entry();
    for (query, found) in [
        ("FIRE", vec!["firefox"]),
        ("bob", vec!["sshd", "bash"]),
        ("1305", vec!["cargo"]),
        ("nothing at all", vec![]),
        ("", ALL.to_vec()),
    ] {
        entry.set_text(query);
        super::until("the search is applied", || names(&window) == found);
    }
    window.destroy();
}

/// Each column sorts by what it shows, both ways.
fn columns() {
    let window = scripted();
    let page = window.processes_page();
    show_whose(&window, "all");
    page.sort_by(Column::Name, gtk::SortType::Ascending);
    assert_eq!(
        names(&window),
        [
            "bash",
            "cargo",
            "firefox",
            "gnome-shell",
            "kthreadd",
            "kworker/0:1",
            "sshd",
            "systemd"
        ]
    );
    page.sort_by(Column::Pid, gtk::SortType::Descending);
    assert_eq!(
        names(&window),
        [
            "bash",
            "sshd",
            "cargo",
            "firefox",
            "gnome-shell",
            "kworker/0:1",
            "kthreadd",
            "systemd"
        ]
    );
    page.sort_by(Column::Memory, gtk::SortType::Descending);
    assert_eq!(names(&window)[0], "firefox");
    page.sort_by(Column::DiskRead, gtk::SortType::Descending);
    assert_eq!(names(&window)[0], "gnome-shell");
    page.sort_by(Column::DiskWrite, gtk::SortType::Descending);
    assert_eq!(names(&window)[0], "cargo");
    page.sort_by(Column::Cpu, gtk::SortType::Descending);
    assert_eq!(names(&window)[0], "firefox");
    window.destroy();
}

/// A selected process stays selected as the next tables come, and the
/// action bar with it.
fn selection() {
    let window = scripted();
    let page = window.processes_page();
    page.select(1, true);
    assert_eq!(page.selected()[0].pid, 812);
    read(&window);
    read(&window);
    assert_eq!(
        page.selected()
            .iter()
            .map(|target| target.pid)
            .collect::<Vec<_>>(),
        [812]
    );
    window.destroy();
}

/// The build that ended leaves the list, and the selection with it.
fn ended() {
    let window = scripted();
    let page = window.processes_page();
    page.select(2, true);
    assert_eq!(page.selected()[0].pid, CARGO);
    read(&window);
    read(&window);
    read(&window);
    assert_eq!(names(&window), ["firefox", "gnome-shell"]);
    assert_eq!(page.selected(), []);
    assert!(!page.signallable());
    window.destroy();
}

/// Searching shows the Processes page with its search open; another page
/// closes it.
fn search_action() {
    let window = scripted();
    WidgetExt::activate_action(&window, "win.show-page", Some(&"resources".to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    WidgetExt::activate_action(&window, "win.search", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(window.page(), "processes");
    assert!(window.processes_page().search_mode());
    WidgetExt::activate_action(&window, "win.show-page", Some(&"disks".to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(!window.processes_page().search_mode());
    window.destroy();
}

/// An item made without its process -- as GObject lets any be made --
/// sorts before every process, shows no text and is signalled never; a
/// column's order holds anything but a process equal to all.
fn valueless() {
    let window = scripted();
    let rows = window.processes_page().rows();
    let empty: Process = glib::Object::new();
    assert_eq!(empty.compared(&rows[0], Column::Name), Ordering::Less);
    assert_eq!(rows[0].compared(&empty, Column::Name), Ordering::Greater);
    assert_eq!(empty.text(Column::Name), "");
    assert!(empty.value().is_none());
    assert!(empty.target().is_none());
    let other: FileSystem = glib::Object::new();
    assert_eq!(
        order(Column::Name).compare(&other, &rows[0]),
        gtk::Ordering::Equal
    );
    assert_eq!(
        order(Column::Name).compare(&rows[0], &rows[1]),
        gtk::Ordering::Smaller
    );
    window.destroy();
}

/// A word for whose processes the schema does not have shows the
/// person's own, as the schema's default does.
fn unknown_whose() {
    let window = scripted();
    let page = window.processes_page();
    page.set_whose("all");
    assert_eq!(page.rows().len(), ALL.len());
    page.set_whose("everybody");
    assert_eq!(page.whose(), "everybody");
    assert_eq!(names(&window), ["firefox", "gnome-shell", "cargo"]);
    window.destroy();
}
