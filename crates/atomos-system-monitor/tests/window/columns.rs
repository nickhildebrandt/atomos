// SPDX-License-Identifier: GPL-3.0-or-later

//! The tables' columns: what each of the processes' columns writes, the
//! chooser that shows and hides them, a column dragged elsewhere, the sort,
//! the widths, the compact columns of a narrow window, and all of it kept
//! for the next window; the File Systems page's Free column and its every
//! file system.

use std::path::PathBuf;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_quantity_notation::NOT_KNOWN;
use atomos_system_monitor::dates;
use atomos_system_monitor::process::written;
use atomos_system_monitor::processes_page::ProcessesPage;
use atomos_system_monitor::settings::{self, keys, table};
use atomos_system_monitor::window::Window;
use atomos_system_monitor_model::file_systems::FileSystem as FileSystemValue;
use atomos_system_monitor_model::proc::stat::State;
use atomos_system_monitor_model::processes::{Column, Process as Value};

use super::source::{ADA, FIREFOX, Scripted, boot};
use super::{activated, descendants, drained, fresh_settings, read, registered, said, scripted};

/// The tests of this module.
pub(crate) fn columns_tests() -> Vec<Test> {
    vec![
        Test::new("each_column_writes_its_value_as_upstream_does", || {
            super::silent(texts);
        }),
        Test::new("the_memory_is_written_in_binary_units_by_one_rule", || {
            super::silent(binary);
        }),
        Test::new("the_chooser_shows_and_hides_a_column", || {
            super::silent(chooser);
        }),
        Test::new("the_last_column_shown_stays", || super::silent(last_column)),
        Test::new(
            "a_user_the_database_does_not_name_is_shown_by_its_number",
            || super::silent(unnamed_user),
        ),
        Test::new(
            "a_user_whose_record_systemd_refuses_is_shown_by_its_number",
            || super::silent(refused_user),
        ),
        Test::new("a_column_dragged_elsewhere_keeps_its_place", || {
            super::silent(dragged);
        }),
        Test::new("the_sort_a_person_chose_is_kept", || super::silent(sort)),
        Test::new("a_sort_column_the_table_lacks_leaves_it_unsorted", || {
            super::silent(unknown_sort);
        }),
        Test::new("the_columns_are_kept_for_the_next_window", || {
            super::silent(next_window);
        }),
        Test::new("a_narrow_window_keeps_the_compact_columns", || {
            super::silent(narrow);
        }),
        Test::new(
            "a_page_narrowed_before_its_columns_are_kept_keeps_the_compact",
            || {
                super::silent(narrow_before_kept);
            },
        ),
        Test::new("columns_the_table_lacks_show_the_default_ones", || {
            super::silent(unknown_words);
        }),
        Test::new("the_chooser_lists_every_column_by_its_title", || {
            super::silent(chooser_menu);
        }),
        Test::new("the_file_systems_show_what_is_free", || super::silent(free)),
        Test::new("every_file_system_is_listed_when_asked", || {
            super::silent(all_file_systems);
        }),
        Test::new(
            "the_file_systems_sort_in_the_desktop_s_one_order_of_names",
            || super::silent(file_systems_ordered),
        ),
        Test::new("the_added_columns_are_drawn_and_named", || {
            super::silent(drawn_columns);
        }),
    ]
}

/// The processes' table's column view.
fn processes_view(window: &Window) -> gtk::ColumnView {
    view_under(window.processes_page().upcast_ref())
}

/// The file systems' table's column view.
fn file_systems_view(window: &Window) -> gtk::ColumnView {
    view_under(window.file_systems_page().upcast_ref())
}

/// The column view under `root`.
fn view_under(root: &gtk::Widget) -> gtk::ColumnView {
    descendants(root)
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::ColumnView>().ok())
        .unwrap_or_else(|| panic!("no column view"))
}

/// The columns of `view`, in their order: each one's word, and whether it
/// is shown.
fn column_states(view: &gtk::ColumnView) -> Vec<(String, bool)> {
    let columns = view.columns();
    (0..columns.n_items())
        .filter_map(|position| {
            columns
                .item(position)
                .and_downcast::<gtk::ColumnViewColumn>()
        })
        .map(|column| {
            (
                column.id().map_or_else(String::new, String::from),
                column.is_visible(),
            )
        })
        .collect()
}

/// The words of the columns `view` shows, in their order.
fn visible(view: &gtk::ColumnView) -> Vec<String> {
    column_states(view)
        .into_iter()
        .filter_map(|(word, shown)| shown.then_some(word))
        .collect()
}

/// The column of `word` in `view`.
fn column(view: &gtk::ColumnView, word: &str) -> gtk::ColumnViewColumn {
    let columns = view.columns();
    (0..columns.n_items())
        .filter_map(|position| {
            columns
                .item(position)
                .and_downcast::<gtk::ColumnViewColumn>()
        })
        .find(|column| column.id().as_deref() == Some(word))
        .unwrap_or_else(|| panic!("no column {word}"))
}

/// The processes' columns kept in the settings.
fn kept_columns(window: &Window) -> Vec<String> {
    window
        .settings()
        .child(settings::PROCESSES)
        .strv(table::COLUMNS)
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// Whether the processes' chooser shows the column of `word`: its
/// action's state.
fn state(window: &Window, word: &str) -> Option<bool> {
    window
        .processes_page()
        .kept()
        .and_then(|kept| kept.is_shown(word))
}

/// An editor of the person's, with every column a value to write.
fn editor() -> Value {
    Value {
        pid: 4242,
        parent: 1,
        name: "editor".to_owned(),
        uid: ADA,
        user: "ada".to_owned(),
        state: State::Running,
        cpu: 12.5,
        memory: 300_000_000,
        virtual_memory: 2_000_000_000,
        resident_memory: 310_000_000,
        shared_memory: 10_000_000,
        writable_memory: Some(250_000_000),
        cpu_time: 366_123,
        started: boot(),
        nice: 5,
        priority: 25,
        disk_read: Some(1_500_000.0),
        disk_write: None,
        disk_read_total: Some(42_000_000),
        disk_write_total: None,
        security_context: Some("unconfined".to_owned()),
        waiting_channel: None,
        control_group: Some("0::/user.slice/editor.scope".to_owned()),
        start_ticks: 1,
        arguments: "editor --new-window".to_owned(),
    }
}

/// Each column as upstream's cell functions write it, every quantity by
/// the one writer of its kind (§5d rule 55): memory in binary units, what
/// the disks moved in decimal ones, the share to a tenth, the processor time in hours, minutes and seconds, the start as a
/// date of an earlier year, the priority's word, and the dash for what is
/// not known; the start without a clock is the dash too.
fn texts() {
    let value = editor();
    let now = glib::DateTime::now_local().unwrap_or_else(|error| panic!("{}", said(&error)));
    let expected = [
        (Column::Name, "editor".to_owned()),
        (Column::User, "ada".to_owned()),
        (Column::Status, "Running".to_owned()),
        (Column::VirtualMemory, "1.9\u{a0}GiB".to_owned()),
        (Column::ResidentMemory, "296\u{a0}MiB".to_owned()),
        (Column::WritableMemory, "238\u{a0}MiB".to_owned()),
        (Column::SharedMemory, "9.5\u{a0}MiB".to_owned()),
        (Column::Cpu, "12.5%".to_owned()),
        (Column::CpuTime, "1:01:01".to_owned()),
        (Column::Started, dates::started(boot(), &now)),
        (Column::Nice, "5".to_owned()),
        (Column::Pid, "4242".to_owned()),
        (Column::SecurityContext, "unconfined".to_owned()),
        (Column::CommandLine, "editor --new-window".to_owned()),
        (Column::Memory, "286\u{a0}MiB".to_owned()),
        (Column::WaitingChannel, NOT_KNOWN.to_owned()),
        (
            Column::ControlGroup,
            "0::/user.slice/editor.scope".to_owned(),
        ),
        (Column::DiskReadTotal, "42\u{a0}MB".to_owned()),
        (Column::DiskWriteTotal, NOT_KNOWN.to_owned()),
        (Column::DiskRead, "1.5\u{a0}MB/s".to_owned()),
        (Column::DiskWrite, NOT_KNOWN.to_owned()),
        (Column::Priority, "Low".to_owned()),
    ];
    assert_eq!(expected.len(), Column::ALL.len());
    for (column, text) in &expected {
        assert_eq!(&written(&value, *column, Some(&now)), text, "{column:?}");
    }
    assert!(dates::started(boot(), &now).ends_with("2025"));
    assert_eq!(written(&value, Column::Started, None), NOT_KNOWN);
    let unknown = Value {
        writable_memory: None,
        security_context: None,
        control_group: None,
        disk_read_total: None,
        ..value
    };
    for column in [
        Column::WritableMemory,
        Column::SecurityContext,
        Column::ControlGroup,
        Column::DiskReadTotal,
    ] {
        assert_eq!(
            written(&unknown, column, Some(&now)),
            NOT_KNOWN,
            "{column:?}"
        );
    }
    // A measured nought is written as nought, never as the dash.
    let idle = Value {
        cpu: 0.0,
        memory: 0,
        disk_read: Some(0.0),
        disk_read_total: Some(0),
        ..editor()
    };
    for (column, text) in [
        (Column::Cpu, "0.0%"),
        (Column::Memory, "0\u{a0}B"),
        (Column::DiskRead, "0\u{a0}B/s"),
        (Column::DiskReadTotal, "0\u{a0}B"),
    ] {
        assert_eq!(written(&idle, column, Some(&now)), text, "{column:?}");
    }
}

/// The processes' memory is written in binary units, by one fixed rule
/// without a switch (§5d rule 55; Nick, 2026-12-27 15:26), and stays so
/// over the next reading.
fn binary() {
    let window = scripted();
    let firefox = || {
        window
            .processes_page()
            .rows()
            .into_iter()
            .find(|row| row.pid() == FIREFOX)
            .unwrap_or_else(|| panic!("no firefox"))
    };
    assert_eq!(firefox().text(Column::Memory), "1\u{a0}GiB");
    read(&window);
    assert_eq!(firefox().text(Column::Memory), "1\u{a0}GiB");
    window.destroy();
}

/// The chooser's toggle shows a column where the table's own order puts it
/// among those shown, and hides it again; its state is whether it shows,
/// and the setting follows.
fn chooser() {
    let window = scripted();
    let view = processes_view(&window);
    assert_eq!(
        visible(&view),
        ["name", "cpu", "pid", "memory", "disk-read", "disk-write"]
    );
    assert_eq!(state(&window, "user"), Some(false));
    activated(&window, "processes.column-user", None);
    assert_eq!(
        visible(&view),
        [
            "name",
            "user",
            "cpu",
            "pid",
            "memory",
            "disk-read",
            "disk-write"
        ]
    );
    assert_eq!(kept_columns(&window), visible(&view));
    assert_eq!(state(&window, "user"), Some(true));
    activated(&window, "processes.column-pid", None);
    assert_eq!(
        visible(&view),
        ["name", "user", "cpu", "memory", "disk-read", "disk-write"]
    );
    assert_eq!(state(&window, "pid"), Some(false));
    // A column after all those shown goes last.
    activated(&window, "processes.column-priority", None);
    assert_eq!(visible(&view).last().map(String::as_str), Some("priority"));
    // The rows hold each column's text, shown or not.
    let rows = window.processes_page().rows();
    assert_eq!(rows[0].text(Column::User), "ada");
    assert_eq!(rows[0].text(Column::Priority), "Normal");
    window.destroy();
}

/// Where the user database does not answer, a row's user is the number
/// its process runs as.
fn unnamed_user() {
    let window = super::window(Some(Box::new(super::source::Scripted::unnamed())));
    super::read(&window);
    let rows = window.processes_page().rows();
    assert_eq!(rows[0].text(Column::User), "1000");
    window.destroy();
}

/// A user whose record systemd's rules refuse is shown by the number, as
/// one the database does not name.
fn refused_user() {
    let window = super::window(Some(Box::new(Scripted::refused())));
    super::read(&window);
    let rows = window.processes_page().rows();
    assert_eq!(rows[0].text(Column::User), ADA.to_string());
    window.destroy();
}

/// Hiding every column leaves the last one: its toggle stays on.
fn last_column() {
    let window = scripted();
    let view = processes_view(&window);
    for word in ["cpu", "pid", "memory", "disk-read", "disk-write", "name"] {
        activated(&window, &format!("processes.column-{word}"), None);
    }
    assert_eq!(visible(&view), ["name"]);
    assert_eq!(state(&window, "name"), Some(true));
    assert_eq!(kept_columns(&window), ["name"]);
    window.destroy();
}

/// A column a person drags before another is written there at once; a
/// hidden column moved changes nothing.
fn dragged() {
    let window = scripted();
    let view = processes_view(&window);
    view.insert_column(0, &column(&view, "cpu"));
    drained();
    assert_eq!(
        kept_columns(&window),
        ["cpu", "name", "pid", "memory", "disk-read", "disk-write"]
    );
    let before = kept_columns(&window);
    let hidden = column(&view, "user");
    view.insert_column(3, &hidden);
    drained();
    assert_eq!(kept_columns(&window), before);
    window.destroy();
}

/// Sorting by another column, or the other way, is written; a sort taken
/// away writes nothing.
fn sort() {
    let window = scripted();
    let processes = window.settings().child(settings::PROCESSES);
    assert_eq!(processes.string(table::SORT_COLUMN), "cpu");
    assert!(processes.boolean(table::SORT_DESCENDING));
    let page = window.processes_page();
    page.sort_by(Column::Name, gtk::SortType::Ascending);
    assert_eq!(processes.string(table::SORT_COLUMN), "name");
    assert!(!processes.boolean(table::SORT_DESCENDING));
    page.sort_by(Column::Name, gtk::SortType::Descending);
    assert!(processes.boolean(table::SORT_DESCENDING));
    processes_view(&window).sort_by_column(None, gtk::SortType::Ascending);
    drained();
    assert_eq!(processes.string(table::SORT_COLUMN), "name");
    let file_systems = window.settings().child(settings::FILE_SYSTEMS);
    file_systems_view(&window).sort_by_column(
        Some(&column(&file_systems_view(&window), "total")),
        gtk::SortType::Descending,
    );
    assert_eq!(file_systems.string(table::SORT_COLUMN), "total");
    assert!(file_systems.boolean(table::SORT_DESCENDING));
    window.destroy();
}

/// The columns shown, their order, the sort and the widths a person left
/// are the next window's: the widths written as the window closes.
fn next_window() {
    let settings = fresh_settings();
    let first = Window::new(&registered(), &settings, Some(Box::new(Scripted::new())));
    first.present();
    read(&first);
    activated(&first, "processes.column-started", None);
    let view = processes_view(&first);
    view.insert_column(0, &column(&view, "pid"));
    drained();
    first
        .processes_page()
        .sort_by(Column::Pid, gtk::SortType::Ascending);
    column(&view, "name").set_fixed_width(240);
    column(&file_systems_view(&first), "device").set_fixed_width(180);
    let shown = visible(&view);
    first.close();
    drained();
    let widths = settings
        .child(settings::PROCESSES)
        .value(table::COLUMN_WIDTHS);
    assert_eq!(widths.to_string(), "{'name': 240}");
    let second = Window::new(&registered(), &settings, Some(Box::new(Scripted::new())));
    second.present();
    read(&second);
    let view = processes_view(&second);
    assert_eq!(visible(&view), shown);
    assert_eq!(shown[0], "pid");
    assert!(shown.contains(&"started".to_owned()));
    assert_eq!(column(&view, "name").fixed_width(), 240);
    assert_eq!(
        column(&file_systems_view(&second), "device").fixed_width(),
        180
    );
    let sorter = view
        .sorter()
        .and_downcast::<gtk::ColumnViewSorter>()
        .unwrap_or_else(|| panic!("no column view sorter"));
    assert_eq!(
        sorter
            .primary_sort_column()
            .and_then(|column| column.id())
            .as_deref(),
        Some("pid")
    );
    assert_eq!(sorter.primary_sort_order(), gtk::SortType::Ascending);
    second.destroy();
}

/// A sort column the table does not have, as a setting written by hand may
/// name, leaves the table unsorted and is not written over until a person
/// sorts.
fn unknown_sort() {
    let settings = fresh_settings();
    let processes = settings.child(settings::PROCESSES);
    processes
        .set_string(table::SORT_COLUMN, "nonsense")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = Window::new(&registered(), &settings, Some(Box::new(Scripted::new())));
    window.present();
    read(&window);
    let sorter = processes_view(&window)
        .sorter()
        .and_downcast::<gtk::ColumnViewSorter>()
        .unwrap_or_else(|| panic!("no column view sorter"));
    assert_eq!(sorter.primary_sort_column(), None);
    assert_eq!(processes.string(table::SORT_COLUMN), "nonsense");
    window
        .processes_page()
        .sort_by(Column::Pid, gtk::SortType::Ascending);
    assert_eq!(processes.string(table::SORT_COLUMN), "pid");
    window.destroy();
}

/// Below the compact width only Name and CPU stay among the columns shown,
/// without a write; where neither is shown, the first shown stays alone.
fn narrow() {
    let window = scripted();
    let view = processes_view(&window);
    let page = window.processes_page();
    page.set_narrow(true);
    assert_eq!(visible(&view), ["name", "cpu"]);
    assert_eq!(
        kept_columns(&window),
        ["name", "cpu", "pid", "memory", "disk-read", "disk-write"]
    );
    // A column dragged while narrow writes nothing.
    view.insert_column(0, &column(&view, "cpu"));
    drained();
    assert_eq!(kept_columns(&window)[0], "name");
    page.set_narrow(false);
    assert_eq!(visible(&view).len(), 6);
    window
        .settings()
        .child(settings::PROCESSES)
        .set_strv(table::COLUMNS, ["pid", "memory"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    page.set_narrow(true);
    assert_eq!(visible(&view), ["pid"]);
    page.set_narrow(false);
    window.destroy();
}

/// A page made narrow before its columns are kept -- as a window narrow
/// from the start makes it -- keeps only the compact ones once they are.
fn narrow_before_kept() {
    let page: ProcessesPage = glib::Object::new();
    page.set_narrow(true);
    assert!(page.kept().is_none());
    let kept = page.keep(fresh_settings().child(settings::PROCESSES));
    assert_eq!(visible(&view_under(page.upcast_ref())), ["name", "cpu"]);
    assert_eq!(
        kept.shown(),
        ["name", "cpu", "pid", "memory", "disk-read", "disk-write"]
    );
}

/// Columns the table does not have, as a setting written by hand may name,
/// show the schema's default ones -- in the chooser too, and a column
/// switched on then joins them rather than replacing them.
fn unknown_words() {
    let window = scripted();
    window
        .settings()
        .child(settings::PROCESSES)
        .set_strv(table::COLUMNS, ["nonsense"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(
        visible(&processes_view(&window)),
        ["name", "cpu", "pid", "memory", "disk-read", "disk-write"]
    );
    assert_eq!(state(&window, "name"), Some(true));
    assert_eq!(state(&window, "user"), Some(false));
    activated(&window, "processes.column-user", None);
    assert_eq!(
        visible(&processes_view(&window)),
        [
            "name",
            "user",
            "cpu",
            "pid",
            "memory",
            "disk-read",
            "disk-write"
        ]
    );
    assert_eq!(kept_columns(&window), visible(&processes_view(&window)));
    // A column named twice is shown once, where it is first named.
    window
        .settings()
        .child(settings::PROCESSES)
        .set_strv(table::COLUMNS, ["name", "cpu", "name", "pid"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(visible(&processes_view(&window)), ["name", "cpu", "pid"]);
    window.destroy();
}

/// The chooser lists every column by its title, in the table's order, and
/// is every header's menu.
fn chooser_menu() {
    let window = scripted();
    let view = processes_view(&window);
    let menu = column(&view, "cpu")
        .header_menu()
        .unwrap_or_else(|| panic!("no header menu"));
    let titles: Vec<String> = (0..menu.n_items())
        .filter_map(|item| {
            menu.item_attribute_value(item, "label", Some(glib::VariantTy::STRING))
                .and_then(|label| label.get::<String>())
        })
        .collect();
    let expected: Vec<String> = Column::ALL
        .iter()
        .map(|column| column.title().identifier.to_owned())
        .collect();
    assert_eq!(titles, expected);
    assert_eq!(column(&view, "name").header_menu(), Some(menu));
    window.destroy();
}

/// The Free column, the root's reserve counted, is chosen in the File
/// Systems' chooser; each file system writes what is free.
fn free() {
    let window = scripted();
    let view = file_systems_view(&window);
    assert!(!visible(&view).contains(&"free".to_owned()));
    activated(&window, "file-systems.column-free", None);
    assert_eq!(
        visible(&view),
        [
            "device",
            "directory",
            "type",
            "total",
            "free",
            "available",
            "used"
        ]
    );
    let home = window
        .file_systems_page()
        .rows()
        .into_iter()
        .find(|row| row.directory() == "/home")
        .unwrap_or_else(|| panic!("no /home"));
    assert_eq!(home.free(), 280 << 30);
    assert_eq!(home.free_text(), "301\u{a0}GB");
    window.destroy();
}

/// Verifies: R23.4. Technique: partition, names apart by case, accent and
/// number. Oracle: specification (decision 0205 item 5: the lower case
/// first, an accent beside its letter, numbers by their value; GLib's
/// collation in the C locale would put `B` before `a`, `file10` before
/// `file2` and `\u{C9}` last).
fn file_systems_ordered() {
    let window = scripted();
    let page = window.file_systems_page();
    let named = ["a", "b", "B", "e", "\u{C9}", "file2", "file10"];
    let shown: Vec<FileSystemValue> = ["b", "B", "a", "\u{C9}", "e", "file10", "file2"]
        .into_iter()
        .map(|device| FileSystemValue {
            device: device.to_owned(),
            directory: PathBuf::from("/").join(device),
            kind: "ext4".to_owned(),
            total: 1 << 30,
            free: 1 << 29,
            available: 1 << 29,
            used: 1 << 29,
        })
        .collect();
    page.show(&shown);
    let view = file_systems_view(&window);
    view.sort_by_column(Some(&column(&view, "device")), gtk::SortType::Ascending);
    let devices: Vec<String> = page
        .rows()
        .iter()
        .map(|row| row.property::<String>("device"))
        .collect();
    assert_eq!(devices, named);
    view.sort_by_column(Some(&column(&view, "directory")), gtk::SortType::Ascending);
    let directories: Vec<String> = page
        .rows()
        .iter()
        .map(|row| row.property::<String>("directory"))
        .collect();
    let expected: Vec<String> = named.iter().map(|name| format!("/{name}")).collect();
    assert_eq!(directories, expected);
    window.destroy();
}

/// `show-all-fs`, the File Systems' view option, lists the file systems
/// with no device of their own too, at once.
fn all_file_systems() {
    let window = scripted();
    assert_eq!(window.file_systems_page().rows().len(), 3);
    activated(&window, "win.show-all-fs", None);
    assert!(window.settings().boolean(keys::SHOW_ALL_FS));
    super::until("every file system is listed", || {
        window.file_systems_page().rows().len() == 4
    });
    let labels = super::tree::menu_labels(&window);
    assert!(
        labels.iter().any(|label| label == "Show _All File Systems"),
        "{labels:?}"
    );
    window.destroy();
}

/// The processes' table with the columns this port adds shown in place of
/// the disk's rates -- the user, the CPU time, the start, the nice value
/// and the priority --, drawn and named.
fn drawn_columns() {
    let window = scripted();
    for word in [
        "disk-read",
        "disk-write",
        "user",
        "cpu-time",
        "started",
        "nice",
        "priority",
    ] {
        activated(&window, &format!("processes.column-{word}"), None);
    }
    let shown = visible(&processes_view(&window));
    for word in ["user", "cpu-time", "started", "nice", "priority"] {
        assert!(shown.iter().any(|column| column == word), "{word}");
    }
    assert!(!shown.iter().any(|column| column.starts_with("disk-")));
    super::pages::compared(&window, "processes", "columns");
    window.destroy();
}
