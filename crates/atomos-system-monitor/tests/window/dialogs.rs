// SPDX-License-Identifier: GPL-3.0-or-later

//! A process's three dialogs -- its properties, memory maps and open files
//! -- as a person and a screen reader meet them: opened for the one process
//! selected, from the menu, the keys and the rows' context menu; their
//! values, read again while they are open; the banner that says the
//! process ended or why it cannot be read; and their reference pictures and
//! accessibility trees.

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, picture};
use atomos_journal::message::system_monitor::SYSTEM_MONITOR_PROCESS_UNREAD;
use atomos_journal::{Priority, Recording};
use atomos_quantity_notation::NOT_KNOWN;
use atomos_system_monitor::process_dialog;
use atomos_system_monitor::process_listing::{self, Listing, ProcessListing};
use atomos_system_monitor::process_properties::ProcessProperties;
use atomos_system_monitor::processes_page::ProcessesPage;
use atomos_system_monitor::sampler::{Asked, Sampler};
use atomos_system_monitor::window::Window;
use atomos_system_monitor_model::open_files::{Kind, OpenFile};
use atomos_system_monitor_model::proc::maps::Map;
use atomos_system_monitor_model::processes::Process as Value;
use atomos_system_monitor_model::reader;

use super::source::{
    CARGO, FIREFOX, FORGED, KTHREADD, MARKUP, SHELL, SHELL_MAPPED, SSHD, Scripted,
};
use super::{activated, drained, golden, labels, read, said, scripted, until, window};

/// The tests of this module.
pub(crate) fn dialogs_tests() -> Vec<Test> {
    vec![
        Test::new("the_properties_show_the_one_process_selected", properties),
        Test::new("the_properties_follow_each_table", properties_follow),
        Test::new(
            "what_the_kernel_does_not_show_is_a_dash",
            properties_unknown,
        ),
        Test::new(
            "the_properties_say_when_the_process_has_ended",
            properties_ended,
        ),
        Test::new("details_read_after_the_end_say_so", properties_gone),
        Test::new("details_read_late_leave_the_end_said", properties_late),
        Test::new("the_dialogs_speak_german", german_dialogs),
        Test::new(
            "a_failure_is_journalled_once_while_its_banner_shows",
            journalled_once,
        ),
        Test::new("the_memory_maps_list_each_map_as_upstream", memory_maps),
        Test::new(
            "a_listing_s_texts_sort_in_the_desktop_s_one_order_of_names",
            listing_ordered,
        ),
        Test::new("memory_maps_read_long_hold_up_no_reading", maps_held),
        Test::new("the_open_files_list_each_descriptor", open_files),
        Test::new(
            "a_listing_is_read_again_while_it_is_open",
            listing_refreshed,
        ),
        Test::new("a_listing_says_when_the_process_has_ended", listing_ended),
        Test::new(
            "another_s_process_is_refused_in_a_sentence",
            refused_listing,
        ),
        Test::new("the_dialogs_are_offered_for_one_process_alone", enabled),
        Test::new("a_dialog_asked_for_without_one_process_opens_none", unasked),
        Test::new("each_dialog_has_its_key", keys),
        Test::new("the_context_menu_opens_at_the_row_clicked", context_menu),
        Test::new(
            "a_worker_that_panics_leaves_the_dialog_as_it_was",
            panicking_workers,
        ),
        Test::new("a_dialog_without_its_process_reads_nothing", processless),
        Test::new("map_addresses_are_written_as_wide_as_needed", addresses),
        Test::new("open_files_are_written_with_their_kind", described),
        Test::new("a_process_s_own_text_is_shown_as_written", || {
            super::silent(forged);
        }),
    ]
}

/// Selects the row of the process `pid`, every process shown.
fn select(window: &Window, pid: u32) {
    WidgetExt::activate_action(
        window,
        "win.show-whose-processes",
        Some(&"all".to_variant()),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let page = window.processes_page();
    let position = page
        .rows()
        .iter()
        .position(|row| row.pid() == pid)
        .and_then(|position| u32::try_from(position).ok())
        .unwrap_or_else(|| panic!("no process {pid}"));
    page.select(position, true);
    drained();
}

/// The properties dialog shown over `window`, its details read.
fn shown_properties(window: &Window) -> ProcessProperties {
    let dialog = window
        .visible_dialog()
        .and_downcast::<ProcessProperties>()
        .unwrap_or_else(|| panic!("no properties dialog"));
    until("the details are read", || !dialog.is_reading());
    dialog
}

/// The listing dialog shown over `window`, its list read.
fn shown_listing(window: &Window) -> ProcessListing {
    let dialog = window
        .visible_dialog()
        .and_downcast::<ProcessListing>()
        .unwrap_or_else(|| panic!("no listing dialog"));
    until("the list is read", || !dialog.is_reading());
    dialog
}

/// `dialog` over `window` drawn and named, compared with the goldens of
/// `name` in `topic`.
fn drawn_and_named(window: &Window, dialog: &adw::Dialog, topic: &str, name: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, &format!("{name}.png")))
        .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
    let tree = accessibility::tree(dialog);
    accessibility::compare(&tree, &golden(topic, &format!("{name}.txt")))
        .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(dialog),
        Vec::<String>::new(),
        "{name}"
    );
}

/// Firefox's three dialogs in German, drawn and named (the rulebook,
/// R15.3).
fn german_dialogs() {
    super::pages::in_german(|| {
        let window = scripted();
        select(&window, FIREFOX);
        activated(&window, "win.process-properties", None);
        let properties = shown_properties(&window);
        drawn_and_named(&window, properties.upcast_ref(), "german", "properties");
        properties.close();
        drained();
        for (action, name) in [
            ("win.memory-maps", "memory-maps"),
            ("win.open-files", "open-files"),
        ] {
            activated(&window, action, None);
            let listing = shown_listing(&window);
            drawn_and_named(&window, listing.upcast_ref(), "german", name);
            listing.close();
            drained();
        }
        window.destroy();
    });
}

/// Firefox's properties: its row's values and the details read beyond
/// it, titled by its name; drawn and named as the goldens are.
fn properties() {
    let window = scripted();
    select(&window, FIREFOX);
    activated(&window, "win.process-properties", None);
    let dialog = shown_properties(&window);
    assert_eq!(dialog.title(), "firefox");
    assert_eq!(window.properties(), Some(dialog.clone()));
    drawn_and_named(&window, dialog.upcast_ref(), "dialogs", "properties");
    let shown = labels(&dialog);
    for wanted in [
        "1290",
        "ada (1000)",
        "Normal (0)",
        "Running",
        "15.0%",
        "64\u{a0}MiB",
        "unconfined",
        "/usr/bin/firefox --scripted",
        "do_epoll_wait",
        "0::/scripted/firefox.scope",
    ] {
        assert!(
            shown.iter().any(|label| label == wanted),
            "{wanted} in {shown:?}"
        );
    }
    assert!(
        shown.iter().any(|label| label.ends_with("2025")),
        "{shown:?}"
    );
    assert_eq!(dialog.banner(), None);
    dialog.close();
    drained();
    window.destroy();
}

/// What the kernel does not show of a process -- a kernel thread's
/// writable memory, a security context without a security module -- is
/// the dash, as upstream writes it.
fn properties_unknown() {
    let window = scripted();
    select(&window, KTHREADD);
    activated(&window, "win.process-properties", None);
    let dialog = shown_properties(&window);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let shown = labels(&dialog);
    // The label that follows a heading: its value, or the Memory row's
    // subtitle.
    let value = |heading: &str| {
        shown
            .iter()
            .position(|label| label == heading)
            .and_then(|at| shown.get(at + 1))
            .map(String::as_str)
    };
    assert_eq!(value("Writable Memory"), Some(NOT_KNOWN), "{shown:?}");
    // The Memory row says what it counts: shared memory in every process
    // that maps it (the coordinator's ruling on the review's decision 3).
    assert_eq!(
        value("Memory"),
        Some(
            "What it holds for itself and the shared memory it maps, which every process \
             that maps it counts"
        ),
        "{shown:?}"
    );
    assert_eq!(value("Security Context"), Some(NOT_KNOWN), "{shown:?}");
    assert_eq!(value("Waiting Channel"), Some("kthreadd"), "{shown:?}");
    assert_eq!(value("Control Group"), Some("0::/"), "{shown:?}");
    dialog.close();
    drained();
    window.destroy();
}

/// Each table renews the dialog's values: the processor time grows.
fn properties_follow() {
    let window = scripted();
    select(&window, FIREFOX);
    activated(&window, "win.process-properties", None);
    let dialog = shown_properties(&window);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let before = labels(&dialog);
    read(&window);
    until("the details are read", || !dialog.is_reading());
    let after = labels(&dialog);
    assert_ne!(before, after);
    assert!(after.iter().any(|label| label == "0:01.80"), "{after:?}");
    // A table that comes while the details are read does not read them twice.
    let table: Vec<Value> = window
        .processes_page()
        .rows()
        .iter()
        .filter_map(atomos_system_monitor::process::Process::value)
        .collect();
    dialog.show_table(&table);
    assert!(dialog.is_reading());
    dialog.show_table(&table);
    until("the details are read", || !dialog.is_reading());
    dialog.close();
    drained();
    window.destroy();
}

/// The build ends after the fourth reading: its properties say so, and
/// keep the last values.
fn properties_ended() {
    let window = scripted();
    select(&window, CARGO);
    activated(&window, "win.process-properties", None);
    let dialog = shown_properties(&window);
    for _ in 0..3 {
        read(&window);
    }
    assert_eq!(dialog.banner().as_deref(), Some("The process has ended"));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(labels(&dialog).iter().any(|label| label == "1305"));
    dialog.close();
    drained();
    window.destroy();
}

/// Details read while a table says that the process has ended do not take
/// the banner that says so away.
fn properties_late() {
    let window = scripted();
    select(&window, CARGO);
    let cargo = selected_value(&window);
    let dialog = ProcessProperties::new(Sampler::new(Box::new(Scripted::new())), &cargo);
    assert!(dialog.is_reading());
    dialog.show_table(&[]);
    assert_eq!(dialog.banner().as_deref(), Some("The process has ended"));
    until("the details are read", || !dialog.is_reading());
    assert_eq!(dialog.banner().as_deref(), Some("The process has ended"));
    window.destroy();
}

/// A failure is journalled once while the banner says it, as an open
/// dialog reads its process again with every table: a refusal said twice
/// is one warning in the journal. Another, or the same once the banner was
/// hidden, is said anew -- in the journal where it is a failure, never
/// where the process ended.
fn journalled_once() {
    let mut journal = Recording::default();
    let banner = adw::Banner::new("");
    let refused = reader::Error::Refused { pid: 7 };
    assert!(process_dialog::say(&banner, &refused, &mut journal));
    assert!(!process_dialog::say(&banner, &refused, &mut journal));
    assert_eq!(
        banner.title(),
        "The process cannot be read: Permission denied"
    );
    // Journalled once for the two refusals.
    assert_eq!(journal.said(), [SYSTEM_MONITOR_PROCESS_UNREAD.id]);
    assert_eq!(journal.entries[0].priority, Priority::Warning);
    let gone = reader::Error::Gone { pid: 7 };
    assert!(process_dialog::say(&banner, &gone, &mut journal));
    assert_eq!(banner.title(), "The process has ended");
    banner.set_revealed(false);
    assert!(process_dialog::say(&banner, &gone, &mut journal));
    assert!(banner.is_revealed());
    assert_eq!(
        journal.said(),
        [SYSTEM_MONITOR_PROCESS_UNREAD.id],
        "an ended process is no failure to journal"
    );
}

/// Details read after the process ended say that it has, though the table
/// that opened the dialog still listed it.
fn properties_gone() {
    let window = scripted();
    select(&window, CARGO);
    let cargo = selected_value(&window);
    let sampler = Sampler::new(Box::new(Scripted::new()));
    let done = Rc::new(Cell::new(false));
    glib::spawn_future_local({
        let sampler = sampler.clone();
        let done = Rc::clone(&done);
        async move {
            // The build ends after the fourth reading of the machine.
            for _ in 0..5 {
                let _ = sampler.read(Asked::default()).await;
            }
            done.set(true);
        }
    });
    until("the machine is read five times", || done.get());
    let dialog = ProcessProperties::new(sampler, &cargo);
    until("the details are read", || !dialog.is_reading());
    assert_eq!(dialog.banner().as_deref(), Some("The process has ended"));
    window.destroy();
}

/// Memory maps the kernel takes long to write hold up neither the graphs
/// nor the table: the machine is read again and again while the dialog's
/// read waits, and the maps are shown once it is let go.
fn maps_held() {
    let (machine, hold) = Scripted::maps_held();
    let window = window(Some(Box::new(machine)));
    select(&window, FIREFOX);
    activated(&window, "win.memory-maps", None);
    let dialog = window
        .visible_dialog()
        .and_downcast::<ProcessListing>()
        .unwrap_or_else(|| panic!("no listing dialog"));
    assert!(dialog.is_reading());
    for _ in 0..3 {
        read(&window);
    }
    assert!(dialog.is_reading(), "the maps' read waits at the gate");
    hold.release();
    until("the maps are read", || !dialog.is_reading());
    assert_eq!(dialog.texts().len(), 3);
    dialog.close();
    drained();
    window.destroy();
}

/// Firefox's memory maps, as upstream writes them: the addresses in
/// sixteen hexadecimal digits, as one map ends above 4 GiB; the sizes in
/// binary units; sorted by a column at a person's click.
fn memory_maps() {
    let window = scripted();
    select(&window, FIREFOX);
    activated(&window, "win.memory-maps", None);
    let dialog = shown_listing(&window);
    assert_eq!(dialog.title(), "Memory Maps");
    drawn_and_named(&window, dialog.upcast_ref(), "dialogs", "memory-maps");
    let texts = dialog.texts();
    assert_eq!(
        texts[0],
        [
            "/usr/bin/firefox",
            "0000555555554000",
            "0000555555564000",
            "64\u{a0}KiB",
            "r-xp",
            "0000000000000000",
            "8\u{a0}KiB",
            "0\u{a0}B",
            "4\u{a0}KiB",
            "0\u{a0}B",
            "103:02",
            "393224",
        ]
    );
    assert!(
        labels(&dialog)
            .iter()
            .any(|label| label == "firefox (PID 1290)")
    );
    let view = dialog.column_view();
    let size = view
        .columns()
        .item(3)
        .and_downcast::<gtk::ColumnViewColumn>()
        .unwrap_or_else(|| panic!("no VM Size column"));
    assert_eq!(size.title().as_deref(), Some("VM Size"));
    view.sort_by_column(Some(&size), gtk::SortType::Descending);
    drained();
    assert_eq!(dialog.texts()[0][0], "");
    let filename = view
        .columns()
        .item(0)
        .and_downcast::<gtk::ColumnViewColumn>()
        .unwrap_or_else(|| panic!("no Filename column"));
    view.sort_by_column(Some(&filename), gtk::SortType::Ascending);
    drained();
    assert_eq!(dialog.texts()[0][0], "");
    assert_eq!(dialog.texts()[2][0], "/usr/lib/x86_64-linux-gnu/libc.so.6");
    dialog.close();
    drained();
    assert!(!dialog.is_timed());
    window.destroy();
}

/// Verifies: R23.4. Technique: partition, names apart by case, accent and
/// number. Oracle: specification (decision 0205 item 5: the lower case
/// first, an accent beside its letter, numbers by their value; GLib's
/// collation in the C locale would put `B` before `a`, `file10` before
/// `file2` and `\u{C9}` last).
fn listing_ordered() {
    let window = scripted();
    select(&window, SHELL);
    activated(&window, "win.memory-maps", None);
    let dialog = shown_listing(&window);
    until("the shell's maps are read", || {
        dialog.texts().len() == SHELL_MAPPED.len()
    });
    let view = dialog.column_view();
    let filename = view
        .columns()
        .item(0)
        .and_downcast::<gtk::ColumnViewColumn>()
        .unwrap_or_else(|| panic!("no Filename column"));
    view.sort_by_column(Some(&filename), gtk::SortType::Ascending);
    drained();
    let files: Vec<String> = dialog
        .texts()
        .into_iter()
        .filter_map(|row| row.into_iter().next())
        .collect();
    assert_eq!(
        files,
        [
            "/opt/a",
            "/opt/b",
            "/opt/B",
            "/opt/e",
            "/opt/\u{C9}",
            "/opt/file2",
            "/opt/file10"
        ]
    );
    dialog.close();
    drained();
    window.destroy();
}

/// Firefox's open files: each descriptor, what it is in the person's
/// language, and the file, the socket's ends or the pipe.
fn open_files() {
    let window = scripted();
    select(&window, FIREFOX);
    activated(&window, "win.open-files", None);
    let dialog = shown_listing(&window);
    assert_eq!(dialog.title(), "Open Files");
    drawn_and_named(&window, dialog.upcast_ref(), "dialogs", "open-files");
    let texts = dialog.texts();
    assert_eq!(texts[0], ["0", "file", "/dev/null"]);
    assert_eq!(texts[1], ["3", "local socket", "/run/user/1000/bus"]);
    assert_eq!(
        texts[2],
        [
            "12",
            "IPv4 network connection",
            "198.51.100.7:51022 \u{2192} 192.0.2.4:443"
        ]
    );
    assert_eq!(texts[3][1], "pipe");
    let view = dialog.column_view();
    let descriptor = view
        .columns()
        .item(0)
        .and_downcast::<gtk::ColumnViewColumn>()
        .unwrap_or_else(|| panic!("no FD column"));
    view.sort_by_column(Some(&descriptor), gtk::SortType::Descending);
    drained();
    assert_eq!(dialog.texts()[0][1], "pipe");
    dialog.close();
    drained();
    window.destroy();
}

/// An open listing reads its list again every five seconds, as upstream's
/// did: the anonymous map's dirty memory grows with each read.
fn listing_refreshed() {
    let window = scripted();
    select(&window, FIREFOX);
    activated(&window, "win.memory-maps", None);
    let dialog = shown_listing(&window);
    assert!(dialog.is_timed());
    assert_eq!(process_listing::INTERVAL, 5);
    let dirty = |dialog: &ProcessListing| {
        dialog
            .texts()
            .into_iter()
            .find(|row| row[0].is_empty())
            .map_or_else(String::new, |row| row[7].clone())
    };
    let first = dirty(&dialog);
    until("the timer reads the maps again", || dirty(&dialog) != first);
    // A read asked while one runs is not made twice.
    dialog.refresh();
    dialog.refresh();
    until("the list is read", || !dialog.is_reading());
    dialog.close();
    drained();
    window.destroy();
}

/// The build's maps, once it has ended: the banner says so, the last list
/// stays; a read that succeeds again would hide it.
fn listing_ended() {
    let window = scripted();
    select(&window, CARGO);
    activated(&window, "win.open-files", None);
    let dialog = shown_listing(&window);
    assert_eq!(dialog.texts().len(), 4);
    for _ in 0..3 {
        read(&window);
    }
    dialog.refresh();
    until("the list is read", || !dialog.is_reading());
    assert_eq!(dialog.banner().as_deref(), Some("The process has ended"));
    assert_eq!(dialog.texts().len(), 4);
    dialog.close();
    drained();
    window.destroy();
}

/// Another person's process: the kernel refuses its maps and files, and
/// the banner says so in a sentence, in the C library's words.
fn refused_listing() {
    let machine = Scripted::new();
    let window = scripted();
    select(&window, SSHD);
    let value = selected_value(&window);
    let sampler = Sampler::new(Box::new(machine));
    for listing in [Listing::MemoryMaps, Listing::OpenFiles] {
        let dialog = ProcessListing::new(sampler.clone(), &value, listing);
        dialog.present(Some(&window));
        until("the list is read", || !dialog.is_reading());
        assert_eq!(
            dialog.banner().as_deref(),
            Some("The process cannot be read: Permission denied")
        );
        assert_eq!(dialog.texts(), Vec::<Vec<String>>::new());
        if listing == Listing::OpenFiles {
            drawn_and_named(&window, dialog.upcast_ref(), "dialogs", "refused");
        }
        dialog.close();
        drained();
    }
    window.destroy();
}

/// The process selected, as the model has it.
fn selected_value(window: &Window) -> Value {
    window
        .processes_page()
        .selected_process()
        .unwrap_or_else(|| panic!("no process selected"))
}

/// Whether one of the window's actions is on: the actions installed on the
/// class live in the widget's own action muxer, not in the window's action
/// group, so a button of the action, put in the Processes page for the
/// question, is sensitive as the action is enabled.
#[track_caller]
fn action_enabled(window: &Window, action: &str) -> bool {
    let page = window.processes_page();
    let holder = super::descendants(page.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Box>().ok())
        .unwrap_or_else(|| panic!("no box in the Processes page"));
    let probe = gtk::Button::builder().action_name(action).build();
    holder.append(&probe);
    drained();
    let on = probe.is_sensitive();
    holder.remove(&probe);
    on
}

/// The properties for exactly one process, the maps and files for one of
/// the person's own: none for none or two, the properties alone for
/// another's; none again once the search hides the one selected.
fn enabled() {
    let window = scripted();
    let enabled = |name: &str| action_enabled(&window, name);
    let all = [
        "win.process-properties",
        "win.memory-maps",
        "win.open-files",
    ];
    assert!(all.iter().all(|name| !enabled(name)));
    select(&window, FIREFOX);
    assert!(all.iter().all(|name| enabled(name)));
    window.processes_page().select(1, false);
    drained();
    assert!(all.iter().all(|name| !enabled(name)));
    select(&window, SSHD);
    assert!(enabled("win.process-properties"));
    assert!(!enabled("win.memory-maps"));
    assert!(!enabled("win.open-files"));
    window
        .processes_page()
        .search_entry()
        .set_text("nonexistent");
    until("the search is applied", || {
        window.processes_page().rows().is_empty()
    });
    assert!(all.iter().all(|name| !enabled(name)));
    window.destroy();
}

/// The dialogs are withheld while not one process is selected; enabled
/// all the same, they open nothing, with none selected or with two.
fn unasked() {
    let window = scripted();
    let names = [
        "win.process-properties",
        "win.memory-maps",
        "win.open-files",
    ];
    let opened = |window: &Window| {
        for name in names {
            window.action_set_enabled(name, true);
            activated(window, name, None);
        }
        window.visible_dialog().is_some()
    };
    assert_eq!(window.processes_page().selected_process(), None);
    assert!(!opened(&window));
    select(&window, FIREFOX);
    window.processes_page().select(1, false);
    drained();
    assert_eq!(window.processes_page().selected().len(), 2);
    assert_eq!(window.processes_page().selected_process(), None);
    assert!(!opened(&window));
    window.destroy();
}

/// Alt+Return, Ctrl+M and Ctrl+O, upstream's keys, open the dialogs.
fn keys() {
    let window = scripted();
    select(&window, FIREFOX);
    for (accel, action, title) in [
        ("<Alt>Return", "win.process-properties", "firefox"),
        ("<Control>m", "win.memory-maps", "Memory Maps"),
        ("<Control>o", "win.open-files", "Open Files"),
    ] {
        assert_eq!(super::accelerated(&window, accel), action);
        let dialog = window
            .visible_dialog()
            .unwrap_or_else(|| panic!("{accel} opened nothing"));
        assert_eq!(dialog.title(), title);
        dialog.close();
        drained();
    }
    window.destroy();
}

/// A right click on a row selects it alone and opens the process menu at
/// the point clicked; the Menu key opens it over the list where a process
/// is selected, and not where none is.
fn context_menu() {
    let window = scripted();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let page = window.processes_page();
    WidgetExt::activate_action(&page, "list.context-menu", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(atomos_desktop_kit::menu::shown(&menu_host(&page)).is_none());
    let click = super::descendants(page.upcast_ref())
        .into_iter()
        .flat_map(|widget| {
            widget
                .observe_controllers()
                .iter::<glib::Object>()
                .flatten()
                .filter_map(|controller| controller.downcast::<gtk::GestureClick>().ok())
                .filter(|click| click.button() == gtk::gdk::BUTTON_SECONDARY)
                .collect::<Vec<_>>()
        })
        .next()
        .unwrap_or_else(|| panic!("no row's right click"));
    click.emit_by_name::<()>("pressed", &[&1_i32, &4.0_f64, &3.0_f64]);
    drained();
    let context = opened(&page);
    let clicked = page.selected();
    assert_eq!(clicked.len(), 1);
    closed(&page, &context);
    // A second click on a row selected keeps the selection as it is.
    let position = page
        .rows()
        .iter()
        .position(|row| row.target().as_ref() == clicked.first())
        .and_then(|position| u32::try_from(position).ok())
        .unwrap_or_else(|| panic!("the row clicked is not listed"));
    page.select(u32::from(position == 0), false);
    drained();
    assert_eq!(page.selected().len(), 2);
    click.emit_by_name::<()>("pressed", &[&1_i32, &4.0_f64, &3.0_f64]);
    drained();
    assert_eq!(page.selected().len(), 2);
    closed(&page, &opened(&page));
    WidgetExt::activate_action(&page, "list.context-menu", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    closed(&page, &opened(&page));
    window.destroy();
}

/// The page's context menu, open and held by the host around the list,
/// which presents it as it is allocated (`atomos_desktop_kit::menu::Host`),
/// and shows every item's key beside it -- Resume's, the list's own,
/// among them.
#[track_caller]
fn opened(page: &ProcessesPage) -> gtk::PopoverMenu {
    let host = menu_host(page);
    let context =
        atomos_desktop_kit::menu::shown(&host).unwrap_or_else(|| panic!("no context menu open"));
    assert!(host.is_ancestor(page));
    let keys: Vec<(String, String)> = super::descendants(context.upcast_ref())
        .into_iter()
        .filter(|widget| widget.type_().name() == "GtkModelButton")
        .filter_map(|button| {
            let key = button.property::<Option<String>>("accel")?;
            (!key.is_empty()).then(|| (button.property::<String>("text"), key))
        })
        .collect();
    let keys: Vec<(&str, &str)> = keys
        .iter()
        .map(|(item, key)| (item.as_str(), key.as_str()))
        .collect();
    assert_eq!(
        keys,
        [
            ("Properties", "<Alt>Return"),
            ("Memory Maps", "<Control>m"),
            ("Open Files", "<Control>o"),
            ("Pause", "<Control>s"),
            ("Resume", "<Control>c"),
            ("End", "<Control>t"),
            ("Force Stop", "<Control>k"),
        ]
    );
    context
}

/// Closes `context` and waits until the page holds it no more.
fn closed(page: &ProcessesPage, context: &gtk::PopoverMenu) {
    context.popdown();
    assert!(atomos_desktop_kit::menu::shown(&menu_host(page)).is_none());
    until("the context menu goes", || context.parent().is_none());
}

/// The host of the page's context menu: the `AdwBin` around its list.
#[track_caller]
fn menu_host(page: &ProcessesPage) -> adw::Bin {
    super::descendants(page.upcast_ref())
        .into_iter()
        .find(glib::object::ObjectExt::is::<gtk::ColumnView>)
        .and_then(|list| list.ancestor(adw::Bin::static_type()))
        .and_downcast()
        .unwrap_or_else(|| panic!("the list is in no host"))
}

/// Workers that panic as they read the details or a list leave the dialog
/// as it was, without a word, and read again at the next turn.
fn panicking_workers() {
    let window = window(Some(Box::new(Scripted::listings_panicking())));
    select(&window, FIREFOX);
    activated(&window, "win.process-properties", None);
    let properties = shown_properties(&window);
    assert_eq!(properties.banner(), None);
    properties.close();
    drained();
    activated(&window, "win.memory-maps", None);
    let maps = shown_listing(&window);
    assert_eq!(maps.texts(), Vec::<Vec<String>>::new());
    assert_eq!(maps.banner(), None);
    maps.close();
    drained();
    window.destroy();
}

/// A dialog made without its process -- as GObject lets any be made --
/// reads nothing and shows nothing.
fn processless() {
    let listing: ProcessListing = glib::Object::new();
    listing.refresh();
    assert!(!listing.is_reading());
    assert_eq!(listing.texts(), Vec::<Vec<String>>::new());
    assert!(!listing.is_timed());
    let properties: ProcessProperties = glib::Object::new();
    properties.show_table(&[]);
    assert_eq!(properties.banner(), None);
    assert!(!properties.is_reading());
}

/// Addresses are eight hexadecimal digits wide where every map ends below
/// 4 GiB, as upstream's 32-bit format, and sixteen where one does not.
fn addresses() {
    let map = |start: u64, end: u64| Map {
        start,
        end,
        permissions: "rw-p".to_owned(),
        offset: 0x1000,
        device: "00:00".to_owned(),
        inode: 0,
        path: String::new(),
        private_clean: 0,
        private_dirty: 1 << 20,
        shared_clean: 0,
        shared_dirty: 0,
    };
    let narrow = process_listing::mapped(&[map(0x0804_8000, 0x0805_0000)]);
    let texts: Vec<&str> = narrow[0].iter().map(|field| field.text.as_str()).collect();
    assert_eq!(texts[1..4], ["08048000", "08050000", "32\u{a0}KiB"]);
    assert_eq!(texts[5], "00001000");
    assert_eq!(texts[7], "1\u{a0}MiB");
    assert_eq!(narrow[0][3].number, 0x8000);
    let wide = process_listing::mapped(&[
        map(0x0804_8000, 0x0805_0000),
        map(0x1_0000_0000, 0x1_0000_1000),
    ]);
    assert_eq!(wide[0][1].text, "0000000008048000");
    assert_eq!(wide[1][2].text, "0000000100001000");
    assert_eq!(process_listing::mapped(&[]).len(), 0);
}

/// An open file is its descriptor, its kind's word and its object.
fn described() {
    let rows = process_listing::opened(&[OpenFile {
        descriptor: 7,
        kind: Kind::Ipv6,
        object: "[2001:db8::1]:443".to_owned(),
    }]);
    let texts: Vec<&str> = rows[0].iter().map(|field| field.text.as_str()).collect();
    assert_eq!(texts, ["7", "IPv6 network connection", "[2001:db8::1]:443"]);
    assert_eq!(rows[0][0].number, 7);
    assert_eq!(rows[0][2].number, 0);
}

/// The texts shown under `root`, as drawn: a label's text after any markup
/// was parsed.
fn drawn_texts(root: &impl IsA<gtk::Widget>) -> Vec<String> {
    super::descendants(root.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(WidgetExt::is_drawable)
        .map(|label| label.text().to_string())
        .collect()
}

/// A process named and run with what Pango would read as markup -- `<i>`,
/// an unclosed `<b>`, a bare `&` -- is shown exactly as written: in the
/// properties' rows and title, the listing's subtitle and its cells, and
/// with no warning from GTK or Pango.
fn forged() {
    let window = window(Some(Box::new(Scripted::forged())));
    select(&window, FORGED);
    activated(&window, "win.process-properties", None);
    let properties = shown_properties(&window);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(properties.title(), MARKUP);
    let shown = drawn_texts(&properties);
    for wanted in [MARKUP.to_owned(), format!("0::/scripted/{MARKUP}.scope")] {
        assert!(shown.contains(&wanted), "{wanted} in {shown:?}");
    }
    properties.close();
    drained();
    activated(&window, "win.memory-maps", None);
    let maps = shown_listing(&window);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let shown = drawn_texts(&maps);
    for wanted in [
        format!("{MARKUP} (PID {FORGED})"),
        format!("/usr/bin/{MARKUP}"),
    ] {
        assert!(shown.contains(&wanted), "{wanted} in {shown:?}");
    }
    maps.close();
    drained();
    window.destroy();
}
