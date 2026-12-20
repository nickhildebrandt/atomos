// SPDX-License-Identifier: GPL-3.0-or-later

//! The folders of an archive walked: rows entered, the way back, forward,
//! up and home, the location bar, the sidebar, every file listed, the
//! search, the selection and the actions it turns on, the context menu,
//! and the sort and layout kept across windows.

use adw::prelude::*;
use atomos_archive_manager::settings::{self, ListMode, SortMethod, SortType, keys as setting};
use atomos_archive_manager::window::Window;
use atomos_desktop_kit::window_state;
use atomos_desktop_testkit::harness::Test;
use gtk::gdk::{Key, ModifierType};

use super::{
    act, activate_row, dialog, dismissed, enabled, made, names, opened, part, registered, scratch,
    select, settled, window, window_with,
};

/// The tests of this module.
pub(crate) fn navigation_tests() -> Vec<Test> {
    vec![
        Test::new("folders_are_entered_and_left_every_way", folders_walked),
        Test::new("the_location_bar_goes_to_the_folder_it_names", location_bar),
        Test::new("the_sidebar_shows_and_enters_the_folders", sidebar),
        Test::new(
            "every_file_is_listed_and_its_folder_reached",
            every_file_listed,
        ),
        Test::new("the_search_finds_files_by_name", searched),
        Test::new(
            "the_selection_turns_the_actions_on_and_off",
            selection_actions,
        ),
        Test::new("the_context_menu_opens_by_key_and_by_click", context_menu),
        Test::new("the_sort_and_the_layout_are_kept_across_windows", sort_kept),
    ]
}

/// A window showing the project archive, kept with the folder it is in.
fn project_shown() -> (Window, tempfile::TempDir) {
    let root = scratch("walked-");
    let path = made(root.path(), "project.tar.gz");
    let window = window();
    opened(&window, &path);
    (window, root)
}

/// A folder's row entered, and left by every way: back, forward, up and
/// home, each on only where it leads somewhere.
fn folders_walked() {
    let (window, _root) = project_shown();
    let session = window.session();
    for action in ["win.go-back", "win.go-forward", "win.go-up", "win.go-home"] {
        assert!(!enabled(&window, action), "{action} at the start");
    }
    activate_row(&window, "docs");
    assert_eq!(session.location(), "/docs");
    assert_eq!(names(&window), ["guide", "readme.txt"].map(String::from));
    activate_row(&window, "guide");
    assert_eq!(session.location(), "/docs/guide");
    assert!(enabled(&window, "win.go-up"));
    act(&window, "win.go-up", None);
    assert_eq!(session.location(), "/docs");
    act(&window, "win.go-back", None);
    assert_eq!(session.location(), "/docs/guide");
    assert!(enabled(&window, "win.go-forward"));
    act(&window, "win.go-forward", None);
    assert_eq!(session.location(), "/docs");
    act(&window, "win.go-home", None);
    assert_eq!(session.location(), "/");
    act(&window, "win.go-back", None);
    assert_eq!(session.location(), "/docs");
    // A row beyond the list's end is no row to enter.
    let list: gtk::ColumnView = part(&window, "list");
    list.emit_by_name::<()>("activate", &[&100_u32]);
    settled();
    assert_eq!(session.location(), "/docs");
    // Going where one is, or nowhere, changes nothing.
    window.show_folder(&session.folder());
    assert_eq!(session.location(), "/docs");
    while session.can_go_back() {
        session.go_back();
    }
    session.go_back();
    while session.can_go_forward() {
        session.go_forward();
    }
    session.go_forward();
    assert_eq!(session.location(), "/");
    window.destroy();
}

/// The location bar: a folder written with or without its slashes is
/// gone to, nothing goes to the top, and a folder the archive lacks or a
/// name that is none marks the entry until it changes.
fn location_bar() {
    let (window, _root) = project_shown();
    let session = window.session();
    let entry: gtk::Entry = part(&window, "location_entry");
    act(&window, "win.focus-location", None);
    assert!(
        GtkWindowExt::focus(&window).is_some_and(|focused| focused.is_ancestor(&entry)),
        "the entry takes the focus"
    );
    for (written, location) in [
        ("docs/guide", "/docs/guide"),
        ("/src/", "/src"),
        ("", "/"),
        ("/", "/"),
    ] {
        entry.set_text(written);
        entry.emit_activate();
        settled();
        assert_eq!(session.location(), location, "{written:?}");
        assert!(!entry.has_css_class("error"), "{written:?}");
    }
    for refused in ["missing", "docs/../src", "notes.txt"] {
        entry.set_text(refused);
        entry.emit_activate();
        settled();
        assert!(entry.has_css_class("error"), "{refused:?}");
        assert_eq!(session.location(), "/", "{refused:?}");
    }
    entry.set_text("docs");
    assert!(!entry.has_css_class("error"));
    window.destroy();
}

/// The sidebar's top is the archive; expanding it shows the folders, and
/// activating one shows it.
fn sidebar() {
    let (window, _root) = project_shown();
    act(&window, "win.view-sidebar", None);
    let split: adw::OverlaySplitView = part(&window, "split_view");
    assert!(split.shows_sidebar());
    let view: gtk::ListView = part(&window, "sidebar_view");
    let model = view.model().unwrap_or_else(|| panic!("no sidebar model"));
    let row = |position: u32| {
        model
            .item(position)
            .and_downcast::<gtk::TreeListRow>()
            .unwrap_or_else(|| panic!("no row {position}"))
    };
    let top = row(0);
    assert_eq!(
        top.item()
            .and_downcast::<atomos_archive_manager::item::Item>()
            .map(|item| item.name()),
        Some("project.tar.gz".to_owned())
    );
    top.set_expanded(true);
    settled();
    let shown: Vec<String> = (0..model.n_items())
        .filter_map(|position| row(position).item())
        .filter_map(|item| item.downcast::<atomos_archive_manager::item::Item>().ok())
        .map(|item| item.name())
        .collect();
    assert_eq!(shown, ["project.tar.gz", "docs", "src"].map(String::from));
    row(1).set_expanded(true);
    settled();
    // `src` holds no folder, so it cannot be expanded.
    let src = (0..model.n_items())
        .map(row)
        .find(|row| {
            row.item()
                .and_downcast::<atomos_archive_manager::item::Item>()
                .is_some_and(|item| item.name() == "src")
        })
        .unwrap_or_else(|| panic!("no src"));
    assert!(!src.is_expandable());
    view.emit_by_name::<()>("activate", &[&1_u32]);
    settled();
    assert_eq!(window.session().location(), "/docs");
    // A row of no folder, beyond the model's end, does nothing.
    view.emit_by_name::<()>("activate", &[&100_u32]);
    settled();
    assert_eq!(window.session().location(), "/docs");
    act(&window, "win.view-sidebar", None);
    assert!(!split.shows_sidebar());
    window.destroy();
}

/// The list's column `id`.
fn column(window: &Window, id: &str) -> gtk::ColumnViewColumn {
    part::<gtk::ColumnView>(window, "list")
        .columns()
        .into_iter()
        .filter_map(Result::ok)
        .filter_map(|column| column.downcast::<gtk::ColumnViewColumn>().ok())
        .find(|column| column.id().as_deref() == Some(id))
        .unwrap_or_else(|| panic!("no {id} column"))
}

/// Every file listed, without the location bar; a file's folder reached
/// from it, which lists the folder again; the mode written to the settings.
fn every_file_listed() {
    let (window, _root) = project_shown();
    let location: gtk::Box = part(&window, "location_bar");
    assert!(
        !column(&window, "path").is_visible(),
        "a folder's rows share theirs"
    );
    act(&window, "win.list-mode", Some(&"all-files".to_variant()));
    assert!(window.session().all_files());
    assert!(!location.is_visible());
    let path = column(&window, "path");
    assert!(path.is_visible());
    let _ = window.settings().set_boolean(setting::SHOW_PATH, false);
    assert!(!path.is_visible());
    window.settings().reset(setting::SHOW_PATH);
    assert!(path.is_visible());
    assert_eq!(
        names(&window),
        [
            "data.bin",
            "intro.txt",
            "main.rs",
            "notes.txt",
            "readme.txt"
        ]
        .map(String::from)
    );
    assert_eq!(
        settings::enumerated::<ListMode>(&window.settings(), setting::LIST_MODE),
        ListMode::AllFiles
    );
    select(&window, &["intro.txt"]);
    assert!(enabled(&window, "win.navigate-to"));
    act(&window, "win.navigate-to", None);
    assert!(!window.session().all_files());
    assert_eq!(window.session().location(), "/docs/guide");
    act(&window, "win.list-mode", Some(&"all-files".to_variant()));
    act(&window, "win.list-mode", Some(&"as-folder".to_variant()));
    assert!(location.is_visible());
    assert_eq!(
        settings::enumerated::<ListMode>(&window.settings(), setting::LIST_MODE),
        ListMode::AsFolder
    );
    // A window opened in that mode lists every file at once.
    let all = window_with(|settings| {
        settings::set_enumerated(settings, setting::LIST_MODE, ListMode::AllFiles);
    });
    assert!(all.session().all_files());
    all.destroy();
    window.destroy();
}

/// The search lists the files whose names hold the words, case aside, and
/// closing it lists the folder again.
fn searched() {
    let (window, _root) = project_shown();
    let bar: gtk::SearchBar = part(&window, "search_bar");
    let entry: gtk::SearchEntry = part(&window, "search_entry");
    act(&window, "win.find", None);
    assert!(bar.is_search_mode());
    entry.set_text("TXT");
    entry.emit_by_name::<()>("search-changed", &[]);
    settled();
    assert_eq!(window.session().query(), "TXT");
    assert_eq!(
        names(&window),
        ["intro.txt", "notes.txt", "readme.txt"].map(String::from)
    );
    act(&window, "win.find", None);
    assert!(!bar.is_search_mode());
    assert_eq!(window.session().query(), "");
    assert_eq!(names(&window).len(), 4);
    window.destroy();
}

/// What the selection turns on: rename for one row, opening for a file,
/// entering for a folder, the menu for any; select all and none.
fn selection_actions() {
    let (window, _root) = project_shown();
    assert!(!enabled(&window, "win.rename"));
    assert!(!enabled(&window, "win.show-menu"));
    select(&window, &["notes.txt"]);
    for action in ["win.rename", "win.view-selection", "win.open-with"] {
        assert!(enabled(&window, action), "{action} for a file");
    }
    assert!(!enabled(&window, "win.open-folder"));
    assert!(
        !enabled(&window, "win.navigate-to"),
        "only in every file's list"
    );
    select(&window, &["docs"]);
    assert!(enabled(&window, "win.open-folder"));
    assert!(!enabled(&window, "win.view-selection"));
    act(&window, "win.open-folder", None);
    assert_eq!(window.session().location(), "/docs");
    act(&window, "win.go-back", None);
    act(&window, "win.select-all", None);
    assert_eq!(window.selected().len(), 4);
    assert!(!enabled(&window, "win.rename"), "rename takes one row");
    act(&window, "win.deselect-all", None);
    assert_eq!(
        window.selected(),
        [] as [atomos_archive_manager::item::Item; 0]
    );
    // With nothing selected, the actions of a selection do nothing.
    for action in [
        "win.view-selection",
        "win.open-with",
        "win.open-folder",
        "win.navigate-to",
        "win.show-menu",
        "win.rename",
    ] {
        window.action_set_enabled(action, true);
        act(&window, action, None);
    }
    assert_eq!(window.session().location(), "/");
    assert!(window.visible_dialog().is_none());
    window.destroy();
}

/// Emits a key press on each key controller of `widget`, in the order they
/// were added, as GTK delivers one; whether one handled it.
pub(crate) fn key_pressed(
    widget: &impl IsA<gtk::Widget>,
    key: Key,
    modifiers: ModifierType,
) -> bool {
    let controllers = widget.as_ref().observe_controllers();
    let mut handled = false;
    for position in 0..controllers.n_items() {
        let controller = controllers
            .item(position)
            .and_downcast::<gtk::EventControllerKey>();
        if let Some(controller) = controller.filter(|_| !handled) {
            handled = controller.emit_by_name::<bool>("key-pressed", &[&key, &0_u32, &modifiers]);
        }
    }
    settled();
    handled
}

/// The popover menu the list shows, if any.
fn menu(list: &gtk::ColumnView) -> Option<gtk::PopoverMenu> {
    let mut child = list.first_child();
    while let Some(widget) = child {
        if let Ok(popover) = widget.clone().downcast::<gtk::PopoverMenu>() {
            return Some(popover);
        }
        child = widget.next_sibling();
    }
    None
}

/// The context menu: a file's by the menu key, a folder's by Shift+F10
/// and by a secondary click, none without a selection; other keys pass,
/// and Delete asks what to delete.
fn context_menu() {
    let (window, _root) = project_shown();
    let list: gtk::ColumnView = part(&window, "list");
    assert!(key_pressed(&list, Key::Menu, ModifierType::empty()));
    assert!(menu(&list).is_none(), "no menu without a selection");
    select(&window, &["notes.txt"]);
    assert!(key_pressed(&list, Key::Menu, ModifierType::empty()));
    let shown = menu(&list).unwrap_or_else(|| panic!("no file menu"));
    assert!(shown.is_visible());
    shown.popdown();
    settled();
    assert!(menu(&list).is_none(), "the closed menu is removed");
    select(&window, &["docs"]);
    assert!(key_pressed(&list, Key::F10, ModifierType::SHIFT_MASK));
    menu(&list)
        .unwrap_or_else(|| panic!("no folder menu"))
        .popdown();
    settled();
    let click = list
        .observe_controllers()
        .into_iter()
        .filter_map(Result::ok)
        .find_map(|controller| controller.downcast::<gtk::GestureClick>().ok())
        .unwrap_or_else(|| panic!("no secondary click"));
    click.emit_by_name::<()>("pressed", &[&1_i32, &20.0_f64, &30.0_f64]);
    settled();
    menu(&list)
        .unwrap_or_else(|| panic!("no menu at the click"))
        .popdown();
    settled();
    assert!(!key_pressed(&list, Key::a, ModifierType::empty()));
    assert!(!key_pressed(&list, Key::F10, ModifierType::empty()));
    act(&window, "win.show-menu", None);
    menu(&list)
        .unwrap_or_else(|| panic!("no menu by the action"))
        .popdown();
    settled();
    assert!(key_pressed(&list, Key::Delete, ModifierType::empty()));
    let asked: atomos_archive_manager::delete_dialog::DeleteDialog = dialog(&window);
    assert!(asked.is_visible());
    dismissed(&window);
    window.destroy();
}

/// Closing the window writes its size, its sidebar, the name column's
/// width and the sort; a window opened then has that size, and sorts and
/// lays out as written, by every column either way.
fn sort_kept() {
    let (window, _root) = project_shown();
    let list: gtk::ColumnView = part(&window, "list");
    let size = column(&window, "size");
    list.sort_by_column(Some(&size), gtk::SortType::Descending);
    settled();
    // Folders first, then the larger file.
    assert_eq!(
        names(&window),
        ["docs", "src", "notes.txt", "data.bin"].map(String::from)
    );
    window.set_default_size(700, 500);
    act(&window, "win.view-sidebar", None);
    let settings = window.settings();
    window.close();
    settled();
    assert_eq!(
        settings::enumerated::<SortMethod>(&settings, setting::SORT_METHOD),
        SortMethod::Size
    );
    assert_eq!(
        settings::enumerated::<SortType>(&settings, setting::SORT_TYPE),
        SortType::Descending
    );
    assert_eq!(
        (
            settings.int(window_state::WIDTH),
            settings.int(window_state::HEIGHT),
            settings.boolean(window_state::MAXIMIZED)
        ),
        (700, 500, false)
    );
    assert!(settings.boolean(setting::VIEW_SIDEBAR));
    let reopened = Window::new(&registered(), &settings);
    assert_eq!(reopened.default_size(), (700, 500));
    reopened.destroy();
    let root = scratch("sorted-");
    let path = made(root.path(), "project.zip");
    for method in [
        SortMethod::Name,
        SortMethod::Size,
        SortMethod::Type,
        SortMethod::Time,
        SortMethod::Path,
    ] {
        for order in [SortType::Ascending, SortType::Descending] {
            let sorted = window_with(|settings| {
                settings::set_enumerated(settings, setting::SORT_METHOD, method);
                settings::set_enumerated(settings, setting::SORT_TYPE, order);
            });
            opened(&sorted, &path);
            act(&sorted, "win.list-mode", Some(&"all-files".to_variant()));
            let first = names(&sorted);
            assert_eq!(first.len(), 5, "{method:?} {order:?}");
            let written = sorted.settings();
            sorted.close();
            settled();
            assert_eq!(
                settings::enumerated::<SortMethod>(&written, setting::SORT_METHOD),
                method
            );
            assert_eq!(
                settings::enumerated::<SortType>(&written, setting::SORT_TYPE),
                order
            );
        }
    }
    // A column without a sort leaves the name's.
    let unsorted = super::window();
    let list: gtk::ColumnView = part(&unsorted, "list");
    list.sort_by_column(None, gtk::SortType::Ascending);
    let written = unsorted.settings();
    unsorted.close();
    settled();
    assert_eq!(
        settings::enumerated::<SortMethod>(&written, setting::SORT_METHOD),
        SortMethod::Name
    );
    let _ = registered();
}
