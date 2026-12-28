// SPDX-License-Identifier: GPL-3.0-or-later

//! The folders of an archive walked: rows entered, the way back, forward,
//! up and home, the path bar, the sidebar, every file listed, the search
//! in the path bar, the View Options -- the sort, hidden files -- the
//! narrow list, the selection and the actions it turns on, the context
//! menu, and the sort and layout kept across windows; and the pictures of
//! the search and of every file listed.

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use std::path::PathBuf;

use adw::prelude::*;
use atomos_archive_manager::settings::{self, ListMode, SortMethod, SortType, keys as setting};
use atomos_archive_manager::window::Window;
use atomos_desktop_kit::location::{Mode, PathBar};
use atomos_desktop_kit::motion::Transition;
use atomos_desktop_kit::sidebar::{Sidebar, SidebarItem};
use atomos_desktop_kit::window_state;
use atomos_desktop_testkit::harness::Test;
use gtk::gdk::{Key, ModifierType};

use super::{
    act, activate_row, dialog, dismissed, drained, enabled, laid_out, linked_reader, made, made_of,
    names, opened, part, registered, said, scratch, select, window, window_with,
};

/// The tests of this module.
pub(crate) fn navigation_tests() -> Vec<Test> {
    vec![
        Test::new("folders_are_entered_and_left_every_way", folders_walked),
        Test::new("the_path_bar_goes_to_the_folder_it_names", location_bar),
        Test::new("the_sidebar_shows_and_enters_the_folders", sidebar),
        Test::new(
            "every_file_is_listed_and_its_folder_reached",
            every_file_listed,
        ),
        Test::new(
            "the_path_bar_s_search_finds_files_below_the_folder",
            searched,
        ),
        Test::new("the_views_and_the_search_s_states_crossfade", crossfaded),
        Test::new("the_view_options_sort_the_list", view_options_sort),
        Test::new(
            "folders_are_sorted_by_the_count_their_cells_show",
            folders_sorted_by_count,
        ),
        Test::new("hidden_files_are_listed_only_when_asked", hidden_files),
        Test::new(
            "the_narrow_list_shows_its_columns_under_each_name",
            narrow_list,
        ),
        Test::new(
            "the_selection_turns_the_actions_on_and_off",
            selection_actions,
        ),
        Test::new("the_context_menu_opens_by_key_and_by_click", context_menu),
        Test::new("the_sort_and_the_layout_are_kept_across_windows", sort_kept),
        Test::new("the_search_is_drawn_with_each_hit_s_folder", search_drawn),
        Test::new(
            "every_file_listed_is_drawn_with_its_folder",
            all_files_drawn,
        ),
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
    drained();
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

/// The path bar: its root crumb names the archive, and its location is the
/// folder shown; Ctrl+L edits the location, where a folder written with
/// or without its slashes is gone to, nothing goes to the top, and a
/// folder the archive lacks or a name that is none marks the entry until
/// it changes. A crumb's location is gone to as well.
fn location_bar() {
    let (window, _root) = project_shown();
    let session = window.session();
    let bar: PathBar = part(&window, "path_bar");
    assert_eq!(bar.root_label(), "project.tar.gz");
    let entry: gtk::Entry = part(&window, "location_entry");
    for (written, location) in [
        ("docs/guide", "/docs/guide"),
        ("/src/", "/src"),
        ("", "/"),
        ("/", "/"),
    ] {
        act(&window, "win.focus-location", None);
        assert_eq!(bar.mode(), Mode::Location);
        assert!(
            GtkWindowExt::focus(&window).is_some_and(|focused| focused.is_ancestor(&entry)),
            "the entry takes the focus"
        );
        entry.set_text(written);
        entry.emit_activate();
        drained();
        assert_eq!(session.location(), location, "{written:?}");
        assert_eq!(bar.location(), location, "{written:?}");
        assert_eq!(bar.mode(), Mode::Path, "{written:?}");
    }
    act(&window, "win.focus-location", None);
    for refused in ["missing", "docs/../src", "notes.txt"] {
        entry.set_text(refused);
        entry.emit_activate();
        drained();
        assert!(entry.has_css_class("error"), "{refused:?}");
        assert_eq!(session.location(), "/", "{refused:?}");
    }
    entry.set_text("docs");
    assert!(!entry.has_css_class("error"));
    bar.leave();
    // A crumb asks for its location; in every file's list it lists the
    // folder again.
    act(&window, "win.list-mode", Some(&"all-files".to_variant()));
    assert!(!bar.emit_by_name::<bool>("navigate", &[&"/missing"]));
    assert!(session.all_files(), "a location refused leaves the list");
    assert!(bar.emit_by_name::<bool>("navigate", &[&"/docs"]));
    assert!(!session.all_files());
    assert_eq!(session.location(), "/docs");
    assert_eq!(
        window
            .lookup_action("list-mode")
            .and_then(|mode| mode.state())
            .and_then(|state| state.str().map(String::from))
            .as_deref(),
        Some("as-folder"),
        "the View Options say so"
    );
    assert_eq!(
        settings::enumerated::<ListMode>(&window.settings(), setting::LIST_MODE),
        ListMode::AsFolder
    );
    window.destroy();
}

/// The titles of the sidebar's items its filter keeps, in order.
fn sidebar_titles(window: &Window) -> Vec<String> {
    let sidebar: Sidebar = part(window, "sidebar");
    let filter = sidebar.filter();
    (0..sidebar.items().n_items())
        .filter_map(|index| sidebar.item(index))
        .filter(|item| filter.as_ref().is_none_or(|filter| filter.match_(item)))
        .filter_map(|item| item.title())
        .collect()
}

/// The sidebar, the kit's: the archive, then its folders under their
/// title; choosing one shows it, the item of the folder shown is the one
/// selected, and where the sidebar lies over the list it gives way.
fn sidebar() {
    let (window, _root) = project_shown();
    let split: adw::OverlaySplitView = part(&window, "split_view");
    let unsided: gtk::Box = part(&window, "unsided");
    assert!(split.shows_sidebar(), "shown at first");
    assert!(
        !unsided.is_visible(),
        "the menu and the indicator are the sidebar's"
    );
    let sidebar: Sidebar = part(&window, "sidebar");
    assert_eq!(
        sidebar_titles(&window),
        ["project.tar.gz", "docs", "src"].map(String::from)
    );
    let icons: Vec<Option<String>> = (0..3)
        .map(|index| sidebar.item(index).and_then(|item| item.icon_name()))
        .collect();
    assert_eq!(
        icons,
        [
            Some("package-x-generic-symbolic".to_owned()),
            Some("folder-symbolic".to_owned()),
            Some("folder-symbolic".to_owned())
        ]
    );
    assert_eq!(
        sidebar
            .section(1)
            .and_then(|section| section.title())
            .as_deref(),
        Some("Folders")
    );
    assert_eq!(sidebar.selected(), 0, "the archive's top is shown");
    sidebar.emit_by_name::<()>("activated", &[&1_u32]);
    drained();
    assert_eq!(window.session().location(), "/docs");
    assert_eq!(sidebar.selected(), 1);
    // A folder below one at the top selects that one; the top, the archive.
    assert!(window.session().go_to_location("/docs/guide"));
    assert_eq!(sidebar.selected(), 1);
    act(&window, "win.go-up", None);
    act(&window, "win.go-up", None);
    assert_eq!(window.session().location(), "/");
    assert_eq!(sidebar.selected(), 0);
    assert!(window.session().go_to_location("/src"));
    assert_eq!(sidebar.selected(), 2);
    // An item beyond the last does nothing; the archive's shows its top.
    sidebar.emit_by_name::<()>("activated", &[&100_u32]);
    drained();
    assert_eq!(window.session().location(), "/src");
    sidebar.emit_by_name::<()>("activated", &[&0_u32]);
    drained();
    assert_eq!(window.session().location(), "/");
    // Over the list, collapsed, the sidebar gives the list its place back
    // once a folder is chosen.
    split.set_collapsed(true);
    split.set_show_sidebar(true);
    sidebar.emit_by_name::<()>("activated", &[&2_u32]);
    drained();
    assert_eq!(window.session().location(), "/src");
    assert!(!split.shows_sidebar(), "the sidebar stays over the list");
    split.set_collapsed(false);
    split.set_show_sidebar(true);
    act(&window, "win.view-sidebar", None);
    assert!(!split.shows_sidebar());
    assert!(unsided.is_visible(), "the content's header takes them");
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

/// Every file listed, the path bar at the archive's top; a file's folder
/// reached from it, which lists the folder again; the mode written to the
/// settings.
fn every_file_listed() {
    let (window, _root) = project_shown();
    let bar: PathBar = part(&window, "path_bar");
    activate_row(&window, "docs");
    assert!(
        !column(&window, "path").is_visible(),
        "a folder's rows share theirs"
    );
    act(&window, "win.list-mode", Some(&"all-files".to_variant()));
    assert!(window.session().all_files());
    assert_eq!(bar.location(), "/");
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
    assert_eq!(bar.location(), "/docs/guide");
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

/// Ctrl+F turns the path bar into the search, which lists the files of the
/// folder shown and below it whose names hold the words, case aside, each
/// with its location; Escape -- the path bar's leave -- lists the folder
/// again. Every file's list is searched from the archive's top.
fn searched() {
    let (window, _root) = project_shown();
    let bar: PathBar = part(&window, "path_bar");
    let entry: gtk::SearchEntry = part(&window, "search_entry");
    let searched_for = |words: &str| {
        entry.set_text(words);
        entry.emit_by_name::<()>("search-changed", &[]);
        drained();
    };
    act(&window, "win.find", None);
    assert_eq!(bar.mode(), Mode::Search);
    searched_for("TXT");
    assert_eq!(window.session().query(), "TXT");
    assert_eq!(
        names(&window),
        ["intro.txt", "notes.txt", "readme.txt"].map(String::from)
    );
    assert!(column(&window, "path").is_visible());
    bar.leave();
    drained();
    assert_eq!(window.session().query(), "");
    assert_eq!(names(&window).len(), 4);
    assert!(!column(&window, "path").is_visible());
    // Below the folder shown alone.
    activate_row(&window, "docs");
    act(&window, "win.find", None);
    searched_for("txt");
    assert_eq!(
        names(&window),
        ["intro.txt", "readme.txt"].map(String::from)
    );
    // A search that finds nothing says so.
    let found: adw::ViewStack = part(&window, "found");
    assert_eq!(found.visible_child_name().as_deref(), Some("list"));
    searched_for("nothing of the kind");
    assert_eq!(names(&window), Vec::<String>::new());
    assert_eq!(found.visible_child_name().as_deref(), Some("none"));
    searched_for("txt");
    assert_eq!(found.visible_child_name().as_deref(), Some("list"));
    // Every file's list is searched whole.
    act(&window, "win.list-mode", Some(&"all-files".to_variant()));
    assert_eq!(names(&window).len(), 3);
    bar.leave();
    drained();
    assert_eq!(names(&window).len(), 5);
    window.destroy();
}

/// The empty page and the archive's are the window's two views, and the
/// list and a search's nothing found two states of one: each stack
/// crossfades, and each change shows the page asked for.
fn crossfaded() {
    let root = scratch("crossfaded-");
    let path = made(root.path(), "project.tar.gz");
    let window = window();
    let pages: adw::ViewStack = part(&window, "pages");
    let found: adw::ViewStack = part(&window, "found");
    for stack in [&pages, &found] {
        assert_eq!(
            Transition::of(stack.upcast_ref()),
            Some(Transition::Content)
        );
    }
    assert_eq!(pages.visible_child_name().as_deref(), Some("empty"));
    opened(&window, &path);
    assert_eq!(pages.visible_child_name().as_deref(), Some("archive"));
    assert_eq!(found.visible_child_name().as_deref(), Some("list"));
    act(&window, "win.find", None);
    let entry: gtk::SearchEntry = part(&window, "search_entry");
    entry.set_text("nothing of the kind");
    entry.emit_by_name::<()>("search-changed", &[]);
    drained();
    assert_eq!(found.visible_child_name().as_deref(), Some("none"));
    part::<PathBar>(&window, "path_bar").leave();
    drained();
    assert_eq!(found.visible_child_name().as_deref(), Some("list"));
    for stack in [&pages, &found] {
        assert_eq!(
            Transition::of(stack.upcast_ref()),
            Some(Transition::Content)
        );
    }
    window.destroy();
}

/// The View Options sort the list by a column, reversed or not; a column's
/// header clicked sorts it too, and the View Options show it; every sort
/// is written as it changes.
fn view_options_sort() {
    let (window, _root) = project_shown();
    let written = window.settings();
    let sort_of = || {
        (
            settings::enumerated::<SortMethod>(&written, setting::SORT_METHOD),
            settings::enumerated::<SortType>(&written, setting::SORT_TYPE),
        )
    };
    let state = |name: &str| {
        window
            .lookup_action(name)
            .and_then(|action| action.state())
            .unwrap_or_else(|| panic!("no {name}"))
    };
    act(&window, "win.sort-by", Some(&"size".to_variant()));
    assert_eq!(sort_of(), (SortMethod::Size, SortType::Ascending));
    assert_eq!(state("sort-by").str(), Some("size"));
    // Folders first, each by what it holds.
    assert_eq!(
        names(&window),
        ["src", "docs", "data.bin", "notes.txt"].map(String::from)
    );
    act(&window, "win.sort-reversed", None);
    assert_eq!(sort_of(), (SortMethod::Size, SortType::Descending));
    assert_eq!(state("sort-reversed").get::<bool>(), Some(true));
    assert_eq!(
        names(&window),
        ["docs", "src", "notes.txt", "data.bin"].map(String::from)
    );
    // Narrow, the size column is hidden, and still sorts: neither the order
    // nor the sort written changes, and sorting by it from the View
    // Options keeps working.
    window.set_narrow(true);
    drained();
    assert!(!column(&window, "size").is_visible());
    assert_eq!(sort_of(), (SortMethod::Size, SortType::Descending));
    assert_eq!(
        names(&window),
        ["docs", "src", "notes.txt", "data.bin"].map(String::from)
    );
    act(&window, "win.sort-reversed", None);
    assert_eq!(sort_of(), (SortMethod::Size, SortType::Ascending));
    assert_eq!(
        names(&window),
        ["src", "docs", "data.bin", "notes.txt"].map(String::from)
    );
    act(&window, "win.sort-reversed", None);
    window.set_narrow(false);
    drained();
    assert_eq!(sort_of(), (SortMethod::Size, SortType::Descending));
    // A header clicked: the list's own sort.
    part::<gtk::ColumnView>(&window, "list")
        .sort_by_column(Some(&column(&window, "type")), gtk::SortType::Ascending);
    drained();
    assert_eq!(sort_of(), (SortMethod::Type, SortType::Ascending));
    assert_eq!(state("sort-by").str(), Some("type"));
    assert_eq!(state("sort-reversed").get::<bool>(), Some(false));
    // Taking the window apart writes no sort, though its list drops its
    // columns as it goes.
    let gone = window.downgrade();
    window.destroy();
    drop(window);
    drained();
    assert!(gone.upgrade().is_none(), "the window lives on");
    assert_eq!(sort_of(), (SortMethod::Type, SortType::Ascending));
    // A setting one of its actions followed, changed once it is gone,
    // reaches nothing of it: GIO says nothing went to a group gone.
    let complaints = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let counted = std::sync::Arc::clone(&complaints);
    let handler = glib::log_set_handler(
        Some("GLib-GIO"),
        glib::LogLevels::LEVEL_CRITICAL,
        false,
        false,
        move |_, _, _| {
            // Ordering: Relaxed -- a count whose own value is all that is read; no other
            // data is published through it.
            counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        },
    );
    for shown in [true, false] {
        written
            .set_boolean(setting::SHOW_HIDDEN, shown)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drained();
    }
    glib::log_remove_handler(Some("GLib-GIO"), handler);
    // Ordering: Relaxed -- only the count's own value is read, once its handler is removed;
    // no other data is published through it.
    assert_eq!(
        complaints.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "GIO's complaints"
    );
}

/// A folder's size cell shows how many members it holds, and the size
/// column sorts folders by that count, not by their bytes, as GNOME Files
/// does (CONTRIBUTING §5d rule 54): one large file before five small ones.
fn folders_sorted_by_count() {
    let root = scratch("counted-");
    let project = root.path().join("counted");
    let mut files = vec![("large/one.bin".to_owned(), "x".repeat(10_000))];
    files.extend((1..=5).map(|number| (format!("many/{number}.txt"), "y".to_owned())));
    for (path, text) in &files {
        let file = project.join(path);
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        std::fs::write(&file, text).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let paths: Vec<PathBuf> = ["large", "many"]
        .iter()
        .map(|name| project.join(name))
        .collect();
    let path = made_of(root.path(), "counted.tar.gz", &paths);
    let window = window();
    opened(&window, &path);
    act(&window, "win.sort-by", Some(&"size".to_variant()));
    assert_eq!(names(&window), ["large", "many"].map(String::from));
    act(&window, "win.sort-reversed", None);
    assert_eq!(names(&window), ["many", "large"].map(String::from));
    window.destroy();
}

/// Files and folders whose names start with a dot are left out of the
/// list, the sidebar and the search, unless Show Hidden Files is on; a
/// hidden folder entered shows what it holds.
fn hidden_files() {
    let root = scratch("hidden-");
    let project = laid_out(root.path());
    for (path, text) in [
        (".hidden.txt", "hidden\n"),
        (".config/settings.txt", "set\n"),
    ] {
        let file = project.join(path);
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        std::fs::write(&file, text).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    std::fs::create_dir(project.join("empty")).unwrap_or_else(|error| panic!("{}", said(&error)));
    let paths: Vec<PathBuf> = ["docs", ".config", ".hidden.txt", "notes.txt", "empty"]
        .iter()
        .map(|name| project.join(name))
        .collect();
    let path = made_of(root.path(), "hidden.tar.gz", &paths);
    let window = window();
    opened(&window, &path);
    // Shown at first (Q-542): whatever is extracted is seen.
    assert!(window.settings().boolean(setting::SHOW_HIDDEN));
    assert_eq!(
        names(&window),
        [".config", "docs", "empty", ".hidden.txt", "notes.txt"].map(String::from)
    );
    assert_eq!(
        sidebar_titles(&window),
        ["hidden.tar.gz", ".config", "docs", "empty"].map(String::from)
    );
    // Turned off, the list, the sidebar and the search leave them out. The
    // sidebar keeps its items and the one selected: it filters, and reads
    // the archive no further.
    assert!(window.session().go_to_location("/docs"));
    let sidebar: Sidebar = part(&window, "sidebar");
    let docs = sidebar.selected_item();
    assert_eq!(
        docs.as_ref().and_then(SidebarItem::title).as_deref(),
        Some("docs")
    );
    act(&window, "win.show-hidden", None);
    assert!(!window.settings().boolean(setting::SHOW_HIDDEN));
    assert_eq!(sidebar.selected_item(), docs, "the selection moved");
    assert!(window.session().go_to_location("/"));
    assert_eq!(
        names(&window),
        ["docs", "empty", "notes.txt"].map(String::from)
    );
    assert_eq!(
        sidebar_titles(&window),
        ["hidden.tar.gz", "docs", "empty"].map(String::from)
    );
    act(&window, "win.find", None);
    part::<gtk::SearchEntry>(&window, "search_entry").set_text("t");
    part::<gtk::SearchEntry>(&window, "search_entry").emit_by_name::<()>("search-changed", &[]);
    drained();
    assert!(!names(&window).contains(&"settings.txt".to_owned()));
    part::<PathBar>(&window, "path_bar").leave();
    // A hidden folder entered shows what it holds.
    assert!(window.session().go_to_location(".config"));
    assert_eq!(names(&window), ["settings.txt"].map(String::from));
    // A search in an empty folder that finds nothing says so, and the
    // folder is an empty list again once the search ends, though the list
    // changes neither time.
    let found: adw::ViewStack = part(&window, "found");
    assert!(window.session().go_to_location("/empty"));
    assert_eq!(found.visible_child_name().as_deref(), Some("list"));
    act(&window, "win.find", None);
    let entry: gtk::SearchEntry = part(&window, "search_entry");
    entry.set_text("x");
    entry.emit_by_name::<()>("search-changed", &[]);
    drained();
    assert_eq!(found.visible_child_name().as_deref(), Some("none"));
    part::<PathBar>(&window, "path_bar").leave();
    drained();
    assert_eq!(found.visible_child_name().as_deref(), Some("list"));
    window.destroy();
}

/// The narrow list: the name column alone, what the others show in a line
/// under each name -- size, type and time, or the location where files of
/// many folders are listed -- and every column back when wide again.
fn narrow_list() {
    let (window, _root) = project_shown();
    let details = || {
        super::descendants(window.upcast_ref())
            .into_iter()
            .filter(|widget| widget.buildable_id().as_deref() == Some("details"))
            .filter(gtk::prelude::WidgetExt::is_visible)
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .map(|label| label.label().to_string())
            .collect::<Vec<String>>()
    };
    assert_eq!(details(), Vec::<String>::new(), "wide, the columns show it");
    // Each narrower breakpoint says narrow again: the list folds once.
    let folds = std::rc::Rc::new(std::cell::Cell::new(0_u32));
    let counted = folds.clone();
    let handler = window.connect_narrow_notify(move |_| counted.set(counted.get() + 1));
    window.set_narrow(true);
    window.set_narrow(true);
    window.disconnect(handler);
    assert_eq!(folds.get(), 1, "folded once");
    drained();
    for id in ["size", "type", "time", "path"] {
        assert!(!column(&window, id).is_visible(), "{id}");
    }
    // A file's size, decimal; a folder's, its count of members directly
    // in it -- docs holds guide and readme.txt (CONTRIBUTING §5d rule 54).
    let lines = details();
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("7\u{a0}B \u{b7} ")),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("2 items \u{b7} Folder")),
        "{lines:?}"
    );
    act(&window, "win.list-mode", Some(&"all-files".to_variant()));
    let lines = details();
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("/docs/guide \u{b7} ")),
        "{lines:?}"
    );
    act(&window, "win.list-mode", Some(&"as-folder".to_variant()));
    window.set_narrow(false);
    drained();
    for id in ["size", "type", "time"] {
        assert!(column(&window, id).is_visible(), "{id}");
    }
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

/// Emits a key press on each key controller of `widget`, the one added last
/// first, as GTK delivers one (it puts a controller added in front of those
/// before it), until one handles it; whether one did.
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
    drained();
    handled
}

/// The context menu the window shows, if any: held by the host around the
/// list, which presents it as it is allocated, as the kit finds it
/// (`atomos_desktop_kit::menu::shown`).
fn menu(window: &Window) -> Option<gtk::PopoverMenu> {
    atomos_desktop_kit::menu::shown(&part::<adw::Bin>(window, "menu_host"))
}

/// The context menu: a file's by the menu key, a folder's by Shift+F10
/// and by a secondary click, none without a selection; other keys pass,
/// and Delete asks what to delete.
fn context_menu() {
    let (window, _root) = project_shown();
    let list: gtk::ColumnView = part(&window, "list");
    assert!(key_pressed(&list, Key::Menu, ModifierType::empty()));
    assert!(menu(&window).is_none(), "no menu without a selection");
    select(&window, &["notes.txt"]);
    assert!(key_pressed(&list, Key::Menu, ModifierType::empty()));
    let shown = menu(&window).unwrap_or_else(|| panic!("no file menu"));
    assert!(shown.is_visible());
    shown.popdown();
    drained();
    assert!(menu(&window).is_none(), "the closed menu is not shown");
    assert!(shown.parent().is_none(), "the closed menu is removed");
    select(&window, &["docs"]);
    assert!(key_pressed(&list, Key::F10, ModifierType::SHIFT_MASK));
    menu(&window)
        .unwrap_or_else(|| panic!("no folder menu"))
        .popdown();
    drained();
    let click = list
        .observe_controllers()
        .into_iter()
        .filter_map(Result::ok)
        .find_map(|controller| controller.downcast::<gtk::GestureClick>().ok())
        .unwrap_or_else(|| panic!("no secondary click"));
    click.emit_by_name::<()>("pressed", &[&1_i32, &20.0_f64, &30.0_f64]);
    drained();
    menu(&window)
        .unwrap_or_else(|| panic!("no menu at the click"))
        .popdown();
    drained();
    assert!(!key_pressed(&list, Key::a, ModifierType::empty()));
    assert!(!key_pressed(&list, Key::F10, ModifierType::empty()));
    act(&window, "win.show-menu", None);
    menu(&window)
        .unwrap_or_else(|| panic!("no menu by the action"))
        .popdown();
    drained();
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
    drained();
    // Folders first, then the larger file.
    assert_eq!(
        names(&window),
        ["docs", "src", "notes.txt", "data.bin"].map(String::from)
    );
    window.set_default_size(700, 500);
    act(&window, "win.view-sidebar", None);
    let settings = window.settings();
    window.close();
    drained();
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
    assert!(
        !settings.boolean(setting::VIEW_SIDEBAR),
        "hidden, where it showed at first"
    );
    let reopened = Window::new(&registered(), &settings, &linked_reader());
    assert_eq!(reopened.default_size(), (700, 500));
    reopened.destroy();
    // A window narrow enough to fold its sidebar away leaves the setting as
    // it was: the sidebar hidden there is the width's, not the person's.
    let _ = settings.set_boolean(setting::VIEW_SIDEBAR, true);
    let narrow = Window::new(&registered(), &settings, &linked_reader());
    // A window is saved as it closes once it was shown.
    narrow.present();
    drained();
    let split: adw::OverlaySplitView = part(&narrow, "split_view");
    split.set_collapsed(true);
    split.set_show_sidebar(false);
    let _ = settings.set_int(setting::NAME_COLUMN_WIDTH, 0);
    narrow.close();
    drained();
    assert_ne!(settings.int(setting::NAME_COLUMN_WIDTH), 0, "not saved");
    assert!(
        settings.boolean(setting::VIEW_SIDEBAR),
        "the width's choice"
    );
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
            drained();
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
    drained();
    assert_eq!(
        settings::enumerated::<SortMethod>(&written, setting::SORT_METHOD),
        SortMethod::Name
    );
    let _ = registered();
}

/// A window showing the project archive, laid out for its pictures.
fn pictured_project() -> (Window, tempfile::TempDir) {
    let root = scratch("pictured-");
    let path = made(root.path(), "project.tar.gz");
    let window = super::pictured();
    opened(&window, &path);
    (window, root)
}

/// The search drawn: its words in the path bar, the files found below the
/// folder listed, each with the folder it is in.
fn search_drawn() {
    let (window, _root) = pictured_project();
    act(&window, "win.find", None);
    let entry: gtk::SearchEntry = part(&window, "search_entry");
    entry.set_text("txt");
    entry.emit_by_name::<()>("search-changed", &[]);
    drained();
    assert_eq!(
        names(&window),
        ["intro.txt", "notes.txt", "readme.txt"].map(String::from)
    );
    assert!(column(&window, "path").is_visible());
    super::compared(&window, "search");
    part::<PathBar>(&window, "path_bar").leave();
    window.destroy();
}

/// Every file of the archive listed at once, each with its folder.
fn all_files_drawn() {
    let (window, _root) = pictured_project();
    act(&window, "win.list-mode", Some(&"all-files".to_variant()));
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
    super::compared(&window, "all-files");
    window.destroy();
}
