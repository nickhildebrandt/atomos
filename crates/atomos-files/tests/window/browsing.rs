// SPDX-License-Identifier: GPL-3.0-or-later

//! Browsing: the places a window goes to and its history, the path bar's
//! crumbs and typed locations, the search and its bounds, Recent, Starred
//! and the trash, the pages of a place without items, the folder watched,
//! the hidden files, the sort, the two views and their columns, the
//! sidebar's places and drives, the context menus, the dates the views
//! write, and the items and their icons; and the pictures of the places a
//! person goes to -- a place typed, a search, Starred, the trash, a drive.

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use std::cell::RefCell;
use std::fmt::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_desktop_kit::location::{Mode, PathBar};
use atomos_desktop_kit::motion::{DURATION, Transition};
use atomos_desktop_kit::program;
use atomos_desktop_kit::sidebar::{Sidebar, SidebarItem};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait::{ran_for, until_undrained, waited};
use atomos_desktop_testkit::{accessibility, layout, motion, translations};
use atomos_files::application::{self, Machine};
use atomos_files::browser::{self, State};
use atomos_files::format;
use atomos_files::icon::Icon;
use atomos_files::item::Item;
use atomos_files::messages;
use atomos_files::places;
use atomos_files::settings::{SortColumn, View, keys as setting};
use atomos_files::window::Window;
use atomos_files_model::drives::Drive;
use atomos_files_model::listing;
use atomos_files_model::location::Location;
use atomos_files_model::starred::Starred;
use atomos_files_model::trash;
use atomos_layout::MINIMUM_SIZE;
use atomos_testkit::timeout::Timeout;
use glib::translate::IntoGlib;

use super::{
    AtHome, act, aged, broken_trash, browser_of, compared, drained, enabled, loaded, mended_trash,
    names, part, pictured_at, pictured_over, said, scratch, select, toasts_said, unoccupied, until,
    went, window_at, window_in,
};

/// The tests of this module, each named `browsing_...`.
#[expect(
    clippy::too_many_lines,
    reason = "the module's list of its tests, one entry each, read best whole"
)]
pub(crate) fn browsing_tests() -> Vec<Test> {
    vec![
        Test::new("browsing_goes_back_forward_up_and_home", walked_history),
        Test::new(
            "browsing_follows_the_path_bar_s_crumbs_and_typing",
            path_bar,
        ),
        Test::new(
            "browsing_says_a_refused_location_in_german",
            refused_in_german,
        ),
        Test::new(
            "browsing_opens_the_location_entry_on_slash_and_tilde",
            typed_keys,
        ),
        Test::new(
            "browsing_searches_in_batches_and_says_when_cut_short",
            search,
        ),
        Test::new(
            "browsing_gives_the_view_the_keyboard_but_not_from_a_search",
            view_given_the_keyboard,
        ),
        Test::new("browsing_reads_recent_starred_and_the_trash", views_of_many),
        Test::new("a_window_made_at_recent_lists_its_files", made_at_recent),
        Test::new("browsing_says_why_a_place_shows_nothing", emptiness),
        Test::new("browsing_reads_a_folder_again_once_it_changed", watched),
        Test::new(
            "browsing_shows_hidden_files_and_sorts_as_asked",
            hidden_and_sorted,
        ),
        Test::new("browsing_switches_views_and_folds_the_columns", views),
        Test::new(
            "browsing_crossfades_between_the_views_and_their_pages",
            crossfaded,
        ),
        Test::new("browsing_fades_in_another_place_alone", faded_in),
        Test::new(
            "browsing_fades_the_parent_folder_in_frame_by_frame",
            parent_faded_in,
        ),
        Test::new(
            "browsing_fades_the_folder_gone_back_to_in_frame_by_frame",
            back_faded_in,
        ),
        Test::new("browsing_lists_the_places_and_the_drives", sidebar_places),
        Test::new("browsing_keeps_whether_the_sidebar_shows", sidebar_shown),
        Test::new(
            "browsing_lists_no_drive_from_a_table_it_cannot_read",
            unread_table,
        ),
        Test::new(
            "browsing_passes_over_a_disk_s_trash_it_cannot_list",
            unlisted_trash,
        ),
        Test::new(
            "browsing_says_what_a_search_left_out_in_english_and_german",
            search_gaps,
        ),
        Test::new(
            "browsing_says_a_folder_and_the_trash_listed_to_their_bounds",
            listed_to_bounds,
        ),
        Test::new(
            "browsing_opens_the_context_menus_and_selects_all",
            context_menus,
        ),
        Test::new(
            "browsing_opens_the_selection_s_menu_from_the_keyboard_at_its_item",
            keyed_menu_at_the_item,
        ),
        Test::new(
            "browsing_opens_the_place_s_menu_over_an_empty_folder",
            empty_folder_menu,
        ),
        Test::new(
            "browsing_gives_an_empty_folder_s_page_the_keyboard",
            empty_folder_keyboard,
        ),
        Test::new(
            "browsing_opens_a_place_of_the_sidebar_or_the_path_bar_from_its_menu",
            place_menus,
        ),
        Test::new("browsing_shows_loading_only_past_a_second", loading),
        Test::new("browsing_writes_dates_relative_to_now", dates),
        Test::new(
            "browsing_makes_no_thumbnail_where_they_are_off",
            unthumbnailed,
        ),
        Test::new(
            "browsing_items_and_icons_show_what_they_are",
            items_and_icons,
        ),
        Test::new(
            "browsing_draws_the_location_entry_with_a_place_typed",
            location_drawn,
        ),
        Test::new("browsing_draws_a_search_with_its_hits", search_drawn),
        Test::new("browsing_draws_the_starred_files", starred_drawn),
        Test::new("browsing_draws_the_trash_under_its_banner", trash_drawn),
        Test::new("browsing_draws_a_drive_chosen_in_the_sidebar", drive_drawn),
    ]
}

/// A browser's place, as the window shows it.
fn place(window: &Window) -> Location {
    browser_of(window).place()
}

/// The page the window's stack shows.
fn page(window: &Window) -> String {
    part::<adw::ViewStack>(window, "pages")
        .visible_child_name()
        .map_or_default(String::from)
}

/// The window's path bar.
fn bar(window: &Window) -> PathBar {
    part(window, "path_bar")
}

/// Asks the path bar to go to `location`, as a crumb or the entry does.
fn navigate(window: &Window, location: &str) -> bool {
    let went = bar(window).emit_by_name::<bool>("navigate", &[&location]);
    drained();
    loaded(window);
    went
}

/// The path bar's location entry.
#[track_caller]
fn location_entry(window: &Window) -> gtk::Entry {
    super::descendants(bar(window).upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Entry>().ok())
        .unwrap_or_else(|| panic!("no location entry"))
}

/// Types `text` in the path bar's location entry and presses Enter, as a
/// person does; whether the bar went back to its crumbs.
fn typed(window: &Window, text: &str) -> bool {
    let path_bar = bar(window);
    path_bar.edit_location();
    let entry = location_entry(window);
    entry.set_text(text);
    entry.emit_activate();
    drained();
    loaded(window);
    path_bar.mode() == Mode::Path
}

/// The window's history: back, forward, up and home, the buttons enabled
/// as the history allows, and the path bar's root, location and title.
fn walked_history() {
    let project = AtHome::project();
    let root = project.path().to_path_buf();
    let window = window_in(&root);
    let browser = browser_of(&window);
    assert_eq!(window.title().as_deref(), Some("project"));
    assert_eq!(browser.location(), "/project");
    assert_eq!(browser.root_label(), "Home");
    assert_eq!(browser.root_icon_name(), "user-home-symbolic");
    assert_eq!(
        names(&window),
        ["docs", "src", "data.bin", "notes.txt", "Zebra.txt"].map(String::from)
    );
    assert!(!enabled(&window, "win.back"));
    assert!(!enabled(&window, "win.forward"));
    assert!(enabled(&window, "win.up"));
    assert!(enabled(&window, "win.new-folder"));
    went(&window, Location::Folder(root.join("docs")));
    assert_eq!(browser.location(), "/project/docs");
    assert!(enabled(&window, "win.back"));
    // The place shown again is no new place in the history.
    went(&window, Location::Folder(root.join("docs")));
    act(&window, "win.back", None);
    loaded(&window);
    assert_eq!(place(&window), Location::Folder(root.clone()));
    assert!(!enabled(&window, "win.back"));
    assert!(enabled(&window, "win.forward"));
    act(&window, "win.forward", None);
    loaded(&window);
    assert_eq!(place(&window), Location::Folder(root.join("docs")));
    assert!(!enabled(&window, "win.forward"));
    // Back and forward where there is nothing are nothing.
    browser.forward();
    assert_eq!(place(&window), Location::Folder(root.join("docs")));
    act(&window, "win.up", None);
    loaded(&window);
    assert_eq!(place(&window), Location::Folder(root.clone()));
    act(&window, "win.home", None);
    loaded(&window);
    let home = glib::home_dir();
    assert_eq!(place(&window), Location::Folder(home.clone()));
    assert_eq!(window.title().as_deref(), Some("Home"));
    assert_eq!(browser.location(), "/");
    // Above home the root is the system's.
    act(&window, "win.up", None);
    loaded(&window);
    let above = home.parent().unwrap_or_else(|| panic!("home at the root"));
    assert_eq!(browser.root_label(), "Operating System");
    assert_eq!(browser.root_icon_name(), "drive-harddisk-symbolic");
    assert_eq!(browser.location(), above.to_string_lossy());
    went(&window, Location::Folder(PathBuf::from("/")));
    assert_eq!(window.title().as_deref(), Some("Operating System"));
    assert!(!enabled(&window, "win.up"));
    browser.up();
    assert_eq!(place(&window), Location::Folder(PathBuf::from("/")));
    // A new place forgets what was ahead.
    act(&window, "win.back", None);
    loaded(&window);
    went(&window, Location::Trash);
    assert!(!enabled(&window, "win.forward"));
    assert!(!enabled(&window, "win.new-folder"));
    assert!(!enabled(&window, "win.up"));
    // Two reads begun at once: only the later one is listed.
    went(&window, Location::Folder(root.clone()));
    browser.reload();
    browser.reload();
    loaded(&window);
    assert_eq!(names(&window).len(), 5);
    act(&window, "win.reload", None);
    loaded(&window);
    assert_eq!(names(&window).len(), 5);
    browser.back();
    loaded(&window);
    while browser.can_go_back() {
        browser.back();
    }
    browser.back();
    loaded(&window);
    window.destroy();
    // A browser that has read nothing yet goes where it is sent with no
    // place before it: what it was made at is no place it showed.
    let unread = atomos_files::browser::Browser::new(
        &root,
        &super::fixture("mounts").join("mountinfo"),
        super::clock(),
    );
    unread.go(Location::Folder(root.join("docs")));
    until("the place read", || unread.state() != State::Loading);
    assert_eq!(unread.place(), Location::Folder(root.join("docs")));
    assert_eq!(unread.state(), State::Items);
    let history = unread.navigation();
    assert!(
        !history.can_go_back() && !history.can_go_forward(),
        "no place before it"
    );
}

/// The path bar's crumbs go below the root the place shows; a typed
/// location is read as the location entry reads it, and text that names
/// no place Files opens stays in the entry, a toast saying why.
fn path_bar() {
    let project = AtHome::project();
    let root = project.path().to_path_buf();
    let window = window_in(&root);
    let browser = browser_of(&window);
    let home = glib::home_dir();
    assert_eq!(browser.crumb("/"), Location::Folder(home.clone()));
    assert_eq!(
        browser.crumb("/project/docs"),
        Location::Folder(root.join("docs"))
    );
    assert!(navigate(&window, "/project/src"));
    assert_eq!(place(&window), Location::Folder(root.join("src")));
    assert!(navigate(&window, "/"));
    assert_eq!(place(&window), Location::Folder(home.clone()));
    went(&window, Location::Folder(PathBuf::from("/usr")));
    assert_eq!(
        browser.crumb("/usr/share"),
        Location::Folder(PathBuf::from("/usr/share"))
    );
    assert_eq!(browser.crumb("/"), Location::Folder(PathBuf::from("/")));
    went(&window, Location::Recent);
    assert_eq!(browser.crumb("/"), Location::Recent);
    // Typed, from Recent: read in the home folder.
    let path_bar = bar(&window);
    act(&window, "win.edit-location", None);
    assert_eq!(path_bar.mode(), Mode::Location);
    assert_eq!(path_bar.typed_location(), "recent:///");
    path_bar.leave();
    assert!(typed(&window, "project/docs"));
    assert_eq!(place(&window), Location::Folder(root.join("docs")));
    act(&window, "win.edit-location", None);
    assert_eq!(
        path_bar.typed_location(),
        root.join("docs").to_string_lossy()
    );
    path_bar.leave();
    assert!(typed(&window, "~/project"));
    assert_eq!(place(&window), Location::Folder(root.clone()));
    // White space alone names nothing, and nothing is said: the window's
    // overlay is given no toast, shown or not.
    let toasts: gtk::Widget = part(&window, "toasts");
    assert!(!typed(&window, "  "));
    assert!(
        !super::descendants(&toasts)
            .iter()
            .any(|widget| widget.type_().name() == "AdwToastWidget"),
        "{:?}",
        toasts_said(&toasts)
    );
    path_bar.leave();
    // Text that names no place Files opens stays in the entry, marked, and
    // a toast says why in upstream's words; the view stays where it was.
    let refused = |text: &str, why: &str| {
        assert!(!typed(&window, text), "{text}");
        until(&format!("a toast saying {why:?}"), || {
            toasts_said(&toasts) == [why]
        });
        assert_eq!(path_bar.mode(), Mode::Location, "{text}");
        let entry = location_entry(&window);
        assert_eq!(entry.text(), text);
        assert!(entry.has_css_class("error"), "{text}");
        assert_eq!(place(&window), Location::Folder(root.clone()), "{text}");
        assert_eq!(browser.state(), State::Items, "{text}");
        path_bar.leave();
    };
    refused(
        "smb://server/share",
        "\u{201c}smb\u{201d} locations are not supported.",
    );
    refused(
        "file://server/share",
        "Unable to handle this kind of location.",
    );
    // A Windows share's name is no URI: a folder of that name below the
    // current one -- a backslash is no separator here -- which is not
    // there, and the view's page says so.
    let share = "\\\\server\\share";
    assert!(typed(&window, share));
    let missing = root.join(Path::new(share));
    assert_eq!(place(&window), Location::Folder(missing.clone()));
    assert_eq!(browser.state(), State::Failed);
    assert_eq!(page(&window), "empty");
    let empty: adw::StatusPage = part(&window, "empty_page");
    assert_eq!(
        empty.title().as_str(),
        format!("Unable to access \u{201c}{share}\u{201d}")
    );
    assert_eq!(
        empty.description().map(String::from),
        Some(format!(
            "Unable to find \u{201c}{}\u{201d}. Please check the spelling and try again.",
            missing.display()
        ))
    );
    went(&window, Location::Folder(root.clone()));
    act(&window, "win.search", None);
    assert_eq!(path_bar.mode(), Mode::Search);
    path_bar.leave();
    window.destroy();
}

/// A location Files does not open, typed in a German window: the toast
/// says why in the German catalogue's words, the scheme in its guillemets.
fn refused_in_german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::PROGRAM.translate_from(compiled.path());
    let project = AtHome::project();
    let window = window_in(project.path());
    let toasts: gtk::Widget = part(&window, "toasts");
    let crumbs = typed(&window, "smb://192.168.10.5/");
    // Waited for without a panic: the window is closed and English bound
    // again before the asserts, as drawn.rs does.
    let toasted = waited(Timeout::Answer, || !toasts_said(&toasts).is_empty());
    let shown = toasts_said(&toasts);
    window.destroy();
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    assert!(!crumbs, "the entry gave way to the crumbs");
    assert!(toasted.is_ok(), "no toast: {toasted:?}");
    assert_eq!(
        shown,
        ["Orte vom Typ \u{bb}smb\u{ab} werden nicht unterst\u{fc}tzt."]
    );
}

/// A place's items, once there, have the keyboard -- the view's keys work
/// at once, as upstream's -- but for a search typed in its entry, which
/// keeps it while the hits come, a place read again, which leaves it
/// where the person moved it, and a new place shown while an entry has
/// it, where the person is typing.
fn view_given_the_keyboard() {
    let project = AtHome::project();
    let window = window_in(project.path());
    let browser = browser_of(&window);
    until("the items there", || browser.state() == State::Items);
    let focused = || GtkWindowExt::focus(&window);
    let pages: adw::ViewStack = part(&window, "pages");
    let view = pages
        .visible_child()
        .unwrap_or_else(|| panic!("no view shown"));
    assert!(
        focused().is_some_and(|focus| focus == view || focus.is_ancestor(&view)),
        "{:?} has the keyboard",
        focused()
    );
    // The place read again -- a reload, a file changed in it -- leaves the
    // keyboard where the person moved it.
    let menu: gtk::MenuButton = part(&window, "menu_button");
    assert!(menu.grab_focus(), "the menu takes no keyboard");
    let on_menu = || focused().is_some_and(|focus| focus.is_ancestor(&menu));
    assert!(on_menu(), "{:?} has the keyboard", focused());
    act(&window, "win.reload", None);
    until("the items read again", || browser.state() == State::Items);
    drained();
    assert!(on_menu(), "a reload took the keyboard: {:?}", focused());
    act(&window, "win.search", None);
    let entry = focused().unwrap_or_else(|| panic!("the search has no keyboard"));
    assert!(
        entry.dynamic_cast_ref::<gtk::Editable>().is_some(),
        "{entry:?}"
    );
    browser.set_query("notes");
    until("the hits there", || browser.state() == State::Items);
    assert_eq!(focused(), Some(entry), "the search lost the keyboard");
    bar(&window).leave();
    // Another place shown while the location entry has the keyboard: the
    // entry keeps it.
    bar(&window).edit_location();
    let docs = project.path().join("docs");
    browser.go(Location::Folder(docs.clone()));
    until("the folder's items there", || {
        browser.state() == State::Items && names(&window).contains(&"guide".to_owned())
    });
    drained();
    assert!(
        focused().is_some_and(|focus| focus.dynamic_cast_ref::<gtk::Editable>().is_some()),
        "a new place took the keyboard from the entry: {:?}",
        focused()
    );
    bar(&window).leave();
    window.destroy();
}

/// The key controller of the tab shown's views, which takes what is
/// typed there beyond the actions' keys.
pub(super) fn views_keys(window: &Window) -> gtk::EventControllerKey {
    let pages: adw::ViewStack = part(window, "pages");
    pages
        .observe_controllers()
        .iter::<glib::Object>()
        .flatten()
        .filter_map(|controller| controller.downcast::<gtk::EventControllerKey>().ok())
        .find(|controller| controller.name().as_deref() == Some(atomos_files::slot::TYPED_KEYS))
        .unwrap_or_else(|| panic!("no key controller on the views"))
}

/// `/` and `~` typed in a view open the location entry at the root and at
/// home; another key, or one with a modifier, is left to the rest.
fn typed_keys() {
    let project = AtHome::project();
    let window = window_in(project.path());
    let keys = views_keys(&window);
    let pressed = |key: gtk::gdk::Key, modifiers: gtk::gdk::ModifierType| {
        let taken =
            keys.emit_by_name::<bool>("key-pressed", &[&key.into_glib(), &0_u32, &modifiers]);
        drained();
        taken
    };
    let path_bar = bar(&window);
    assert!(pressed(
        gtk::gdk::Key::slash,
        gtk::gdk::ModifierType::empty()
    ));
    assert_eq!(path_bar.mode(), Mode::Location);
    assert_eq!(path_bar.typed_location(), "/");
    // The cursor after it, nothing selected: what is typed next follows.
    let entry = location_entry(&window);
    assert_eq!(entry.text(), "/");
    assert_eq!(entry.selection_bounds(), None);
    assert_eq!(entry.position(), 1);
    path_bar.leave();
    assert!(pressed(
        gtk::gdk::Key::asciitilde,
        gtk::gdk::ModifierType::SHIFT_MASK
    ));
    assert_eq!(path_bar.typed_location(), "~/");
    path_bar.leave();
    assert!(pressed(
        gtk::gdk::Key::KP_Divide,
        gtk::gdk::ModifierType::empty()
    ));
    assert_eq!(path_bar.typed_location(), "/");
    path_bar.leave();
    assert!(pressed(
        gtk::gdk::Key::dead_tilde,
        gtk::gdk::ModifierType::empty()
    ));
    assert_eq!(path_bar.typed_location(), "~/");
    path_bar.leave();
    assert!(!pressed(gtk::gdk::Key::a, gtk::gdk::ModifierType::empty()));
    assert!(!pressed(
        gtk::gdk::Key::slash,
        gtk::gdk::ModifierType::CONTROL_MASK
    ));
    assert_eq!(path_bar.mode(), Mode::Path);
    window.destroy();
}

/// A search lists its hits as they are found, says where its bounds cut
/// it short, says where it found nothing, and ends with the place.
fn search() {
    let root = scratch("search-");
    let many = root.path().join("many");
    std::fs::create_dir_all(&many).unwrap_or_else(|error| panic!("{}", said(&error)));
    for number in 0..=browser::SEARCH_RESULTS {
        std::fs::write(many.join(format!("hit-{number}.txt")), "")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let window = window_in(&many);
    let browser = browser_of(&window);
    let banner: adw::Banner = part(&window, "incomplete_banner");
    browser.set_query("hit");
    until("the search is cut short", || {
        browser.state() == State::Items && browser.incomplete()
    });
    assert!(banner.is_revealed());
    assert_eq!(names(&window).len(), browser::SEARCH_RESULTS);
    assert_eq!(bar(&window).query(), "hit");
    // A search begun again at once lists only the later one's hits.
    browser.set_query("hit-1");
    browser.set_query("hit-10000");
    until("the later search ends", || {
        browser.state() == State::Items && names(&window) == ["hit-10000.txt"]
    });
    assert!(!browser.incomplete());
    assert!(!banner.is_revealed());
    let item = browser
        .items()
        .item(0)
        .and_downcast::<Item>()
        .unwrap_or_else(|| panic!("no hit"));
    assert_eq!(item.location(), many.to_string_lossy());
    browser.set_query("nothing-is-called-so");
    // The bar holds the query it was given in place of the last one: one
    // left empty kept a new place from clearing the search entry, whose
    // delayed search-changed then searched again.
    assert_eq!(bar(&window).query(), "nothing-is-called-so");
    // The same query asked again is no new search.
    browser.set_query("nothing-is-called-so");
    until("the search finds nothing", || {
        browser.state() == State::NoResults
    });
    assert_eq!(page(&window), "empty");
    let empty: adw::StatusPage = part(&window, "empty_page");
    assert_eq!(empty.title(), "No Results Found");
    assert_eq!(empty.icon_name().as_deref(), Some("edit-find-symbolic"));
    // A new place ends the search.
    went(&window, Location::Folder(root.path().to_path_buf()));
    assert_eq!(browser.query(), "");
    assert_eq!(names(&window), ["many"]);
    drop(browser);
    closed_while_searching(window, &many);
}

/// A window closed while its search runs: its browser is let go at once,
/// on the main thread, as the search's worker holds no reference to it
/// (the rulebook, R12.5; QA, 2026-12-22: a reference the worker held for
/// a moment was the last, and its drop there aborted Files). The gate the
/// worker waits on is the starred file, which every search reads first:
/// a named pipe here, whose opening waits for a writer. `window` is the
/// browser's only holder.
fn closed_while_searching(window: Window, many: &Path) {
    went(&window, Location::Folder(many.to_path_buf()));
    let piped = PipedStars::laid(browser::starred_file());
    let browser = browser_of(&window);
    let let_go = Arc::new(OnceLock::new());
    let going = Arc::clone(&let_go);
    let _notify = browser.add_weak_ref_notify(move || {
        let _ = going.set(std::thread::current().id());
    });
    browser.set_query("hit");
    drop(browser);
    window.destroy();
    drop(window);
    until("the browser is let go", || let_go.get().is_some());
    assert_eq!(
        let_go.get(),
        Some(&std::thread::current().id()),
        "the browser was let go on the main thread"
    );
    // The gate opens: a writer opened without waiting finds the search
    // reading, and its close is an empty list of stars. The search, whose
    // browser is gone, has nothing to hand its hits to.
    until("the search waits at its gate", || piped.opened());
    drop(piped);
    drained();
}

/// The starred file made a named pipe, the gate a search waits at, until
/// it is dropped: then, whether the test passed or failed, a search still
/// waiting is let on, the pipe removed and the stars kept written back, so
/// that no later read of the stars waits on the pipe for ever.
struct PipedStars {
    /// The starred file.
    starred: PathBuf,
    /// What it held before, where it was there.
    kept: Option<Vec<u8>>,
}

impl PipedStars {
    /// `starred` made a named pipe, what it held kept.
    fn laid(starred: PathBuf) -> Self {
        let kept = std::fs::read(&starred).ok();
        if let Some(folder) = starred.parent() {
            std::fs::create_dir_all(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        let _ = std::fs::remove_file(&starred);
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            &starred,
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        Self { starred, kept }
    }

    /// Whether a writer's end opened without waiting, which it does only
    /// while a reader waits at the pipe; closed at once, it lets the
    /// reader on with an empty list of stars.
    fn opened(&self) -> bool {
        atomos_syscall::fs::open(
            &self.starred,
            atomos_syscall::fs::OFlags::WRONLY | atomos_syscall::fs::OFlags::NONBLOCK,
            atomos_syscall::fs::Mode::empty(),
        )
        .is_ok()
    }
}

impl Drop for PipedStars {
    fn drop(&mut self) {
        let _ = self.opened();
        let removed = std::fs::remove_file(&self.starred);
        let written = self
            .kept
            .as_ref()
            .map_or(Ok(()), |bytes| std::fs::write(&self.starred, bytes));
        // A test that failed already says why; one that passed says what
        // could not be put back.
        if !std::thread::panicking() {
            removed.unwrap_or_else(|error| panic!("{}", said(&error)));
            written.unwrap_or_else(|error| panic!("{}", said(&error)));
        }
    }
}

/// Verifies: R23.6. Technique: state transition, a browser's first place
/// the one it starts at. Oracle: specification (a window shows the place
/// it is made at; a browser made at Recent read nothing before, and a
/// window made there stayed loading).
fn made_at_recent() {
    let project = AtHome::project();
    let notes = project.path().join("notes.txt");
    let recent = gtk::RecentManager::default();
    let uri = gio::File::for_path(&notes).uri();
    let data = gtk::RecentData::new(
        None,
        None,
        "text/plain",
        "atomos-files",
        "atomos-files %u",
        &[],
        false,
    );
    assert!(recent.add_full(&uri, &data));
    until("the file is recent", || {
        recent.items().iter().any(|info| info.uri() == uri)
    });
    let window = window_at(Location::Recent, |_| ());
    assert_eq!(browser_of(&window).place(), Location::Recent);
    assert_eq!(browser_of(&window).state(), State::Items);
    assert!(names(&window).contains(&"notes.txt".to_owned()));
    // Asked again for the place it shows, the browser reads nothing anew.
    browser_of(&window).go(Location::Recent);
    assert_eq!(browser_of(&window).state(), State::Items);
    assert!(!browser_of(&window).can_go_back());
    let _ = recent.remove_item(&uri);
    window.destroy();
}

/// Recent, Starred and the trash list files of many folders, each with the
/// folder it is in.
fn views_of_many() {
    let project = AtHome::project();
    let root = project.path().to_path_buf();
    let window = window_in(&root);
    let notes = root.join("notes.txt");
    // Recent: the person's recently used files.
    let recent = gtk::RecentManager::default();
    let uri = gio::File::for_path(&notes).uri();
    // Named as an application names itself: the tests' process has no
    // program name GTK could take.
    let data = gtk::RecentData::new(
        None,
        None,
        "text/plain",
        "atomos-files",
        "atomos-files %u",
        &[],
        false,
    );
    assert!(recent.add_full(&uri, &data));
    until("the file is recent", || {
        recent.items().iter().any(|info| info.uri() == uri)
    });
    went(&window, Location::Recent);
    assert_eq!(window.title().as_deref(), Some("Recent"));
    assert_eq!(
        browser_of(&window).root_icon_name(),
        "document-open-recent-symbolic"
    );
    assert!(names(&window).contains(&"notes.txt".to_owned()));
    let _ = recent.remove_item(&uri);
    // Starred: the files kept in the starred file.
    let file = browser::starred_file();
    let mut starred = Starred::load(&file).unwrap_or_else(|error| panic!("{}", said(&error)));
    starred.star(&notes);
    starred.star(&root.join("gone.txt"));
    starred
        .save(&file)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    went(&window, Location::Starred);
    assert_eq!(window.title().as_deref(), Some("Starred"));
    assert_eq!(names(&window), ["notes.txt"]);
    let item = browser_of(&window)
        .items()
        .item(0)
        .and_downcast::<Item>()
        .unwrap_or_else(|| panic!("no starred file"));
    assert_eq!(item.location(), root.to_string_lossy());
    assert!(item.starred());
    // A folder's items say which of them are starred too.
    went(&window, Location::Folder(root.clone()));
    let starred_names: Vec<String> = (0..browser_of(&window).items().n_items())
        .filter_map(|position| {
            browser_of(&window)
                .items()
                .item(position)
                .and_downcast::<Item>()
        })
        .filter(Item::starred)
        .map(|item| item.name())
        .collect();
    assert_eq!(starred_names, ["notes.txt"]);
    std::fs::remove_file(&file).unwrap_or_else(|error| panic!("{}", said(&error)));
    // The trash: named as where each file came from.
    let trash = super::person_trash();
    let deleted = jiff::civil::date(2024, 3, 1).at(12, 0, 0, 0);
    trash
        .put(&root.join("Zebra.txt"), &deleted)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let banner: adw::Banner = part(&window, "trash_banner");
    assert!(!banner.is_revealed());
    went(&window, Location::Trash);
    assert_eq!(window.title().as_deref(), Some("Trash"));
    assert_eq!(names(&window), ["Zebra.txt"]);
    assert!(banner.is_revealed());
    let item = browser_of(&window)
        .items()
        .item(0)
        .and_downcast::<Item>()
        .unwrap_or_else(|| panic!("no trashed file"));
    assert_eq!(item.location(), root.to_string_lossy());
    select(&window, &["Zebra.txt"]);
    assert!(enabled(&window, "win.restore"));
    assert!(!enabled(&window, "win.trash"));
    assert!(!enabled(&window, "win.copy"));
    trash::empty(&trash, &AtomicBool::new(false))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.reload", None);
    loaded(&window);
    assert!(!banner.is_revealed());
    went(&window, Location::Folder(root.clone()));
    assert!(!banner.is_revealed());
    window.destroy();
}

/// The page of each place without items: its icon, its title and what to
/// do; a folder that cannot be read, and one read again.
fn emptiness() {
    let root = scratch("empty-");
    let window = window_in(root.path());
    let browser = browser_of(&window);
    let empty: adw::StatusPage = part(&window, "empty_page");
    let shown = |state: State, icon: &str, title: &str| {
        assert_eq!(browser.state(), state, "{title}");
        assert_eq!(page(&window), "empty", "{title}");
        assert_eq!(empty.icon_name().as_deref(), Some(icon), "{title}");
        assert_eq!(empty.title(), title);
    };
    shown(State::Empty, "folder-symbolic", "Folder is Empty");
    went(&window, Location::Starred);
    shown(State::Empty, "starred-symbolic", "No Starred Files");
    // Whatever another test left in the trash goes first.
    trash::empty(&super::person_trash(), &AtomicBool::new(false))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    went(&window, Location::Trash);
    shown(State::Empty, "user-trash-symbolic", "Trash is Empty");
    // A trash that cannot be listed -- its information folder a file --
    // fails, and says the trash's own reason. Read here, where the test
    // waits for the reading, rather than left to the reading again after a
    // failed deletion, which the test that breaks the trash there may mend
    // before the reading runs (measurement 0210). The trash is mended
    // before anything is asserted, so that a failure here leaves no broken
    // trash to the tests after it.
    broken_trash();
    let why = super::person_trash()
        .list(1)
        .map(|_| ())
        .map_err(|error| messages::said(&trash::text(&error)));
    went(&window, Location::Starred);
    went(&window, Location::Trash);
    let failed = (
        browser.state(),
        empty.icon_name().map(String::from),
        empty.title().to_string(),
        empty.description().map(String::from),
    );
    mended_trash();
    let Err(why) = why else {
        panic!("a trash whose information folder is a file was listed");
    };
    assert_eq!(
        failed,
        (
            State::Failed,
            Some("dialog-error-symbolic".to_owned()),
            "Unable to access \u{201c}Trash\u{201d}".to_owned(),
            Some(why),
        )
    );
    let recent = gtk::RecentManager::default();
    let _ = recent.purge_items();
    went(&window, Location::Recent);
    shown(
        State::Empty,
        "document-open-recent-symbolic",
        "No Recent Files",
    );
    let missing = root.path().join("missing");
    went(&window, Location::Folder(missing.clone()));
    shown(
        State::Failed,
        "dialog-error-symbolic",
        "Unable to access \u{201c}missing\u{201d}",
    );
    // What a failed place shows stays as it is while hidden files come
    // and go.
    browser.set_show_hidden(true);
    browser.set_show_hidden(false);
    assert_eq!(browser.state(), State::Failed);
    assert_eq!(
        empty.description().map(String::from),
        Some(format!(
            "Unable to find \u{201c}{}\u{201d}. Please check the spelling and try again.",
            missing.display()
        ))
    );
    // The failed place asked again is read again.
    std::fs::create_dir(&missing).unwrap_or_else(|error| panic!("{}", said(&error)));
    went(&window, Location::Folder(missing.clone()));
    shown(State::Empty, "folder-symbolic", "Folder is Empty");
    // Starred, from a file that names no file: failed, nothing to do.
    let file = browser::starred_file();
    if let Some(folder) = file.parent() {
        std::fs::create_dir_all(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    std::fs::write(&file, "no uri at all\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    went(&window, Location::Starred);
    shown(
        State::Failed,
        "dialog-error-symbolic",
        "Unable to access \u{201c}Starred\u{201d}",
    );
    std::fs::remove_file(&file).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
}

/// A folder shown is read again a moment after it changes, a burst of
/// changes once, the selection kept; a place left while a reading waits is
/// not read for it;
/// a window closed while a reading waits ends it.
fn watched() {
    let root = scratch("watched-");
    let window = window_in(root.path());
    std::fs::write(root.path().join("one.txt"), "1")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(root.path().join("two.txt"), "2")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the new files are listed", || {
        names(&window) == ["one.txt", "two.txt"]
    });
    // The folder read again for another file keeps the selection: the
    // read replaces every item, and the window chooses its file again.
    select(&window, &["two.txt"]);
    std::fs::write(root.path().join("zero.txt"), "0")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the third file is listed", || {
        names(&window) == ["one.txt", "two.txt", "zero.txt"]
    });
    assert_eq!(
        window.selected().iter().map(Item::name).collect::<Vec<_>>(),
        ["two.txt"]
    );
    assert!(enabled(&window, "win.rename"), "what the selection enables");
    // Another folder is watched in its place.
    let inner = root.path().join("inner");
    std::fs::create_dir(&inner).unwrap_or_else(|error| panic!("{}", said(&error)));
    went(&window, Location::Folder(inner.clone()));
    std::fs::write(root.path().join("three.txt"), "3")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(inner.join("four.txt"), "4").unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the inner folder's file is listed", || {
        names(&window) == ["four.txt"]
    });
    // Left while its reading again waits: the place gone to is not read
    // again for it, and keeps its selection.
    std::fs::write(inner.join("six.txt"), "6").unwrap_or_else(|error| panic!("{}", said(&error)));
    // Nothing dispatched after the wait: running on would run the reading
    // again once its settling passed, under load before the place is left.
    until_undrained("the change seen, its reading again waiting", || {
        window
            .browser()
            .is_some_and(|browser| browser.awaits_reading_again())
    });
    assert!(
        window
            .browser()
            .is_some_and(|browser| browser.awaits_reading_again()),
        "the reading again waits as the place is left"
    );
    went(&window, Location::Folder(root.path().to_path_buf()));
    select(&window, &["one.txt"]);
    ran_for(browser::SETTLE * 2);
    assert_eq!(
        window.selected().iter().map(Item::name).collect::<Vec<_>>(),
        ["one.txt"]
    );
    went(&window, Location::Folder(inner.clone()));
    // Closed while its reading again waits.
    std::fs::write(inner.join("five.txt"), "5").unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the change seen, its reading again waiting", || {
        window
            .browser()
            .is_some_and(|browser| browser.awaits_reading_again())
    });
    assert!(
        window
            .browser()
            .is_some_and(|browser| browser.awaits_reading_again()),
        "the reading again waits as the window closes"
    );
    window.destroy();
    drop(window);
    ran_for(browser::SETTLE * 2);
}

/// The hidden files shown and left out again, kept in the settings; the
/// items sorted by every column, either way, kept too.
fn hidden_and_sorted() {
    let project = AtHome::project();
    let window = window_in(project.path());
    let settings = window.settings();
    assert!(!names(&window).contains(&".hidden".to_owned()));
    act(&window, "win.show-hidden-files", None);
    assert!(names(&window).contains(&".hidden".to_owned()));
    assert!(settings.boolean(setting::SHOW_HIDDEN));
    act(&window, "win.show-hidden-files", None);
    assert!(!names(&window).contains(&".hidden".to_owned()));
    assert!(!settings.boolean(setting::SHOW_HIDDEN));
    let sorted_by = |nick: &str, reversed: bool| {
        act(&window, "win.sort", Some(&(nick, reversed).to_variant()));
        names(&window)
    };
    assert_eq!(
        sorted_by("size", false),
        ["docs", "src", "data.bin", "notes.txt", "Zebra.txt"].map(String::from)
    );
    assert_eq!(SortColumn::of(&settings), SortColumn::Size);
    assert_eq!(
        sorted_by("name", true),
        ["src", "docs", "Zebra.txt", "notes.txt", "data.bin"].map(String::from)
    );
    assert!(settings.boolean(setting::REVERSED));
    assert_eq!(browser_of(&window).sort(), (SortColumn::Name, true));
    let _ = sorted_by("type", false);
    assert_eq!(SortColumn::of(&settings), SortColumn::Type);
    let _ = sorted_by("date_modified", false);
    assert_eq!(SortColumn::of(&settings), SortColumn::Modified);
    // A column the schema does not have changes nothing.
    let before = names(&window);
    assert_eq!(sorted_by("nonsense", true), before);
    assert_eq!(browser_of(&window).sort(), (SortColumn::Modified, false));
    // The same order set again is no change.
    browser_of(&window).set_sort(SortColumn::Modified, false);
    // The sorter and the filter take what is no item as it comes.
    let sorted_model = browser_of(&window)
        .items()
        .downcast::<gtk::SortListModel>()
        .unwrap_or_else(|_| panic!("no sorted list"));
    let first = glib::Object::with_type(glib::Object::static_type());
    let second = glib::Object::with_type(glib::Object::static_type());
    let sorter = sorted_model.sorter().unwrap_or_else(|| panic!("no sorter"));
    assert_eq!(sorter.compare(&first, &second), gtk::Ordering::Equal);
    let filter = sorted_model
        .model()
        .and_downcast::<gtk::FilterListModel>()
        .and_then(|filtered| filtered.filter())
        .unwrap_or_else(|| panic!("no filter"));
    assert!(filter.match_(&first));
    window.destroy();
}

/// The two views, by the toggle and by name, kept in the settings; the
/// list's columns folded where it is narrow, the location shown where
/// files of many folders are listed.
fn views() {
    let project = AtHome::project();
    let root = project.path().to_path_buf();
    let window = window_in(&root);
    let settings = window.settings();
    assert_eq!(page(&window), "grid");
    act(&window, "win.toggle-view", None);
    assert_eq!(page(&window), "list");
    assert_eq!(View::of(&settings), View::List);
    act(&window, "win.toggle-view", None);
    assert_eq!(page(&window), "grid");
    act(&window, "win.view", Some(&"list-view".to_variant()));
    assert_eq!(page(&window), "list");
    act(&window, "win.view", Some(&"icon-view".to_variant()));
    assert_eq!(View::of(&settings), View::Grid);
    act(&window, "win.view", Some(&"list-view".to_variant()));
    let list: gtk::ColumnView = part(&window, "list");
    let column = |title: &str| {
        list.columns()
            .iter::<gtk::ColumnViewColumn>()
            .flatten()
            .find(|column| column.title().as_deref() == Some(title))
            .unwrap_or_else(|| panic!("no column {title}"))
    };
    assert!(column("Size").is_visible());
    assert!(!column("Location").is_visible());
    browser_of(&window).set_query("readme");
    until("the search ends", || {
        browser_of(&window).state() == State::Items
    });
    assert!(column("Location").is_visible());
    window.set_narrow(true);
    assert!(!column("Size").is_visible());
    assert!(!column("Modified").is_visible());
    assert!(!column("Location").is_visible());
    window.set_narrow(true);
    window.set_narrow(false);
    assert!(column("Size").is_visible());
    // A view chosen with no items shows the page that says so.
    let empty = scratch("viewed-");
    went(&window, Location::Folder(empty.path().to_path_buf()));
    act(&window, "win.toggle-view", None);
    assert_eq!(page(&window), "empty");
    window.destroy();
}

/// The grid, the list and the page of a place without items are states
/// of one view: the window's pages crossfade between them, and each
/// change shows the page asked for.
fn crossfaded() {
    let project = AtHome::project();
    let root = project.path().to_path_buf();
    let window = window_in(&root);
    let pages: adw::ViewStack = part(&window, "pages");
    assert_eq!(
        Transition::of(pages.upcast_ref()),
        Some(Transition::Content)
    );
    assert_eq!(page(&window), "grid");
    act(&window, "win.toggle-view", None);
    assert_eq!(page(&window), "list");
    let empty = scratch("crossfaded-");
    went(&window, Location::Folder(empty.path().to_path_buf()));
    assert_eq!(page(&window), "empty");
    went(&window, Location::Folder(root));
    assert_eq!(page(&window), "list");
    assert_eq!(
        Transition::of(pages.upcast_ref()),
        Some(Transition::Content)
    );
    window.destroy();
}

/// Another place is the same view with new data: as a folder is gone to,
/// or the place before gone back to, the place left stays whole while the
/// new one is read, and the new place's items fade in from nothing as they
/// arrive; a read of the same place again and a search leave the view
/// whole. With GTK's animations off, as the harness has them, another
/// place is shown whole at once.
fn faded_in() {
    let project = AtHome::project();
    let root = project.path().to_path_buf();
    let window = window_in(&root);
    let pages: adw::ViewStack = part(&window, "pages");
    let browser = browser_of(&window);
    browser.go(Location::Folder(root.join("docs")));
    loaded(&window);
    assert!(pages.opacity() >= 1.0, "{}", pages.opacity());
    motion::animated(|| {
        browser.go(Location::Folder(root.join("src")));
        assert!(pages.opacity() >= 1.0, "{}", pages.opacity());
        loaded(&window);
        assert!(pages.opacity() < 1.0, "{}", pages.opacity());
        until("the folder fades in", || pages.opacity() >= 1.0);
        browser.back();
        loaded(&window);
        assert!(pages.opacity() < 1.0, "{}", pages.opacity());
        until("the folder before fades in", || pages.opacity() >= 1.0);
        browser.reload();
        loaded(&window);
        assert!(pages.opacity() >= 1.0, "{}", pages.opacity());
        browser.set_query("readme");
        loaded(&window);
        assert!(pages.opacity() >= 1.0, "{}", pages.opacity());
    });
    window.destroy();
}

/// The person's folders the sidebar lists, each set to home itself, which
/// the sidebar leaves out: the state before a test set any. GLib keeps a
/// folder it read once when a later file no longer names it, so a test
/// gives the folders back this way and not by removing the file.
const NO_OWN_FOLDERS: [(&str, &str); 5] = [
    ("DOCUMENTS", ""),
    ("DOWNLOAD", ""),
    ("MUSIC", ""),
    ("PICTURES", ""),
    ("VIDEOS", ""),
];

/// Verifies: R20.6, R20.11. Technique: scenario. Oracle: observation.
///
/// Alt+Up fades the parent folder's items in, frame by frame: from the
/// project's `docs`, `win.up` -- the action the key names -- goes to the
/// project, whose items fade in from nothing as they arrive (the hardware
/// claim `app-motion`'s step `parent-folder`, measurement 0248).
fn parent_faded_in() {
    let project = AtHome::project();
    let window = window_in(&project.path().join("docs"));
    fade_recorded(&window, "win.up", "parent folder");
    assert_eq!(
        place(&window),
        Location::Folder(project.path().to_path_buf())
    );
    window.destroy();
}

/// Verifies: R20.6, R20.11. Technique: scenario. Oracle: observation.
///
/// Alt+Left back to a folder fades its items in, frame by frame: gone up
/// from the project's `docs` to the project, `win.back` -- the action the
/// key names -- goes back to `docs`, whose items fade in from nothing as
/// they arrive (the hardware claim `app-motion`'s step
/// `back-to-the-folder`, measurement 0248).
fn back_faded_in() {
    let project = AtHome::project();
    let docs = project.path().join("docs");
    let window = window_in(&docs);
    act(&window, "win.up", None);
    loaded(&window);
    fade_recorded(&window, "win.back", "back to the folder");
    assert_eq!(place(&window), Location::Folder(docs));
    window.destroy();
}

/// What a change of place's fade was seen to do, each at its event: when
/// the new place's read ended and the view's opacity then, the frames
/// drawn after it while the view was not yet whole, and when it was whole
/// again.
#[derive(Debug, Default)]
struct Fade {
    /// When the read ended, and the view's opacity then.
    arrived: Option<(Instant, f64)>,
    /// The frames drawn from the read's end until the view was whole.
    frames: usize,
    /// When the view was whole again after the read's end.
    whole: Option<Instant>,
}

/// Activates the window's `action`, a change of place, with animations on,
/// and records the frames drawn from the change until the new place is
/// read and its items are whole again (`motion::recorded`); `what` names
/// the change in what is said. The fade itself is timed by its events: it
/// begins on the notification that the place is read, which the kit hears
/// before the handler this connects, so the opacity that handler reads is
/// the fade's first value; it ends as the view's opacity reaches whole.
/// The fade must end within an answer's time, begin from nothing, draw
/// three frames or more and last half the one duration or more: faded, not
/// cut. The recording, which holds the read too, is then at least as long
/// and has at least as many frames. No upper bound: the headless display
/// draws in software on a shared machine, where a speed is liveness alone;
/// the laptop's speed is the hardware claim's.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which the test harness shows with the test, are no tool's output (CONTRIBUTING.md section 6b)"
)]
fn fade_recorded(window: &Window, action: &str, what: &str) {
    let pages: adw::ViewStack = part(window, "pages");
    let browser = browser_of(window);
    drained();
    assert!(pages.opacity() >= 1.0, "{what}: {}", pages.opacity());
    let clock = pages
        .frame_clock()
        .unwrap_or_else(|| panic!("{what}: the view is not realised"));
    let seen: Rc<RefCell<Fade>> = Rc::default();
    let read = browser.connect_state_notify(glib::clone!(
        #[strong]
        seen,
        #[weak]
        pages,
        move |browser| {
            let mut seen = seen.borrow_mut();
            if browser.state() != State::Loading && seen.arrived.is_none() {
                seen.arrived = Some((Instant::now(), pages.opacity()));
            }
        }
    ));
    let whole = pages.connect_opacity_notify(glib::clone!(
        #[strong]
        seen,
        move |pages| {
            let mut seen = seen.borrow_mut();
            if seen.arrived.is_some() && seen.whole.is_none() && pages.opacity() >= 1.0 {
                seen.whole = Some(Instant::now());
            }
        }
    ));
    let drawn = clock.connect_after_paint(glib::clone!(
        #[strong]
        seen,
        move |_| {
            let mut seen = seen.borrow_mut();
            if seen.arrived.is_some() && seen.whole.is_none() {
                seen.frames += 1;
            }
        }
    ));
    let frames = motion::animated(|| {
        motion::recorded(
            &pages,
            || {
                WidgetExt::activate_action(window, action, None)
                    .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
            },
            || browser.state() == State::Loading || pages.opacity() < 1.0,
            Timeout::Answer.duration(),
        )
    });
    browser.disconnect(read);
    pages.disconnect(whole);
    clock.disconnect(drawn);
    let frames = frames.unwrap_or_else(|| panic!("{what}: the fade did not end in time"));
    let seen = seen.take();
    let (arrived, first) = seen
        .arrived
        .unwrap_or_else(|| panic!("{what}: the place was never read"));
    assert!(first <= 0.0, "{what}: the items arrived at opacity {first}");
    let fade = seen
        .whole
        .unwrap_or_else(|| panic!("{what}: the items were never whole: {seen:?}"))
        .duration_since(arrived);
    println!(
        "READ {what}: {} frames in {:?} from the change, the fade {} frames in {fade:?} from \
         opacity {first}, the app's work per frame p50 {:?}, max {:?}",
        frames.work.len(),
        frames.span,
        seen.frames,
        frames.work_at::<50>(),
        frames.most_work()
    );
    assert!(seen.frames >= 3, "{what}: {seen:?}");
    assert!(
        fade >= Duration::from_millis((DURATION / 2).into()),
        "{what}: the fade lasted {fade:?}"
    );
}

/// Writes the person's folders as `xdg-user-dirs` keeps them, `pairs` of
/// key and folder below home, and has GLib read them again.
fn user_dirs(pairs: &[(&str, &str)]) {
    std::fs::create_dir_all(glib::user_config_dir())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let lines = pairs
        .iter()
        .fold(String::new(), |mut lines, (key, folder)| {
            let _ = writeln!(lines, "XDG_{key}_DIR=\"$HOME/{folder}\"");
            lines
        });
    std::fs::write(glib::user_config_dir().join("user-dirs.dirs"), lines)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    glib::reload_user_special_dirs_cache();
}

/// The titles of the sidebar's items, in its order.
fn titles(sidebar: &Sidebar) -> Vec<String> {
    (0..)
        .map_while(|index| sidebar.item(index))
        .map(|item| item.title().unwrap_or_default())
        .collect()
}

/// Activates the sidebar's item at `index`, as a click does.
fn activated(window: &Window, sidebar: &Sidebar, index: u32) {
    sidebar.emit_by_name::<()>("activated", &[&index]);
    drained();
    loaded(window);
}

/// The sidebar: Recent, Starred, Home, the person's own folders but one
/// that is home itself, the trash, then the drives; each goes to its
/// place, and the place shown is marked, the deepest that holds it.
fn sidebar_places() {
    let project = AtHome::project();
    let root = project.path().to_path_buf();
    let home = glib::home_dir();
    for folder in ["Documents", "Music"] {
        std::fs::create_dir_all(home.join(folder))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    user_dirs(&[
        ("DOCUMENTS", "Documents"),
        ("MUSIC", "Music"),
        ("PICTURES", ""),
    ]);
    let window = window_in(&root);
    let sidebar: Sidebar = part(&window, "sidebar");
    // The table's drive is read meanwhile, and listed after the places.
    until("the drive is listed", || titles(&sidebar).len() == 7);
    assert_eq!(titles(&sidebar)[6..], ["stick".to_owned()]);
    activated(&window, &sidebar, 6);
    assert_eq!(
        place(&window),
        Location::Folder(PathBuf::from("/media/stick"))
    );
    assert_eq!(
        titles(&sidebar)[..6],
        ["Home", "Recent", "Starred", "Documents", "Music", "Trash"].map(String::from)
    );
    let fixed = places::fixed(&home);
    assert_eq!(fixed.len(), 6);
    assert_eq!(
        fixed[3].item.tooltip().as_deref(),
        Some(&*home.join("Documents").to_string_lossy())
    );
    user_dirs(&NO_OWN_FOLDERS);
    let wanted = [
        Location::Folder(home.clone()),
        Location::Recent,
        Location::Starred,
        Location::Folder(home.join("Documents")),
        Location::Folder(home.join("Music")),
        Location::Trash,
    ];
    for (index, wanted) in (0_u32..).zip(&wanted) {
        activated(&window, &sidebar, index);
        assert_eq!(&place(&window), wanted);
        assert_eq!(sidebar.selected(), index);
    }
    // An item past the places goes nowhere.
    activated(&window, &sidebar, 99);
    assert_eq!(place(&window), Location::Trash);
    // The drives, after the fixed places, in place of those before.
    let drives = sidebar.section(1).unwrap_or_else(|| panic!("no drives"));
    let docs = Drive {
        name: "Stick".to_owned(),
        root: root.join("docs"),
    };
    places::mounted(
        &window,
        &drives,
        6,
        &[
            docs.clone(),
            Drive {
                name: "Old".to_owned(),
                root: PathBuf::from("/nowhere"),
            },
        ],
    );
    places::mounted(&window, &drives, 6, &[docs]);
    assert_eq!(titles(&sidebar)[6..], ["Stick".to_owned()]);
    activated(&window, &sidebar, 6);
    // A change of the mounts reads the table again.
    gio_unix::MountMonitor::get().emit_by_name::<()>("mounts-changed", &[]);
    until("the table is read again", || {
        titles(&sidebar).get(6).map(String::as_str) == Some("stick")
    });
    places::mounted(
        &window,
        &drives,
        6,
        &[Drive {
            name: "Stick".to_owned(),
            root: root.join("docs"),
        }],
    );
    assert_eq!(place(&window), Location::Folder(root.join("docs")));
    went(&window, Location::Folder(root.join("docs/guide")));
    assert_eq!(sidebar.selected(), 6);
    went(&window, Location::Folder(root.clone()));
    assert_eq!(sidebar.selected(), 0);
    went(&window, Location::Folder(PathBuf::from("/")));
    assert_eq!(sidebar.selected(), gtk::INVALID_LIST_POSITION);
    // Narrow, the sidebar lies over the content, and gives it back once a
    // place was chosen.
    assert_eq!(
        layout::fits(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height),
        Vec::<String>::new()
    );
    let split: adw::OverlaySplitView = part(&window, "split_view");
    assert!(split.is_collapsed());
    split.set_show_sidebar(true);
    activated(&window, &sidebar, 0);
    assert!(!split.shows_sidebar());
    window.destroy();
    for folder in ["Documents", "Music"] {
        let _ = std::fs::remove_dir(home.join(folder));
    }
}

/// A mount table that cannot be read lists no drive.
fn unread_table() {
    let gone = scratch("table-");
    let machine = Machine {
        decode_helper: super::decode_helper_path(),
        mount_table: gone.path().join("mountinfo"),
        installed: super::fixture("file-actions"),
        backup: gone.path().join("backup"),
        clock: super::clock(),
    };
    let window = Window::new(
        &super::registered(),
        &super::fresh_settings(),
        &super::history(),
        &machine,
        Location::Folder(glib::home_dir()),
    );
    assert_eq!(window.drives_read(), 0, "read off the main thread, not yet");
    window.present();
    loaded(&window);
    let sidebar: Sidebar = part(&window, "sidebar");
    until("the mount table's reading ended", || {
        window.drives_read() > 0
    });
    // The places every sidebar starts with, and no drive after them: as
    // many as the home folder gives -- the user's folders another test made
    // there among them -- whichever tests ran before.
    assert_eq!(
        titles(&sidebar).len(),
        places::fixed(&glib::home_dir()).len(),
        "a drive listed"
    );
    window.destroy();
}

/// A disk whose trash cannot be listed -- its `files` no folder -- is
/// passed over: the trash shows the home trash's files still, its banner
/// says a disk's are missing, and the journal says why.
fn unlisted_trash() {
    let disk = scratch("disk-");
    let uid = std::fs::metadata(disk.path())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .uid();
    let own = disk.path().join(format!(".Trash-{uid}"));
    std::fs::create_dir(&own).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(own.join("files"), "").unwrap_or_else(|error| panic!("{}", said(&error)));
    let table = scratch("table-");
    let mount_table = table.path().join("mountinfo");
    std::fs::write(
        &mount_table,
        format!(
            "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 8:2 / {} rw - ext4 /dev/sdb1 rw\n",
            disk.path().display()
        ),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    // Under the home, on the home trash's file system.
    let project = AtHome::project();
    let file = project.path().join("kept.txt");
    std::fs::write(&file, "kept").unwrap_or_else(|error| panic!("{}", said(&error)));
    let trash = super::person_trash();
    // Whatever another test left in the trash goes first.
    trash::empty(&trash, &AtomicBool::new(false))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    trash
        .put(&file, &jiff::civil::date(2024, 3, 1).at(12, 0, 0, 0))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let machine = Machine {
        decode_helper: super::decode_helper_path(),
        mount_table,
        installed: super::fixture("file-actions"),
        backup: table.path().join("backup"),
        clock: super::clock(),
    };
    let window = Window::new(
        &super::registered(),
        &super::fresh_settings(),
        &super::history(),
        &machine,
        Location::Trash,
    );
    window.present();
    loaded(&window);
    assert_eq!(browser_of(&window).state(), State::Items);
    assert_eq!(names(&window), ["kept.txt"]);
    // The person is told that a disk's files are missing, not only the
    // journal.
    let banner: adw::Banner = part(&window, "incomplete_banner");
    assert!(browser_of(&window).incomplete());
    assert!(banner.is_revealed());
    assert_eq!(
        banner.title(),
        "A disk's trash could not be read. Its files are not shown."
    );
    went(&window, Location::Folder(project.path().to_path_buf()));
    assert!(!banner.is_revealed());
    window.destroy();
    trash::empty(&trash, &AtomicBool::new(false))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The sentences a search that left something out is said by, in one
/// language: the folder `locked` passed over; the first three hits shown
/// of more; the deadline past with nothing found; the search service not
/// asked; the search service asked, nothing found.
struct GapSentences {
    /// One folder passed over.
    passed_over: &'static str,
    /// Three hits shown, and more found.
    first_three: &'static str,
    /// The deadline, of no second, past before anything was found.
    stopped: &'static str,
    /// The search service not asked.
    unasked: &'static str,
    /// The search service asked, which names no folder it could not read,
    /// and nothing found.
    index_unread: &'static str,
}

/// The English sentences.
const ENGLISH_GAPS: GapSentences = GapSentences {
    passed_over: "1 folder could not be searched: \u{201c}locked\u{201d}.",
    first_three: "Showing the first 3 results; there are more.",
    stopped: "The search stopped after 0 seconds and found nothing so far.",
    unasked: "The search service did not answer, so nothing was searched.",
    index_unread: "Nothing was found, but the search service may have left out folders it could not read.",
};

/// The German sentences, atomos's own translation (R9.5).
const GERMAN_GAPS: GapSentences = GapSentences {
    passed_over: "1 Ordner konnte nicht durchsucht werden: \u{201e}locked\u{201c}.",
    first_three: "Die ersten 3 Ergebnisse werden angezeigt; es gibt weitere.",
    stopped: "Die Suche wurde nach 0 Sekunden abgebrochen und hatte bis dahin nichts gefunden.",
    unasked: "Der Suchdienst hat nicht geantwortet, daher wurde nichts durchsucht.",
    index_unread: "Es wurde nichts gefunden, doch der Suchdienst hat m\u{f6}glicherweise Ordner ausgelassen, die er nicht lesen konnte.",
};

/// What `window` says of its place shown in part: the banner's title
/// over its items, or the title and description of the page of a search
/// without results, which no banner repeats; each fitting the window at
/// 360 pixels, and in its accessibility tree.
#[track_caller]
fn gaps_said(window: &Window) -> (String, Option<String>) {
    assert_eq!(
        layout::fits(window, MINIMUM_SIZE.width, MINIMUM_SIZE.height),
        Vec::<String>::new()
    );
    let banner: adw::Banner = part(window, "incomplete_banner");
    // Its sentences name folders by their own names, which are no markup.
    assert!(!banner.uses_markup());
    let empty: adw::StatusPage = part(window, "empty_page");
    let said = if browser_of(window).state() == State::NoResults {
        assert_eq!(page(window), "empty");
        assert!(!banner.is_revealed(), "the page says it, no banner");
        (
            empty.title().to_string(),
            // A page without a description answers it empty.
            empty
                .description()
                .filter(|description| !description.is_empty())
                // The description is markup: what the page shows is its
                // text.
                .map(|description| {
                    gtk::pango::parse_markup(&description, '\0').map_or_else(
                        |error| panic!("{description:?}: {}", said(&error)),
                        |(_, text, _)| text.to_string(),
                    )
                }),
        )
    } else {
        assert!(banner.is_revealed());
        (banner.title().to_string(), None)
    };
    let tree = accessibility::tree(window);
    for sentence in std::iter::once(&said.0).chain(&said.1) {
        assert!(
            tree.contains(&format!("\"{}\"", sentence.escape_default())),
            "{sentence:?} in the tree:\n{tree}"
        );
    }
    said
}

/// Searches `window`'s place for `text` within `bounds`, and waits for the
/// search's end.
#[track_caller]
fn searched_for(window: &Window, text: &str, bounds: browser::Bounds) {
    let browser = browser_of(window);
    browser.set_query("");
    loaded(window);
    browser.set_bounds(bounds);
    loaded(window);
    browser.set_query(text);
    loaded(window);
}

/// A folder that can no longer be read when `window` searches it is said
/// as a place that could not be read, never as a search that found
/// nothing.
#[track_caller]
fn searched_unreadable(window: &Window) {
    let shut = scratch("shut-");
    std::fs::write(shut.path().join("report.txt"), "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    went(window, Location::Folder(shut.path().to_path_buf()));
    let shut_mode = |mode: u32| super::operations::moded(shut.path(), mode);
    shut_mode(0o000);
    browser_of(window).set_query("report");
    loaded(window);
    let empty: adw::StatusPage = part(window, "empty_page");
    let failed = (
        browser_of(window).state(),
        empty.description().map(String::from),
    );
    shut_mode(0o755);
    assert_eq!(
        failed,
        (
            State::Failed,
            Some(messages::translated(
                atomos_files_model::messages::NO_PERMISSION
            ))
        )
    );
}

/// Verifies: R23.6, R9.5. Technique: partition. Oracle: specification.
///
/// A search that left something out says what, in the banner over its hits and
/// on the page of a search without any -- never "No Results Found" -- in
/// English and in German, the window at 360 pixels fitting and each sentence in
/// its accessibility tree (clarity round 57, root S): a folder of mode 000
/// passed over, named, with no hit and under four hits; the hits' bound; the
/// deadline past with nothing found; the search service not asked, nothing
/// searched; the search service asked, nothing found, said as perhaps not every
/// folder read (roadmap M22.834); the folder searched no longer readable, said
/// as a place that could not be read. Inputs: equivalence partitioning of the
/// outcome's states. Judged by: the sentences of the brief, and atomos's German
/// translation of them.
fn search_gaps() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let root = scratch("gaps-");
    for name in [
        "report-1.txt",
        "report-2.txt",
        "report-3.txt",
        "report-4.txt",
    ] {
        std::fs::write(root.path().join(name), "")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let locked = root.path().join("locked");
    std::fs::create_dir(&locked).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(locked.join("report-secret.txt"), "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mode = |mode: u32| super::operations::moded(&locked, mode);
    mode(0o000);
    assert_eq!(
        std::fs::read_dir(&locked)
            .map(drop)
            .map_err(|error| error.kind()),
        Err(std::io::ErrorKind::PermissionDenied),
        "the test process may not open locked/"
    );
    let unasked = glib::home_dir().join(super::index::UNASKED);
    std::fs::create_dir_all(&unasked).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(unasked.join("report.txt"), "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let indexed = glib::home_dir().join(super::index::INDEXED);
    std::fs::create_dir_all(&indexed).unwrap_or_else(|error| panic!("{}", said(&error)));
    for (german, sentences) in [(false, &ENGLISH_GAPS), (true, &GERMAN_GAPS)] {
        if german {
            application::PROGRAM.translate_from(compiled.path());
        }
        let window = window_in(root.path());
        searched_for(&window, "secret", browser::Bounds::DEFAULT);
        assert_eq!(browser_of(&window).state(), State::NoResults);
        assert_eq!(gaps_said(&window), (sentences.passed_over.to_owned(), None));
        searched_for(&window, "report", browser::Bounds::DEFAULT);
        assert_eq!(browser_of(&window).state(), State::Items);
        assert_eq!(names(&window).len(), 4);
        assert_eq!(gaps_said(&window), (sentences.passed_over.to_owned(), None));
        // The fourth hit, in the folder searched, ends the walk before it
        // opens `locked/`.
        let three = browser::Bounds {
            results: 3,
            ..browser::Bounds::DEFAULT
        };
        searched_for(&window, "report", three);
        assert_eq!(browser_of(&window).state(), State::Items);
        assert_eq!(names(&window).len(), 3);
        assert_eq!(gaps_said(&window), (sentences.first_three.to_owned(), None));
        let no_time = browser::Bounds {
            search_time: Duration::ZERO,
            ..browser::Bounds::DEFAULT
        };
        searched_for(&window, "report", no_time);
        assert_eq!(browser_of(&window).state(), State::NoResults);
        assert_eq!(gaps_said(&window), (sentences.stopped.to_owned(), None));
        went(&window, Location::Folder(unasked.clone()));
        searched_for(&window, "report", browser::Bounds::DEFAULT);
        assert_eq!(browser_of(&window).state(), State::NoResults);
        assert_eq!(gaps_said(&window), (sentences.unasked.to_owned(), None));
        went(&window, Location::Folder(indexed.clone()));
        searched_for(&window, "report", browser::Bounds::DEFAULT);
        assert_eq!(browser_of(&window).state(), State::NoResults);
        assert_eq!(
            gaps_said(&window),
            (sentences.index_unread.to_owned(), None)
        );
        searched_unreadable(&window);
        window.destroy();
        if german {
            application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
        }
    }
    mode(0o755);
    std::fs::remove_dir_all(&unasked).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::remove_dir(&indexed).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Verifies: R23.6. Technique: boundary. Oracle: specification.
///
/// A folder, and the trash, listed to a bound they hold more than say so in
/// the banner over them, with the bound's figure and which are listed;
/// listed to the bound they hold exactly, nothing (assurance round 16,
/// finding 4). Inputs: a folder of four entries listed to three and four;
/// a trash of two files listed to one and two. Judged by: the sentences of
/// the model's catalogue, the figure the bound given.
fn listed_to_bounds() {
    let root = scratch("bounds-");
    for name in ["a", "b", "c", "d"] {
        std::fs::write(root.path().join(name), "")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let window = window_in(root.path());
    let browser = browser_of(&window);
    let banner: adw::Banner = part(&window, "incomplete_banner");
    let listing = |entries: usize| browser::Bounds {
        entries: listing::Bounds { entries },
        ..browser::Bounds::DEFAULT
    };
    browser.set_bounds(listing(3));
    loaded(&window);
    assert_eq!(names(&window), ["a", "b", "c"]);
    assert!(browser.incomplete() && banner.is_revealed());
    assert_eq!(
        banner.title(),
        format!(
            "This folder holds more than the {} items listed: those whose names come first by their bytes.",
            browser.bounds().entries.entries
        )
    );
    browser.set_bounds(listing(4));
    loaded(&window);
    assert_eq!(names(&window).len(), 4);
    assert!(!browser.incomplete() && !banner.is_revealed());
    let trash = super::person_trash();
    trash::empty(&trash, &AtomicBool::new(false))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let project = AtHome::project();
    for name in ["first.txt", "second.txt"] {
        let file = project.path().join(name);
        std::fs::write(&file, "").unwrap_or_else(|error| panic!("{}", said(&error)));
        trash
            .put(&file, &jiff::civil::date(2024, 3, 1).at(12, 0, 0, 0))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let trashed = |trashed: usize| browser::Bounds {
        trashed,
        ..browser::Bounds::DEFAULT
    };
    went(&window, Location::Trash);
    browser.set_bounds(trashed(1));
    loaded(&window);
    assert_eq!(names(&window), ["first.txt"]);
    assert!(browser.incomplete() && banner.is_revealed());
    assert_eq!(
        banner.title(),
        format!(
            "The trash holds more than the {} item listed: the one first in your home's trash by the bytes of its name.",
            browser.bounds().trashed
        )
    );
    browser.set_bounds(trashed(2));
    loaded(&window);
    assert_eq!(names(&window).len(), 2);
    assert!(!browser.incomplete() && !banner.is_revealed());
    window.destroy();
    trash::empty(&trash, &AtomicBool::new(false))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The sidebar shown or hidden on a wide window is kept for the next; the
/// primary menu goes above the content while it is hidden.
fn sidebar_shown() {
    let project = AtHome::project();
    let window = window_at(Location::Folder(project.path().to_path_buf()), |settings| {
        let _ = settings.set_boolean(setting::SIDEBAR, false);
    });
    assert_eq!(layout::fits(&window, 1280, 720), Vec::<String>::new());
    let split: adw::OverlaySplitView = part(&window, "split_view");
    let unsided: gtk::Box = part(&window, "unsided");
    assert!(!split.shows_sidebar());
    assert!(unsided.is_visible());
    act(&window, "win.show-sidebar", None);
    assert!(split.shows_sidebar());
    assert!(window.sidebar_shown());
    assert!(window.settings().boolean(setting::SIDEBAR));
    assert!(!unsided.is_visible());
    act(&window, "win.show-sidebar", None);
    assert!(!window.settings().boolean(setting::SIDEBAR));
    window.destroy();
}

/// The context menu of the selection on an item, the place's on the
/// background, by the action and by a secondary click, in the grid and in
/// the list, each pointing into its view from the host around the views;
/// Select All selects every item. The views' keys are shown beside their
/// items.
fn context_menus() {
    let project = AtHome::project();
    let window = window_in(project.path());
    let grid: gtk::GridView = part(&window, "grid");
    let view: gtk::Widget = grid.clone().upcast();
    let slot = window.slot().unwrap_or_else(|| panic!("no tab"));
    assert_eq!(slot.menu_owner(), view);
    act(&window, "win.context-menu", None);
    let menu = super::popover(&window);
    points_into(&menu, &view);
    let background = menu.menu_model().unwrap_or_else(|| panic!("no model"));
    assert!(enabled(&window, "win.select-all"));
    super::menu_closed(&menu, &window);
    act(&window, "win.select-all", None);
    assert_eq!(window.selected().len(), names(&window).len());
    act(&window, "win.context-menu", None);
    let menu = super::popover(&window);
    points_into(&menu, &view);
    assert_ne!(menu.menu_model().as_ref(), Some(&background));
    // The views' keys are shown beside their items, as the menu's holder
    // has them bound.
    assert_eq!(
        keys_shown(&menu),
        ["<Control>o", "<Control>x", "<Control>c", "F2", "Delete"]
    );
    super::menu_closed(&menu, &window);
    let click = secondary_click(&view).unwrap_or_else(|| panic!("no secondary click on the grid"));
    click.emit_by_name::<()>("pressed", &[&1_i32, &10.0_f64, &10.0_f64]);
    let menu = super::popover(&window);
    points_into(&menu, &view);
    super::menu_closed(&menu, &window);
    // In the list, from its own click.
    act(&window, "win.view", Some(&"list-view".to_variant()));
    let list: gtk::Widget = part::<gtk::ColumnView>(&window, "list").upcast();
    until("the list is laid out", || list.height() > 0);
    act(&window, "win.context-menu", None);
    let menu = super::popover(&window);
    points_into(&menu, &list);
    super::menu_closed(&menu, &window);
    window.destroy();
}

/// The selection's context menu opened from the keyboard -- Shift+F10, the
/// Menu key, the action they are bound to -- points at the item selected,
/// as GNOME Files's does, in the grid and in the list: not at the view's
/// middle, where it lay apart from the item it is for (the coordinator,
/// 2026-12-30, on the Console's acceptance picture). The item chosen is the
/// view's last, which lies neither at its middle nor at its start; the
/// oracle is the item's own cell, found by the name it shows.
fn keyed_menu_at_the_item() {
    let project = AtHome::project();
    let window = window_in(project.path());
    let shown = names(&window);
    let chosen = shown.last().unwrap_or_else(|| panic!("no item")).clone();
    select(&window, &[chosen.as_str()]);
    let grid: gtk::Widget = part::<gtk::GridView>(&window, "grid").upcast();
    act(&window, "win.context-menu", None);
    let menu = super::popover(&window);
    points_into(
        &menu,
        &named_in(
            &grid,
            &chosen,
            atomos_files::grid_cell::GridCell::static_type(),
        ),
    );
    super::menu_closed(&menu, &window);
    act(&window, "win.view", Some(&"list-view".to_variant()));
    let list: gtk::Widget = part::<gtk::ColumnView>(&window, "list").upcast();
    until("the list is laid out", || list.height() > 0);
    act(&window, "win.context-menu", None);
    let menu = super::popover(&window);
    // The list's row spans its width: the menu points at the row's middle,
    // level with the item's name.
    let name = named_in(&list, &chosen, gtk::Label::static_type());
    let (_, at) = menu.pointing_to();
    let bounds = menu
        .parent()
        .and_then(|host| name.compute_bounds(&host))
        .unwrap_or_else(|| panic!("the name is not in the menu's host"));
    assert!(
        (f64::from(bounds.y())..f64::from(bounds.y() + bounds.height()))
            .contains(&f64::from(at.y())),
        "the menu points at {at:?}, the name is {bounds:?}"
    );
    points_into(&menu, &list);
    super::menu_closed(&menu, &window);
    window.destroy();
}

/// The widget of `kind` under `view` that holds the label showing `name`,
/// the label itself where `kind` is a label's.
fn named_in(view: &gtk::Widget, name: &str, kind: glib::Type) -> gtk::Widget {
    super::descendants(view)
        .into_iter()
        .filter(WidgetExt::is_mapped)
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .find(|label| label.label() == name)
        .and_then(|label| {
            if kind == gtk::Label::static_type() {
                Some(label.upcast())
            } else {
                label.ancestor(kind)
            }
        })
        .unwrap_or_else(|| panic!("no {kind} shows {name} in {view:?}"))
}

/// The place's context menu over the page of an empty folder, by a
/// secondary click and by the action, as over the grid, and the same
/// click on the page of a read still running: it offers what
/// applies to an empty place -- a new folder, the paste -- and nothing of
/// a selection; Select All is there but off, as there is nothing to
/// select (the owner, 2026-12-29 11:25: a right click in an empty folder
/// opened nothing).
fn empty_folder_menu() {
    let folder = scratch("empty-folder-menu");
    let window = window_in(folder.path());
    assert_eq!(page(&window), "empty");
    let empty: gtk::Widget = part::<adw::StatusPage>(&window, "empty_page").upcast();
    until("the empty page is laid out", || empty.height() > 0);
    // The page of a read still running takes the same click.
    let loading: gtk::Widget = part::<adw::StatusPage>(&window, "loading_page").upcast();
    assert!(secondary_click(&loading).is_some());
    let click = secondary_click(&empty)
        .unwrap_or_else(|| panic!("no secondary click on the empty folder's page"));
    click.emit_by_name::<()>("pressed", &[&1_i32, &10.0_f64, &10.0_f64]);
    let menu = super::popover(&window);
    points_into(&menu, &empty);
    let offered = actions_of(&menu.menu_model().unwrap_or_else(|| panic!("no model")));
    for action in ["win.new-folder", "win.paste", "win.select-all"] {
        assert!(
            offered.iter().any(|name| name == action),
            "{action} not in {offered:?}"
        );
    }
    let (selection, _) = window.own_menus();
    assert!(
        actions_of(&selection)
            .iter()
            .all(|action| action == "win.select-all" || !offered.contains(action)),
        "a selection's item in {offered:?}"
    );
    assert!(enabled(&window, "win.new-folder"));
    assert!(!enabled(&window, "win.select-all"));
    super::menu_closed(&menu, &window);
    // From the keyboard's action, pointing at the page shown, not at the
    // grid it stands in for, which lies in the same place.
    let slot = window.slot().unwrap_or_else(|| panic!("no tab"));
    assert_eq!(slot.menu_owner(), empty);
    act(&window, "win.context-menu", None);
    let menu = super::popover(&window);
    points_into(&menu, &empty);
    super::menu_closed(&menu, &window);
    window.destroy();
}

/// The click on `widget` that opens a context menu, if it has one.
fn secondary_click(widget: &gtk::Widget) -> Option<gtk::GestureClick> {
    widget
        .observe_controllers()
        .iter::<glib::Object>()
        .flatten()
        .filter_map(|controller| controller.downcast::<gtk::GestureClick>().ok())
        .find(|click| click.button() == gtk::gdk::BUTTON_SECONDARY)
}

/// An empty folder's page holds the keyboard as the view does where there
/// are items, so that the keys bound around the views -- Ctrl+V,
/// Shift+F10, the Menu key -- work there (the coordinator, 2026-12-29:
/// they did nothing, as nothing around the views had the keyboard); the
/// view takes it back once an item comes, and the page again once the
/// last goes; and a place read again leaves it where the person moved it.
fn empty_folder_keyboard() {
    let folder = scratch("empty-folder-keyboard");
    let window = window_in(folder.path());
    let host: adw::Bin = part(&window, "menu_host");
    let empty: gtk::Widget = part::<adw::StatusPage>(&window, "empty_page").upcast();
    let focused = || GtkWindowExt::focus(&window);
    assert_eq!(page(&window), "empty");
    assert_eq!(
        focused().as_ref(),
        Some(&empty),
        "{:?} has the keyboard",
        focused()
    );
    assert!(empty.is_ancestor(&host));
    let browser = browser_of(&window);
    std::fs::write(folder.path().join("first.txt"), "first")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the item there", || browser.state() == State::Items);
    let view = part::<gtk::GridView>(&window, "grid").upcast::<gtk::Widget>();
    assert!(
        focused().is_some_and(|focus| focus == view || focus.is_ancestor(&view)),
        "{:?} has the keyboard",
        focused()
    );
    std::fs::remove_file(folder.path().join("first.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the folder empty again", || browser.state() == State::Empty);
    assert_eq!(
        focused().as_ref(),
        Some(&empty),
        "{:?} has the keyboard",
        focused()
    );
    let menu: gtk::MenuButton = part(&window, "menu_button");
    assert!(menu.grab_focus(), "the menu takes no keyboard");
    act(&window, "win.reload", None);
    loaded(&window);
    drained();
    assert!(
        focused().is_some_and(|focus| focus.is_ancestor(&menu)),
        "a reload took the keyboard: {:?}",
        focused()
    );
    window.destroy();
}

/// The place menu of a place of the sidebar and of a folder of the path
/// bar: Open, Open in New Tab and Open in New Window of the place it is
/// for, and Empty Trash on the trash while it holds a file -- nothing
/// while it is for none (M22.739's table, 2026-12-29).
fn place_menus() {
    let project = AtHome::project();
    let window = window_in(project.path());
    let sidebar: Sidebar = part(&window, "sidebar");
    let model = sidebar
        .menu_model()
        .unwrap_or_else(|| panic!("the sidebar has no menu"));
    assert_eq!(
        actions_of(&model),
        [
            "place.open",
            "place.open-in-new-tab",
            "place.open-in-new-window",
            "place.empty-trash"
        ]
    );
    assert_eq!(bar(&window).menu_model(), Some(model));
    let opening = [
        "place.open",
        "place.open-in-new-tab",
        "place.open-in-new-window",
    ];
    assert!(opening.iter().all(|action| !enabled(&window, action)));
    let item = |title: &str| {
        (0..)
            .map_while(|index| sidebar.item(index))
            .find(|item| item.title().as_deref() == Some(title))
            .unwrap_or_else(|| panic!("no {title} in the sidebar"))
    };
    let asked = |item: Option<&SidebarItem>| {
        sidebar.emit_by_name::<()>("setup-menu", &[&item.cloned()]);
    };
    // Open: in the tab shown.
    asked(Some(&item("Recent")));
    assert!(opening.iter().all(|action| enabled(&window, action)));
    assert!(!enabled(&window, "place.empty-trash"));
    act(&window, "place.open", None);
    loaded(&window);
    assert_eq!(place(&window), Location::Recent);
    // Open in New Tab: behind the tab shown, which stays shown.
    asked(Some(&item("Starred")));
    act(&window, "place.open-in-new-tab", None);
    let tabs = window.tab_view();
    assert_eq!(tabs.n_pages(), 2);
    assert_eq!(place(&window), Location::Recent);
    // Open in New Window: shown in a window of its own.
    let application = super::registered();
    let before = application.windows().len();
    asked(Some(&item("Home")));
    act(&window, "place.open-in-new-window", None);
    let opened: Vec<Window> = application
        .windows()
        .into_iter()
        .filter_map(|shown| shown.downcast::<Window>().ok())
        .filter(|shown| *shown != window)
        .collect();
    assert_eq!(application.windows().len(), before + 1);
    for other in &opened {
        loaded(other);
        assert_eq!(place(other), Location::Folder(glib::home_dir()));
        other.destroy();
    }
    asked(None);
    assert!(opening.iter().all(|action| !enabled(&window, action)));
    // A folder of the path bar's, by its crumb's location.
    went(&window, Location::Folder(project.path().join("docs")));
    bar(&window).emit_by_name::<()>("setup-menu", &[&Some("/project".to_owned())]);
    act(&window, "place.open", None);
    loaded(&window);
    assert_eq!(
        place(&window),
        Location::Folder(project.path().to_path_buf())
    );
    bar(&window).emit_by_name::<()>("setup-menu", &[&None::<String>]);
    assert!(!enabled(&window, "place.open"));
    trash_menu(&window, &item("Trash"));
    window.destroy();
}

/// The trash's place menu offers Empty Trash while the trash holds a
/// file, which asks first as the trash's own does.
fn trash_menu(window: &Window, trash: &SidebarItem) {
    let sidebar: Sidebar = part(window, "sidebar");
    let files = super::person_trash().home().files();
    std::fs::create_dir_all(&files).unwrap_or_else(|error| panic!("{}", said(&error)));
    let held = files.join("place-menu.txt");
    sidebar.emit_by_name::<()>("setup-menu", &[&Some(trash.clone())]);
    let holds = std::fs::read_dir(&files)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .next()
        .is_some();
    assert_eq!(enabled(window, "place.empty-trash"), holds);
    std::fs::write(&held, "held").unwrap_or_else(|error| panic!("{}", said(&error)));
    sidebar.emit_by_name::<()>("setup-menu", &[&Some(trash.clone())]);
    assert!(enabled(window, "place.empty-trash"));
    act(window, "place.empty-trash", None);
    let _asked: adw::AlertDialog = super::dialog(window);
    super::dismissed(window);
    assert!(held.is_file());
    std::fs::remove_file(&held).unwrap_or_else(|error| panic!("{}", said(&error)));
    sidebar.emit_by_name::<()>("setup-menu", &[&None::<SidebarItem>]);
}

/// The actions `menu`'s items run, depth first.
fn actions_of(menu: &gio::MenuModel) -> Vec<String> {
    let mut actions = Vec::new();
    for index in 0..menu.n_items() {
        if let Some(action) = menu
            .item_attribute_value(index, gio::MENU_ATTRIBUTE_ACTION, None)
            .and_then(|value| value.str().map(str::to_owned))
        {
            actions.push(action);
        }
        let links = menu.iterate_item_links(index);
        while let Some((_, linked)) = links.next() {
            actions.extend(actions_of(&linked));
        }
    }
    actions
}

/// The keys `menu`'s items show, in the order of the items; an item
/// without a key shows none.
fn keys_shown(menu: &gtk::PopoverMenu) -> Vec<String> {
    let mut buttons: Vec<gtk::Widget> = super::descendants(menu.upcast_ref())
        .into_iter()
        .filter(|widget| widget.type_().name() == "GtkModelButton")
        .filter(gtk::Widget::is_visible)
        .collect();
    buttons.sort_by(|one, other| {
        let at = |widget: &gtk::Widget| {
            widget
                .compute_point(menu, &gtk::graphene::Point::zero())
                .map_or(0.0, |point| point.y())
        };
        at(one).total_cmp(&at(other))
    });
    buttons
        .iter()
        .filter_map(|button| button.property::<Option<String>>("accel"))
        .filter(|key| !key.is_empty())
        .collect()
}

/// Asserts that `menu` points at a place inside `view`.
#[track_caller]
fn points_into(menu: &gtk::PopoverMenu, view: &gtk::Widget) {
    let (pointing, at) = menu.pointing_to();
    let bounds = menu
        .parent()
        .and_then(|host| view.compute_bounds(&host))
        .unwrap_or_else(|| panic!("the view is not in the menu's host"));
    let (x, y) = (f64::from(at.x()), f64::from(at.y()));
    assert!(
        pointing
            && (f64::from(bounds.x())..f64::from(bounds.x() + bounds.width())).contains(&x)
            && (f64::from(bounds.y())..f64::from(bounds.y() + bounds.height())).contains(&y),
        "the menu points at {at:?}, the view is {bounds:?}"
    );
}

/// Records the pages the window's stack shows, in order.
fn pages_shown(window: &Window) -> Rc<RefCell<Vec<String>>> {
    let shown = Rc::new(RefCell::new(Vec::new()));
    let pages: adw::ViewStack = part(window, "pages");
    let loading: adw::StatusPage = part(window, "loading_page");
    pages.connect_visible_child_name_notify(glib::clone!(
        #[strong]
        shown,
        move |pages| {
            let name = pages.visible_child_name().map_or_default(String::from);
            let entry = if name == "loading" {
                format!("loading: {}", loading.title())
            } else {
                name
            };
            shown.borrow_mut().push(entry);
        }
    ));
    shown
}

/// Waits past the loading page's second without running the main
/// context, so that the read ends meanwhile and both are dispatched
/// together, the second's first.
fn past_the_delay() {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the loading page's delay to pass with the main context idle, so that the read's end and the delay are dispatched together; the event would be the delay's timer on a clock the test moves, which the browser does not take"
    )]
    std::thread::sleep(atomos_desktop_kit::operations::DELAY + browser::SETTLE);
    drained();
}

/// A read past a second shows what it found so far, or the loading page
/// where it found nothing yet: "Loading" for a folder, "Searching" for a
/// search. A window closed while it waits ends the wait.
fn loading() {
    let project = AtHome::project();
    let root = project.path().to_path_buf();
    let window = window_in(&root);
    let shown = pages_shown(&window);
    browser_of(&window).reload();
    past_the_delay();
    loaded(&window);
    // What it found so far stays shown: no other page.
    assert_eq!(page(&window), "grid");
    assert!(shown.borrow().is_empty(), "{:?}", shown.borrow());
    // From a folder without items to another.
    let empty = scratch("loading-");
    went(&window, Location::Folder(empty.path().to_path_buf()));
    shown.borrow_mut().clear();
    browser_of(&window).go(Location::Folder(root.join("docs")));
    past_the_delay();
    loaded(&window);
    assert_eq!(
        shown.borrow().first().map(String::as_str),
        Some("loading: Loading\u{2026}"),
        "{:?}",
        shown.borrow()
    );
    shown.borrow_mut().clear();
    browser_of(&window).set_query("nothing-is-called-so");
    past_the_delay();
    loaded(&window);
    assert_eq!(
        shown.borrow().first().map(String::as_str),
        Some("loading: Searching\u{2026}"),
        "{:?}",
        shown.borrow()
    );
    browser_of(&window).reload();
    window.destroy();
    drained();
}

/// With thumbnails off, a picture keeps its type's icon.
fn unthumbnailed() {
    let root = scratch("unthumbnailed-");
    super::image(&root.path().join("picture.png"), 8, 8);
    let window = window_at(Location::Folder(root.path().to_path_buf()), |settings| {
        let _ = settings.set_boolean(setting::THUMBNAILS, false);
    });
    // A window in which a thumbnail would be made: none is to be.
    ran_for(Duration::from_millis(300));
    let item = browser_of(&window)
        .items()
        .item(0)
        .and_downcast::<Item>()
        .unwrap_or_else(|| panic!("no picture"));
    assert_eq!(item.name(), "picture.png");
    assert!(item.thumbnail().is_none());
    window.destroy();
}

/// The date a view writes, by the desktop's one scheme of ages, as Files's
/// clock says now in its zone: the time alone today, "Yesterday", the
/// weekday within the week, the month and day this year, the year too
/// before it; nothing for a moment that is no instant; in the clock's
/// zone, which a test moves.
fn dates() {
    let clock = super::clock();
    let at = |text: &str| {
        text.parse::<jiff::Timestamp>()
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .as_second()
    };
    let cases = [
        ("2026-12-21T09:30:00Z", "09\u{2236}30"),
        ("2026-12-20T23:59:00Z", "Yesterday"),
        ("2026-12-16T09:30:00Z", "Wednesday"),
        ("2026-12-14T23:59:00Z", "December 14"),
        ("2026-03-01T09:30:00Z", "March 1"),
        ("2025-12-31T09:30:00Z", "December 31 2025"),
    ];
    for (moment, expected) in cases {
        assert_eq!(format::date(at(moment), &clock), expected, "{moment}");
    }
    assert_eq!(format::date(i64::MAX, &clock), "");
    // Two hours east, yesterday's 23:59 is today's 01:59.
    clock.set_zone(jiff::tz::TimeZone::fixed(jiff::tz::offset(2)));
    assert_eq!(
        format::date(at("2026-12-20T23:59:00Z"), &clock),
        "01\u{2236}59"
    );
}

/// An item of a file and of a folder, as the views show them; the icon of
/// an item, its thumbnail once it has one, a generic one where its type
/// has none, nothing without an item.
fn items_and_icons() {
    let project = AtHome::project();
    let root = project.path().to_path_buf();
    let read =
        |path: &Path| listing::entry(path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let notes = root.join("notes.txt");
    let clock = super::clock();
    let file = Item::new(&notes, &read(&notes), "text/plain", "", &clock);
    assert_eq!(file.name(), "notes.txt");
    assert_eq!(file.path(), notes);
    assert_eq!(file.size(), 7);
    assert_eq!(file.size_text(), "7\u{a0}B");
    assert!(!file.folder());
    assert_eq!(
        file.details(),
        format!("7\u{a0}B \u{b7} {}", file.modified_text())
    );
    let docs = root.join("docs");
    let folder = Item::new(&docs, &read(&docs), "inode/directory", "/elsewhere", &clock);
    assert!(folder.folder());
    assert_eq!(folder.size_text(), "");
    assert_eq!(
        folder.details(),
        format!("/elsewhere \u{b7} {}", folder.modified_text())
    );
    let icon: Icon = glib::Object::new();
    let image = super::descendants(icon.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Image>().ok())
        .unwrap_or_else(|| panic!("no image"));
    icon.set_pixel_size(64);
    icon.set_pixel_size(64);
    assert_eq!(image.pixel_size(), 64);
    icon.set_item(Some(&file));
    icon.set_item(Some(&file));
    assert_eq!(image.storage_type(), gtk::ImageType::Gicon);
    let pixels = glib::Bytes::from_owned(vec![0xff_u8; 4 * 4 * 4]);
    let texture = gtk::gdk::MemoryTexture::new(4, 4, gtk::gdk::MemoryFormat::R8g8b8a8, &pixels, 16);
    file.set_thumbnail(Some(texture.upcast_ref::<gtk::gdk::Paintable>()));
    assert_eq!(image.storage_type(), gtk::ImageType::Paintable);
    let bare: Item = glib::Object::new();
    icon.set_item(Some(&bare));
    assert_eq!(
        image
            .gicon()
            .and_downcast::<gio::ThemedIcon>()
            .map(|icon| icon.names()[0].to_string()),
        Some("text-x-generic".to_owned())
    );
    icon.set_item(None::<&Item>);
    assert_eq!(image.storage_type(), gtk::ImageType::Empty);
    icon.set_item(Some(&folder));
    drop(icon);
    drained();
}

/// Ctrl+L turns the path bar into the location entry, which takes a place
/// typed from the home folder.
fn location_drawn() {
    let project = AtHome::project();
    let window = pictured_at(Location::Folder(project.path().to_path_buf()), |_| ());
    act(&window, "win.edit-location", None);
    let path_bar = bar(&window);
    assert_eq!(path_bar.mode(), Mode::Location);
    let entry = location_entry(&window);
    entry.set_text("~/project/docs");
    entry.set_position(-1);
    drained();
    compared(&window, "location", project.path());
    path_bar.leave();
    window.destroy();
}

/// A search shows its words in the path bar and lists the files below the
/// folder whose names hold them.
fn search_drawn() {
    let project = AtHome::project();
    let window = pictured_at(Location::Folder(project.path().to_path_buf()), |_| ());
    act(&window, "win.search", None);
    assert_eq!(bar(&window).mode(), Mode::Search);
    browser_of(&window).set_query("txt");
    until("the search ends", || {
        browser_of(&window).state() == State::Items && names(&window).len() == 4
    });
    assert_eq!(
        names(&window),
        ["intro.txt", "notes.txt", "readme.txt", "Zebra.txt"].map(String::from)
    );
    compared(&window, "search", project.path());
    bar(&window).leave();
    window.destroy();
}

/// Starred lists the files and folders starred, of whichever folder.
fn starred_drawn() {
    let project = AtHome::project();
    let root = project.path().to_path_buf();
    let file = browser::starred_file();
    let mut starred = Starred::load(&file).unwrap_or_else(|error| panic!("{}", said(&error)));
    for name in ["docs/guide", "notes.txt", "docs/readme.txt"] {
        starred.star(&root.join(name));
    }
    starred
        .save(&file)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = pictured_at(Location::Starred, |_| ());
    assert_eq!(
        names(&window),
        ["guide", "notes.txt", "readme.txt"].map(String::from)
    );
    compared(&window, "starred", &root);
    window.destroy();
    std::fs::remove_file(&file).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The trash lists the files put in it under the banner that empties it.
fn trash_drawn() {
    let _ = std::fs::remove_dir_all(glib::user_data_dir().join("Trash"));
    let project = AtHome::project();
    let root = project.path().to_path_buf();
    let trash = super::person_trash();
    let deleted = jiff::civil::date(2024, 3, 1).at(12, 0, 0, 0);
    for name in ["src", "notes.txt", "Zebra.txt"] {
        trash
            .put(&root.join(name), &deleted)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let window = pictured_at(Location::Trash, |_| ());
    let banner: adw::Banner = part(&window, "trash_banner");
    until("the banner shows", || banner.is_revealed());
    assert_eq!(
        names(&window),
        ["src", "notes.txt", "Zebra.txt"].map(String::from)
    );
    compared(&window, "trash", &root);
    window.destroy();
    trash::empty(&trash, &AtomicBool::new(false))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A drive mounted below the home folder is listed under the places, after
/// one mounted below `/media`, and chosen there shows its files.
fn drive_drawn() {
    unoccupied();
    let home = glib::home_dir();
    let backup = home.join("Backup");
    for folder in ["Documents", "Photos"] {
        std::fs::create_dir_all(backup.join(folder))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    std::fs::write(backup.join("backup.log"), "Saved.\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for name in ["Documents", "Photos", "backup.log"] {
        aged(&backup.join(name));
    }
    let table = scratch("drives-");
    let mount_table = table.path().join("mountinfo");
    std::fs::write(
        &mount_table,
        format!(
            "22 1 0:21 / / rw,relatime shared:1 - btrfs /dev/vda2 rw\n\
             36 22 8:17 / /media/stick rw,nosuid,nodev,relatime shared:60 - vfat /dev/sdb1 rw\n\
             38 22 8:49 / {} rw,nosuid,nodev,relatime shared:62 - exfat /dev/sdd1 rw\n",
            backup.display()
        ),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let machine = Machine {
        decode_helper: super::decode_helper_path(),
        mount_table,
        installed: super::fixture("file-actions"),
        backup: super::fixture("no-backup"),
        clock: super::clock(),
    };
    let window = pictured_over(&machine, Location::Folder(home), |_| ());
    let sidebar: Sidebar = part(&window, "sidebar");
    until("the drives are listed", || {
        titles(&sidebar).ends_with(&["stick".to_owned(), "Backup".to_owned()])
    });
    let index = titles(&sidebar)
        .iter()
        .position(|title| title == "Backup")
        .and_then(|index| u32::try_from(index).ok())
        .unwrap_or_else(|| panic!("no Backup"));
    activated(&window, &sidebar, index);
    assert_eq!(place(&window), Location::Folder(backup.clone()));
    assert_eq!(sidebar.selected(), index);
    compared(&window, "drive", &backup);
    window.destroy();
    std::fs::remove_dir_all(&backup).unwrap_or_else(|error| panic!("{}", said(&error)));
}
