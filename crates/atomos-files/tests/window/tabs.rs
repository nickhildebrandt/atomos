// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's tabs (the rulebook's R23.3, roadmap M22.23's tab slice), held to
//! the rule and to GNOME Files 52.alpha's `NautilusWindow`: a new tab opens
//! the shown tab's place beside it; each tab keeps its own place, history
//! and selection, and the header follows the tab shown; folders opened
//! together open in a tab each, more than upstream's five asked first;
//! Open in New Tab opens behind, Open in New Window in windows; a tab
//! closed opens again with its history, the newest first; a tab moves
//! into a window of its own; the window closes with its last tab, unless
//! the overview is open; and below the narrow width the tab bar gives way
//! to the tab button.
//!
//! Techniques: state transitions of the window's tabs (opened, selected,
//! closed, reopened, moved), each judged by the place, the history and the
//! enabled actions the rule and upstream give; a boundary at upstream's
//! limit of tabs opened unasked (five, six); partitions of a selection
//! (folders alone, a file among them) for the actions offered.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_testkit::emitted;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::layout;
use atomos_desktop_testkit::wait::{drained, until};
use atomos_desktop_testkit::warnings;
use atomos_files::window::{SILENT_OPEN_LIMIT, Window};
use atomos_files_model::location::Location;
use glib::translate::IntoGlib as _;

use super::operations::answered;
use super::{
    AtHome, act, browser_of, dialog, enabled, loaded, part, registered, said, select, went,
    window_in,
};

/// The tests of this module.
pub(crate) fn tab_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_new_tab_opens_beside_the_tab_shown_at_its_place_and_keeps_its_own",
            new_tab,
        ),
        Test::new(
            "a_closed_tab_opens_again_with_its_history_the_newest_first",
            restored,
        ),
        Test::new(
            "the_window_closes_with_its_last_tab_unless_its_overview_is_open",
            last_tab,
        ),
        Test::new(
            "folders_opened_together_open_in_a_tab_each_the_first_shown",
            opened_together,
        ),
        Test::new(
            "open_in_new_tab_opens_behind_and_open_in_new_window_in_windows",
            opened_elsewhere,
        ),
        Test::new(
            "more_tabs_and_windows_than_upstream_s_five_are_asked_first",
            asked_first,
        ),
        Test::new(
            "a_tab_moves_into_a_window_of_its_own_with_its_history",
            moved,
        ),
        Test::new(
            "the_tab_bar_gives_way_to_the_tab_button_below_the_narrow_width",
            narrow,
        ),
        Test::new(
            "work_ends_in_the_tab_it_was_asked_in_after_another_is_shown",
            asked_in,
        ),
        Test::new(
            "a_page_of_another_kind_is_no_tab_of_the_window",
            foreign_page,
        ),
    ]
}

/// The window's tabs.
fn tabs(window: &Window) -> adw::TabView {
    window.tab_view()
}

/// The place each tab shows, in their order.
fn tab_places(window: &Window) -> Vec<Location> {
    window
        .slots()
        .iter()
        .map(|slot| slot.browser().place())
        .collect()
}

/// The position of the tab shown.
fn shown_at(window: &Window) -> i32 {
    let view = tabs(window);
    view.selected_page()
        .map_or(-1, |page| view.page_position(&page))
}

/// Shows the tab at `position`, and waits until its place is read.
fn shown(window: &Window, position: i32) {
    let view = tabs(window);
    view.set_selected_page(&view.nth_page(position));
    drained();
    loaded(window);
}

/// Waits until every tab's place is read.
fn all_loaded(window: &Window) {
    until("every tab read", || {
        window
            .slots()
            .iter()
            .all(|slot| slot.browser().state() != atomos_files::browser::State::Loading)
    });
}

/// The folder `name` of the project.
fn folder(project: &AtHome, name: &str) -> Location {
    Location::Folder(project.path().join(name))
}

/// A new tab beside the tab shown at its place (upstream's New Tab, the
/// rule's Ctrl+T); the tab bar shown from two tabs on; each tab its own
/// place and history, which the header follows as the tab shown changes;
/// a tab's title and tooltip its place's; the overview's New Tab the same;
/// the tab view's keys without the views' Ctrl+Home and Ctrl+End.
fn new_tab() {
    let project = AtHome::project();
    let window = window_in(project.path());
    let bar: adw::TabBar = part(&window, "tab_bar");
    assert_eq!(tabs(&window).n_pages(), 1);
    assert!(!bar.is_tabs_revealed(), "one tab shows no bar");
    act(&window, "win.new-tab", None);
    loaded(&window);
    assert_eq!(tabs(&window).n_pages(), 2);
    assert_eq!(shown_at(&window), 1, "the new tab is shown");
    assert_eq!(
        tab_places(&window),
        [folder(&project, ""), folder(&project, "")]
    );
    assert!(bar.is_tabs_revealed(), "two tabs show the bar");
    assert!(!enabled(&window, "win.back"), "a new tab has no history");
    // The tab view keeps its moves between tabs, and leaves Ctrl+Home and
    // Ctrl+End to the views and the location entry (R23.3; headless
    // Weston has no input to press them with, so the tab view's own list
    // is the oracle).
    let keys = tabs(&window).shortcuts();
    assert!(keys.contains(
        adw::TabViewShortcuts::CONTROL_PAGE_UP
            | adw::TabViewShortcuts::CONTROL_PAGE_DOWN
            | adw::TabViewShortcuts::ALT_DIGITS
            | adw::TabViewShortcuts::CONTROL_TAB
    ));
    assert!(!keys.intersects(
        adw::TabViewShortcuts::CONTROL_HOME
            | adw::TabViewShortcuts::CONTROL_END
            | adw::TabViewShortcuts::CONTROL_SHIFT_HOME
            | adw::TabViewShortcuts::CONTROL_SHIFT_END
    ));
    went(&window, folder(&project, "docs"));
    assert_eq!(window.title().as_deref(), Some("docs"));
    let page = tabs(&window).nth_page(1);
    assert_eq!(page.title(), "docs");
    assert_eq!(
        page.tooltip().as_deref(),
        Some(&*project.path().join("docs").to_string_lossy())
    );
    assert!(!page.is_loading());
    assert!(enabled(&window, "win.back"));
    // The first tab kept its place and its history; the header follows.
    shown(&window, 0);
    assert_eq!(window.title().as_deref(), Some("project"));
    assert_eq!(browser_of(&window).location(), "/project");
    assert!(!enabled(&window, "win.back"));
    assert_eq!(
        tab_places(&window),
        [folder(&project, ""), folder(&project, "docs")]
    );
    // The path bar goes where the tab shown is, and the other stays.
    went(&window, folder(&project, "src"));
    assert_eq!(
        tab_places(&window),
        [folder(&project, "src"), folder(&project, "docs")]
    );
    // The overview's New Tab opens beside the tab shown, at its place,
    let overview: adw::TabOverview = part(&window, "tab_overview");
    // after the tabs opened from it before, as libadwaita places them.
    let made = overview.emit_by_name::<adw::TabPage>("create-tab", &[]);
    loaded(&window);
    assert_eq!(tabs(&window).page_position(&made), 2);
    assert_eq!(shown_at(&window), 2);
    assert_eq!(
        tab_places(&window),
        [
            folder(&project, "src"),
            folder(&project, "docs"),
            folder(&project, "src")
        ]
    );
    window.destroy();
}

/// A tab closed with Ctrl+W's action, and the tab menu's Close and Close
/// Other Tabs, each kept: Restore Closed Tab opens the newest first, at
/// its place with its history, beside the tab shown; offered while one
/// is kept.
fn restored() {
    let project = AtHome::project();
    let window = window_in(project.path());
    assert!(!enabled(&window, "win.reopen-tab"), "nothing was closed");
    // Taken all the same, with nothing kept -- what its being off guards
    // against --, it opens nothing.
    window.action_set_enabled("win.reopen-tab", true);
    act(&window, "win.reopen-tab", None);
    assert_eq!(tab_places(&window), [folder(&project, "")]);
    window.action_set_enabled("win.reopen-tab", false);
    act(&window, "win.new-tab", None);
    went(&window, folder(&project, "docs"));
    went(&window, folder(&project, "docs/guide"));
    act(&window, "win.back", None);
    loaded(&window);
    act(&window, "win.close-tab", None);
    assert_eq!(tab_places(&window), [folder(&project, "")]);
    assert!(enabled(&window, "win.reopen-tab"));
    act(&window, "win.reopen-tab", None);
    loaded(&window);
    assert_eq!(
        tab_places(&window),
        [folder(&project, ""), folder(&project, "docs")]
    );
    assert_eq!(shown_at(&window), 1);
    assert!(enabled(&window, "win.back") && enabled(&window, "win.forward"));
    act(&window, "win.forward", None);
    loaded(&window);
    assert_eq!(browser_of(&window).place(), folder(&project, "docs/guide"));
    assert!(
        !enabled(&window, "win.reopen-tab"),
        "the one kept was opened"
    );
    // Close Other Tabs keeps the tab of the menu; the others come back,
    // each once (the order of one closed after another is the model's
    // test's, `closed_tabs_open_again_the_last_closed_first`).
    act(&window, "win.new-tab", None);
    went(&window, folder(&project, "src"));
    shown(&window, 0);
    assert!(enabled(&window, "tab.close-others"));
    act(&window, "tab.close-others", None);
    assert_eq!(tab_places(&window), [folder(&project, "")]);
    assert!(
        !enabled(&window, "tab.close-others"),
        "one tab has no others"
    );
    act(&window, "win.reopen-tab", None);
    loaded(&window);
    act(&window, "win.reopen-tab", None);
    loaded(&window);
    let mut reopened = tab_places(&window);
    reopened.sort();
    let mut expected = vec![
        folder(&project, ""),
        folder(&project, "docs/guide"),
        folder(&project, "src"),
    ];
    expected.sort();
    assert_eq!(reopened, expected);
    assert!(!enabled(&window, "win.reopen-tab"), "both were opened");
    // The tab menu acts on the tab whose menu was opened, not the one
    // shown.
    let view = tabs(&window);
    shown(&window, 0);
    let shown_place = browser_of(&window).place();
    let other = view.nth_page(2);
    let other_place = other
        .child()
        .downcast::<atomos_files::slot::Slot>()
        .unwrap_or_else(|_| panic!("a tab of another kind"))
        .browser()
        .place();
    view.emit_by_name::<()>("setup-menu", &[&Some(other)]);
    act(&window, "tab.close", None);
    let left = tab_places(&window);
    assert_eq!(left.len(), 2);
    assert!(left.contains(&shown_place) && !left.contains(&other_place));
    assert_eq!(
        browser_of(&window).place(),
        shown_place,
        "the tab shown stays"
    );
    view.emit_by_name::<()>("setup-menu", &[&None::<adw::TabPage>]);
    // With no menu open, the tab menu's Close closes the tab shown.
    act(&window, "tab.close", None);
    assert_eq!(view.n_pages(), 1);
    window.destroy();
}

/// The window closed with its last tab (R23.3: Ctrl+W closes the window
/// with its last tab); with the overview open it stays, to open a tab
/// anew -- at the home folder, as no tab is there to copy -- as the
/// Calculator's does.
fn last_tab() {
    let project = AtHome::project();
    let window = window_in(project.path());
    act(&window, "win.close-tab", None);
    until("the window closes", || !window.is_visible());
    window.destroy();

    let window = window_in(project.path());
    let overview: adw::TabOverview = part(&window, "tab_overview");
    overview.set_open(true);
    drained();
    let closed = window.slot().unwrap_or_else(|| panic!("no tab"));
    let keys = super::browsing::views_keys(&window);
    act(&window, "win.close-tab", None);
    assert_eq!(tabs(&window).n_pages(), 0);
    assert!(window.is_visible(), "the overview keeps the window");
    // A key typed in the views of a tab no longer in a window is left to
    // the rest.
    let taken = keys.emit_by_name::<bool>(
        "key-pressed",
        &[
            &gtk::gdk::Key::slash.into_glib(),
            &0_u32,
            &gtk::gdk::ModifierType::empty(),
        ],
    );
    assert!(!taken, "no window to open the location entry in");
    drop(closed);
    assert!(window.browser().is_none());
    // Without a tab, what acts on a tab's place or items is off, and what
    // still runs does nothing; the tab just closed can be restored.
    for action in [
        "win.new-folder",
        "win.paste",
        "win.select-all",
        "win.empty-trash",
        "win.back",
        "win.up",
    ] {
        assert!(!enabled(&window, action), "{action} without a tab");
    }
    assert!(enabled(&window, "win.reopen-tab"));
    act(&window, "win.home", None);
    act(&window, "win.select-all", None);
    assert_eq!(window.selected(), Vec::<atomos_files::item::Item>::new());
    for action in [
        "win.reload",
        "win.context-menu",
        "win.close-tab",
        "tab.close",
    ] {
        assert!(enabled(&window, action), "{action} without a tab");
        act(&window, action, None);
    }
    assert_eq!(tabs(&window).n_pages(), 0);
    assert!(window.is_visible(), "nothing closed the window");
    assert!(window.visible_dialog().is_none());
    window.select_paths(&[project.path().join("docs")]);
    assert_eq!(window.selected(), Vec::<atomos_files::item::Item>::new());
    // The path bar goes nowhere: there is no tab to go in.
    let bar: atomos_desktop_kit::location::PathBar = part(&window, "path_bar");
    assert!(!bar.emit_by_name::<bool>("navigate", &[&"/project/docs"]));
    let made = overview.emit_by_name::<adw::TabPage>("create-tab", &[]);
    loaded(&window);
    assert_eq!(tabs(&window).page_position(&made), 0);
    assert_eq!(tab_places(&window), [Location::Folder(glib::home_dir())]);
    act(&window, "win.close-tab", None);
    assert_eq!(tabs(&window).n_pages(), 0);
    assert!(window.is_visible(), "the overview keeps the window again");
    window.destroy();
}

/// Open of several folders opens a tab each after the tab shown, in the
/// selection's order, the first shown (upstream's activation of several
/// folders); of one folder, in the tab shown.
fn opened_together() {
    let project = AtHome::project();
    let window = window_in(project.path());
    select(&window, &["docs", "src"]);
    act(&window, "win.open", None);
    all_loaded(&window);
    assert_eq!(
        tab_places(&window),
        [
            folder(&project, ""),
            folder(&project, "docs"),
            folder(&project, "src")
        ]
    );
    assert_eq!(shown_at(&window), 1, "the first opened is shown");
    select(&window, &["guide"]);
    act(&window, "win.open", None);
    loaded(&window);
    assert_eq!(tabs(&window).n_pages(), 3, "one folder opens in the tab");
    assert_eq!(browser_of(&window).place(), folder(&project, "docs/guide"));
    window.destroy();
}

/// Open in New Tab opens the selected folders behind the tab shown, in
/// their order, the tab shown keeping the keyboard; Open in New Window a
/// window each; both offered only where every item selected is a folder.
fn opened_elsewhere() {
    let project = AtHome::project();
    let window = window_in(project.path());
    select(&window, &["docs", "notes.txt"]);
    assert!(enabled(&window, "win.open"));
    assert!(
        !enabled(&window, "win.open-in-new-tab"),
        "a file is selected"
    );
    assert!(!enabled(&window, "win.open-in-new-window"));
    select(&window, &["docs", "src"]);
    assert!(enabled(&window, "win.open-in-new-tab"));
    assert!(enabled(&window, "win.open-in-new-window"));
    let view = window
        .slot()
        .map_or_else(|| panic!("no tab"), |slot| slot.view_widget());
    view.grab_focus();
    act(&window, "win.open-in-new-tab", None);
    all_loaded(&window);
    assert_eq!(
        tab_places(&window),
        [
            folder(&project, ""),
            folder(&project, "docs"),
            folder(&project, "src")
        ]
    );
    assert_eq!(shown_at(&window), 0, "opened behind");
    let focus = GtkWindowExt::focus(&window).unwrap_or_else(|| panic!("no focus"));
    assert!(
        focus == view || focus.is_ancestor(&view),
        "the tab shown keeps the keyboard"
    );
    // The background tabs' items are there, and none of them took it.
    assert_eq!(
        window.selected().len(),
        2,
        "the tab shown keeps its selection"
    );
    let application = registered();
    let before = application.windows().len();
    act(&window, "win.open-in-new-window", None);
    let opened: Vec<Window> = application
        .windows()
        .into_iter()
        .filter_map(|shown| shown.downcast::<Window>().ok())
        .filter(|shown| *shown != window)
        .collect();
    assert_eq!(application.windows().len(), before + 2);
    let mut placed: Vec<Location> = opened
        .iter()
        .filter(|other| other.slots().len() == 1)
        .flat_map(tab_places)
        .collect();
    placed.sort();
    assert_eq!(placed, [folder(&project, "docs"), folder(&project, "src")]);
    for other in opened {
        other.destroy();
    }
    window.destroy();
}

/// Folders laid out for the question: `count` of them under `root`.
fn many_folders(root: &Path, count: usize) -> Vec<String> {
    (0..count)
        .map(|index| {
            let name = format!("folder{index}");
            std::fs::create_dir_all(root.join(&name))
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            name
        })
        .collect()
}

/// Boundary of upstream's `SILENT_OPEN_LIMIT`: five tabs open unasked,
/// six ask first -- "Are you sure you want to open all files?" with the
/// count --, Cancel opening none and Open All every one.
fn asked_first() {
    let project = AtHome::project();
    let root = project.path().join("many");
    let names = many_folders(&root, SILENT_OPEN_LIMIT + 1);
    std::fs::write(root.join("notes.txt"), "").unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_in(&root);
    let five: Vec<&str> = names
        .iter()
        .take(SILENT_OPEN_LIMIT)
        .map(String::as_str)
        .collect();
    select(&window, &five);
    act(&window, "win.open-in-new-tab", None);
    all_loaded(&window);
    assert_eq!(tabs(&window).n_pages(), 6, "five open unasked");
    assert!(window.visible_dialog().is_none());
    let six: Vec<&str> = names.iter().map(String::as_str).collect();
    select(&window, &six);
    act(&window, "win.open-in-new-tab", None);
    let question: adw::AlertDialog = dialog(&window);
    assert_eq!(
        question.heading().as_deref(),
        Some("Are you sure you want to open all files?")
    );
    assert_eq!(question.body(), "This will open 6 separate tabs.");
    answered(&window, "cancel");
    assert_eq!(tabs(&window).n_pages(), 6, "Cancel opens none");
    act(&window, "win.open-in-new-tab", None);
    answered(&window, "open-all");
    all_loaded(&window);
    assert_eq!(tabs(&window).n_pages(), 12, "Open All opens every one");
    // Open in New Window asks of windows; Open of folders and a file, of
    // the tabs and the window of the file's app together.
    act(&window, "win.open-in-new-window", None);
    let question: adw::AlertDialog = dialog(&window);
    assert_eq!(question.body(), "This will open 6 separate windows.");
    answered(&window, "cancel");
    let mut seven = six.clone();
    seven.push("notes.txt");
    select(&window, &seven);
    act(&window, "win.open", None);
    let question: adw::AlertDialog = dialog(&window);
    assert_eq!(
        question.body(),
        "This will open 7 separate tabs and windows."
    );
    answered(&window, "cancel");
    assert_eq!(tabs(&window).n_pages(), 12, "Cancel opens none");
    window.destroy();
}

/// The tab menu's Move to New Window, offered where there are two tabs or
/// more, moves a tab with its place and history into a window of its own,
/// whose header and page follow it there; a tab dragged onto another
/// window's tabs joins them, and one dragged out of the window gets a
/// window of its own.
fn moved() {
    let project = AtHome::project();
    let window = window_in(project.path());
    assert!(!enabled(&window, "tab.move-to-new-window"), "one tab stays");
    act(&window, "win.new-tab", None);
    went(&window, folder(&project, "docs"));
    assert!(enabled(&window, "tab.move-to-new-window"));
    let application = registered();
    let before = application.windows().len();
    act(&window, "tab.move-to-new-window", None);
    assert_eq!(application.windows().len(), before + 1);
    assert_eq!(tab_places(&window), [folder(&project, "")]);
    let other = application
        .windows()
        .into_iter()
        .filter_map(|shown| shown.downcast::<Window>().ok())
        .find(|shown| *shown != window && shown.slots().len() == 1)
        .unwrap_or_else(|| panic!("no window of the moved tab"));
    assert_eq!(tab_places(&other), [folder(&project, "docs")]);
    assert!(enabled(&other, "win.back"), "its history came with it");
    // Its views are the new window's: going back there reads its place.
    act(&other, "win.back", None);
    loaded(&other);
    assert_eq!(tab_places(&other), [folder(&project, "")]);
    // Its page and the new window's header follow its place there.
    assert_eq!(tabs(&other).nth_page(0).title(), "project");
    assert_eq!(other.title().as_deref(), Some("project"));
    // A tab dragged onto another window's tabs joins them; the window it
    // left follows the tab it has left.
    act(&window, "win.new-tab", None);
    went(&window, folder(&project, "src"));
    let page = tabs(&window)
        .selected_page()
        .unwrap_or_else(|| panic!("no tab shown"));
    tabs(&window).transfer_page(&page, &tabs(&other), 1);
    drained();
    assert_eq!(tab_places(&window), [folder(&project, "")]);
    assert_eq!(window.title().as_deref(), Some("project"));
    assert_eq!(
        tab_places(&other),
        [folder(&project, ""), folder(&project, "src")]
    );
    shown(&other, 1);
    went(&other, folder(&project, "docs"));
    assert_eq!(page.title(), "docs");
    assert_eq!(other.title().as_deref(), Some("docs"));
    // A tab dragged out asks libadwaita's create-window for a window.
    let _ = warnings::taken();
    let made = emitted::object::<adw::TabView>(&tabs(&window), "create-window")
        .unwrap_or_else(|| panic!("no window for a tab dragged out"));
    assert_eq!(made.n_pages(), 0);
    let torn = made
        .root()
        .and_downcast::<Window>()
        .unwrap_or_else(|| panic!("the tabs of no window"));
    assert!(torn.is_visible());
    // The test's own reference to its tab view outlives the window: an
    // emission by name, not by the testkit, left the view one reference
    // short, finalized with the window, and the test's letting go of it a
    // use of freed memory (2026-12-30).
    torn.destroy();
    drop(made);
    drained();
    assert_eq!(warnings::taken(), Vec::<String>::new());
    // A window that has left its application -- as it does as it closes --
    // makes no other: Move to New Window and Open in New Window leave its
    // tabs and open none.
    act(&window, "win.new-tab", None);
    loaded(&window);
    window.set_application(None::<&gtk::Application>);
    let left = application.windows().len();
    act(&window, "tab.move-to-new-window", None);
    select(&window, &["docs", "src"]);
    act(&window, "win.open-in-new-window", None);
    assert_eq!(tabs(&window).n_pages(), 2);
    assert_eq!(application.windows().len(), left);
    other.destroy();
    window.destroy();
}

/// A page of another kind in the tab view -- libadwaita's takes any
/// widget -- is no tab of the window: it is given no thumbnails, shows
/// no place, and its closing keeps nothing to restore.
fn foreign_page() {
    let project = AtHome::project();
    let window = window_in(project.path());
    let view = tabs(&window);
    let page = view.append(&gtk::Label::new(Some("another")));
    drained();
    assert_eq!(view.n_pages(), 2);
    assert_eq!(tab_places(&window), [folder(&project, "")]);
    view.close_page(&page);
    drained();
    assert_eq!(view.n_pages(), 1);
    assert!(!enabled(&window, "win.reopen-tab"), "nothing was kept");
    window.destroy();
}

/// Work ends in the tab it was asked in: a paste's end, which selects
/// what arrived in its tab, touches the tab it was asked in, though another
/// tab was shown while the clipboard was read and the files copied; the
/// tab shown keeps its own selection. (What arrived is selected where its
/// tab has listed it by then; the tab that is not the one asked in is the
/// oracle.)
fn asked_in() {
    let project = AtHome::project();
    let window = window_in(project.path());
    select(&window, &["notes.txt"]);
    act(&window, "win.copy", None);
    went(&window, folder(&project, "docs"));
    act(&window, "win.new-tab", None);
    went(&window, folder(&project, "src"));
    select(&window, &["main.rs"]);
    let kept = vec![project.path().join("src/main.rs")];
    assert_eq!(window.selected_paths(), kept);
    shown(&window, 0);
    let view = tabs(&window);
    act(&window, "win.paste", None);
    // Shown at once, before the clipboard is read.
    view.set_selected_page(&view.nth_page(1));
    let pasted = project.path().join("docs/notes.txt");
    until("the paste places its file", || pasted.exists());
    super::operations::ended();
    drained();
    assert_eq!(shown_at(&window), 1, "the tab shown stays shown");
    assert_eq!(window.selected_paths(), kept, "the tab shown keeps its own");
    window.destroy();
}

/// Below the narrow width (R23.7's 600sp) the tab bar gives way to the tab
/// button, which opens the overview, and which shows with two tabs or
/// more, as the bar does, at every width (R23.3); at the narrowest (400sp)
/// the View Options' button gives it room, folded into the primary menu
/// as a command that opens the same menu, and folded again tells nothing;
/// at a wide size the bar is back.
fn narrow() {
    let project = AtHome::project();
    let window = window_in(project.path());
    let bar: adw::TabBar = part(&window, "tab_bar");
    let button: adw::TabButton = part(&window, "tab_button");
    assert_eq!(layout::fits(&window, 600, 294), Vec::<String>::new());
    assert!(!button.is_visible(), "one tab: no button");
    act(&window, "win.new-tab", None);
    loaded(&window);
    assert!(!bar.is_visible() && button.is_visible());
    assert_eq!(button.action_name().as_deref(), Some("overview.open"));
    assert_eq!(layout::fits(&window, 600, 294), Vec::<String>::new());
    let options: atomos_desktop_kit::location::ViewOptions = part(&window, "view_options");
    assert!(options.is_visible(), "600 wide: the View Options' button");
    assert!(
        !enabled(&window, "win.view-options"),
        "600 wide: not in the primary menu"
    );
    assert_eq!(layout::fits(&window, 360, 294), Vec::<String>::new());
    assert!(
        !bar.is_visible() && button.is_visible(),
        "the button at 360"
    );
    assert!(!options.is_visible(), "360 wide: no View Options' button");
    assert!(
        enabled(&window, "win.view-options"),
        "360 wide: in the primary menu"
    );
    // Folded where it is folded: nothing told, nothing moved -- the
    // property's notification is explicit, sent on a change alone.
    let told = std::rc::Rc::new(std::cell::Cell::new(0_u32));
    let handler = window.connect_notify_local(Some("folded"), {
        let told = std::rc::Rc::clone(&told);
        move |_, _| told.set(told.get() + 1)
    });
    window.set_property("folded", true);
    window.disconnect(handler);
    assert_eq!(told.get(), 0, "folded again where it is folded");
    assert!(!options.is_visible() && enabled(&window, "win.view-options"));
    // The primary menu's View Options opens their own menu.
    act(&window, "win.view-options", None);
    let unsided: gtk::Box = part(&window, "unsided");
    let shown: Vec<gtk::PopoverMenu> = super::descendants(unsided.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::PopoverMenu>().ok())
        .filter(gtk::prelude::WidgetExt::is_visible)
        .collect();
    assert_eq!(
        shown
            .iter()
            .map(gtk::PopoverMenu::menu_model)
            .collect::<Vec<_>>(),
        [options.menu_model()]
    );
    for menu in &shown {
        menu.popdown();
    }
    drained();
    assert_eq!(layout::fits(&window, 1280, 720), Vec::<String>::new());
    assert!(bar.is_visible() && !button.is_visible());
    assert!(options.is_visible(), "1280 wide: the View Options' button");
    assert!(
        !enabled(&window, "win.view-options"),
        "1280 wide: not in the primary menu"
    );
    window.destroy();
}
