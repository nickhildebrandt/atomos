// SPDX-License-Identifier: GPL-3.0-or-later

//! What the window does to files, run as a person runs it: copied, cut and
//! pasted, put in the trash and restored, renamed and made in the name
//! dialog, starred and unstarred, each undone and redone through the
//! application's history; what fails said in a toast, what is cancelled
//! said by nothing; closing the last window asked about what writes and
//! not about a search; files opened in their apps by D-Bus activation, an
//! app of the test's own on its private bus asked to `Open` them; and the
//! thumbnails the decode helper's stand-in makes, a few at a time, a picture it
//! refuses left with its icon and Files going on; and the pictures of
//! what a person meets on the way: a file without an app, the rename
//! dialog, the question before a copy is undone, and work running.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_activation::{self as activation, Request};
use atomos_desktop_kit::operations::{Operation, Operations, Scope};
use atomos_desktop_testkit::activation::{App, Apps, tokens};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait::waited;
use atomos_desktop_testkit::{accessibility, picture};
use atomos_files::browser::{State, starred_file};
use atomos_files::history::History;
use atomos_files::item::Item;
use atomos_files::messages;
use atomos_files::name_dialog::NameDialog;
use atomos_files::settings::keys as setting;
use atomos_files::window::Window;
use atomos_files_model::location::Location;
use atomos_files_model::starred::Starred;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::timeout::Timeout;

use super::{
    AtHome, act, broken_trash, browser_of, descendants, dialog, dismissed, drained, enabled,
    history, image, loaded, mended_trash, names, part, pictured_at, registered, said, scratch,
    select, toasted, until, went, window_at, window_in,
};

/// The tests of this module.
pub(crate) fn operation_tests() -> Vec<Test> {
    vec![
        Test::new(
            "operations_copy_and_move_through_the_clipboard_and_are_undone",
            // Nine: copies, moves, undos and redos.
            || all_write(clipboard, 9),
        ),
        Test::new(
            "operations_read_only_the_clipboard_s_files",
            clipboard_contents,
        ),
        Test::new(
            "operations_offer_paste_and_a_new_folder_only_where_files_go",
            offered_where_files_go,
        ),
        Test::new(
            "operations_move_to_the_trash_and_restore_from_it",
            // Fifteen: trashes, restores, deletions, emptyings, undos and
            // redos.
            || all_write(trash, 15),
        ),
        Test::new(
            "operations_name_a_new_folder_and_rename_and_are_undone",
            // Ten: new folders, renames, undos and redos.
            || all_write(named, 10),
        ),
        Test::new(
            "operations_undo_a_new_folder_unasked_only_while_it_is_empty",
            unlisted_folder,
        ),
        Test::new("operations_name_dialog_judges_what_is_typed", judged),
        Test::new("operations_rename_selects_the_stem", stem),
        Test::new("operations_disabled_actions_do_nothing", disabled),
        Test::new("operations_rename_outlives_a_reload", reloaded_rename),
        Test::new(
            "operations_a_closed_window_leaves_no_handler_behind",
            let_go,
        ),
        Test::new(
            "operations_rename_judges_names_in_the_file_s_own_folder",
            own_folder,
        ),
        Test::new("operations_star_and_unstar_files", starred),
        Test::new("operations_that_fail_say_why_in_a_toast", failures),
        Test::new(
            "operations_that_fail_later_say_why_in_a_toast",
            later_failures,
        ),
        Test::new("operations_cancelled_end_without_a_word", cancelled),
        Test::new(
            "operations_open_files_in_their_apps_by_d_bus_activation",
            opened,
        ),
        Test::new("operations_make_thumbnails_a_few_at_a_time", thumbnails),
        Test::new(
            "operations_make_no_thumbnail_where_none_is_asked",
            no_thumbnails,
        ),
        Test::new("operations_history_offers_what_it_holds", history_offers),
        Test::new("operations_end_after_their_window_closes", outliving),
        Test::new(
            "operations_that_write_ask_before_the_last_window_closes",
            close_asked,
        ),
        Test::new(
            "operations_on_the_trash_fail_or_are_cancelled",
            trash_failures,
        ),
        Test::new(
            "operations_draw_a_file_without_an_app_shown_in_a_toast",
            no_app_drawn,
        ),
        Test::new(
            "operations_draw_the_rename_dialog_with_the_name_offered",
            rename_drawn,
        ),
        Test::new(
            "operations_draw_the_question_before_a_copy_is_undone",
            undo_drawn,
        ),
        Test::new(
            "operations_draw_the_work_running_at_the_sidebar_s_bottom",
            work_drawn,
        ),
        Test::new(
            "operations_of_an_earlier_test_leave_before_a_picture_s_window_is_made",
            unoccupied_pictures,
        ),
    ]
}

/// The operations of Files's application.
fn operations() -> Operations {
    Operations::of(&registered()).unwrap_or_else(|| panic!("no operations"))
}

/// The operations Files's application starts while they are watched: how
/// many started, and how many of those only read -- a run of
/// [`Scope::View`](atomos_desktop_kit::operations::Scope::View), which
/// closing the last window cancels unasked.
struct Started {
    operations: Operations,
    handler: glib::SignalHandlerId,
    /// How many ran when last told, how many started, how many of them
    /// only read.
    counted: Rc<RefCell<(u32, usize, usize)>>,
}

impl Started {
    /// Watches the operations from now on.
    fn watched() -> Self {
        let operations = operations();
        let counted = Rc::new(RefCell::new((operations.count(), 0, 0)));
        // Told at once as an operation starts, before any of its work is
        // done: what writes is among the writing then.
        let handler = operations.connect_count_notify(glib::clone!(
            #[strong]
            counted,
            move |operations| {
                let mut counted = counted.borrow_mut();
                let count = operations.count();
                if count > counted.0 {
                    counted.1 += 1;
                    if usize::try_from(count).unwrap_or(usize::MAX) > operations.writing().len() {
                        counted.2 += 1;
                    }
                }
                counted.0 = count;
            }
        ));
        Self {
            operations,
            handler,
            counted,
        }
    }

    /// Asserts that at least `runs` operations started, and that each was
    /// of [`Scope::Write`](atomos_desktop_kit::operations::Scope::Write); it
    /// watches no longer.
    #[track_caller]
    fn all_wrote(self, runs: usize) {
        self.operations.disconnect(self.handler);
        let (_, started, reading) = *self.counted.borrow();
        assert!(started >= runs, "{started} operations started, not {runs}");
        assert_eq!(reading, 0, "{reading} of {started} operations only read");
    }
}

/// Runs `test`, and asserts that at least `runs` operations started in it,
/// each of [`Scope::Write`](atomos_desktop_kit::operations::Scope::Write).
fn all_write(test: fn(), runs: usize) {
    let started = Started::watched();
    test();
    started.all_wrote(runs);
}

/// Runs the main context until no operation runs.
#[track_caller]
pub(crate) fn ended() {
    let operations = operations();
    until("the operations end", || !operations.holds());
}

/// Runs the main context until `window` lists `name`, or no longer does
/// where `listed` is false.
#[track_caller]
fn listing(window: &Window, name: &str, listed: bool) {
    if let Err(missed) = waited(Timeout::Answer, || {
        names(window).iter().any(|shown| shown == name) == listed
    }) {
        panic!(
            "{name} listed: {listed} {}; listed: {:?} in {:?}",
            atomos_error::said(&missed),
            names(window),
            browser_of(window).place()
        );
    }
    drained();
}

/// Selects `chosen` once the window lists them all.
#[track_caller]
fn chosen(window: &Window, chosen: &[&str]) {
    for name in chosen {
        listing(window, name, true);
    }
    select(window, chosen);
}

/// Copies or cuts `chosen` in `window` to the clipboard, goes to
/// `destination` and pastes them there; waits until `placed` is there and
/// the operation has ended.
#[track_caller]
fn pasted(window: &Window, chosen_names: &[&str], cut: bool, destination: &Path, placed: &[&str]) {
    chosen(window, chosen_names);
    act(window, if cut { "win.cut" } else { "win.copy" }, None);
    went(window, Location::Folder(destination.to_path_buf()));
    act(window, "win.paste", None);
    until("the paste places its files", || {
        placed.iter().all(|name| destination.join(name).exists())
    });
    ended();
}

/// Undoes what was done last, and waits until it is undone.
#[track_caller]
pub(crate) fn undone(window: &Window) {
    assert!(enabled(window, "win.undo"));
    act(window, "win.undo", None);
    ended();
    until("the undo ends", || !window.history().busy());
}

/// Redoes what was undone last, and waits until it is redone.
#[track_caller]
fn redone(window: &Window) {
    assert!(enabled(window, "win.redo"));
    act(window, "win.redo", None);
    ended();
    until("the redo ends", || !window.history().busy());
}

/// The question `window` asks now: its heading, once it asks one.
#[track_caller]
fn asked(window: &Window) -> adw::AlertDialog {
    dialog::<adw::AlertDialog>(window)
}

/// Answers the question `window` asks with the response `id`, and waits
/// until it is gone.
#[track_caller]
pub(crate) fn answered(window: &Window, id: &str) {
    let shown = asked(window);
    let label = shown.response_label(id);
    descendants(shown.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some(label.as_str()))
        .unwrap_or_else(|| panic!("no button {label}"))
        .emit_clicked();
    until("the question closes", || window.visible_dialog().is_none());
}

/// The project at home, the home trash emptied first: what earlier tests
/// put in it is not this test's.
fn project_with_empty_trash() -> AtHome {
    let _ = std::fs::remove_dir_all(glib::user_data_dir().join("Trash"));
    AtHome::project()
}

/// Copied in the folder and to another, cut to a third: each in its place,
/// undone and redone.
fn clipboard() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let window = window_in(&folder);
    // A copy in its own folder is a duplicate.
    pasted(
        &window,
        &["notes.txt"],
        false,
        &folder,
        &["notes (Copy).txt"],
    );
    assert!(folder.join("notes (Copy).txt").is_file());
    listing(&window, "notes (Copy).txt", true);
    // A copy's undo deletes for good: asked first; declined, it stays to
    // be undone, by Cancel or by closing the question.
    act(&window, "win.undo", None);
    let question = asked(&window);
    assert_eq!(
        question.heading().as_deref(),
        Some("Permanently Delete \u{201c}notes (Copy).txt\u{201d}?")
    );
    assert_eq!(question.body(), "It cannot be restored.");
    answered(&window, "cancel");
    assert!(folder.join("notes (Copy).txt").is_file());
    assert!(enabled(&window, "win.undo"));
    act(&window, "win.undo", None);
    asked(&window).close();
    until("the question closes", || window.visible_dialog().is_none());
    assert!(enabled(&window, "win.undo"));
    act(&window, "win.undo", None);
    answered(&window, "agreed");
    ended();
    until("the undo ends", || !window.history().busy());
    assert!(!folder.join("notes (Copy).txt").exists());
    assert!(window.history().can_redo());
    redone(&window);
    assert!(folder.join("notes (Copy).txt").is_file());
    // Two files to another folder.
    went(&window, Location::Folder(folder.clone()));
    pasted(
        &window,
        &["notes.txt", "data.bin"],
        false,
        &folder.join("src"),
        &["notes.txt", "data.bin"],
    );
    assert!(folder.join("src/notes.txt").is_file());
    assert!(folder.join("src/data.bin").is_file());
    assert!(
        folder.join("notes.txt").is_file(),
        "a copy leaves its source"
    );
    // Two copies' undo asks of both.
    act(&window, "win.undo", None);
    assert_eq!(
        asked(&window).heading().as_deref(),
        Some("Permanently Delete 2 Selected Items?")
    );
    answered(&window, "agreed");
    ended();
    until("the undo ends", || !window.history().busy());
    assert!(!folder.join("src/notes.txt").exists());
    assert!(!folder.join("src/data.bin").exists());
    // Cut and pasted: moved, then moved back by the undo and again by
    // the redo.
    went(&window, Location::Folder(folder.clone()));
    pasted(
        &window,
        &["Zebra.txt"],
        true,
        &folder.join("docs"),
        &["Zebra.txt"],
    );
    assert!(folder.join("docs/Zebra.txt").is_file());
    assert!(!folder.join("Zebra.txt").exists());
    listing(&window, "Zebra.txt", true);
    undone(&window);
    assert!(folder.join("Zebra.txt").is_file());
    assert!(!folder.join("docs/Zebra.txt").exists());
    redone(&window);
    assert!(folder.join("docs/Zebra.txt").is_file());
    // Two cut and pasted: both moved.
    went(&window, Location::Folder(folder.clone()));
    pasted(
        &window,
        &["notes.txt", "data.bin"],
        true,
        &folder.join("docs"),
        &["notes.txt", "data.bin"],
    );
    assert!(!folder.join("notes.txt").exists());
    assert!(!folder.join("data.bin").exists());
    window.destroy();
}

/// The clipboard as others leave it: files without the cut mark are
/// copied; text, or files that are no paths, paste nothing.
fn clipboard_contents() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let window = window_in(&folder);
    let clipboard = window.clipboard();
    let offered = |files: &[gio::File]| {
        let list = gtk::gdk::FileList::from_array(files);
        let _ = clipboard.set_content(Some(&gtk::gdk::ContentProvider::for_value(
            &list.to_value(),
        )));
        drained();
    };
    // Files without GNOME Files's mark: copied.
    offered(&[gio::File::for_path(folder.join("notes.txt"))]);
    went(&window, Location::Folder(folder.join("src")));
    act(&window, "win.paste", None);
    until("the copy is done", || {
        folder.join("src/notes.txt").is_file()
    });
    ended();
    assert!(folder.join("notes.txt").is_file());
    // Files that are no paths: nothing.
    let history = window.history();
    while history.take_undo().is_some() {}
    offered(&[gio::File::for_uri("trash:///nothing")]);
    act(&window, "win.paste", None);
    drained();
    assert!(!operations().holds());
    assert!(!history.can_undo());
    // Text: nothing.
    clipboard.set_text("notes.txt");
    drained();
    act(&window, "win.paste", None);
    drained();
    assert!(!operations().holds());
    assert!(!history.can_undo());
    // Nothing on the clipboard: nothing.
    let _ = clipboard.set_content(None::<&gtk::gdk::ContentProvider>);
    drained();
    act(&window, "win.paste", None);
    drained();
    assert!(!operations().holds());
    assert!(!history.can_undo());
    window.destroy();
}

/// Paste and New Folder are offered only where the place shown takes
/// files, one question asked of the place for both: in a folder read,
/// and not in Recent, Starred or the trash, over a search's hits, or in
/// a folder that could not be read (the coordinator, 2026-12-29).
fn offered_where_files_go() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let window = window_in(&folder);
    let browser = browser_of(&window);
    let offered = |window: &Window| {
        let paste = enabled(window, "win.paste");
        assert_eq!(enabled(window, "win.new-folder"), paste);
        paste
    };
    assert_eq!(browser.takes_files(), Some(folder.clone()));
    assert!(offered(&window));
    for place in [Location::Starred, Location::Recent, Location::Trash] {
        went(&window, place.clone());
        assert_eq!(browser.takes_files(), None, "{place:?}");
        assert!(!offered(&window), "{place:?}");
    }
    went(&window, Location::Folder(folder.join("missing")));
    assert_eq!(browser.state(), State::Failed);
    assert_eq!(browser.takes_files(), None);
    assert!(!offered(&window));
    went(&window, Location::Folder(folder.clone()));
    assert!(offered(&window));
    browser.set_query("notes");
    until("the hits there", || browser.state() == State::Items);
    assert_eq!(browser.takes_files(), None);
    assert!(!offered(&window));
    browser.set_query("");
    until("the folder there again", || browser.state() == State::Items);
    assert!(offered(&window));
    window.destroy();
}

/// Presses the button of the toast `window` shows.
#[track_caller]
fn toast_button(window: &Window, label: &str) {
    let button = descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("no toast button {label}"));
    button.emit_clicked();
    drained();
}

/// One file and two to the trash, each said; the one taken back by the
/// toast's Undo, the two restored from the Trash, and a trash undone and
/// redone.
fn trash() {
    let project = project_with_empty_trash();
    let folder = project.path().to_path_buf();
    let window = window_in(&folder);
    chosen(&window, &["notes.txt"]);
    act(&window, "win.trash", None);
    ended();
    toasted(&window, "\u{201c}notes.txt\u{201d} moved to trash");
    assert!(!folder.join("notes.txt").exists());
    toast_button(&window, "Undo");
    ended();
    until("the undo ends", || !window.history().busy());
    assert!(folder.join("notes.txt").is_file());
    // Two, restored from the Trash.
    chosen(&window, &["notes.txt", "data.bin"]);
    act(&window, "win.trash", None);
    ended();
    toasted(&window, "2 files moved to trash");
    assert!(!folder.join("data.bin").exists());
    went(&window, Location::Trash);
    listing(&window, "notes.txt", true);
    assert!(!enabled(&window, "win.trash"));
    assert!(!enabled(&window, "win.copy"));
    chosen(&window, &["notes.txt", "data.bin"]);
    assert!(enabled(&window, "win.restore"));
    act(&window, "win.restore", None);
    ended();
    assert!(folder.join("notes.txt").is_file());
    assert!(folder.join("data.bin").is_file());
    listing(&window, "notes.txt", false);
    // One restored alone.
    went(&window, Location::Folder(folder.clone()));
    chosen(&window, &["Zebra.txt"]);
    act(&window, "win.trash", None);
    ended();
    went(&window, Location::Trash);
    chosen(&window, &["Zebra.txt"]);
    act(&window, "win.restore", None);
    ended();
    assert!(folder.join("Zebra.txt").is_file());
    // A trash undone, then redone.
    went(&window, Location::Folder(folder.clone()));
    chosen(&window, &["data.bin"]);
    act(&window, "win.trash", None);
    ended();
    undone(&window);
    assert!(folder.join("data.bin").is_file());
    redone(&window);
    assert!(!folder.join("data.bin").exists());
    // Deleted for good from the Trash, one and then two, once agreed.
    for name in ["notes.txt", "Zebra.txt"] {
        chosen(&window, &[name]);
        act(&window, "win.trash", None);
        ended();
    }
    went(&window, Location::Trash);
    let banner: adw::Banner = part(&window, "trash_banner");
    until("the banner shows", || banner.is_revealed());
    assert!(enabled(&window, "win.empty-trash"));
    chosen(&window, &["data.bin"]);
    assert!(enabled(&window, "win.delete"));
    act(&window, "win.delete", None);
    assert_eq!(
        asked(&window).heading().as_deref(),
        Some("Permanently Delete \u{201c}data.bin\u{201d}?")
    );
    answered(&window, "cancel");
    listing(&window, "data.bin", true);
    chosen(&window, &["data.bin"]);
    act(&window, "win.delete", None);
    answered(&window, "agreed");
    ended();
    listing(&window, "data.bin", false);
    chosen(&window, &["notes.txt", "Zebra.txt"]);
    act(&window, "win.delete", None);
    assert_eq!(
        asked(&window).heading().as_deref(),
        Some("Permanently Delete 2 Selected Items?")
    );
    answered(&window, "agreed");
    ended();
    listing(&window, "notes.txt", false);
    assert!(!folder.join("notes.txt").exists());
    // Emptied, once agreed: what was trashed can no longer be undone.
    went(&window, Location::Folder(folder.clone()));
    chosen(&window, &["docs"]);
    act(&window, "win.trash", None);
    ended();
    assert!(enabled(&window, "win.undo"));
    went(&window, Location::Trash);
    listing(&window, "docs", true);
    act(&window, "win.empty-trash", None);
    let question = asked(&window);
    assert_eq!(question.heading().as_deref(), Some("Empty Trash?"));
    answered(&window, "cancel");
    listing(&window, "docs", true);
    act(&window, "win.empty-trash", None);
    answered(&window, "agreed");
    ended();
    until("the trash is empty", || {
        browser_of(&window).state() == State::Empty
    });
    assert!(!banner.is_revealed());
    assert!(!enabled(&window, "win.empty-trash"));
    assert!(!enabled(&window, "win.undo"));
    window.destroy();
}

/// The name dialog `window` shows: its entry and its button.
#[track_caller]
fn name_dialog(window: &Window) -> (NameDialog, adw::EntryRow, gtk::Button) {
    let shown: NameDialog = dialog(window);
    let entry: adw::EntryRow = part(&shown, "name_entry");
    let button: gtk::Button = part(&shown, "accept_button");
    (shown, entry, button)
}

/// A new folder named and made, then renamed; both undone and redone.
fn named() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let window = window_in(&folder);
    act(&window, "win.new-folder", None);
    let (shown, entry, _) = name_dialog(&window);
    assert_eq!(shown.title(), "New Folder");
    entry.set_text("  Reports ");
    drained();
    assert_eq!(shown.name(), "Reports");
    entry.emit_by_name::<()>("entry-activated", &[]);
    until("the dialog closes", || window.visible_dialog().is_none());
    ended();
    assert!(folder.join("Reports").is_dir());
    listing(&window, "Reports", true);
    // Empty, it is deleted unasked.
    undone(&window);
    assert!(window.visible_dialog().is_none());
    assert!(!folder.join("Reports").exists());
    redone(&window);
    assert!(folder.join("Reports").is_dir());
    // Renamed by the button, starred first: the star follows the file
    // through the rename, its undo and its redo.
    listing(&window, "Reports", true);
    chosen(&window, &["notes.txt"]);
    act(&window, "win.star", None);
    until("starred to be renamed", || {
        window.selected().iter().all(Item::starred)
    });
    let stars =
        || Starred::load(&starred_file()).unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.rename", None);
    let (shown, entry, button) = name_dialog(&window);
    assert_eq!(shown.title(), "Rename File");
    assert_eq!(entry.text(), "notes.txt");
    entry.set_text("memo.txt");
    drained();
    assert!(button.is_sensitive());
    // Pressed twice as it closes: renamed once.
    button.emit_clicked();
    button.emit_clicked();
    ended();
    assert!(folder.join("memo.txt").is_file());
    assert!(!folder.join("notes.txt").exists());
    assert!(stars().contains(&folder.join("memo.txt")));
    undone(&window);
    assert!(folder.join("notes.txt").is_file());
    assert!(stars().contains(&folder.join("notes.txt")));
    assert!(!stars().contains(&folder.join("memo.txt")));
    redone(&window);
    assert!(folder.join("memo.txt").is_file());
    assert!(stars().contains(&folder.join("memo.txt")));
    assert!(!stars().contains(&folder.join("notes.txt")));
    // The renamed file deleted elsewhere: its undo fails and is dropped,
    // and the next undo reaches the folder made before it.
    std::fs::remove_file(folder.join("memo.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.undo", None);
    ended();
    until("the undo ends", || !window.history().busy());
    assert!(!window.history().can_redo());
    // The folder made, holding a file since: asked first; declined, it
    // stays with its file, to be undone; agreed, it is gone.
    std::fs::write(folder.join("Reports/saved.txt"), "kept")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.undo", None);
    assert_eq!(
        asked(&window).heading().as_deref(),
        Some("Permanently Delete \u{201c}Reports\u{201d}?")
    );
    answered(&window, "cancel");
    assert!(folder.join("Reports/saved.txt").is_file());
    assert!(enabled(&window, "win.undo"));
    act(&window, "win.undo", None);
    answered(&window, "agreed");
    ended();
    until("the undo ends", || !window.history().busy());
    assert!(!folder.join("Reports").exists());
    assert!(window.history().can_redo());
    window.destroy();
}

/// A folder made is undone unasked only while it is empty, removed in one
/// step off the main thread: one holding a file saved since, closed to
/// listing so that nothing can read what it holds first, is asked of;
/// declined, both stay. Its window closed while the undo runs, it stays to
/// be undone; agreed, it goes with its file.
fn unlisted_folder() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let window = window_in(&folder);
    act(&window, "win.new-folder", None);
    let (_, entry, _) = name_dialog(&window);
    entry.set_text("Drafts");
    drained();
    entry.emit_by_name::<()>("entry-activated", &[]);
    until("the dialog closes", || window.visible_dialog().is_none());
    ended();
    let made = folder.join("Drafts");
    assert!(made.is_dir());
    let permitted = |mode| {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the folder this test had made, closed to listing"
        )]
        std::fs::set_permissions(&made, std::os::unix::fs::PermissionsExt::from_mode(mode))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    std::fs::write(made.join("late.txt"), "late")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    permitted(0o300);
    act(&window, "win.undo", None);
    assert_eq!(
        asked(&window).heading().as_deref(),
        Some("Permanently Delete \u{201c}Drafts\u{201d}?")
    );
    answered(&window, "cancel");
    assert!(made.join("late.txt").is_file());
    assert!(enabled(&window, "win.undo"));
    let history = window.history();
    WidgetExt::activate_action(&window, "win.undo", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    closed(window);
    ended();
    until("the undo ends", || !history.busy());
    let kept = history.take_undo();
    assert_eq!(
        kept,
        Some(atomos_files_model::undo::Record::CreatedFolder(
            made.clone()
        ))
    );
    assert!(made.join("late.txt").is_file());
    permitted(0o755);
    let window = window_in(&folder);
    if let Some(record) = kept {
        window.history().record(record);
    }
    act(&window, "win.undo", None);
    answered(&window, "agreed");
    ended();
    until("the undo ends", || !window.history().busy());
    assert!(!made.exists());
    window.destroy();
}

/// What the dialog says of a name as it is typed; the stem selected, by
/// characters; a folder's rename; a name refused is not accepted, and a
/// dialog closed names nothing.
fn judged() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    std::fs::write(folder.join("\u{fc}ber.tar.gz"), "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_in(&folder);
    chosen(&window, &["\u{fc}ber.tar.gz"]);
    act(&window, "win.rename", None);
    let (shown, entry, button) = name_dialog(&window);
    let feedback: gtk::Label = part(&shown, "feedback");
    let revealer: gtk::Revealer = part(&shown, "feedback_revealer");
    assert_eq!(
        atomos_desktop_testkit::motion::violations(&shown),
        Vec::<String>::new()
    );
    for (typed, said_text, acceptable, wrong) in [
        (
            "a/b",
            "File names cannot contain \u{201c}/\u{201d}",
            false,
            true,
        ),
        (
            "..",
            "A file cannot be called \u{201c}.\u{201d} or \u{201c}..\u{201d}",
            false,
            true,
        ),
        (
            "notes.txt",
            "A file with that name already exists",
            false,
            true,
        ),
        (
            "docs",
            "A folder with that name already exists",
            false,
            true,
        ),
        (
            ".secret",
            "Files with \u{201c}.\u{201d} at the beginning of their name are hidden",
            true,
            false,
        ),
        ("plain.txt", "", true, false),
    ] {
        entry.set_text(typed);
        drained();
        assert_eq!(feedback.label(), said_text, "{typed}");
        assert_eq!(revealer.reveals_child(), !said_text.is_empty(), "{typed}");
        assert_eq!(button.is_sensitive(), acceptable, "{typed}");
        assert_eq!(entry.has_css_class("warning"), wrong, "{typed}");
    }
    // Enter on a name refused leaves the dialog open.
    entry.set_text("a/b");
    drained();
    entry.emit_by_name::<()>("entry-activated", &[]);
    drained();
    assert!(window.visible_dialog().is_some());
    // Closed: nothing renamed.
    dismissed(&window);
    ended();
    assert!(folder.join("\u{fc}ber.tar.gz").is_file());
    assert!(!window.history().can_undo());
    // A folder's rename says so.
    chosen(&window, &["docs"]);
    act(&window, "win.rename", None);
    let (shown, _, _) = name_dialog(&window);
    assert_eq!(shown.title(), "Rename Folder");
    dismissed(&window);
    window.destroy();
}

/// Starred and unstarred, one and two; unstarred in Starred, said; the
/// starred files' record unreadable, said. A star follows its file
/// renamed and moved, and a rename stands where the record cannot follow;
/// nothing outside the home folder is starred.
fn starred() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let window = window_in(&folder);
    chosen(&window, &["notes.txt"]);
    assert!(enabled(&window, "win.star"));
    assert!(!enabled(&window, "win.unstar"));
    act(&window, "win.star", None);
    until("the file is starred", || {
        window.selected().iter().all(Item::starred)
    });
    assert!(!enabled(&window, "win.star"));
    assert!(enabled(&window, "win.unstar"));
    chosen(&window, &["data.bin", "Zebra.txt"]);
    act(&window, "win.star", None);
    until("the files are starred", || {
        window.selected().iter().all(Item::starred)
    });
    went(&window, Location::Starred);
    listing(&window, "notes.txt", true);
    chosen(&window, &["notes.txt"]);
    act(&window, "win.unstar", None);
    toasted(&window, "\u{201c}notes.txt\u{201d} unstarred");
    listing(&window, "notes.txt", false);
    chosen(&window, &["data.bin", "Zebra.txt"]);
    act(&window, "win.unstar", None);
    toasted(&window, "2 files unstarred");
    listing(&window, "data.bin", false);
    // Unstarred outside Starred: no word.
    went(&window, Location::Folder(folder.clone()));
    chosen(&window, &["notes.txt"]);
    act(&window, "win.star", None);
    until("starred again", || {
        window.selected().iter().all(Item::starred)
    });
    act(&window, "win.unstar", None);
    until("unstarred again", || {
        !window.selected().iter().any(Item::starred)
    });
    // The record made unreadable: a folder where its file goes.
    let record = starred_file();
    let _ = std::fs::remove_file(&record);
    std::fs::create_dir_all(&record).unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.star", None);
    toasted(&window, "Unhandled error message: ");
    assert!(!window.selected().iter().any(Item::starred));
    std::fs::remove_dir(&record).unwrap_or_else(|error| panic!("{}", said(&error)));
    // Renamed, then moved: the star goes with the file.
    chosen(&window, &["notes.txt"]);
    act(&window, "win.star", None);
    until("starred to be renamed", || {
        window.selected().iter().all(Item::starred)
    });
    renamed(&window, "memo.txt");
    let stars = || Starred::load(&record).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(stars().contains(&folder.join("memo.txt")));
    assert!(!stars().contains(&folder.join("notes.txt")));
    let docs = folder.join("docs");
    pasted(&window, &["memo.txt"], true, &docs, &["memo.txt"]);
    ended();
    assert!(stars().contains(&docs.join("memo.txt")));
    // The record unreadable: the rename stands all the same.
    std::fs::remove_file(&record).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::create_dir_all(&record).unwrap_or_else(|error| panic!("{}", said(&error)));
    chosen(&window, &["memo.txt"]);
    renamed(&window, "kept.txt");
    assert!(docs.join("kept.txt").is_file());
    std::fs::remove_dir(&record).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    // Outside the home folder, nothing is starred.
    let outside = scratch("files-outside-home");
    std::fs::write(outside.path().join("file.txt"), "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let elsewhere = window_in(outside.path());
    chosen(&elsewhere, &["file.txt"]);
    assert!(enabled(&elsewhere, "win.copy"));
    assert!(!enabled(&elsewhere, "win.star"));
    elsewhere.destroy();
}

/// Renames the one file chosen in `window` to `name` through the name
/// dialog, and waits for the rename to end.
#[track_caller]
fn renamed(window: &Window, name: &str) {
    act(window, "win.rename", None);
    let (_, entry, button) = name_dialog(window);
    entry.set_text(name);
    drained();
    button.emit_clicked();
    ended();
}

/// Each operation that fails says why: a folder copied into itself, a
/// name taken meanwhile, a file gone before it is put in the trash; a new
/// folder asked for a place that is no folder any more makes nothing.
fn failures() {
    let project = project_with_empty_trash();
    let folder = project.path().to_path_buf();
    let window = window_in(&folder);
    // Into itself.
    pasted(&window, &["docs"], false, &folder.join("docs"), &[]);
    toasted(
        &window,
        "The destination folder is inside the source folder.",
    );
    ended();
    assert!(!window.history().can_undo());
    // Moved into itself: the same, and nothing moved.
    went(&window, Location::Folder(folder.clone()));
    pasted(&window, &["docs"], true, &folder.join("docs"), &[]);
    toasted(
        &window,
        "The destination folder is inside the source folder.",
    );
    ended();
    assert!(!window.history().can_undo());
    assert!(folder.join("docs").is_dir());
    // A name taken after the dialog judged it free.
    went(&window, Location::Folder(folder.clone()));
    chosen(&window, &["notes.txt"]);
    act(&window, "win.rename", None);
    let (_, entry, button) = name_dialog(&window);
    entry.set_text("later.txt");
    drained();
    std::fs::write(folder.join("later.txt"), "").unwrap_or_else(|error| panic!("{}", said(&error)));
    button.emit_clicked();
    ended();
    toasted(
        &window,
        "The name \u{201c}later.txt\u{201d} is already used in this location.",
    );
    assert!(folder.join("notes.txt").is_file());
    act(&window, "win.new-folder", None);
    let (_, entry, button) = name_dialog(&window);
    entry.set_text("Taken");
    drained();
    std::fs::create_dir(folder.join("Taken")).unwrap_or_else(|error| panic!("{}", said(&error)));
    button.emit_clicked();
    ended();
    toasted(
        &window,
        "There was an error creating the directory in project.",
    );
    // A new folder asked in a folder, given once the window shows Starred.
    act(&window, "win.new-folder", None);
    let (_, entry, button) = name_dialog(&window);
    entry.set_text("Nowhere");
    drained();
    went(&window, Location::Starred);
    button.emit_clicked();
    drained();
    assert!(!operations().holds());
    assert!(!folder.join("Nowhere").exists());
    // A file gone before it is put in the trash.
    went(&window, Location::Folder(folder.clone()));
    chosen(&window, &["data.bin"]);
    std::fs::remove_file(folder.join("data.bin"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let toasts: gtk::Widget = part(&window, "toasts");
    cleared(&toasts);
    act(&window, "win.trash", None);
    ended();
    assert!(!window.history().can_undo());
    until("the trash's failure is said", || {
        !toasts_said(&toasts).is_empty()
    });
    window.destroy();
}

/// What fails at the trash and in the history says why: a place taken
/// back before a restore, a trash unreadable, a rename's undo and a
/// trash's redo whose files are gone.
fn later_failures() {
    let project = project_with_empty_trash();
    let folder = project.path().to_path_buf();
    let window = window_in(&folder);
    let toasts: gtk::Widget = part(&window, "toasts");
    // A place taken back before the restore.
    chosen(&window, &["Zebra.txt"]);
    act(&window, "win.trash", None);
    ended();
    std::fs::write(folder.join("Zebra.txt"), "again")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    went(&window, Location::Trash);
    chosen(&window, &["Zebra.txt"]);
    act(&window, "win.restore", None);
    ended();
    assert_eq!(
        std::fs::read_to_string(folder.join("Zebra.txt")).unwrap_or_default(),
        "again"
    );
    listing(&window, "Zebra.txt", true);
    // The trash unreadable: neither restored nor deleted, and said.
    went(&window, Location::Folder(folder.clone()));
    chosen(&window, &["notes.txt"]);
    act(&window, "win.trash", None);
    ended();
    went(&window, Location::Trash);
    chosen(&window, &["notes.txt"]);
    broken_trash();
    cleared(&toasts);
    act(&window, "win.delete", None);
    answered(&window, "agreed");
    ended();
    until("the deletion's failure is said", || {
        !toasts_said(&toasts).is_empty()
    });
    mended_trash();
    went(&window, Location::Folder(folder.clone()));
    went(&window, Location::Trash);
    chosen(&window, &["notes.txt"]);
    broken_trash();
    cleared(&toasts);
    act(&window, "win.restore", None);
    ended();
    until("the restore's failure is said", || {
        !toasts_said(&toasts).is_empty()
    });
    mended_trash();
    let trashed = glib::user_data_dir().join("Trash/files/notes.txt");
    moved(
        Name::path(&trashed),
        Name::path(&folder.join("notes.txt")),
        Existing::Refused,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    // A rename whose file is gone, undone.
    went(&window, Location::Folder(folder.clone()));
    chosen(&window, &["notes.txt"]);
    act(&window, "win.rename", None);
    let (_, entry, button) = name_dialog(&window);
    entry.set_text("gone.txt");
    drained();
    button.emit_clicked();
    ended();
    std::fs::remove_file(folder.join("gone.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.undo", None);
    ended();
    until("the undo ends", || !window.history().busy());
    assert!(!folder.join("notes.txt").exists());
    // A trash whose file is gone, redone.
    std::fs::write(folder.join("short.txt"), "").unwrap_or_else(|error| panic!("{}", said(&error)));
    chosen(&window, &["short.txt"]);
    act(&window, "win.trash", None);
    ended();
    undone(&window);
    std::fs::remove_file(folder.join("short.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.redo", None);
    ended();
    until("the redo ends", || !window.history().busy());
    window.destroy();
}

/// Copies, trashes and restores cancelled as they run end without a toast
/// and leave no copy half made.
fn cancelled() {
    let project = project_with_empty_trash();
    let folder = project.path().to_path_buf();
    let many = folder.join("many");
    std::fs::create_dir(&many).unwrap_or_else(|error| panic!("{}", said(&error)));
    for index in 0..3000 {
        std::fs::write(many.join(format!("{index:04}.txt")), "x".repeat(4096))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let window = window_in(&folder);
    let toasts: gtk::Widget = part(&window, "toasts");
    let said_nothing = || toasts_said(&toasts).is_empty();
    // A copy of a folder of many files.
    chosen(&window, &["many"]);
    act(&window, "win.copy", None);
    act(&window, "win.paste", None);
    until("the copy runs", || operations().holds());
    operations().cancel_all();
    ended();
    assert!(!folder.join("many (Copy)").exists());
    assert!(said_nothing(), "{:?}", toasts_said(&toasts));
    // Many files to the trash: cancelled as soon as it starts.
    went(&window, Location::Folder(many.clone()));
    until("the files are listed", || names(&window).len() == 3000);
    act(&window, "win.select-all", None);
    WidgetExt::activate_action(&window, "win.trash", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    operations().cancel_all();
    ended();
    let left = std::fs::read_dir(&many).map_or(0, Iterator::count);
    assert!(left > 0, "the trash was cancelled before its end");
    // And back from the Trash: cancelled as it starts. The trash given
    // what is restored first, whole.
    let few = folder.join("few");
    std::fs::create_dir(&few).unwrap_or_else(|error| panic!("{}", said(&error)));
    for index in 0..300 {
        std::fs::write(few.join(format!("{index:03}.txt")), "x")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    went(&window, Location::Folder(few.clone()));
    until("the few are listed", || names(&window).len() == 300);
    act(&window, "win.select-all", None);
    act(&window, "win.trash", None);
    ended();
    assert_eq!(std::fs::read_dir(&few).map_or(1, Iterator::count), 0);
    went(&window, Location::Trash);
    until("the trash is listed", || {
        browser_of(&window).state() == State::Items
    });
    act(&window, "win.select-all", None);
    WidgetExt::activate_action(&window, "win.restore", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    operations().cancel_all();
    ended();
    let back = std::fs::read_dir(&few).map_or(0, Iterator::count);
    assert!(
        back < 300,
        "the restore was cancelled before its end: {back}"
    );
    window.destroy();
}

/// Dismisses every toast `toasts` shows, and runs the main context until
/// none is left: a toast said next is then told apart from an earlier one
/// of the same words.
#[track_caller]
fn cleared(toasts: &gtk::Widget) {
    toasts
        .downcast_ref::<adw::ToastOverlay>()
        .unwrap_or_else(|| panic!("the toasts are no toast overlay"))
        .dismiss_all();
    until("the toasts are gone", || toasts_said(toasts).is_empty());
}

/// What the toasts under `toasts` say: the labels of its toasts shown.
fn toasts_said(toasts: &gtk::Widget) -> Vec<String> {
    descendants(toasts)
        .into_iter()
        .filter(|widget| widget.type_().name() == "AdwToastWidget")
        .flat_map(|toast| descendants(&toast))
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(WidgetExt::is_mapped)
        .map(|label| label.label().to_string())
        .collect()
}

/// The app of the test's own: `de.ts13.atomos.Viewer` on the private bus,
/// which records what it is asked to open.
pub(crate) const VIEWER: &str = "de.ts13.atomos.Viewer";

/// The player of sound, whose entry is not activatable: served on the
/// private bus by the breaker alone, never asked.
const PLAYER: &str = "de.ts13.atomos.Player";

/// The apps of the types the test opens, each the person's default: the
/// test's activatable viewer of text, a player of sound that is reached by
/// its command alone, and nothing for the rest. GIO lists no app whose
/// command it cannot find, so the player's is one every machine has;
/// nothing ever starts it.
pub(crate) fn apps() {
    let (apps, ()) = Apps::changed(|| {
        let data = glib::user_data_dir().join("applications");
        std::fs::create_dir_all(&data).unwrap_or_else(|error| panic!("{}", said(&error)));
        std::fs::write(
            data.join(format!("{VIEWER}.desktop")),
            "[Desktop Entry]\nType=Application\nName=Viewer\nDBusActivatable=true\n\
             MimeType=text/plain;\n",
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        std::fs::write(
            data.join(format!("{PLAYER}.desktop")),
            "[Desktop Entry]\nType=Application\nName=Player\n\
             Exec=/usr/bin/true %f\nMimeType=audio/mpeg;\n",
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        let config = glib::user_config_dir();
        std::fs::create_dir_all(&config).unwrap_or_else(|error| panic!("{}", said(&error)));
        std::fs::write(
            config.join("mimeapps.list"),
            format!(
                "[Default Applications]\ntext/plain={VIEWER}.desktop\n\
                 audio/mpeg={PLAYER}.desktop\n"
            ),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    });
    let found = || {
        (
            gio::AppInfo::default_for_type("text/plain", false).and_then(|app| app.id()),
            gio::AppInfo::default_for_type("audio/mpeg", false).and_then(|app| app.id()),
        )
    };
    if let Err(missed) = apps.waited(Timeout::Answer, || {
        let (plain, sound) = found();
        plain.is_some_and(|id| id == format!("{VIEWER}.desktop")) && sound.is_some()
    }) {
        panic!(
            "GIO knowing the apps {}: {:?}",
            atomos_error::said(&missed),
            gio::AppInfo::all()
                .iter()
                .map(AppInfoExt::id)
                .collect::<Vec<_>>()
        );
    }
    drained();
}

/// A folder opened goes there; a file without an app, or whose app is
/// reached by its command alone -- never asked, though it serves on the bus
/// -- is said; one whose app is not on the bus
/// is said; one opened is asked of its app by `Open`, with its URI and the
/// activation token -- and no unit is made for it.
fn opened() {
    apps();
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    std::fs::write(folder.join("song.mp3"), "ID3")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_in(&folder);
    chosen(&window, &["docs"]);
    act(&window, "win.open", None);
    loaded(&window);
    assert_eq!(
        browser_of(&window).place(),
        Location::Folder(folder.join("docs"))
    );
    went(&window, Location::Folder(folder.clone()));
    chosen(&window, &["data.bin"]);
    act(&window, "win.open", None);
    toasted(&window, "There is no app installed for");
    // An app reached by its command alone is not started.
    assert_eq!(
        activation::for_content_type("audio/mpeg").map(|(_, name)| name),
        None
    );
    // The breaker: the player serves on the bus, and Files asks it
    // nothing, as its entry does not say it is activatable.
    let player = App::served(PLAYER).unwrap_or_else(|error| panic!("{}", said(&error)));
    chosen(&window, &["song.mp3"]);
    act(&window, "win.open", None);
    toasted(&window, "Could Not Display \u{201c}song.mp3\u{201d}");
    assert!(player.activated().is_empty());
    assert!(player.opened().is_empty());
    drop(player);
    // The app not on the bus, which can start nothing of the test's.
    assert_eq!(
        activation::for_content_type("text/plain").map(|(_, name)| name),
        Some(VIEWER.to_owned())
    );
    chosen(&window, &["Zebra.txt"]);
    act(&window, "win.open", None);
    toasted(&window, "Could Not Display \u{201c}Zebra.txt\u{201d}");
    // The recent files' list names its writer, by the program's name and
    // command, which GTK takes from the program's arguments where it runs
    // as itself.
    if glib::prgname().is_none() {
        glib::set_prgname(Some("atomos-files"));
    }
    if glib::application_name().is_none() {
        glib::set_application_name("Files");
    }
    // The app there.
    let viewer = App::served(VIEWER).unwrap_or_else(|error| panic!("{}", said(&error)));
    chosen(&window, &["notes.txt"]);
    act(&window, "win.open", None);
    until("the app is asked to open", || !viewer.opened().is_empty());
    let uri = gio::File::for_path(folder.join("notes.txt")).uri();
    let (uris, data) = viewer.opened().remove(0);
    assert_eq!(uris, [uri.to_string()]);
    // The display's token, where it gave one, under both keys.
    let (token, startup) = tokens(&data);
    assert_eq!(token, startup);
    assert!(token.is_none_or(|token| !token.is_empty()));
    // The file is recent now.
    until("the file is recent", || {
        gtk::RecentManager::default().has_item(&uri)
    });
    // A token given goes under both keys; none, or an empty one, under none.
    for (given, expected) in [
        (Some("token-1"), Some("token-1".to_owned())),
        (Some(""), None),
        (None, None),
    ] {
        let before = viewer.opened().len();
        glib::MainContext::default()
            .block_on(activation::ask(
                VIEWER,
                Request::Open(&[uri.to_string()]),
                given,
            ))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let (uris, data) = viewer.opened().remove(before);
        assert_eq!(uris, [uri.to_string()]);
        assert_eq!(tokens(&data), (expected.clone(), expected), "{given:?}");
        assert_eq!(
            data.end().n_children(),
            usize::from(given.is_some_and(|token| !token.is_empty())) * 2
        );
    }
    drop(viewer);
    window.destroy();
}

/// Whether every item of `window` whose name starts with `prefix` has a
/// thumbnail.
fn all_thumbnailed(window: &Window, prefix: &str) -> bool {
    shown_items(window)
        .iter()
        .filter(|item| item.name().starts_with(prefix))
        .all(|item| item.thumbnail().is_some())
}

/// The items `window` shows.
fn shown_items(window: &Window) -> Vec<Item> {
    let items = browser_of(window).items();
    (0..items.n_items())
        .filter_map(|position| items.item(position).and_downcast::<Item>())
        .collect()
}

/// How many decode helpers run: the children of this process, every
/// helper started by one of its threads.
fn helpers_running() -> usize {
    std::fs::read_dir("/proc/self/task")
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .flatten()
        .filter_map(|task| std::fs::read_to_string(task.path().join("children")).ok())
        .map(|children| children.split_whitespace().count())
        .sum()
}

/// Thumbnails of many pictures, two made at a time; a picture the decode
/// helper refuses -- one that does not decode, one wider than it decodes
/// -- keeps its icon and Files goes on; a thumbnail made is not asked
/// again; items left before their turn are skipped.
fn thumbnails() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let pictures = folder.join("pictures");
    std::fs::create_dir(&pictures).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(
        pictures.join("a-broken.png"),
        b"\x89PNG\r\n\x1a\nnot a picture",
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    // A side past the 65,535 pixels the helper decodes, in a picture of
    // 700,000 pixels: refused for its side.
    image(&pictures.join("a-wide.png"), 70_000, 10);
    for index in 0..6 {
        image(&pictures.join(format!("b-{index}.png")), 40 + index, 30);
    }
    let window = window_in(&pictures);
    until("the pictures have thumbnails", || {
        all_thumbnailed(&window, "b-")
    });
    let shown = shown_items(&window);
    let thumbnail = shown
        .iter()
        .find(|item| item.name() == "b-5.png")
        .and_then(Item::thumbnail)
        .unwrap_or_else(|| panic!("no thumbnail"));
    assert_eq!(
        (thumbnail.intrinsic_width(), thumbnail.intrinsic_height()),
        (45, 30)
    );
    let broken = shown
        .iter()
        .find(|item| item.name() == "a-broken.png")
        .unwrap_or_else(|| panic!("no broken picture"));
    let wide = shown
        .iter()
        .find(|item| item.name() == "a-wide.png")
        .unwrap_or_else(|| panic!("no wide picture"));
    // Their helpers have ended, refusing them: they keep their icons.
    until("no decode helper runs", || helpers_running() == 0);
    assert!(broken.thumbnail().is_none());
    assert!(wide.thumbnail().is_none());
    // Sorted again: the items come back with their thumbnails, not asked
    // again.
    act(&window, "win.sort", Some(&("name", true).to_variant()));
    assert_eq!(
        names(&window).last().map(String::as_str),
        Some("a-broken.png")
    );
    assert!(names(&window).iter().any(|name| name == "a-wide.png"));
    assert!(all_thumbnailed(&window, "b-"));
    // Many pictures, left at once: those waiting are skipped.
    let more = folder.join("more");
    std::fs::create_dir(&more).unwrap_or_else(|error| panic!("{}", said(&error)));
    for index in 0..12 {
        image(&more.join(format!("c-{index:02}.png")), 20, 20);
    }
    went(&window, Location::Folder(more));
    went(&window, Location::Folder(folder.clone()));
    until("no decode helper runs", || helpers_running() == 0);
    assert_eq!(
        browser_of(&window).place(),
        Location::Folder(folder.clone())
    );
    window.destroy();
}

/// No thumbnail where the setting says none, nor of a picture larger
/// than the limit.
fn no_thumbnails() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    image(&folder.join("picture.png"), 32, 32);
    for (key, value) in [
        (setting::THUMBNAILS, false.to_variant()),
        (setting::THUMBNAIL_LIMIT, 0_u64.to_variant()),
    ] {
        let window = window_at(Location::Folder(folder.clone()), |settings| {
            let _ = settings.set_value(key, &value);
        });
        listing(&window, "picture.png", true);
        // An item is asked for as it is listed, and a decode helper started
        // then: none was.
        drained();
        assert_eq!(helpers_running(), 0, "{key}");
        assert!(!all_thumbnailed(&window, "picture"), "{key}");
        window.destroy();
    }
}

/// The history offers an undo and a redo as it holds them, and none while
/// one runs; a fresh history offers nothing.
fn history_offers() {
    use atomos_files_model::undo::Kept;

    let fresh = History::default();
    assert!(!fresh.can_undo());
    assert!(!fresh.can_redo());
    assert!(fresh.take_undo().is_none());
    assert!(fresh.take_redo().is_none());
    assert!(!fresh.busy());
    let project = project_with_empty_trash();
    let folder = project.path().to_path_buf();
    let window = window_in(&folder);
    assert!(!enabled(&window, "win.undo"));
    assert!(!enabled(&window, "win.redo"));
    let shared = history();
    assert_eq!(window.history(), shared);
    chosen(&window, &["notes.txt"]);
    act(&window, "win.trash", None);
    ended();
    assert!(enabled(&window, "win.undo"));
    assert!(!enabled(&window, "win.redo"));
    let taken = shared
        .take_undo()
        .unwrap_or_else(|| panic!("nothing to undo"));
    assert!(shared.busy());
    assert!(!enabled(&window, "win.undo"));
    // Cancelled: what it did not reach stays to be undone.
    shared.undone(Err(Kept {
        done: None,
        remaining: Some(taken),
    }));
    assert!(!shared.busy());
    assert!(enabled(&window, "win.undo"));
    let taken = shared
        .take_undo()
        .unwrap_or_else(|| panic!("nothing to undo"));
    // Failed having done nothing: dropped.
    shared.undone(Err(Kept::default()));
    assert!(!enabled(&window, "win.undo"));
    assert!(!enabled(&window, "win.redo"));
    shared.record(taken);
    undone(&window);
    assert!(enabled(&window, "win.redo"));
    let again = shared
        .take_redo()
        .unwrap_or_else(|| panic!("nothing to redo"));
    shared.redone(Err(Kept {
        done: None,
        remaining: Some(again),
    }));
    assert!(enabled(&window, "win.redo"));
    let again = shared
        .take_redo()
        .unwrap_or_else(|| panic!("nothing to redo"));
    // Stopped part way: a redo's part done is undone, an undo's redone.
    shared.redone(Err(Kept {
        done: Some(again),
        remaining: None,
    }));
    assert!(!enabled(&window, "win.redo"));
    assert!(enabled(&window, "win.undo"));
    let taken = shared
        .take_undo()
        .unwrap_or_else(|| panic!("nothing to undo"));
    shared.undone(Err(Kept {
        done: Some(taken),
        remaining: None,
    }));
    assert!(!enabled(&window, "win.undo"));
    assert!(enabled(&window, "win.redo"));
    let _ = shared.take_redo();
    shared.redone(Err(Kept::default()));
    assert!(!enabled(&window, "win.redo"));
    assert!(!enabled(&window, "win.undo"));
    window.destroy();
}

/// `count` files of a few kilobytes in the folder `folder`, made.
fn filled_with(folder: &Path, count: usize) {
    std::fs::create_dir_all(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    for index in 0..count {
        std::fs::write(folder.join(format!("{index:04}.txt")), "x".repeat(4096))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
}

/// Closes `window` and lets go of it, so that what it started ends
/// without it.
fn closed(window: Window) {
    window.destroy();
    drop(window);
    drained();
}

/// Each operation runs to its end once its window has closed (decision
/// 0140): a long copy, its progress said; a trash; a rename and a new
/// folder; a failure said nowhere; a restore and a deletion that read no
/// view again.
fn outliving() {
    let project = project_with_empty_trash();
    let folder = project.path().to_path_buf();
    filled_with(&folder.join("many"), 3000);
    // A copy of many files, long enough to say how far it is.
    let window = window_in(&folder.join("many"));
    until("the files are listed", || names(&window).len() == 3000);
    act(&window, "win.select-all", None);
    act(&window, "win.copy", None);
    std::fs::create_dir(folder.join("copies")).unwrap_or_else(|error| panic!("{}", said(&error)));
    went(&window, Location::Folder(folder.join("copies")));
    act(&window, "win.paste", None);
    // The copy runs: it writes into the folder, under hidden names first.
    let copies = folder.join("copies");
    until("the copy writes", || {
        std::fs::read_dir(&copies).map_or(0, Iterator::count) > 0
    });
    assert!(operations().holds());
    closed(window);
    ended();
    assert_eq!(
        std::fs::read_dir(folder.join("copies")).map_or(0, Iterator::count),
        3000
    );
    // A trash.
    let window = window_in(&folder);
    chosen(&window, &["data.bin"]);
    WidgetExt::activate_action(&window, "win.trash", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    closed(window);
    ended();
    assert!(!folder.join("data.bin").exists());
    // A rename, a new folder, and a rename that fails.
    for (action, select, typed, taken) in [
        ("win.rename", Some("notes.txt"), "renamed.txt", false),
        ("win.new-folder", None, "Made", false),
        ("win.rename", Some("Zebra.txt"), "taken.txt", true),
    ] {
        let window = window_in(&folder);
        if let Some(name) = select {
            chosen(&window, &[name]);
        }
        act(&window, action, None);
        let (_, entry, button) = name_dialog(&window);
        entry.set_text(typed);
        drained();
        if taken {
            // Taken after the dialog judged it free.
            std::fs::write(folder.join(typed), "")
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        button.emit_clicked();
        closed(window);
        ended();
        assert!(folder.join(typed).exists());
    }
    assert!(
        folder.join("Zebra.txt").is_file(),
        "the failed rename left it"
    );
    // A restore and a deletion.
    for (action, gone) in [("win.restore", false), ("win.delete", true)] {
        let window = window_in(&folder);
        chosen(&window, &["renamed.txt"]);
        act(&window, "win.trash", None);
        ended();
        went(&window, Location::Trash);
        chosen(&window, &["renamed.txt"]);
        act(&window, action, None);
        if gone {
            let shown = asked(&window);
            let label = shown.response_label("agreed");
            let button = descendants(shown.upcast_ref())
                .into_iter()
                .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
                .find(|button| button.label().as_deref() == Some(label.as_str()))
                .unwrap_or_else(|| panic!("no button {label}"));
            button.emit_clicked();
        }
        closed(window);
        ended();
        assert_eq!(folder.join("renamed.txt").exists(), !gone, "{action}");
    }
}

/// Closing the last window asks first while a run that writes goes on --
/// a copy -- and closes once it has stopped; closed while only its search
/// reads, it closes at once, unasked.
fn close_asked() {
    let root = scratch("closing-");
    let many = root.path().join("many");
    filled_with(&many, 3000);
    let copies = root.path().join("copies");
    std::fs::create_dir(&copies).unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_in(&many);
    until("the files are listed", || names(&window).len() == 3000);
    act(&window, "win.select-all", None);
    act(&window, "win.copy", None);
    went(&window, Location::Folder(copies.clone()));
    act(&window, "win.paste", None);
    until("the copy writes", || {
        std::fs::read_dir(&copies).map_or(0, Iterator::count) > 0
    });
    let operations = operations();
    // Nothing runs the main context between the look and the close: the
    // copy is still going as the window is closed.
    assert_eq!(operations.writing().len(), 1, "the copy ended too soon");
    window.close();
    assert!(
        operations.asking().is_some(),
        "closed unasked while copying"
    );
    assert!(window.is_visible(), "closed while the copy ran");
    operations.cancel_all();
    ended();
    until("the window closes", || !window.is_visible());
    assert!(operations.asking().is_none());
    window.destroy();
    // A search only reads.
    let window = window_in(&many);
    browser_of(&window).set_query("0");
    window.close();
    assert!(!window.is_visible(), "asked about a search");
    assert!(operations.asking().is_none());
    window.destroy();
}

/// A trash whose folder lies deeper than a deletion reaches: neither the
/// deletion nor the emptying gets through it, and both say so, the
/// trashing still undoable; a deletion cancelled as it starts deletes
/// nothing.
fn trash_failures() {
    let project = project_with_empty_trash();
    let folder = project.path().to_path_buf();
    filled_with(&folder.join("many"), 200);
    let window = window_in(&folder.join("many"));
    until("the files are listed", || names(&window).len() == 200);
    act(&window, "win.select-all", None);
    act(&window, "win.trash", None);
    ended();
    went(&window, Location::Trash);
    until("the trash is listed", || names(&window).len() == 200);
    // Cancelled as it starts, before its first file: nothing deleted.
    let operations = operations();
    let cancelling = operations.connect_notify_local(Some("count"), |operations, _| {
        operations.cancel_all();
    });
    act(&window, "win.select-all", None);
    act(&window, "win.delete", None);
    answered(&window, "agreed");
    ended();
    operations.disconnect(cancelling);
    let files = glib::user_data_dir().join("Trash/files");
    assert_eq!(std::fs::read_dir(&files).map_or(0, Iterator::count), 200);
    // A folder deeper than the bounds of a deletion.
    let mut deep = files.join("deep");
    for _ in 0..300 {
        deep.push("d");
    }
    std::fs::create_dir_all(&deep).unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.reload", None);
    listing(&window, "deep", true);
    let toasts: gtk::Widget = part(&window, "toasts");
    chosen(&window, &["deep"]);
    cleared(&toasts);
    act(&window, "win.delete", None);
    answered(&window, "agreed");
    ended();
    until("the deletion's failure is said", || {
        !toasts_said(&toasts).is_empty()
    });
    assert!(files.join("deep").is_dir());
    // The failed deletion rereads the trash; emptying is offered again
    // once the trash is listed.
    until("the trash is listed again", || {
        enabled(&window, "win.empty-trash")
    });
    cleared(&toasts);
    act(&window, "win.empty-trash", None);
    answered(&window, "agreed");
    ended();
    until("the emptying's failure is said", || {
        !toasts_said(&toasts).is_empty()
    });
    assert!(files.join("deep").is_dir());
    // Stopped short, the emptying leaves the trashing undoable.
    assert!(enabled(&window, "win.undo"));
    window.destroy();
    let _ = std::fs::remove_dir_all(glib::user_data_dir().join("Trash"));
}

/// A rename asked while the folder is read again -- asked for, and by a
/// change on disk -- renames the file all the same: the dialog stays and
/// names the file, not the item listed when it opened.
fn reloaded_rename() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let window = window_in(&folder);
    chosen(&window, &["notes.txt"]);
    act(&window, "win.rename", None);
    let (_, entry, button) = name_dialog(&window);
    act(&window, "win.reload", None);
    loaded(&window);
    // And read again by a change on disk under the dialog: it stays on the
    // file it was opened for.
    std::fs::write(folder.join("added.txt"), "added")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    listing(&window, "added.txt", true);
    assert!(window.visible_dialog().is_some(), "the dialog stays");
    entry.set_text("memo.txt");
    drained();
    button.emit_clicked();
    ended();
    assert!(folder.join("memo.txt").is_file());
    assert!(!folder.join("notes.txt").exists());
    window.destroy();
}

/// An action off does nothing asked: a rename with two files chosen, an
/// undo and a redo with nothing to undo or redo -- nor where it is asked
/// all the same, nor an item activated past the last.
fn disabled() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let window = window_in(&folder);
    chosen(&window, &["notes.txt", "Zebra.txt"]);
    for action in ["win.rename", "win.undo", "win.redo"] {
        assert!(!enabled(&window, action), "{action}");
        act(&window, action, None);
    }
    assert!(window.visible_dialog().is_none());
    assert!(!operations().holds());
    assert!(folder.join("notes.txt").is_file());
    // Asked though they cannot apply, as an enablement gone stale would
    // ask them: still nothing.
    for action in ["win.rename", "win.undo", "win.redo"] {
        window.action_set_enabled(action, true);
        act(&window, action, None);
    }
    let grid: gtk::GridView = part(&window, "grid");
    let past = browser_of(&window).items().n_items();
    grid.emit_by_name::<()>("activate", &[&past]);
    drained();
    assert!(window.visible_dialog().is_none());
    assert!(!operations().holds());
    assert!(folder.join("notes.txt").is_file());
    assert_eq!(
        browser_of(&window).place(),
        Location::Folder(folder.clone())
    );
    window.destroy();
}

/// A window closed leaves no handler on what outlives it: the history the
/// windows share, and the mount table's monitor.
fn let_go() {
    let project = AtHome::project();
    let shared = history();
    let window = window_in(project.path());
    let monitor = gio_unix::MountMonitor::get();
    let held = || {
        (
            pending(shared.upcast_ref(), "notify", Some("can-undo")),
            pending(monitor.upcast_ref(), "mounts-changed", None),
        )
    };
    assert_eq!(held(), (true, true));
    window.destroy();
    // Its last reference let go, the window is disposed.
    drop(window);
    drained();
    assert_eq!(held(), (false, false));
}

/// Whether `object` has a handler for `signal`, of `detail` where given.
fn pending(object: &glib::Object, signal: &str, detail: Option<&str>) -> bool {
    let id = glib::subclass::SignalId::lookup(signal, object.type_())
        .unwrap_or_else(|| panic!("{} has no signal {signal}", object.type_()));
    glib::signal::signal_has_handler_pending(object, id, detail.map(glib::Quark::from_str), true)
}

/// A rename in Starred, which lists files of several folders, judges a
/// name taken only by the items of the renamed file's own folder.
fn own_folder() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let elsewhere = folder.join("docs").join("memo.txt");
    std::fs::write(&elsewhere, "").unwrap_or_else(|error| panic!("{}", said(&error)));
    let record = starred_file();
    let mut stars = Starred::default();
    for path in [
        folder.join("notes.txt"),
        folder.join("Zebra.txt"),
        elsewhere,
    ] {
        stars.star(&path);
    }
    stars
        .save(&record)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_at(Location::Starred, |_| ());
    chosen(&window, &["notes.txt"]);
    act(&window, "win.rename", None);
    let (_, entry, button) = name_dialog(&window);
    // Another folder's name is free here.
    entry.set_text("memo.txt");
    drained();
    assert!(button.is_sensitive());
    // A name of the same folder is taken.
    entry.set_text("Zebra.txt");
    drained();
    assert!(!button.is_sensitive());
    dismissed(&window);
    window.destroy();
    std::fs::remove_file(&record).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A rename offers the name with its stem selected, before the whole
/// extension, counted in characters.
fn stem() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    std::fs::write(folder.join("\u{fc}ber.tar.gz"), "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_in(&folder);
    chosen(&window, &["\u{fc}ber.tar.gz"]);
    act(&window, "win.rename", None);
    let (_, entry, _) = name_dialog(&window);
    // The stem, before the whole extension, by characters: five bytes,
    // four characters.
    until("the stem is selected", || {
        entry.selection_bounds() == Some((0, 4))
    });
    dismissed(&window);
    window.destroy();
}

/// A file opened that no app installed takes is said in a toast, the file
/// still selected.
fn no_app_drawn() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let window = pictured_at(Location::Folder(folder.clone()), |_| ());
    chosen(&window, &["data.bin"]);
    act(&window, "win.open", None);
    toasted(&window, "There is no app installed for");
    // The picture and the tree alone: the toast's close button is
    // libadwaita's own, which gives it no accessible name. Of a window
    // whose ended work no longer shows (`operations::settled`).
    atomos_desktop_testkit::operations::settled(&window);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &super::golden("no-app", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let tree = accessibility::tree(&window).replace(&*folder.to_string_lossy(), "<scratch>");
    accessibility::compare(&tree, &super::golden("no-app", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
}

/// The rename dialog offers the file's name, its stem selected.
fn rename_drawn() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let window = pictured_at(Location::Folder(folder.clone()), |_| ());
    chosen(&window, &["notes.txt"]);
    act(&window, "win.rename", None);
    let (shown, entry, _) = name_dialog(&window);
    assert_eq!(shown.title(), "Rename File");
    assert_eq!(entry.text(), "notes.txt");
    super::compared(&window, "rename", &folder);
    dismissed(&window);
    window.destroy();
}

/// A copy undone deletes the copy for good, so the undo asks first.
fn undo_drawn() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let window = pictured_at(Location::Folder(folder.clone()), |_| ());
    pasted(
        &window,
        &["notes.txt"],
        false,
        &folder,
        &["notes (Copy).txt"],
    );
    listing(&window, "notes (Copy).txt", true);
    act(&window, "win.undo", None);
    assert_eq!(
        asked(&window).heading().as_deref(),
        Some("Permanently Delete \u{201c}notes (Copy).txt\u{201d}?")
    );
    super::compared(&window, "undo-copy", &folder);
    answered(&window, "cancel");
    window.destroy();
}

/// Work that runs past a second is listed at the sidebar's bottom, each
/// operation by its name and a pie of how far it is.
fn work_drawn() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let window = pictured_at(Location::Folder(folder.clone()), |_| ());
    let operations = operations();
    let titles = [
        (
            messages::filled(messages::COPYING, &["film.mkv", "Videos"]),
            0.25,
        ),
        (
            messages::counted(messages::MOVING_COUNTED, 12, &["Photos"]),
            0.5,
        ),
        (messages::counted(messages::TRASHING_COUNTED, 3, &[]), 0.75),
    ];
    let started: Vec<_> = titles
        .iter()
        .map(|(title, fraction)| {
            let operation = operations.start(title, Scope::Write);
            operation.progress(*fraction);
            operation
        })
        .collect();
    until("the work is listed", || operations.model().n_items() == 3);
    super::compared(&window, "operations", &folder);
    for operation in &started {
        operation.finish();
    }
    // Ended work stays listed a while: gone before the next test's window.
    until("the work is gone", || operations.model().n_items() == 0);
    window.destroy();
}

/// A window a test draws is made only once the indicator has let go of the
/// work an earlier test left: here view work still running as the window is
/// asked for, which ends as the main context next runs and then lingers.
fn unoccupied_pictures() {
    let operations = operations();
    let shown = operations.model();
    let left = operations.start("Work an earlier test left running", Scope::View);
    until("the indicator shows the work left running", || {
        shown.iter::<Operation>().flatten().any(|work| work == left)
    });
    glib::idle_add_local_once(move || left.finish());
    let folder = scratch("unoccupied-");
    let window = pictured_at(Location::Folder(folder.path().to_path_buf()), |_| {
        assert_eq!(
            shown.n_items(),
            0,
            "a picture's window is made while the indicator shows an earlier test's work"
        );
    });
    window.destroy();
}

/// Gives `path`, a folder a test of the window laid, `mode`: closed to
/// provoke what the window says of a place it cannot read, or opened
/// again.
pub(super) fn moded(path: &Path, mode: u32) {
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: a folder a test of the window laid, closed to provoke or opened again"
    )]
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}
