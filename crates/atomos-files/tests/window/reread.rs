// SPDX-License-Identifier: GPL-3.0-or-later

//! A place read again, as a person looks at it (`atomos_files_model::
//! reread`): what the person did to its items -- the selection, the item
//! that has the keyboard, the place scrolled to -- stays across every
//! reading again of the place, asked for or made by a change on disk; a
//! file gone leaves the selection and no other file takes its place; an
//! item read again is the item shown, its thumbnail made again only where
//! its file changed; and a context menu open over a reading stays on the
//! files it was opened for (open-reds row 31: the selection emptied, and
//! an action asked of it acted on nothing).

use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_desktop_kit::menu;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::picture;
use atomos_files::grid_cell::GridCell;
use atomos_files::item::Item;
use atomos_files::settings::{View, keys as setting};
use atomos_files::window::Window;
use atomos_files_model::location::Location;
use atomos_syscall_process::replacement;
use glib::translate::IntoGlib;

use super::{
    AtHome, act, browser_of, drained, image, loaded, names, part, popover, said, scratch, select,
    until, went, window_at, window_in,
};

/// The tests of this module.
pub(crate) fn reread_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_place_read_again_keeps_the_selection_the_focus_and_the_place_and_a_file_gone_leaves_the_selection_alone",
            kept_across_readings,
        ),
        Test::new(
            "a_picture_read_again_keeps_its_thumbnail_until_its_file_changes",
            thumbnail_kept,
        ),
        Test::new(
            "a_context_menu_open_over_a_reading_again_stays_on_the_files_it_was_opened_for",
            menu_kept,
        ),
        Test::new(
            "a_selection_asked_of_files_not_listed_yet_takes_each_as_it_is_listed_until_the_person_chooses",
            awaited,
        ),
        Test::new(
            "a_file_saved_beside_and_renamed_over_stays_selected_and_one_deleted_and_made_again_is_not",
            saved_over,
        ),
    ]
}

/// The items `window` shows, in its order.
fn listed_items(window: &Window) -> Vec<Item> {
    let items = browser_of(window).items();
    (0..items.n_items())
        .filter_map(|position| items.item(position).and_downcast::<Item>())
        .collect()
}

/// The item of `window` named `name`.
#[track_caller]
fn item_named(window: &Window, name: &str) -> Item {
    listed_items(window)
        .into_iter()
        .find(|item| item.name() == name)
        .unwrap_or_else(|| panic!("no item {name} in {:?}", names(window)))
}

/// The paths `window` has selected, sorted.
fn selected(window: &Window) -> Vec<PathBuf> {
    let mut selected = window.selected_paths();
    selected.sort();
    selected
}

/// The name of the item the keyboard is on in `window`'s grid.
fn focused(window: &Window) -> Option<String> {
    gtk::prelude::RootExt::focus(window)
        .and_then(|widget| widget.first_child())
        .and_downcast::<GridCell>()
        .and_then(|cell| cell.item())
        .map(|item| item.name())
}

/// The file `name` in `folder`.
fn file(folder: &Path, name: &str) -> PathBuf {
    folder.join(name)
}

/// A folder of 400 files in the grid, three of them in its middle
/// selected, the keyboard on the first and the grid scrolled to it; then
/// the folder read again four times -- asked for, a file added on disk,
/// one selected saved anew, one selected deleted --: each time every item
/// read again is the item shown, the selection holds what is left of what
/// was chosen and nothing else, the keyboard is on its item and the grid
/// where it was.
fn kept_across_readings() {
    const COUNT: usize = 400;
    const FOCUSED: u32 = 200;
    let folder = scratch("reread");
    let name = |index: u32| format!("file {index:03}.txt");
    for index in 0..u32::try_from(COUNT).unwrap_or(0) {
        std::fs::write(file(folder.path(), &name(index)), "")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let window = window_at(Location::Folder(folder.path().to_path_buf()), |settings| {
        let _ = settings.set_enum(setting::VIEW, View::Grid.into_glib());
    });
    let grid: gtk::GridView = part(&window, "grid");
    let mut chosen: Vec<PathBuf> = (FOCUSED..FOCUSED + 3)
        .map(|index| file(folder.path(), &name(index)))
        .collect();
    window.select_paths(&chosen);
    grid.scroll_to(FOCUSED, gtk::ListScrollFlags::FOCUS, None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let scrolled = grid
        .vadjustment()
        .unwrap_or_else(|| panic!("the grid scrolls nowhere"));
    let place = scrolled.value();
    assert!(place > 0.0, "scrolled down to the middle: {place}");
    let kept = |at: &str, chosen: &[PathBuf], before: &[Item]| {
        picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(selected(&window), chosen, "{at}: the selection");
        assert_eq!(
            focused(&window).as_deref(),
            Some(name(FOCUSED).as_str()),
            "{at}: the keyboard"
        );
        assert!(
            (scrolled.value() - place).abs() < 1.0,
            "{at}: the grid scrolled to {} from {place}",
            scrolled.value()
        );
        let now = listed_items(&window);
        for item in before {
            if now.iter().any(|shown| shown.path() == item.path()) {
                assert!(now.contains(item), "{at}: {} is another item", item.name());
            }
        }
    };
    // Asked for.
    let before = listed_items(&window);
    act(&window, "win.reload", None);
    loaded(&window);
    kept("read again", &chosen, &before);
    // A file added on disk, listed after the rest.
    let before = listed_items(&window);
    std::fs::write(file(folder.path(), "file 999.txt"), "new")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the file added listed", || {
        names(&window).iter().any(|shown| shown == "file 999.txt")
    });
    kept("a file added", &chosen, &before);
    // One selected saved anew: the item told its new size.
    let before = listed_items(&window);
    let saved = item_named(&window, &name(FOCUSED + 1));
    std::fs::write(&chosen[1], "saved anew, longer")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the file saved read again", || saved.size() == 18);
    kept("a file saved anew", &chosen, &before);
    // One selected deleted: it leaves the selection, and no other file
    // takes its place.
    let before = listed_items(&window);
    let gone = chosen.remove(2);
    std::fs::remove_file(&gone).unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the file deleted gone", || names(&window).len() == COUNT);
    kept("a selected file deleted", &chosen, &before);
    assert_eq!(window.selected().len(), 2, "nothing else selected");
    window.destroy();
}

/// A picture's thumbnail stays the one made while its file is read again
/// unchanged, and is made again from the file once it is saved anew.
fn thumbnail_kept() {
    let folder = scratch("rereadpicture");
    let picture = file(folder.path(), "picture.png");
    image(&picture, 40, 30);
    let window = window_in(folder.path());
    let item = item_named(&window, "picture.png");
    until("the picture has a thumbnail", || item.thumbnail().is_some());
    let made = item.thumbnail();
    act(&window, "win.reload", None);
    loaded(&window);
    drained();
    assert_eq!(item_named(&window, "picture.png"), item, "the same item");
    assert_eq!(item.thumbnail(), made, "the same thumbnail");
    image(&picture, 30, 20);
    until("the thumbnail made from the file saved anew", || {
        item.thumbnail()
            .is_some_and(|thumbnail| thumbnail.intrinsic_width() == 30)
    });
    assert_eq!(item_named(&window, "picture.png"), item, "the same item");
    window.destroy();
}

/// A context menu opened for a file, its folder read again under it by a
/// change on disk: the menu stays open, and the file it was opened for is
/// still the one selected, the item shown the same.
fn menu_kept() {
    let project = AtHome::project();
    let window = window_in(project.path());
    select(&window, &["notes.txt"]);
    let notes = item_named(&window, "notes.txt");
    act(&window, "win.context-menu", None);
    let opened = popover(&window);
    std::fs::write(project.path().join("added.txt"), "added")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the file added listed", || {
        names(&window).iter().any(|shown| shown == "added.txt")
    });
    let host: adw::Bin = part(&window, "menu_host");
    assert_eq!(menu::shown(&host), Some(opened.clone()), "the menu stays");
    assert_eq!(window.selected_paths(), [project.path().join("notes.txt")]);
    assert_eq!(item_named(&window, "notes.txt"), notes, "the same item");
    super::menu_closed(&opened, &window);
    window.destroy();
}

/// A selection asked of files the folder does not list yet -- what an
/// operation does as it ends, before the folder is read again -- takes
/// each as it is listed, one after the other; a choice of the person's,
/// or another place, ends what it still awaits.
fn awaited() {
    let folder = scratch("rereadawaited");
    let elsewhere = scratch("rereadelsewhere");
    std::fs::write(file(folder.path(), "there.txt"), "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_in(folder.path());
    let made = |name: &str| {
        std::fs::write(file(folder.path(), name), name)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        until("the file made listed", || {
            names(&window).iter().any(|shown| shown == name)
        });
    };
    // Two files, made one after the other.
    let first = file(folder.path(), "first.txt");
    let second = file(folder.path(), "second.txt");
    window.select_paths(&[first.clone(), second.clone()]);
    assert_eq!(selected(&window), Vec::<PathBuf>::new(), "none listed yet");
    made("first.txt");
    assert_eq!(
        selected(&window),
        std::slice::from_ref(&first),
        "the first as it is listed"
    );
    made("second.txt");
    assert_eq!(selected(&window), [first, second], "then the second");
    // The person chooses before the file is listed.
    window.select_paths(&[file(folder.path(), "third.txt")]);
    let grid: gtk::GridView = part(&window, "grid");
    let chosen = file(folder.path(), "there.txt");
    let place = listed_items(&window)
        .iter()
        .position(|item| item.path() == chosen)
        .and_then(|place| u32::try_from(place).ok())
        .unwrap_or_else(|| panic!("there.txt in {:?}", names(&window)));
    grid.model()
        .and_downcast::<gtk::MultiSelection>()
        .unwrap_or_else(|| panic!("the grid's model is no selection"))
        .select_item(place, true);
    made("third.txt");
    assert_eq!(selected(&window), [chosen], "the person's choice stays");
    // The tab goes elsewhere before the file is listed.
    window.select_paths(&[file(folder.path(), "fourth.txt")]);
    went(&window, Location::Folder(elsewhere.path().to_path_buf()));
    std::fs::write(file(folder.path(), "fourth.txt"), "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    went(&window, Location::Folder(folder.path().to_path_buf()));
    assert!(names(&window).iter().any(|shown| shown == "fourth.txt"));
    assert_eq!(
        selected(&window),
        Vec::<PathBuf>::new(),
        "another place ended it"
    );
    window.destroy();
}

/// A selected file saved as an editor saves it -- written beside, then
/// renamed over --, each step read on its own: it stays selected, the item
/// shown the same. A selected file deleted, read, and made again in a
/// reading of its own: it left the selection as it went, and nothing
/// selects it again -- the tab's selection by path awaits only what was
/// not listed yet ([`Window::select_paths`]); the reading owns the rest.
fn saved_over() {
    let folder = scratch("rereadsavedover");
    for name in ["notes.txt", "other.txt"] {
        std::fs::write(file(folder.path(), name), name)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let window = window_in(folder.path());
    select(&window, &["notes.txt"]);
    let notes = item_named(&window, "notes.txt");
    let saving = file(folder.path(), "notes.txt.saving");
    std::fs::write(&saving, "notes, saved anew").unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the file written beside listed", || {
        names(&window)
            .iter()
            .any(|shown| shown == "notes.txt.saving")
    });
    assert_eq!(selected(&window), [file(folder.path(), "notes.txt")]);
    let saved = file(folder.path(), "notes.txt");
    replacement::moved(
        replacement::Name::path(&saving),
        replacement::Name::path(&saved),
        replacement::Existing::Replaced,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the file renamed over read again", || {
        !names(&window)
            .iter()
            .any(|shown| shown == "notes.txt.saving")
            && notes.size() == 17
    });
    assert_eq!(
        selected(&window),
        [file(folder.path(), "notes.txt")],
        "saved over: the selection stays"
    );
    assert_eq!(item_named(&window, "notes.txt"), notes, "the same item");
    std::fs::remove_file(file(folder.path(), "notes.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the file deleted gone", || {
        !names(&window).iter().any(|shown| shown == "notes.txt")
    });
    assert_eq!(selected(&window), Vec::<PathBuf>::new(), "gone: unselected");
    std::fs::write(file(folder.path(), "notes.txt"), "made again")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the file made again listed", || {
        names(&window).iter().any(|shown| shown == "notes.txt")
    });
    drained();
    assert_eq!(
        selected(&window),
        Vec::<PathBuf>::new(),
        "made again: nothing selects it again"
    );
    window.destroy();
}
