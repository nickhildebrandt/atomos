// SPDX-License-Identifier: GPL-3.0-or-later

//! The actions apps offer on files in Files's context menus (decision
//! 0329): offered for what each menu is for -- the files chosen, the folder
//! shown, nothing in the trash -- in one section after the menu's first,
//! an impostor of Files's own item or of its submenu withheld; and run on
//! the person's choice with exactly the files chosen, a file the action
//! may not change never handed.
//!
//! The apps are `tests/fixtures/file-actions/applications/`: a terminal
//! for folders, a converter for every picture, a rotation that changes a
//! PNG, impostors named "Move to Trash" and "More Actions..." for every
//! file, and one whose name is too long to be read.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use adw::prelude::*;
use atomos_desktop_testkit::activation::App;
use atomos_desktop_testkit::harness::Test;
use atomos_files::browser::State;
use atomos_files::file_actions::{ACTION, catalogue};
use atomos_files::messages::{self, filled};
use atomos_files::window::Window;
use atomos_files_model::location::Location;

use super::{
    act, image, menu_closed, part, popover, said, scratch, toasted, until, window_at, window_in,
};

/// The fixtures' apps, by their desktop file IDs' names.
const TERMINAL: &str = "de.ts13.atomos.test.Terminal";
const ROTATE: &str = "de.ts13.atomos.test.Rotate";

/// The tests of this module.
pub(crate) fn file_action_tests() -> Vec<Test> {
    vec![
        Test::new(
            "file_actions_are_offered_for_what_each_menu_is_for",
            offered,
        ),
        Test::new(
            "file_actions_hand_over_exactly_the_files_chosen",
            handed_over,
        ),
    ]
}

/// A folder holding a PNG picture, a text and a folder, and a window over
/// it once the installed apps' actions are read, which its making began.
fn folder_and_window() -> (tempfile::TempDir, Window) {
    let folder = scratch("actions");
    image(&folder.path().join("photo.png"), 8, 8);
    std::fs::write(folder.path().join("notes.txt"), "notes\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::create_dir(folder.path().join("sub"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_in(folder.path());
    let read = catalogue(&super::fixture("file-actions"));
    until("the installed apps' actions are read", || read.reads() > 0);
    (folder, window)
}

/// The labels of the file actions of the context menu `window` shows for
/// what is selected now, in order, those under its submenu after them;
/// the menu closed again. Where there are any, they are the menu's second
/// section, after its own first.
fn actions_offered(window: &Window) -> Vec<String> {
    let view: gtk::Widget = part::<gtk::GridView>(window, "grid").upcast();
    act(window, "win.context-menu", None);
    let menu = popover(&view);
    let model = menu.menu_model().unwrap_or_else(|| panic!("no model"));
    let mut labels = Vec::new();
    collected(&model, &mut labels);
    let sections: Vec<i32> = (0..model.n_items())
        .filter(|index| {
            let mut within = Vec::new();
            let links = model.iterate_item_links(*index);
            while let Some((_, linked)) = links.next() {
                collected(&linked, &mut within);
            }
            !within.is_empty()
        })
        .collect();
    let (selection, background) = window.own_menus();
    let own = if window.selected().is_empty() {
        background
    } else {
        selection
    };
    if labels.is_empty() {
        assert_eq!(model.n_items(), own.n_items());
    } else {
        assert_eq!(sections, [1]);
        assert_eq!(model.n_items(), own.n_items() + 1);
    }
    menu_closed(&menu, &view);
    labels
}

/// The labels of `menu`'s items that run a file action, depth first.
fn collected(menu: &gio::MenuModel, labels: &mut Vec<String>) {
    for index in 0..menu.n_items() {
        let text = |attribute: &str| {
            menu.item_attribute_value(index, attribute, None)
                .and_then(|value| value.str().map(str::to_owned))
        };
        if text(gio::MENU_ATTRIBUTE_ACTION).as_deref() == Some(ACTION) {
            labels.push(text(gio::MENU_ATTRIBUTE_LABEL).unwrap_or_default());
        }
        let links = menu.iterate_item_links(index);
        while let Some((_, linked)) = links.next() {
            collected(&linked, labels);
        }
    }
}

/// Selects the items of `names` in `folder`.
fn picked(window: &Window, folder: &Path, names: &[&str]) {
    let paths: Vec<_> = names.iter().map(|name| folder.join(name)).collect();
    window.select_paths(&paths);
}

/// Verifies: R23.17, R18.9. Technique: decision table, a picture, a
/// picture and a text, a folder, the folder shown and searched, the
/// trash, Recent and Starred. Oracle:
/// specification (decision 0329's offer). No reference picture: Weston's
/// headless output maps a popup that grabs only on a person's input, which
/// a test has none of (the shell's date menu says the same), so the menu's
/// model is held instead.
fn offered() {
    let (folder, window) = folder_and_window();
    picked(&window, folder.path(), &["photo.png"]);
    // The rotation made for PNG first, then the converter for every
    // picture; the impostors of "Move to Trash" and of the submenu
    // withheld.
    assert_eq!(actions_offered(&window), ["Rotate", "Convert..."]);
    // A picture and a text: no action takes both.
    picked(&window, folder.path(), &["photo.png", "notes.txt"]);
    assert_eq!(actions_offered(&window), [] as [String; 0]);
    picked(&window, folder.path(), &["sub"]);
    assert_eq!(actions_offered(&window), ["Open in Terminal"]);
    // Nothing selected: the folder shown.
    window.select_paths(&[]);
    assert_eq!(actions_offered(&window), ["Open in Terminal"]);
    // A search's hits: their background is no folder; a hit chosen is.
    let browser = window.browser();
    browser.set_query("photo");
    until("the search's hits there", || {
        browser.state() == State::Items
    });
    assert_eq!(actions_offered(&window), [] as [String; 0]);
    picked(&window, folder.path(), &["photo.png"]);
    assert_eq!(actions_offered(&window), ["Rotate", "Convert..."]);
    window.destroy();
    // The trash, and the background of a place that is no folder.
    for place in [Location::Trash, Location::Recent, Location::Starred] {
        let shown = window_at(place, |_| ());
        assert_eq!(actions_offered(&shown), [] as [String; 0]);
        shown.destroy();
    }
}

/// The URIs the app `app` was handed by each `ActivateAction`, once it
/// was asked `count` times.
fn handed(app: &App, count: usize) -> Vec<(String, Vec<String>)> {
    until(&format!("{count} actions asked"), || {
        app.action_parameters().len() >= count
    });
    app.action_parameters()
        .into_iter()
        .map(|(name, parameter)| {
            let uris = parameter
                .and_then(|parameter| parameter.get::<Vec<String>>())
                .unwrap_or_default();
            (name, uris)
        })
        .collect()
}

/// Verifies: R18.9, R23.17. Technique: scenario, a folder chosen, the
/// folder shown, and a picture the person may not change. Oracle:
/// specification (exactly the files chosen; a grant to write only where
/// the person may).
fn handed_over() {
    let (folder, window) = folder_and_window();
    let terminal = App::served(TERMINAL).unwrap_or_else(|error| panic!("{}", said(&error)));
    let rotate = App::served(ROTATE).unwrap_or_else(|error| panic!("{}", said(&error)));
    let uri = |name: &str| {
        gio::File::for_path(folder.path().join(name))
            .uri()
            .to_string()
    };
    let target = |app: &str| format!("{app}.desktop").to_variant();
    picked(&window, folder.path(), &["sub"]);
    act(&window, ACTION, Some(&target(TERMINAL)));
    window.select_paths(&[]);
    act(&window, ACTION, Some(&target(TERMINAL)));
    assert_eq!(
        handed(&terminal, 2),
        [
            ("open-folders".to_owned(), vec![uri("sub")]),
            (
                "open-folders".to_owned(),
                vec![gio::File::for_path(folder.path()).uri().to_string()]
            ),
        ]
    );
    // An action that takes nothing selected now runs nothing.
    act(&window, ACTION, Some(&target(ROTATE)));
    // The picture written to, then made one the person may only read: the
    // rotation, which changes it, is not handed it.
    picked(&window, folder.path(), &["photo.png"]);
    act(&window, ACTION, Some(&target(ROTATE)));
    assert_eq!(
        handed(&rotate, 1),
        [("rotate".to_owned(), vec![uri("photo.png")])]
    );
    std::fs::set_permissions(
        folder.path().join("photo.png"),
        std::fs::Permissions::from_mode(0o444),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, ACTION, Some(&target(ROTATE)));
    toasted(&window, &filled(messages::COULD_NOT_RUN, &["Rotate"]));
    assert_eq!(rotate.action_parameters().len(), 1);
    // A window closed while its action still runs is told nothing, and the
    // actions asked after it run all the same.
    act(&window, ACTION, Some(&target(ROTATE)));
    window.destroy();
    drop(window);
    // Nothing is handed from the trash: the action asked there, then one
    // in the folder, which is the next the app is handed.
    let trash = window_at(Location::Trash, |_| ());
    act(&trash, ACTION, Some(&target(TERMINAL)));
    trash.destroy();
    let again = window_in(folder.path());
    act(&again, ACTION, Some(&target(TERMINAL)));
    let all = handed(&terminal, 3);
    assert_eq!(all.len(), 3, "{all:?}");
    assert_eq!(
        all[2],
        (
            "open-folders".to_owned(),
            vec![gio::File::for_path(folder.path()).uri().to_string()]
        )
    );
    again.destroy();
}
