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
use std::sync::mpsc;

use adw::prelude::*;
use atomos_desktop_testkit::activation::App;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::main_loop::until_undrained_on;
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
const CONVERTER: &str = "de.ts13.atomos.test.Converter";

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

/// The action's name and the URIs an app was handed, by each
/// `ActivateAction` it was asked.
type Handed = Vec<(String, Vec<String>)>;

/// The URIs the app `app` was handed by each `ActivateAction`, once it
/// was asked `count` times.
fn handed(app: &App, count: usize) -> Handed {
    until(&format!("{count} actions asked"), || {
        app.action_parameters().len() >= count
    });
    handed_so_far(app)
}

/// The URIs the app `app` was handed by each `ActivateAction` so far.
fn handed_so_far(app: &App) -> Handed {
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

/// An app served on a thread and a main context of its own, which answers
/// nothing it is asked until it is let go ([`Held::answering`]): an action
/// asked of it waits for its answer, and every action asked after it
/// waits on that one, for as long as the test holds it.
struct Held {
    /// Lets the app answer the action it is asked.
    go: mpsc::Sender<()>,
    /// Ends the app once its answer was had.
    end: mpsc::Sender<()>,
    /// Its thread, which ends with what the app was handed.
    thread: std::thread::JoinHandle<Option<Handed>>,
}

impl Held {
    /// The app `name`, serving on the session bus once this returns.
    fn served(name: &'static str) -> Self {
        let (go, going) = mpsc::channel();
        let (end, ending) = mpsc::channel();
        let (served, serving) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let context = glib::MainContext::new();
            context
                .with_thread_default(|| {
                    let app = App::served(name);
                    served
                        .send(app.as_ref().map(|_| ()).map_err(|error| said(error)))
                        .ok()?;
                    let app = app.ok()?;
                    going.recv().ok()?;
                    until_undrained_on(&context, &format!("{name} asked"), || {
                        !app.action_parameters().is_empty()
                    });
                    let handed = handed_so_far(&app);
                    // Served until the answer was had: the app's end
                    // closes its connection, and an answer not yet sent
                    // with it.
                    ending.recv().ok()?;
                    Some(handed)
                })
                .ok()
                .flatten()
        });
        match serving.recv() {
            Ok(Ok(())) => {}
            Ok(Err(why)) => panic!("{name} could not be served: {why}"),
            Err(error) => panic!(
                "{name}'s thread ended before it served: {}",
                atomos_error::said(&error)
            ),
        }
        Self { go, end, thread }
    }

    /// Lets the app answer the action it is asked, once it is asked.
    fn answering(&self) {
        self.go
            .send(())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }

    /// What the app was handed, once the action it answered has run: its
    /// thread's end, and its own.
    fn ended(self) -> Handed {
        self.end
            .send(())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        self.thread
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            .unwrap_or_else(|| panic!("the held app ended before it was let go"))
    }
}

/// Verifies: R18.9, R23.17. Technique: scenario, a folder chosen, the
/// folder shown, a picture the person may not change, and a window closed
/// before its action fails. Oracle: specification (exactly the files
/// chosen; a grant to write only where the person may; the actions run in
/// the order asked, whatever became of the window that asked one).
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
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the picture this test wrote, read-only to provoke"
    )]
    std::fs::set_permissions(
        folder.path().join("photo.png"),
        std::fs::Permissions::from_mode(0o444),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, ACTION, Some(&target(ROTATE)));
    toasted(&window, &filled(messages::COULD_NOT_RUN, &["Rotate"]));
    assert_eq!(rotate.action_parameters().len(), 1);
    // A window closed while its action still waits is told nothing of the
    // action's failure, and the actions asked after it run all the same.
    // The action waits on the one asked before it, a conversion the
    // converter answers only once the window is gone: so the rotation
    // fails after the window's end, by construction, and not as the
    // window's end and the failure's check on GIO's threads happen to fall
    // (stage 2, 2026-12-25: the window outlived the failure, and the path
    // that tells nobody went unrun).
    let converter = Held::served(CONVERTER);
    act(&window, ACTION, Some(&target(CONVERTER)));
    act(&window, ACTION, Some(&target(ROTATE)));
    let closed = window.downgrade();
    window.destroy();
    drop(window);
    until("the closed window's end", || closed.upgrade().is_none());
    converter.answering();
    // Nothing is handed from the trash: the action asked there, then one
    // in the folder, which is the next the app is handed.
    let trash = window_at(Location::Trash, |_| ());
    act(&trash, ACTION, Some(&target(TERMINAL)));
    trash.destroy();
    let again = window_in(folder.path());
    act(&again, ACTION, Some(&target(TERMINAL)));
    let all = handed(&terminal, 3);
    assert_eq!(all.len(), 3, "{all:?}");
    // The conversion ran first, and the rotation that failed after its
    // window's end was handed nothing.
    assert_eq!(
        converter.ended(),
        [("convert".to_owned(), vec![uri("photo.png")])]
    );
    assert_eq!(rotate.action_parameters().len(), 1);
    assert_eq!(
        all[2],
        (
            "open-folders".to_owned(),
            vec![gio::File::for_path(folder.path()).uri().to_string()]
        )
    );
    again.destroy();
}
