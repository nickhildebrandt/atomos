// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's actions (File Roller 44.8's `src/fr-window-actions-entries.h`
//! and `src/fr-window-actions-callbacks.c`), and when each can act: an
//! action that would change the archive is off while work runs and where
//! the archive cannot be changed, so that a read-only archive offers no
//! Delete (upstream issue 187).

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::{Window, imp, operations};
use crate::settings::{self, ListMode, keys};

/// What one of the window's actions does.
type Command = fn(&Window);

/// The window's actions without a state or a parameter.
const COMMANDS: [(&str, Command); 24] = [
    ("win.extract-files", |window| {
        operations::extract(window, false);
    }),
    ("win.extract-all-by-default", |window| {
        operations::extract(window, true);
    }),
    ("win.add-files", operations::add_files),
    ("win.add-folders", operations::add_folders),
    ("win.delete", operations::delete),
    ("win.rename", operations::rename),
    ("win.save-as", operations::save_as),
    ("win.test-archive", operations::test),
    ("win.view-properties", operations::properties),
    ("win.reload", operations::reload),
    ("win.find", |window| {
        let button = &window.imp().search_button;
        button.set_active(!button.is_active());
    }),
    ("win.focus-location", |window| {
        window.session().set_all_files(false);
        window.imp().location_entry.grab_focus();
    }),
    ("win.go-back", |window| window.session().go_back()),
    ("win.go-forward", |window| window.session().go_forward()),
    ("win.go-up", |window| window.session().go_up()),
    ("win.go-home", |window| window.session().go_home()),
    ("win.select-all", |window| {
        window.imp().list.grab_focus();
        window.imp().selection.0.select_all();
    }),
    ("win.deselect-all", |window| {
        window.imp().selection.0.unselect_all();
    }),
    ("win.stop", |window| window.session().stop()),
    ("win.view-selection", |window| open_selected(window, false)),
    ("win.open-with", |window| open_selected(window, true)),
    ("win.open-folder", |window| {
        if let Some(item) = window.selected().first() {
            window.show_folder(&item.path());
        }
    }),
    ("win.navigate-to", |window| {
        if let Some(item) = window.selected().first() {
            window.show_folder(&item.path().parent());
        }
    }),
    ("win.show-menu", |window| window.show_menu(None)),
];

/// Installs the actions on the window's class.
pub(super) fn install(class: &mut <imp::Window as ObjectSubclass>::Class) {
    for (name, command) in COMMANDS {
        class.install_action(name, None, move |window, _, _| command(window));
    }
}

/// The stateful actions, on the window itself: the sidebar shown, and the
/// list's mode, each written to the settings as it changes.
pub(super) fn stateful(window: &Window) {
    let imp = window.imp();
    window.add_action(&gio::PropertyAction::new(
        "view-sidebar",
        &*imp.split_view,
        "show-sidebar",
    ));
    let settings = window.settings();
    let mode = settings::enumerated::<ListMode>(&settings, keys::LIST_MODE);
    let list_mode = gio::SimpleAction::new_stateful(
        "list-mode",
        Some(glib::VariantTy::STRING),
        &settings::nick_of(mode).to_variant(),
    );
    list_mode.connect_change_state(glib::clone!(
        #[weak]
        window,
        move |action, state| {
            let Some(state) = state else {
                return;
            };
            let mode = settings::by_nick::<ListMode>(state.str().unwrap_or_default());
            action.set_state(state);
            window.session().set_all_files(mode == ListMode::AllFiles);
            settings::set_enumerated(&window.settings(), keys::LIST_MODE, mode);
        }
    ));
    window.add_action(&list_mode);
}

/// Opens the selected file, in its application or in one the person
/// chooses.
fn open_selected(window: &Window, choose: bool) {
    if let Some(item) = window.selected().first() {
        operations::open_member(window, item, choose);
    }
}

/// Turns each action on where it can act now.
pub(super) fn update(window: &Window) {
    let session = window.session();
    let archive = session.archive().is_some() && !session.busy();
    let changeable = session.loaded() && session.modifiable() && !session.busy();
    let selected = window.selected();
    let one = selected.len() == 1;
    let file = one && selected.iter().all(|item| !item.folder());
    let folder = one && !file;
    let states = [
        ("win.extract-files", archive),
        ("win.extract-all-by-default", archive),
        ("win.add-files", changeable),
        ("win.add-folders", changeable),
        ("win.delete", archive && changeable),
        ("win.rename", archive && changeable && one),
        ("win.save-as", archive),
        ("win.test-archive", archive),
        ("win.view-properties", archive),
        ("win.reload", archive),
        ("win.find", archive),
        ("win.focus-location", archive),
        ("win.go-back", archive && session.can_go_back()),
        ("win.go-forward", archive && session.can_go_forward()),
        ("win.go-up", archive && session.can_go_up()),
        ("win.go-home", archive && session.can_go_up()),
        ("win.select-all", archive),
        ("win.deselect-all", archive),
        ("win.stop", session.busy()),
        ("win.view-selection", archive && file),
        ("win.open-with", archive && file),
        ("win.open-folder", archive && folder),
        ("win.navigate-to", archive && one && session.all_files()),
        ("win.show-menu", archive && !selected.is_empty()),
    ];
    for (name, enabled) in states {
        window.action_set_enabled(name, enabled);
    }
}
