// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-window-actions-entries.h`,
//! `src/fr-window-actions-callbacks.c`; ported to Rust, those of cut, copy,
//! paste and passwords left out, an action that would change the archive off
//! where it cannot.
//!
//! The window's actions (File Roller's `src/fr-window-actions-entries.h`
//! and `src/fr-window-actions-callbacks.c`), and when each can act: an
//! action that would change the archive is off while work runs and where
//! the archive cannot be changed, so that a read-only archive offers no
//! Delete (upstream issue 187).

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::{Window, imp, operations, sort_of};
use crate::settings::{self, ListMode, SortMethod, SortType, keys};

/// What one of the window's actions does.
type Command = fn(&Window);

/// The window's actions without a state or a parameter.
const COMMANDS: [(&str, Command); 23] = [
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
    ("win.find", |window| window.imp().path_bar.search()),
    ("win.focus-location", |window| {
        window.folders();
        window.imp().path_bar.edit_location();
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

/// The stateful actions, on the window itself: the sidebar shown, the
/// list's mode, the sort and whether hidden files are listed -- the View
/// Options' items -- each but the sidebar written to the settings as it
/// changes.
pub(super) fn stateful(window: &Window) {
    let imp = window.imp();
    window.add_action(&gio::PropertyAction::new(
        "view-sidebar",
        &*imp.split_view,
        "show-sidebar",
    ));
    let settings = window.settings();
    atomos_desktop_kit::settings::action(window, &settings, keys::SHOW_HIDDEN);
    sorting(window);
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

/// The sort's actions: `sort-by`, the column's name, and `sort-reversed`,
/// whether the largest come first; each sorts the list, whose sort then
/// sets their states ([`sorted`]).
fn sorting(window: &Window) {
    let (method, order) = window
        .imp()
        .list
        .sorter()
        .and_downcast::<gtk::ColumnViewSorter>()
        .map_or((SortMethod::Name, SortType::Ascending), |sorter| {
            sort_of(&sorter)
        });
    let by = gio::SimpleAction::new_stateful(
        "sort-by",
        Some(glib::VariantTy::STRING),
        &settings::nick_of(method).to_variant(),
    );
    by.connect_change_state(glib::clone!(
        #[weak]
        window,
        move |_, state| {
            let method = state
                .and_then(glib::Variant::str)
                .map_or_default(settings::by_nick::<SortMethod>);
            let reversed = window
                .lookup_action("sort-reversed")
                .and_then(|reversed| reversed.state())
                .and_then(|state| state.get::<bool>())
                .unwrap_or_default();
            window.sort(method, order_of(reversed));
        }
    ));
    window.add_action(&by);
    let reversed = gio::SimpleAction::new_stateful(
        "sort-reversed",
        None,
        &(order == SortType::Descending).to_variant(),
    );
    reversed.connect_change_state(glib::clone!(
        #[weak]
        window,
        move |_, state| {
            let reversed = state
                .and_then(glib::Variant::get::<bool>)
                .unwrap_or_default();
            let method = window
                .lookup_action("sort-by")
                .and_then(|by| by.state())
                .and_then(|state| state.str().map(settings::by_nick::<SortMethod>))
                .unwrap_or_default();
            window.sort(method, order_of(reversed));
        }
    ));
    window.add_action(&reversed);
}

/// The order Reversed stands for.
const fn order_of(reversed: bool) -> SortType {
    if reversed {
        SortType::Descending
    } else {
        SortType::Ascending
    }
}

/// Has the sort's actions show the list's sort, `method` as `order` says.
pub(super) fn sorted(window: &Window, method: SortMethod, order: SortType) {
    let states = [
        ("sort-by", settings::nick_of(method).to_variant()),
        (
            "sort-reversed",
            (order == SortType::Descending).to_variant(),
        ),
    ];
    for (name, state) in states {
        // Both are made with the window ([`sorting`]), before its list
        // can sort.
        window
            .lookup_action(name)
            .and_downcast::<gio::SimpleAction>()
            .iter()
            .for_each(|action| action.set_state(&state));
    }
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
    // Moving through the archive and choosing in it go on while work runs
    // in the operations indicator; what reads or changes the archive
    // waits for it.
    let shown = session.archive().is_some();
    let archive = shown && !session.busy();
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
        ("win.find", shown),
        ("win.focus-location", shown),
        ("win.go-back", shown && session.can_go_back()),
        ("win.go-forward", shown && session.can_go_forward()),
        ("win.go-up", shown && session.can_go_up()),
        ("win.go-home", shown && session.can_go_up()),
        ("win.select-all", shown),
        ("win.deselect-all", shown),
        ("win.view-selection", archive && file),
        ("win.open-with", archive && file),
        ("win.open-folder", shown && folder),
        ("win.navigate-to", shown && one && session.all_files()),
        ("win.show-menu", shown && !selected.is_empty()),
    ];
    for (name, enabled) in states {
        window.action_set_enabled(name, enabled);
    }
}
