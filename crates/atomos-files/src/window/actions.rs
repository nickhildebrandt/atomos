// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's actions (GNOME Files 52.alpha's `win.*`, `slot.*`,
//! `toolbar.*` and `view.*` actions, `src/nautilus-window.c`,
//! `src/nautilus-window-slot.c`, `src/nautilus-toolbar.c` and
//! `src/nautilus-files-view.c`), installed on the window's class (the
//! rulebook, R7.2). Their keys are the application's table
//! ([`crate::keys`]).

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_files_model::location::Location;
use atomos_files_model::starred::starrable;
use glib::translate::IntoGlib;

use super::{Window, imp};
use crate::browser::State;
use crate::name_dialog;
use crate::settings::{SortColumn, View, keys, set_enumerated};

/// Installs the window's actions on its class.
pub(super) fn install(class: &mut <imp::Window as ObjectSubclass>::Class) {
    class.install_action("win.back", None, |window, _, _| window.browser().back());
    class.install_action("win.forward", None, |window, _, _| {
        window.browser().forward();
    });
    class.install_action("win.up", None, |window, _, _| window.browser().up());
    class.install_action("win.home", None, |window, _, _| {
        let browser = window.browser();
        browser.go(Location::Folder(browser.home()));
    });
    class.install_action("win.reload", None, |window, _, _| window.browser().reload());
    class.install_action("win.search", None, |window, _, _| {
        window.imp().path_bar.search();
    });
    class.install_action("win.edit-location", None, |window, _, _| {
        let bar = &window.imp().path_bar;
        window.placed();
        bar.edit_location();
    });
    class.install_action("win.open", None, |window, _, _| {
        window.open(&window.selected());
    });
    class.install_action("win.new-folder", None, |window, _, _| {
        name_dialog::new_folder(window);
    });
    class.install_action("win.rename", None, |window, _, _| {
        if let [item] = window.selected().as_slice() {
            name_dialog::rename(window, item);
        }
    });
    class.install_action("win.trash", None, |window, _, _| window.trash());
    class.install_action("win.restore", None, |window, _, _| window.restore());
    class.install_action("win.delete", None, |window, _, _| window.delete());
    class.install_action("win.empty-trash", None, |window, _, _| window.empty_trash());
    class.install_action("win.copy", None, |window, _, _| window.clip(false));
    class.install_action("win.cut", None, |window, _, _| window.clip(true));
    class.install_action("win.paste", None, |window, _, _| window.paste());
    class.install_action("win.star", None, |window, _, _| window.star(true));
    class.install_action("win.unstar", None, |window, _, _| window.star(false));
    // Enabled while the history offers one.
    class.install_action("win.undo", None, |window, _, _| {
        if let Some(record) = window.history().take_undo() {
            window.undo(record);
        }
    });
    class.install_action("win.redo", None, |window, _, _| {
        if let Some(record) = window.history().take_redo() {
            window.redo(record);
        }
    });
    class.install_action("win.select-all", None, |window, _, _| {
        window.imp().selection.0.select_all();
    });
    class.install_action(
        crate::file_actions::ACTION,
        Some(glib::VariantTy::STRING),
        |window, _, target| {
            crate::file_actions::run(
                window,
                target.and_then(glib::Variant::str).unwrap_or_default(),
            );
        },
    );
    class.install_action("win.context-menu", None, |window, _, _| {
        let view = window.view_widget();
        window.context_menu(&view, None);
    });
    class.install_action("win.toggle-view", None, |window, _, _| {
        let next = match View::of(&window.settings()) {
            View::Grid => View::List,
            View::List => View::Grid,
        };
        window.chosen_view(next);
    });
    class.install_action(
        "win.view",
        Some(glib::VariantTy::STRING),
        |window, _, target| {
            let view = match target.and_then(glib::Variant::str) {
                Some("list-view") => View::List,
                _ => View::Grid,
            };
            window.chosen_view(view);
        },
    );
    class.install_property_action("win.show-sidebar", "sidebar-shown");
}

/// Adds the actions that follow a setting or the browser, and keeps the
/// enabled state of the rest.
pub(super) fn follow(window: &Window) {
    let settings = window.settings();
    let hidden = gio::SimpleAction::new_stateful(
        "show-hidden-files",
        None,
        &settings.boolean(keys::SHOW_HIDDEN).to_variant(),
    );
    hidden.connect_activate(glib::clone!(
        #[weak]
        window,
        move |action, _| {
            let shown = !action
                .state()
                .and_then(|state| state.get::<bool>())
                .unwrap_or(false);
            action.set_state(&shown.to_variant());
            window.browser().set_show_hidden(shown);
            window.kept(keys::SHOW_HIDDEN, &shown.to_variant());
        }
    ));
    window.add_action(&hidden);
    let (column, reversed) = window.browser().sort();
    let sort = gio::SimpleAction::new_stateful(
        "sort",
        Some(glib::VariantTy::new("(sb)").unwrap_or(glib::VariantTy::ANY)),
        &(column.nick(), reversed).to_variant(),
    );
    sort.connect_activate(glib::clone!(
        #[weak]
        window,
        move |action, target| {
            // GAction checks the target's type before this runs; a column
            // of no nick is no sort.
            let Some((column, reversed)) = target
                .and_then(glib::Variant::get::<(String, bool)>)
                .and_then(|(nick, reversed)| {
                    SortColumn::by_nick(&nick).map(|column| (column, reversed))
                })
            else {
                return;
            };
            action.set_state(&(column.nick(), reversed).to_variant());
            window.browser().set_sort(column, reversed);
            set_enumerated(&window.settings(), keys::SORT, column.into_glib());
            window.kept(keys::REVERSED, &reversed.to_variant());
        }
    ));
    window.add_action(&sort);
    let browser = window.browser();
    for (action, property) in [
        ("win.back", "can-go-back"),
        ("win.forward", "can-go-forward"),
        ("win.up", "can-go-up"),
        ("win.new-folder", "folder-shown"),
    ] {
        window.action_set_enabled(action, browser.property::<bool>(property));
        browser.connect_notify_local(
            Some(property),
            glib::clone!(
                #[weak]
                window,
                move |browser, _| window
                    .action_set_enabled(action, browser.property::<bool>(property))
            ),
        );
    }
    let history = window.history();
    for (action, property) in [("win.undo", "can-undo"), ("win.redo", "can-redo")] {
        window.action_set_enabled(action, history.property::<bool>(property));
        let handler = history.connect_notify_local(
            Some(property),
            glib::clone!(
                #[weak]
                window,
                move |history, _| window
                    .action_set_enabled(action, history.property::<bool>(property))
            ),
        );
        window.hold(&history, handler);
    }
    let selection = &window.imp().selection.0;
    selection.connect_selection_changed(glib::clone!(
        #[weak]
        window,
        move |_, _, _| enabled(&window)
    ));
    selection.connect_items_changed(glib::clone!(
        #[weak]
        window,
        move |_, _, _, _| enabled(&window)
    ));
    browser.connect_state_notify(glib::clone!(
        #[weak]
        window,
        move |_| enabled(&window)
    ));
    enabled(window);
}

/// Enables what the selection and the place allow.
pub(super) fn enabled(window: &Window) {
    let selected = window.selected();
    let browser = window.browser();
    let place = browser.place();
    let in_trash = matches!(place, Location::Trash);
    let some = !selected.is_empty();
    window.action_set_enabled("win.open", some);
    window.action_set_enabled("win.copy", some && !in_trash);
    window.action_set_enabled("win.cut", some && !in_trash);
    window.action_set_enabled("win.rename", selected.len() == 1 && !in_trash);
    window.action_set_enabled("win.trash", some && !in_trash);
    window.action_set_enabled("win.restore", some && in_trash);
    window.action_set_enabled("win.delete", some && in_trash);
    let trash_holds = in_trash && browser.state() == State::Items;
    window.action_set_enabled("win.empty-trash", trash_holds);
    window.imp().trash_banner.set_revealed(trash_holds);
    let starred = selected.iter().any(crate::item::Item::starred);
    // Only what lies below the home folder is starred, as upstream keeps
    // its list so.
    let home = glib::home_dir();
    let below_home = selected.iter().all(|item| starrable(&item.path(), &home));
    window.action_set_enabled("win.star", some && !in_trash && !starred && below_home);
    window.action_set_enabled("win.unstar", some && starred);
    window.action_set_enabled("win.select-all", browser.state() == State::Items);
}

impl Window {
    /// Shows the items in `view`, and keeps it.
    fn chosen_view(&self, view: View) {
        set_enumerated(&self.settings(), keys::VIEW, view.into_glib());
        self.viewed(view);
    }
}
