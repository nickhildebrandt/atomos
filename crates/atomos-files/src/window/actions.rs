// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's actions (GNOME Files 52.alpha's `win.*`, `slot.*`,
//! `toolbar.*` and `view.*` actions, `src/nautilus-window.c`,
//! `src/nautilus-window-slot.c`, `src/nautilus-toolbar.c` and
//! `src/nautilus-files-view.c`), installed on the window's class (the
//! rulebook, R7.2). Their keys are the application's table
//! ([`crate::keys`]).

use std::path::{Path, PathBuf};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_files_model::location::Location;
use atomos_files_model::starred::starrable;
use atomos_files_model::versions::{self, Present};
use glib::translate::IntoGlib;

use super::{Window, imp};
use crate::browser::State;
use crate::messages::{self, filled};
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
    class.install_action("win.reload", None, |window, _, _| {
        // Read again, the folder may have become or stopped being a
        // version: a snapshot thinned, a dataset mounted over it.
        window.imp().versions_seen.take();
        window.browser().reload();
    });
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
    install_versions(class);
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

/// Installs the actions of earlier versions on the window's class: a file's
/// versions, the folder's, and in a version the selection copied back and
/// the folder as it is now shown.
fn install_versions(class: &mut <imp::Window as ObjectSubclass>::Class) {
    class.install_action("win.versions", None, |window, _, _| {
        if let [item] = window.selected().as_slice() {
            crate::versions_dialog::show(window, item.path());
        }
    });
    class.install_action("win.folder-versions", None, |window, _, _| {
        if let Some(folder) = window.browser().folder() {
            crate::versions_dialog::show(window, folder);
        }
    });
    class.install_action("win.restore-version", None, |window, _, _| {
        if let Some(present) = window.version_shown() {
            window.transfer(window.selected_paths(), present.path, false);
        }
    });
    class.install_action("win.current-folder", None, |window, _, _| {
        if let Some(present) = window.version_shown() {
            window
                .browser()
                .go(Location::Folder(nearest(&present.path)));
        }
    });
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
    keeps_enabled(window);
}

/// Keeps what is enabled as the selection, the items, the browser's state
/// and whether it shows a folder change.
fn keeps_enabled(window: &Window) {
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
    let browser = window.browser();
    browser.connect_state_notify(glib::clone!(
        #[weak]
        window,
        move |_| enabled(&window)
    ));
    browser.connect_notify_local(
        Some("folder-shown"),
        glib::clone!(
            #[weak]
            window,
            move |_, _| enabled(&window)
        ),
    );
    enabled(window);
}

/// Enables what the selection and the place allow.
pub(super) fn enabled(window: &Window) {
    let selected = window.selected();
    let browser = window.browser();
    let place = browser.place();
    let in_trash = matches!(place, Location::Trash);
    let some = !selected.is_empty();
    // An earlier version is read-only, and so is the directory of
    // snapshots that holds it: what would write in either is not offered,
    // and a version's items are copied back where the folder is now, while
    // that folder is there.
    let Seen {
        present: version,
        offered,
        kept,
        ..
    } = window.versions_of_folder();
    let in_version = version.is_some();
    let written = !in_trash && !kept;
    let folder_shown = browser.property::<bool>("folder-shown");
    window.action_set_enabled("win.new-folder", folder_shown && written);
    window.action_set_enabled("win.paste", !kept);
    window.action_set_enabled("win.open", some);
    window.action_set_enabled("win.copy", some && !in_trash);
    window.action_set_enabled("win.cut", some && written);
    window.action_set_enabled("win.rename", selected.len() == 1 && written);
    window.action_set_enabled("win.trash", some && written);
    window.action_set_enabled("win.versions", selected.len() == 1 && offered);
    window.action_set_enabled("win.folder-versions", offered);
    let back_to = version
        .as_ref()
        .is_some_and(|present| present.path.is_dir());
    window.action_set_enabled("win.restore-version", some && back_to);
    window.action_set_enabled("win.current-folder", in_version);
    let banner = &window.imp().version_banner;
    if let Some((present, clock)) = version.as_ref().zip(browser.clock()) {
        let kept = crate::format::kept(
            present.moment.seconds(),
            &present.moment.to_string(),
            &clock,
        );
        banner.set_title(&filled(messages::AS_IT_WAS, &[&kept]));
    }
    banner.set_revealed(in_version);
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
    window.action_set_enabled("win.star", some && written && !starred && below_home);
    window.action_set_enabled("win.unstar", some && starred);
    window.action_set_enabled("win.select-all", browser.state() == State::Items);
}

/// The nearest of `path` and the folders above it that is there: where a
/// version's folder is now, or the folder above it where it is gone.
fn nearest(path: &Path) -> PathBuf {
    path.ancestors()
        .find(|folder| folder.is_dir())
        .unwrap_or(path)
        .to_path_buf()
}

/// What a folder is to earlier versions, read once for it.
#[derive(Debug, Clone, Default)]
pub(super) struct Seen {
    /// The folder it was read of; none for a place that is no folder.
    folder: Option<PathBuf>,
    /// Where it is now, and when it was kept, where it is a version.
    present: Option<Present>,
    /// Whether versions are offered of it and its items: it lies on a
    /// dataset of the person's own shown whole, outside its snapshots.
    offered: bool,
    /// Whether it lies in a dataset's directory of snapshots, a version or
    /// the directory itself: read-only.
    kept: bool,
}

impl Window {
    /// Where the earlier version shown is now, and when it was kept: none
    /// where the folder shown is no version.
    pub(crate) fn version_shown(&self) -> Option<Present> {
        self.versions_of_folder().present
    }

    /// What the folder shown is to earlier versions, by one reading of the
    /// mount table a folder, kept until another is shown: nothing in
    /// Recent, Starred and the trash, or where the table cannot be read.
    fn versions_of_folder(&self) -> Seen {
        let folder = self.browser().folder();
        let seen = &self.imp().versions_seen;
        if let Some(known) = seen.borrow().as_ref()
            && known.folder == folder
        {
            return known.clone();
        }
        let read = folder.as_ref().map_or_else(Seen::default, |place| {
            // A table that cannot be read -- none given yet, as the window
            // is made -- is kept under no folder, so that it is read again.
            let Ok(mounts) = atomos_mounts::table_at(&self.mount_table()) else {
                return Seen::default();
            };
            let uid = atomos_syscall::process::getuid().as_raw();
            let kept = versions::in_snapshots(place, &mounts);
            Seen {
                folder: Some(place.clone()),
                present: versions::present(place, &mounts),
                offered: !kept && versions::offered(place, uid, &mounts).is_ok(),
                kept,
            }
        });
        seen.replace(Some(read.clone()));
        read
    }

    /// Shows the items in `view`, and keeps it.
    fn chosen_view(&self, view: View) {
        set_enumerated(&self.settings(), keys::VIEW, view.into_glib());
        self.viewed(view);
    }
}
