// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-window.c`, `src/nautilus-window-slot.c`,
//! `src/nautilus-toolbar.c`, `src/nautilus-files-view.c`; the actions ported to
//! Rust, installed on the window's class.
//!
//! The window's actions (GNOME Files's `win.*`, `slot.*`,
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
use crate::slot::Slot;

/// Installs the window's actions on its class.
pub(super) fn install(class: &mut <imp::Window as ObjectSubclass>::Class) {
    install_places(class);
    install_place_menu(class);
    install_tabs(class);
    class.install_action("win.open", None, |window, _, _| {
        window.open(&window.selected());
    });
    class.install_action("win.open-in-new-tab", None, |window, _, _| {
        window.open_in_new_tabs(&window.selected());
    });
    class.install_action("win.open-in-new-window", None, |window, _, _| {
        window.open_in_new_windows(&window.selected());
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
    class.install_action("win.paste", None, |window, _, _| {
        // Enabled only where the place takes files.
        window.in_slot(|slot| {
            slot.browser()
                .takes_files()
                .into_iter()
                .for_each(|folder| window.paste(folder));
        });
    });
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
        window.in_slot(|slot| {
            slot.selection().select_all();
        });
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
        window.in_slot(|slot| window.context_menu(slot, &slot.menu_owner(), None));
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

/// Installs the place menu's actions, which act on the place of the
/// sidebar or the folder of the path bar whose menu is open
/// ([`Window::set_menu_place`]).
fn install_place_menu(class: &mut <imp::Window as ObjectSubclass>::Class) {
    class.install_action("place.open", None, |window, _, _| {
        window.menu_place_opened(None);
    });
    class.install_action("place.open-in-new-tab", None, |window, _, _| {
        window.menu_place_opened(Some(super::Opened::Behind));
    });
    class.install_action("place.open-in-new-window", None, |window, _, _| {
        window.menu_place_opened(Some(super::Opened::Shown));
    });
    class.install_action("place.empty-trash", None, |window, _, _| {
        window.empty_trash();
    });
}

/// Installs the actions that move the tab shown between places, and the
/// path bar's.
fn install_places(class: &mut <imp::Window as ObjectSubclass>::Class) {
    class.install_action("win.back", None, |window, _, _| {
        window.in_slot(|slot| slot.browser().back());
    });
    class.install_action("win.forward", None, |window, _, _| {
        window.in_slot(|slot| slot.browser().forward());
    });
    class.install_action("win.up", None, |window, _, _| {
        window.in_slot(|slot| slot.browser().up());
    });
    class.install_action("win.home", None, |window, _, _| {
        window.in_slot(|slot| {
            let browser = slot.browser();
            browser.go(Location::Folder(browser.home()));
        });
    });
    class.install_action("win.reload", None, |window, _, _| {
        window.in_slot(|slot| {
            // Read again, the folder may have become or stopped being a
            // version: a snapshot thinned, a dataset mounted over it.
            slot.versions_seen().take();
            slot.browser().reload();
        });
    });
    class.install_action("win.search", None, |window, _, _| {
        window.imp().path_bar.search();
    });
    class.install_action("win.edit-location", None, |window, _, _| {
        let bar = &window.imp().path_bar;
        window.placed();
        bar.edit_location();
    });
}

/// Installs the tabs' actions (R23.3): a new tab, the tab closed last
/// opened again, the tab shown closed -- and the window with its last --,
/// and the tab menu's, which act on the tab whose menu is open.
fn install_tabs(class: &mut <imp::Window as ObjectSubclass>::Class) {
    class.install_action("win.new-tab", None, |window, _, _| {
        window.new_tab();
    });
    class.install_action("win.reopen-tab", None, |window, _, _| {
        window.reopen_tab();
    });
    // The View Options from the primary menu, where the narrowest width
    // leaves the tab button their room in the header.
    class.install_action("win.view-options", None, |window, _, _| {
        window.view_options_shown();
    });
    class.install_action("win.close-tab", None, |window, _, _| {
        let view = window.tab_view();
        if let Some(page) = view.selected_page() {
            view.close_page(&page);
        }
    });
    class.install_action("tab.move-to-new-window", None, |window, _, _| {
        window.in_menu_page(|page| window.move_to_new_window(page));
    });
    class.install_action("tab.close-others", None, |window, _, _| {
        window.in_menu_page(|page| window.tab_view().close_other_pages(page));
    });
    class.install_action("tab.close", None, |window, _, _| {
        window.in_menu_page(|page| window.tab_view().close_page(page));
    });
}

/// Installs the actions of earlier versions on the window's class: a file's
/// versions, the folder's, and in a version copies of the selection saved
/// in the folder as it is now, and that folder shown.
fn install_versions(class: &mut <imp::Window as ObjectSubclass>::Class) {
    class.install_action("win.versions", None, |window, _, _| {
        if let [item] = window.selected().as_slice() {
            crate::versions_dialog::show(window, item.path());
        }
    });
    class.install_action("win.folder-versions", None, |window, _, _| {
        if let Some(folder) = window.browser().and_then(|browser| browser.folder()) {
            crate::versions_dialog::show(window, folder);
        }
    });
    class.install_action("win.restore-version", None, |window, _, _| {
        if let Some(present) = window.version_shown() {
            window.save_copies(
                window.selected_paths(),
                present.path,
                present.moment.seconds(),
            );
        }
    });
    class.install_action("win.current-folder", None, |window, _, _| {
        if let (Some(present), Some(browser)) = (window.version_shown(), window.browser()) {
            browser.go(Location::Folder(nearest(&present.path)));
        }
    });
}

/// Adds the actions that follow a setting, and keeps the enabled state of
/// the rest as the history, the tab shown, its place and its selection
/// change.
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
            for slot in window.slots() {
                slot.browser().set_show_hidden(shown);
            }
            window.kept(keys::SHOW_HIDDEN, &shown.to_variant());
        }
    ));
    window.add_action(&hidden);
    let sort = gio::SimpleAction::new_stateful(
        "sort",
        Some(glib::VariantTy::new("(sb)").unwrap_or(glib::VariantTy::ANY)),
        &(
            SortColumn::of(&settings).nick(),
            settings.boolean(keys::REVERSED),
        )
            .to_variant(),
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
            for slot in window.slots() {
                slot.browser().set_sort(column, reversed);
            }
            set_enumerated(&window.settings(), keys::SORT, column.into_glib());
            window.kept(keys::REVERSED, &reversed.to_variant());
        }
    ));
    window.add_action(&sort);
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

/// The actions that go back, forward and up, each with the property of the
/// place that enables it.
const MOVES: [(&str, &str); 3] = [
    ("win.back", "can-go-back"),
    ("win.forward", "can-go-forward"),
    ("win.up", "can-go-up"),
];

/// Keeps what is enabled as the tab shown's place, its state, whether it
/// shows a folder, its selection and its items change.
fn keeps_enabled(window: &Window) {
    let imp = window.imp();
    for (action, property) in MOVES {
        imp.browser_signals.connect_notify_local(
            Some(property),
            glib::clone!(
                #[weak]
                window,
                move |browser, _| window
                    .action_set_enabled(action, browser.property::<bool>(property))
            ),
        );
    }
    for property in ["state", "folder-shown"] {
        imp.browser_signals.connect_notify_local(
            Some(property),
            glib::clone!(
                #[weak]
                window,
                move |_, _| enabled(&window)
            ),
        );
    }
    for signal in ["selection-changed", "items-changed"] {
        imp.selection_signals.connect_local(
            signal,
            false,
            glib::clone!(
                #[weak]
                window,
                #[upgrade_or]
                None,
                move |_| {
                    enabled(&window);
                    None
                }
            ),
        );
    }
    followed(window);
    tabs_enabled(window);
}

/// Enables what the tab shown allows, as it is selected.
pub(super) fn followed(window: &Window) {
    let browser = window.browser();
    for (action, property) in MOVES {
        window.action_set_enabled(
            action,
            browser
                .as_ref()
                .is_some_and(|browser| browser.property::<bool>(property)),
        );
    }
    enabled(window);
}

/// Enables what acts on the tabs: Restore Closed Tab while a tab closed is
/// kept, and what the tab menu does to one tab of several where there are
/// several.
pub(super) fn tabs_enabled(window: &Window) {
    let several = window.tab_view().n_pages() > 1;
    window.action_set_enabled("win.reopen-tab", window.can_reopen());
    window.action_set_enabled("tab.close-others", several);
    window.action_set_enabled("tab.move-to-new-window", several);
}

/// Enables what the selection and the place of the tab shown allow, and
/// reveals its banners of the trash and of an earlier version; where the
/// window has no tab -- its last closed with the overview open -- nothing
/// that acts on a tab's place or items.
pub(super) fn enabled(window: &Window) {
    let slot = window.slot();
    let browser = slot.as_ref().map(Slot::browser);
    let selected = slot.as_ref().map_or_default(Slot::selected);
    let in_trash = browser
        .as_ref()
        .is_some_and(|browser| browser.place() == Location::Trash);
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
    // What puts files in the place is offered only where the place takes
    // them: not in Recent, Starred or the trash, a search's hits, a folder
    // that could not be read, or an earlier version.
    let takes = browser
        .as_ref()
        .and_then(crate::browser::Browser::takes_files)
        .is_some()
        && !kept;
    window.action_set_enabled("win.new-folder", takes);
    window.action_set_enabled("win.paste", takes);
    window.action_set_enabled("win.open", some);
    // Upstream offers them where every item selected opens in a view.
    let folders = some && selected.iter().all(crate::item::Item::folder);
    window.action_set_enabled("win.open-in-new-tab", folders);
    window.action_set_enabled("win.open-in-new-window", folders);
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
    window.action_set_enabled("win.restore", some && in_trash);
    window.action_set_enabled("win.delete", some && in_trash);
    let items = browser
        .as_ref()
        .is_some_and(|browser| browser.state() == State::Items);
    let trash_holds = in_trash && items;
    window.action_set_enabled("win.empty-trash", trash_holds);
    if let Some(slot) = &slot {
        let banner = slot.version_banner();
        if let Some(present) = &version {
            banner.set_title(&filled(
                messages::AS_IT_WAS,
                &[&crate::format::kept(present.moment.seconds())],
            ));
        }
        banner.set_revealed(in_version);
        slot.trash_banner().set_revealed(trash_holds);
    }
    let starred = selected.iter().any(crate::item::Item::starred);
    // Only what lies below the home folder is starred, as upstream keeps
    // its list so.
    let home = glib::home_dir();
    let below_home = selected.iter().all(|item| starrable(&item.path(), &home));
    window.action_set_enabled("win.star", some && written && !starred && below_home);
    window.action_set_enabled("win.unstar", some && starred);
    window.action_set_enabled("win.select-all", items);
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
pub(crate) struct Seen {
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
        let Some(slot) = self.slot() else {
            return Seen::default();
        };
        let folder = slot.browser().folder();
        let seen = slot.versions_seen();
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
