// SPDX-License-Identifier: GPL-3.0-or-later

//! The actions apps offer on files, in Files's context menus (decision
//! 0329): what the installed apps declare, read for the process as its
//! first window is made and again whenever the installed apps change
//! ([`atomos_shell_interface::file_actions::Catalogue`]); in the menu of a
//! selection, the actions that take every file chosen, and in the menu of
//! a folder's background, those that take the folder; run on the person's
//! choice, which is the consent, with exactly those files.
//!
//! Upstream ran its extensions' code in its own process
//! (`libnautilus-extension`'s `NautilusMenuProvider`, asked on every
//! menu); here an app declares, Files reads, and the app runs as itself
//! (decision 0329): no menu waits for an app, and no app's code runs in
//! Files.
//!
//! The menu is the first section after the menu's own first, Open's or New
//! Folder's: what an app does with the files stands beside opening them.
//! No action is offered in the trash, nor in Recent, Starred or a search's
//! background, which are no folder.

use std::cell::{OnceCell, RefCell};
use std::path::Path;

use adw::prelude::*;
use atomos_files_model::location::Location;
use atomos_files_model::search::Query;
use atomos_journal::Priority;
use atomos_journal::message::desktop::{APP_FILE_ACTION_NOT_OFFERED, APP_FILE_ACTION_NOT_RUN};
use atomos_shell_interface::file_actions::{self, Catalogue};
use atomos_shell_model::file_action::FOLDER;

use crate::messages::{self, filled, translated};
use crate::window::Window;

/// The window's action a menu's item runs, its target the app's desktop
/// file ID.
pub const ACTION: &str = atomos_desktop_kit::menu::FILE_ACTION;

thread_local! {
    /// The process's catalogue, read from the first window's making on.
    static CATALOGUE: OnceCell<Catalogue> = const { OnceCell::new() };
    /// The file action asked last, while it runs: the next waits for it,
    /// so that the apps are asked in the order the person chose -- each
    /// run checks its files on GIO's threads first, which end in any
    /// order, and an action asked second was run first.
    static LAST: RefCell<Option<glib::JoinHandle<()>>> = const { RefCell::new(None) };
}

/// The process's catalogue of the apps installed beneath `installed`, each
/// refusal said to the journal; the first window's making begins reading
/// it, so that its first menu finds the actions read. Every window of the
/// process reads the one machine's.
#[must_use]
pub fn catalogue(installed: &Path) -> Catalogue {
    CATALOGUE.with(|catalogue| {
        catalogue
            .get_or_init(|| {
                Catalogue::follow(installed.to_path_buf(), |refusal| {
                    atomos_journal::say(
                        Priority::Warning,
                        &APP_FILE_ACTION_NOT_OFFERED,
                        atomos_desktop_kit::journal::said(refusal),
                    );
                })
            })
            .clone()
    })
}

/// Begins reading the process's catalogue of the apps installed beneath
/// `installed`, where it has not begun: a window's making does.
pub fn follow(installed: &Path) {
    drop(catalogue(installed));
}

/// What a menu of `window` is for: the files chosen and their types (a
/// folder's [`FOLDER`], as the browser types it), or, with none chosen,
/// the folder shown. `None` where actions have no place: the trash, and
/// the background of a place that is no folder or of a search's hits.
fn chosen(window: &Window) -> Option<(Vec<gio::File>, Vec<String>)> {
    let browser = window.browser()?;
    let place = browser.place();
    if place == Location::Trash {
        return None;
    }
    let selected = window.selected();
    if selected.is_empty() {
        let Location::Folder(folder) = place else {
            return None;
        };
        if Query::new(&browser.query()).is_some() {
            return None;
        }
        return Some((vec![gio::File::for_path(folder)], vec![FOLDER.to_owned()]));
    }
    Some(
        selected
            .iter()
            .map(|item| (gio::File::for_path(item.path()), item.content_type()))
            .unzip(),
    )
}

/// The labels of `window`'s own menus and of the actions' submenu, which
/// no action may take.
fn own_labels(window: &Window) -> Vec<String> {
    let (selection, background) = window.own_menus();
    let mut labels = file_actions::labels(&selection);
    labels.extend(file_actions::labels(&background));
    labels.push(translated(messages::MORE_ACTIONS));
    labels
}

/// `menu`, a copy of one of `window`'s own, with the section of the
/// actions that take what the menu is for after its first section; each
/// app whose action it withholds said to the journal once.
#[must_use]
pub fn with_actions(window: &Window, menu: &gio::MenuModel) -> gio::MenuModel {
    let Some((_, types)) = chosen(window) else {
        return menu.clone();
    };
    let catalogue = catalogue(&window.installed());
    let declared = catalogue.declared();
    let (offer, withheld) = catalogue.offered(&declared, &types, &own_labels(window));
    for declared in withheld {
        atomos_journal::say(
            Priority::Warning,
            &APP_FILE_ACTION_NOT_OFFERED,
            file_actions::withholding(declared),
        );
    }
    if offer.shown.is_empty() {
        return menu.clone();
    }
    let actions = file_actions::section(&offer, ACTION, &translated(messages::MORE_ACTIONS));
    file_actions::inserted(menu, 0, actions.upcast_ref())
}

/// Runs the action of the app `app` on what `window`'s menu was for, where
/// the app's action still takes it, once the action asked before it, in
/// any window, has run; a failure said in a toast and to the journal.
pub fn run(window: &Window, app: &str) {
    let Some((files, types)) = chosen(window) else {
        return;
    };
    let Some(chosen) = catalogue(&window.installed()).chosen(app, &types, &own_labels(window))
    else {
        return;
    };
    let context = WidgetExt::display(window).app_launch_context();
    let token = gio::prelude::AppLaunchContextExt::startup_notify_id(
        &context,
        None::<&gio::AppInfo>,
        &files,
    );
    let before = LAST.with(|last| last.borrow_mut().take());
    let window = window.downgrade();
    let running = glib::spawn_future_local(async move {
        if let Some(before) = before {
            // However it ended: its end is what this one waits for.
            let _ = before.await;
        }
        if let Err(error) =
            file_actions::launched(&chosen, &files, context.upcast_ref(), token.as_deref()).await
        {
            atomos_journal::say(
                Priority::Warning,
                &APP_FILE_ACTION_NOT_RUN,
                format_args!(
                    "a file action did not run: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            if let Some(window) = window.upgrade() {
                window.toast(
                    &filled(messages::COULD_NOT_RUN, &[chosen.action.name()]),
                    None,
                );
            }
        }
    });
    LAST.with(|last| *last.borrow_mut() = Some(running));
}
