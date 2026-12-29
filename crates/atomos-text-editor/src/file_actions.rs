// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The actions apps offer on the file shown, in the Text Editor's main menu
//! (decision 0329, rulebook R23.17): the app that shows a file offers what
//! Files offers for it. The catalogue of the installed apps' declarations
//! is the windows' (`Windows::file_actions`), read from the first window's
//! making on; the menu's section after the document's own items is filled
//! as the menu opens, with the actions that take the file shown -- a
//! document saved to a file, its type GIO's guess from its name, as Files
//! types its items -- and none for a draft. An action is run on the
//! person's choice, which is the consent, with that file alone.
//!
//! Upstream's Text Editor offered no app's action on its file.

use adw::prelude::*;
use atomos_journal::Priority;
use atomos_journal::message::desktop::{APP_FILE_ACTION_NOT_OFFERED, APP_FILE_ACTION_NOT_RUN};
use atomos_shell_interface::file_actions;

use crate::messages::{self, filled, translated};
use crate::window::Window;

/// The window's action a menu's item runs, its target the app's desktop
/// file ID.
pub const ACTION: &str = atomos_desktop_kit::menu::FILE_ACTION;

/// The file `window` shows and its type, where it shows one with a path.
fn shown(window: &Window) -> Option<(gio::File, String)> {
    let file = window.visible_page()?.document().file()?;
    let path = file.path()?;
    let content_type = gio::content_type_guess(Some(&path), None).0.to_string();
    Some((file, content_type))
}

/// The labels of `window`'s main menu, its section of actions emptied
/// first, and of the actions' submenu: the names no action may take.
fn own_labels(window: &Window) -> Vec<String> {
    window.file_actions_section().remove_all();
    let mut labels = file_actions::labels(&window.primary_menu_model());
    labels.push(translated(messages::MORE_ACTIONS));
    labels
}

/// Fills `window`'s main menu's section of actions with those that take the
/// file shown, emptied where it shows none; each app whose action it
/// withholds said to the journal once.
pub fn offer(window: &Window) {
    let own = own_labels(window);
    let Some(((_, content_type), windows)) = shown(window).zip(window.windows()) else {
        return;
    };
    let catalogue = windows.file_actions();
    let declared = catalogue.declared();
    let (offer, withheld) = catalogue.offered(&declared, &[content_type], &own);
    for declared in withheld {
        atomos_journal::say(
            Priority::Warning,
            &APP_FILE_ACTION_NOT_OFFERED,
            file_actions::withholding(declared),
        );
    }
    let actions = file_actions::section(&offer, ACTION, &translated(messages::MORE_ACTIONS));
    let section = window.file_actions_section();
    for index in 0..actions.n_items() {
        section.append_item(&gio::MenuItem::from_model(&actions, index));
    }
}

/// Runs the action of the app `app` on the file `window` shows, where the
/// app's action still takes it; a failure said in a toast and to the
/// journal.
pub fn run(window: &Window, app: &str) {
    let own = own_labels(window);
    let Some(((file, content_type), windows)) = shown(window).zip(window.windows()) else {
        return;
    };
    let Some(chosen) = windows.file_actions().chosen(app, &[content_type], &own) else {
        return;
    };
    let context = WidgetExt::display(window).app_launch_context();
    let token = gio::prelude::AppLaunchContextExt::startup_notify_id(
        &context,
        None::<&gio::AppInfo>,
        std::slice::from_ref(&file),
    );
    glib::spawn_future_local(glib::clone!(
        #[weak]
        window,
        async move {
            let files = [file];
            if let Err(error) =
                file_actions::launched(&chosen, &files, context.upcast_ref(), token.as_deref())
                    .await
            {
                atomos_journal::say(
                    Priority::Warning,
                    &APP_FILE_ACTION_NOT_RUN,
                    format_args!(
                        "the file action {:?} of {} did not run: {}",
                        chosen.action.name(),
                        chosen.app,
                        atomos_error::said(&error)
                    ),
                );
                window.toast(&filled(messages::COULD_NOT_RUN, &[chosen.action.name()]));
            }
        }
    ));
}
