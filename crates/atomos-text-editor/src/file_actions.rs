// SPDX-License-Identifier: GPL-3.0-or-later

//! The actions apps offer on the file shown, in the Text Editor's main menu
//! (decision 0329, rulebook R23.17): the app that shows a file offers what
//! Files offers for it. The catalogue of the installed apps' declarations
//! is the windows' (`Windows::file_actions`), read from the first window's
//! making on; the menu's section after the document's own items is filled
//! as the menu opens, with the actions that take the file shown -- a
//! document saved to a file, its type GIO's guess from its name, as Files
//! types its items -- and none for a draft. Whether that type is one an
//! action declares, a subclass of it or of its media, the shared MIME
//! database's caches say, read with the catalogue
//! (`Windows::media_types`, [`atomos_desktop_kit::media`]). An action is
//! run on the person's choice, which is the consent, with that file alone.
//!
//! Upstream's Text Editor offered no app's action on its file.

use std::path::PathBuf;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_kit::carried;
use atomos_desktop_kit::menu::Named;
use atomos_shell_interface::file_actions::{self, Item};

use crate::messages::{self, filled, translated};
use crate::window::Window;

/// The window's action a menu's item runs, its target the app's desktop
/// file ID.
pub const ACTION: &str = atomos_desktop_kit::menu::FILE_ACTION;

/// How long an app is waited for to take the file: the bus's own
/// default, as GIO's launch waited.
const PATIENCE: Duration = Duration::from_secs(25);

/// The file `window` shows, its path and its type, where it shows one with
/// a path.
fn shown(window: &Window) -> Option<(gio::File, PathBuf, String)> {
    let file = window.visible_page()?.document().file()?;
    let path = file.path()?;
    let content_type = gio::content_type_guess(Some(&path), None).0.to_string();
    Some((file, path, content_type))
}

/// The entries of `items` as the kit's menu names them.
fn named(items: &[Item]) -> Vec<Named<'_>> {
    items
        .iter()
        .map(|item| Named {
            label: &item.label,
            target: &item.app,
            icon: item.icon.as_deref(),
        })
        .collect()
}

/// The labels of `window`'s main menu, its section of actions emptied
/// first, and of the actions' submenu: the names no action may take.
fn own_labels(window: &Window) -> Vec<String> {
    window.file_actions_section().remove_all();
    let mut labels = atomos_desktop_kit::menu::labels(&window.primary_menu_model());
    labels.push(translated(messages::MORE_ACTIONS));
    labels
}

/// Fills `window`'s main menu's section of actions with those that take the
/// file shown, emptied where it shows none; each app whose action it
/// withholds said to the journal once.
pub fn offer(window: &Window) {
    let own = own_labels(window);
    let Some(((_, _, content_type), windows)) = shown(window).zip(window.windows()) else {
        return;
    };
    let catalogue = windows.file_actions();
    let media_types = windows.media_types();
    let is_a = |kind: &str, ancestor: &str| media_types.is_a(kind, ancestor);
    let declared = catalogue.declared();
    let (offer, withheld) = catalogue.offered(&declared, &[content_type], &own, is_a);
    for declared in withheld {
        atomos_journal::desktop::file_action_not_offered(
            &mut atomos_journal::Process,
            file_actions::withholding(declared),
        );
    }
    let made = file_actions::section(&offer, &translated(messages::MORE_ACTIONS));
    let more = made.more.as_ref();
    let more = more.map(|(label, items)| (label.as_str(), named(items)));
    let actions = atomos_desktop_kit::menu::named(&named(&made.shown), more, ACTION);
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
    let Some(((file, path, content_type), windows)) = shown(window).zip(window.windows()) else {
        return;
    };
    let catalogue = windows.file_actions();
    let media_types = windows.media_types();
    let is_a = |kind: &str, ancestor: &str| media_types.is_a(kind, ancestor);
    let Some(chosen) = catalogue.chosen(app, &[content_type], &own, is_a) else {
        return;
    };
    let context = WidgetExt::display(window).app_launch_context();
    let token = gio::prelude::AppLaunchContextExt::startup_notify_id(
        &context,
        None::<&gio::AppInfo>,
        std::slice::from_ref(&file),
    );
    let connection = window
        .application()
        .and_then(|application| application.dbus_connection());
    glib::spawn_future_local(glib::clone!(
        #[weak]
        window,
        async move {
            // Each file's access asked of the kernel off the main thread:
            // a mount that hangs holds no window.
            let declared = chosen.clone();
            let checked =
                gio::spawn_blocking(move || file_actions::handover(&declared, &[path])).await;
            let ran = match checked {
                Ok(Ok(handover)) => handed(connection.as_ref(), &handover, token.as_deref()).await,
                Ok(Err(error)) => Err(Unrun::from(error)),
                Err(_) => Err(Unrun::Unchecked),
            };
            if let Err(error) = ran {
                // Withdrawn, so that no window waits on it.
                let _ = token.as_deref().map(|token| context.launch_failed(token));
                atomos_journal::desktop::file_action_not_run(
                    &mut atomos_journal::Process,
                    format_args!(
                        "the file action {:?} of {} did not run: {}",
                        chosen.action.name(),
                        chosen.app,
                        atomos_desktop_kit::journal::said(&error),
                    ),
                );
                window.toast(&filled(messages::COULD_NOT_RUN, &[chosen.action.name()]));
            }
        }
    ));
}

/// Why a file action did not run.
#[derive(Debug, thiserror::Error)]
enum Unrun {
    /// The session bus, by which alone an action is asked, is not reached.
    #[error("the session bus is not reached")]
    Unreached,
    /// The files were not handed over: one refused as the action declares,
    /// or the call not made.
    #[error("the files were not handed over")]
    Refused(#[from] file_actions::Error),
    /// The app was not reached, or refused the action.
    #[error("the app did not take the action")]
    Untaken(#[from] carried::Error),
    /// The files' check, off the main thread, ended without an answer.
    #[error("the files' check ended without an answer")]
    Unchecked,
}

/// `handover` asked of its app on `connection`, with the activation
/// `token`.
async fn handed(
    connection: Option<&gio::DBusConnection>,
    handover: &file_actions::Handover,
    token: Option<&str>,
) -> Result<(), Unrun> {
    let connection = connection.ok_or(Unrun::Unreached)?;
    let asked = handover.message(token)?;
    carried::call(connection, &asked, PATIENCE).await?;
    Ok(())
}
