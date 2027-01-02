// SPDX-License-Identifier: GPL-3.0-or-later

//! The actions apps offer on files, in Files's context menus (decision
//! 0329): what the installed apps declare, taken from the table of the
//! applications installed as the process's first window is made and
//! again whenever the table is read anew
//! ([`atomos_shell_interface::file_actions::Catalogue`],
//! [`atomos_desktop_kit::installed`]); in the menu of a
//! selection, the actions that take every file chosen, and in the menu of
//! a folder's background, those that take the folder; run on the person's
//! choice, which is the consent, with exactly those files. Whether a
//! file's type is one an action declares, a subclass of it or of its
//! media, the shared MIME database's caches say, read with the catalogue
//! ([`atomos_desktop_kit::media`]).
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
use std::path::{Path, PathBuf};
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_kit::media::Types;
use atomos_desktop_kit::menu::Named;
use atomos_desktop_kit::{carried, installed, media};
use atomos_files_model::location::Location;
use atomos_files_model::search::Query;
use atomos_shell_interface::file_actions::{self, Catalogue, Item};
use atomos_shell_model::file_action::FOLDER;

use crate::messages::{self, filled, translated};
use crate::window::Window;

/// The window's action a menu's item runs, its target the app's desktop
/// file ID.
pub const ACTION: &str = atomos_desktop_kit::menu::FILE_ACTION;

/// How long an app is waited for to take its files: the bus's own
/// default, as GIO's launch waited.
const PATIENCE: Duration = Duration::from_secs(25);

thread_local! {
    /// The process's catalogue, read from the first window's making on;
    /// the media types, followed as their caches change, which say
    /// whether a file's type is one an action takes; and the follow of the
    /// table the catalogue is taken from.
    static CATALOGUE: OnceCell<(Catalogue, media::Followed, installed::Followed)> =
        const { OnceCell::new() };
    /// The file action asked last, while it runs: the next waits for it,
    /// so that the apps are asked in the order the person chose.
    static LAST: RefCell<Option<glib::JoinHandle<()>>> = const { RefCell::new(None) };
}

/// The process's catalogue of the apps installed beneath `installed`, each
/// refusal said to the journal; the first window's making begins reading
/// it, so that its first menu finds the actions read. Every window of the
/// process reads the one machine's.
#[must_use]
pub fn catalogue(image: &Path) -> Catalogue {
    read(image).0
}

/// The process's catalogue ([`catalogue`]) and the media types of the
/// process's data directories, followed apart -- read again whenever
/// their caches change, as GIO read them --, each cache refused said to
/// the journal: whether a file's type is one an action takes is theirs to
/// say (atomos-mime's database).
fn read(image: &Path) -> (Catalogue, Types) {
    CATALOGUE.with(|held| {
        let (catalogue, typed, _) = held.get_or_init(|| {
            let catalogue = Catalogue::new(image.to_path_buf(), installed::locale());
            let typed =
                media::follow(|unread| not_offered(unread.iter().map(media::Refusal::said)));
            let renewed = catalogue.clone();
            let followed = installed::follow(move |table, _| {
                let refused = renewed.renew(&table);
                not_offered(
                    refused
                        .iter()
                        .map(|refusal| atomos_desktop_kit::journal::said(refusal)),
                );
            });
            (catalogue, typed, followed)
        });
        (catalogue.clone(), typed.types())
    })
}

/// Says each of `said` to the journal: a file action not offered, or the
/// media types that tell whom one is for, and why.
fn not_offered(said: impl Iterator<Item = String>) {
    for said in said {
        atomos_journal::desktop::file_action_not_offered(&mut atomos_journal::Process, said);
    }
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
fn chosen(window: &Window) -> Option<(Vec<PathBuf>, Vec<String>)> {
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
        return Some((vec![folder], vec![FOLDER.to_owned()]));
    }
    Some(
        selected
            .iter()
            .map(|item| (item.path(), item.content_type()))
            .unzip(),
    )
}

/// The labels of `window`'s own menus and of the actions' submenu, which
/// no action may take.
fn own_labels(window: &Window) -> Vec<String> {
    let (selection, background) = window.own_menus();
    let mut labels = atomos_desktop_kit::menu::labels(&selection);
    labels.extend(atomos_desktop_kit::menu::labels(&background));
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
    let (catalogue, media_types) = read(&window.installed());
    let is_a = |kind: &str, ancestor: &str| media_types.is_a(kind, ancestor);
    let declared = catalogue.declared();
    let (offer, withheld) = catalogue.offered(&declared, &types, &own_labels(window), is_a);
    for declared in withheld {
        atomos_journal::desktop::file_action_not_offered(
            &mut atomos_journal::Process,
            file_actions::withholding(declared),
        );
    }
    if offer.shown.is_empty() {
        return menu.clone();
    }
    let section = file_actions::section(&offer, &translated(messages::MORE_ACTIONS));
    let actions = menu_of(&section.shown, section.more.as_ref(), ACTION);
    atomos_desktop_kit::menu::inserted(menu, 0, actions.upcast_ref())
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

/// The menu's section of `shown`, and of `more` under its submenu, each
/// running `detailed` with the app's desktop file ID.
#[must_use]
pub fn menu_of(shown: &[Item], more: Option<&(String, Vec<Item>)>, detailed: &str) -> gio::Menu {
    let more = more.map(|(label, items)| (label.as_str(), named(items)));
    atomos_desktop_kit::menu::named(&named(shown), more, detailed)
}

/// Runs the action of the app `app` on what `window`'s menu was for, where
/// the app's action still takes it, once the action asked before it, in
/// any window, has run; a failure said in a toast and to the journal.
pub fn run(window: &Window, app: &str) {
    let Some((files, types)) = chosen(window) else {
        return;
    };
    let (catalogue, media_types) = read(&window.installed());
    let is_a = |kind: &str, ancestor: &str| media_types.is_a(kind, ancestor);
    let Some(chosen) = catalogue.chosen(app, &types, &own_labels(window), is_a) else {
        return;
    };
    let uris: Vec<gio::File> = files.iter().map(gio::File::for_path).collect();
    let context = WidgetExt::display(window).app_launch_context();
    let token = gio::prelude::AppLaunchContextExt::startup_notify_id(
        &context,
        None::<&gio::AppInfo>,
        &uris,
    );
    let connection = window
        .application()
        .and_then(|application| application.dbus_connection());
    let before = LAST.with(|last| last.borrow_mut().take());
    let window = window.downgrade();
    let running = glib::spawn_future_local(async move {
        if let Some(before) = before {
            // However it ended: its end is what this one waits for.
            let _ = before.await;
        }
        let ran = handed(connection.as_ref(), &chosen, &files, token.as_deref()).await;
        if let Err(error) = ran {
            // Withdrawn, so that no window waits on it.
            let _ = token.as_deref().map(|token| context.launch_failed(token));
            atomos_journal::desktop::file_action_not_run(
                &mut atomos_journal::Process,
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

/// `files` handed to `chosen`'s app on `connection`, with the activation
/// `token`: each checked as the action declares, then its action asked.
async fn handed(
    connection: Option<&gio::DBusConnection>,
    chosen: &atomos_shell_model::file_action::Declared,
    files: &[PathBuf],
    token: Option<&str>,
) -> Result<(), Unrun> {
    let connection = connection.ok_or(Unrun::Unreached)?;
    // Each file's access asked of the kernel off the main thread: a
    // mount that hangs holds no window.
    let (declared, paths) = (chosen.clone(), files.to_vec());
    let handover = gio::spawn_blocking(move || file_actions::handover(&declared, &paths))
        .await
        .map_err(|_| Unrun::Unchecked)??;
    let asked = handover.message(token)?;
    carried::call(connection, &asked, PATIENCE).await?;
    Ok(())
}
