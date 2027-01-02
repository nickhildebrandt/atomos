// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's `ViewModel` (the rulebook, R4.2): what the compositor told,
//! the apps installed, their launcher entries, the search and what the
//! providers give ([`crate::provided`]), as properties
//! and list models the four components' templates bind to; and the
//! commands they give, as requests to the compositor or launches.
//!
//! The desktop is taken a group at a time ([`State::apply`]), so that what
//! the views show never mixes two states of the compositor's.

mod imp;

use std::collections::BTreeSet;
use std::rc::Rc;

use atomos_desktop_entry::entry::Flag;
use atomos_desktop_entry::installed::{App as InstalledApp, Installed as InstalledTable};
use atomos_desktop_entry::keyfile::Locale;
use atomos_desktop_kit::installed;
use atomos_gettext::filled;
use atomos_shell_interface::{apps, declaration};
use atomos_shell_model::desktop::{Changes, Desktop};
use atomos_shell_model::dock::{self, App};
use atomos_shell_model::launcher::{Heard, Identity, Refused, Value};
use atomos_shell_model::workspaces;
use gio::prelude::*;
use glib::subclass::prelude::*;

use crate::app_item::{AppItem, icon_of};
use crate::caption_item::CaptionItem;
use crate::connection::Request;
use crate::launch;
use crate::launcher_entry::Listening;
use crate::messages;
use crate::workspace_item::WorkspaceItem;

/// The most results a search shows: one row of the overview's width, as
/// gnome-shell's grid of app results shows one row
/// (`js/ui/search.js`, `GridSearchResults._getMaxDisplayedResults`).
pub const RESULTS: usize = 8;

/// Where the requests to the compositor go.
pub type Sink = Box<dyn Fn(&Request)>;

/// An app installed: what the dock's engine reads, and its icon.
#[derive(Debug, Clone)]
pub struct Installed {
    /// Its identifier and name.
    pub app: App,
    /// Its icon.
    pub icon: gio::Icon,
}

impl Installed {
    /// The app of an entry of the table of the applications installed,
    /// named in `locale`, where the shell lists it in `desktops` -- shown
    /// there and D-Bus activatable ([`apps::listed`]); `None` for another,
    /// which the shell neither offers nor starts ([`launch`]).
    #[must_use]
    pub fn of(app: &InstalledApp, locale: Option<&Locale>, desktops: &[String]) -> Option<Self> {
        apps::listed(app, desktops).then(|| Self {
            app: App {
                id: app.id().to_owned(),
                name: app.name(locale),
            },
            icon: icon_of(Some(app)),
        })
    }
}

glib::wrapper! {
    /// The shell's ViewModel.
    pub struct State(ObjectSubclass<imp::State>);
}

impl Default for State {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl State {
    /// A state that knows nothing yet, its requests going nowhere.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sends the requests to `sink` from now on.
    pub fn set_sink(&self, sink: Sink) {
        self.imp().sink.replace(Some(sink));
    }

    /// Keeps the launcher entries' subscriptions while the state lives,
    /// in place of any before, and follows each sender that holds an
    /// entry, is being told or was told on them.
    pub fn set_listening(&self, listening: Listening) {
        drop(self.imp().listening.replace(Some(listening)));
        self.follow_senders();
    }

    /// Asks the compositor `request`, where a sink is set.
    pub fn request(&self, request: &Request) {
        if let Some(sink) = self.imp().sink.borrow().as_ref() {
            sink(request);
        }
    }

    /// Takes on a group of the compositor's: `desktop` as it is now, and
    /// what changed.
    pub fn apply(&self, desktop: &Desktop, changes: Changes) {
        let imp = self.imp();
        imp.desktop.replace(desktop.clone());
        if changes.overview && imp.overview.replace(desktop.overview()) != desktop.overview() {
            if !desktop.overview() {
                imp.closings.set(imp.closings.get().wrapping_add(1));
            }
            self.notify_overview();
        }
        if changes.workspaces {
            self.workspaces_changed();
        } else if changes.overview {
            // A window's drag in the overview shows the strip, or ends.
            self.strip_changed();
        }
        if changes.position {
            self.imp()
                .workspace_position
                .set(desktop.workspace_position());
            self.notify_workspace_position();
        }
        if changes.windows || changes.focus {
            self.refresh_dock();
        }
        if changes.windows || changes.captions {
            self.captions_changed();
        }
        if changes.windows || changes.switcher {
            self.switcher_changed();
        }
        if changes.windows || changes.close_dialog {
            self.close_dialog_changed();
        }
    }

    /// The person waits for the app the close dialog is shown for: the
    /// compositor asks it again, and hides the dialog meanwhile.
    pub fn wait_for_window(&self) {
        let window = self.imp().close_dialog.get();
        if window != 0 {
            self.request(&Request::WaitForWindow(window));
        }
    }

    /// The person ends the app the close dialog is shown for: the
    /// compositor ends its process.
    pub fn force_quit_window(&self) {
        let window = self.imp().close_dialog.get();
        if window != 0 {
            self.request(&Request::ForceQuitWindow(window));
        }
    }

    /// The apps of `table`, the applications installed, from now on: its
    /// list, and the table the search reads.
    pub fn set_table(&self, table: Rc<InstalledTable>) {
        let (locale, desktops) = (installed::locale(), installed::desktops());
        let listed = table
            .apps()
            .iter()
            .filter_map(|app| Installed::of(app, locale.as_ref(), &desktops))
            .collect();
        self.imp().table.replace(table);
        self.set_apps(listed);
    }

    /// The table of the applications installed, as the state follows it:
    /// read and followed first where the state does not follow it yet.
    #[must_use]
    pub fn followed_table(&self) -> Rc<InstalledTable> {
        if self.imp().followed.borrow().is_none() {
            self.follow_table();
        }
        self.table()
    }

    /// Reads the table of the applications installed into the state from
    /// now on: at once, and again whenever it changes, while the state
    /// lives.
    pub fn follow_table(&self) {
        let state = self.downgrade();
        // The follow is the state's own, and ends with it.
        let followed = installed::follow(move |table, _| {
            let _ = state.upgrade().map(|state| state.set_table(Rc::new(table)));
        });
        self.imp().followed.replace(Some(followed));
    }

    /// The table of the applications installed, as last set.
    #[must_use]
    pub fn table(&self) -> Rc<InstalledTable> {
        Rc::clone(&self.imp().table.borrow())
    }

    /// The apps installed from now on.
    pub fn set_apps(&self, installed: Vec<Installed>) {
        self.imp().installed.replace(installed);
        self.refresh_dock();
        // The close dialog names the app by its installed name.
        self.close_dialog_changed();
        // The windows' captions take their apps' icons and names: the apps
        // are read after the first frame, often after the windows came.
        self.captions_changed();
    }

    /// A launcher entry's update, which the bus name `sender` sent: merged
    /// where the sender is told and runs as the entry's app, waiting where
    /// it is being told, and [`Heard::Ask`] where it is not told yet --
    /// the caller asks who it is and says so ([`State::launcher_told`]).
    #[must_use]
    pub fn launcher_heard(&self, sender: &str, uri: &str, properties: &[(&str, Value)]) -> Heard {
        let heard = self
            .imp()
            .launchers
            .borrow_mut()
            .heard(sender, uri, properties);
        match heard {
            // Followed while it is told, so that its leaving the bus takes
            // the updates that wait along.
            Heard::Ask => self.follow_senders(),
            Heard::Merged(Ok(_)) => {
                self.follow_senders();
                self.refresh_dock();
            }
            Heard::Waiting | Heard::Merged(Err(_)) => {}
        }
        heard
    }

    /// Who the bus name `sender` is, as the bus and the kernel told it:
    /// its updates that waited, each merged or refused in their order. A
    /// sender told stays followed, one not told no longer.
    pub fn launcher_told(&self, sender: &str, identity: Identity) -> Vec<Result<String, Refused>> {
        let merged = self.imp().launchers.borrow_mut().told(sender, identity);
        self.follow_senders();
        if merged.iter().any(Result::is_ok) {
            self.refresh_dock();
        }
        merged
    }

    /// Where the processes' files are read: a launcher entry's sender's,
    /// which tell the app it runs as.
    #[must_use]
    pub fn processes(&self) -> std::path::PathBuf {
        self.imp().processes.borrow().clone()
    }

    /// Reads the processes' files under `processes` from now on, in place
    /// of `/proc`: a test's own, which say where its processes run.
    pub fn set_processes(&self, processes: std::path::PathBuf) {
        self.imp().processes.replace(processes);
    }

    /// Drops the launcher entries the bus name `sender` last updated, which
    /// has left the bus, and what was told of it or waits for it; the dock
    /// is made again where an entry was dropped.
    pub fn launcher_vanished(&self, sender: &str) {
        let gone = self.imp().launchers.borrow_mut().vanished(sender);
        self.follow_senders();
        if !gone.is_empty() {
            self.refresh_dock();
        }
    }

    /// The launcher entries' senders followed on the session bus -- those
    /// that hold an entry, are being told or were told
    /// ([`atomos_shell_model::launcher::Launchers::senders`]) -- and the
    /// others no longer: where the dock listens.
    fn follow_senders(&self) {
        let imp = self.imp();
        let senders: BTreeSet<String> = imp
            .launchers
            .borrow()
            .senders()
            .into_iter()
            .map(str::to_owned)
            .collect();
        if let Some(listening) = imp.listening.borrow_mut().as_mut() {
            listening.follow(&senders, self);
        }
    }

    /// The unique names the dock follows on the session bus: the launcher
    /// entries' senders that hold an entry, are being told or were told,
    /// once it listens.
    #[must_use]
    pub fn launchers_followed(&self) -> Vec<String> {
        self.imp()
            .listening
            .borrow()
            .as_ref()
            .map_or_default(|listening| {
                listening
                    .followed()
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            })
    }

    /// Searches the apps for `text` in the table of the applications
    /// installed, no file read ([`apps::found`]): the results replace the
    /// last; an empty text shows the windows again.
    pub fn search(&self, text: &str) {
        let imp = self.imp();
        let searching = !text.trim().is_empty();
        let found: Vec<AppItem> = if searching {
            let (locale, desktops) = (installed::locale(), installed::desktops());
            let table = self.table();
            apps::found(&table, text, locale.as_ref(), &desktops, RESULTS)
                .into_iter()
                .filter_map(|app| Installed::of(app, locale.as_ref(), &desktops))
                .map(|found| AppItem::new(&found.app.id, &found.app.name, &found.icon))
                .collect()
        } else {
            Vec::new()
        };
        imp.results.remove_all();
        imp.results.extend_from_slice(&found);
        if imp.searching.replace(searching) != searching {
            self.notify_searching();
            self.strip_changed();
        }
        imp.provided.search(text);
        self.found_again();
    }

    /// Whether the search found nothing, decided again: a text searched,
    /// and neither an app nor a provider's section found for it -- while a
    /// provider still owes its answer, awaited, else none.
    fn found_again(&self) {
        let imp = self.imp();
        let nothing = imp.searching.get()
            && imp.results.n_items() == 0
            && imp.provided.sections().n_items() == 0;
        let answering = imp.provided.answering();
        let none = nothing && !answering;
        if imp.no_results.replace(none) != none {
            self.notify_no_results();
        }
        let awaited = nothing && answering;
        if imp.answers_awaited.replace(awaited) != awaited {
            self.notify_answers_awaited();
        }
    }

    /// Opens the overview where it is left, and leaves it where it is shown
    /// (the Activities button, `Main.overview.toggle`).
    pub fn toggle_overview(&self) {
        self.request(&Request::SetOverview(
            !self.imp().desktop.borrow().overview(),
        ));
    }

    /// Leaves the overview.
    pub fn leave_overview(&self) {
        self.request(&Request::SetOverview(false));
    }

    /// How many times the overview was left, as the compositor told it.
    /// What was asked in an overview -- a launch -- ends in it alone while
    /// this stays as it was at the ask: an overview left since, and opened
    /// again maybe, is told nothing of it. Counted by the leaving, not the
    /// opening: an ask the shell made before it heard the overview opened
    /// -- keys typed at once after Super, handed on as the component takes
    /// the keyboard -- belongs to that overview all the same.
    #[must_use]
    pub fn closings(&self) -> u64 {
        self.imp().closings.get()
    }

    /// Shows the workspace `index`.
    pub fn switch_workspace(&self, index: u32) {
        self.request(&Request::SwitchWorkspace(index));
    }

    /// Keeps the session bus, which apps are started over.
    pub fn set_bus(&self, bus: &gio::DBusConnection) {
        self.imp().bus.replace(Some(bus.clone()));
    }

    /// Activates `item`: a program's row raises its window by its number;
    /// an app that runs -- by the windows the compositor
    /// told, so that a result of the search, whose item knows nothing of
    /// them, is no other -- is brought to the front by the compositor, the
    /// person's act on the shell (R22.88), and asked for no second window;
    /// one that does not is
    /// asked to come up by D-Bus
    /// activation ([`launch`]), handed the activation token `context`
    /// gives, and the overview is left once it came up (the dash's
    /// `AppIcon.activate`) -- where it was not left since this call, the
    /// ask, which the launch is counted from ([`State::closings`]), not
    /// from its first poll.
    ///
    /// # Errors
    ///
    /// [`launch::Error`]: no desktop entry, one that is not D-Bus
    /// activatable, no session bus, or the app's refusal. The overview
    /// stays then; a launch holds nothing open meanwhile: Escape leaves.
    pub fn activate(
        &self,
        item: &AppItem,
        context: &gio::AppLaunchContext,
    ) -> impl Future<Output = Result<(), launch::Error>> + use<> {
        let asked = self.closings();
        let (state, item, context) = (self.clone(), item.clone(), context.clone());
        async move { state.activated(&item, &context, asked).await }
    }

    /// [`State::activate`] of the launch asked when the overview had been
    /// left `asked` times.
    async fn activated(
        &self,
        item: &AppItem,
        context: &gio::AppLaunchContext,
        asked: u64,
    ) -> Result<(), launch::Error> {
        // A program's row raises its window by its number: a program is no
        // app, and is never raised by a name.
        if item.window() != 0 {
            self.request(&Request::ActivateWindow(item.window()));
            return Ok(());
        }
        let app_id = dock::app_id(&item.id()).to_owned();
        if item.running() || self.imp().desktop.borrow().is_running(&app_id) {
            self.request(&Request::ActivateApplication(app_id));
            return Ok(());
        }
        let id = item.id();
        let table = self.table();
        let app = table
            .app(&id)
            .ok_or(launch::Error::Entry { id: id.clone() })?;
        let name = app
            .entry()
            .is(Flag::DBusActivatable)
            .then(|| declaration::bus_name(&id))
            .flatten()
            .map(|name| name.as_str().to_owned());
        let bus = self.imp().bus.borrow().clone().ok_or(launch::Error::Bus)?;
        let token = context.startup_notify_id(None::<&gio::AppInfo>, &[]);
        self.launched_named(&bus, &id, name, context, token.as_deref(), asked)
            .await
    }

    /// Asks the app of the desktop entry `info` on `bus` to come up, handed
    /// the activation `token` of `context` where there is one, and leaves
    /// the overview where it was not left since this call, the ask -- one
    /// left meanwhile, and opened again maybe, is no launch's to close --;
    /// where it does not come up, the token is withdrawn, so that no window
    /// waits on it.
    ///
    /// # Errors
    ///
    /// [`launch::Error`]: an entry that is not D-Bus activatable, which is
    /// not asked, or the app's refusal. The overview stays then.
    pub fn start(
        &self,
        bus: &gio::DBusConnection,
        info: &gio::AppInfo,
        context: &gio::AppLaunchContext,
        token: Option<&str>,
    ) -> impl Future<Output = Result<(), launch::Error>> + use<> {
        let asked = self.closings();
        let (state, bus, info, context) =
            (self.clone(), bus.clone(), info.clone(), context.clone());
        let token = token.map(String::from);
        async move {
            state
                .launched(&bus, &info, &context, token.as_deref(), asked)
                .await
        }
    }

    /// [`State::start`] of the launch asked when the overview had been left
    /// `asked` times.
    async fn launched(
        &self,
        bus: &gio::DBusConnection,
        info: &gio::AppInfo,
        context: &gio::AppLaunchContext,
        token: Option<&str>,
        asked: u64,
    ) -> Result<(), launch::Error> {
        let id = info.id().map_or_default(String::from);
        let name = atomos_activation::activatable(info);
        self.launched_named(bus, &id, name, context, token, asked)
            .await
    }

    /// [`State::launched`] of the entry `id`, reached on the bus by
    /// `name` where it is D-Bus activatable.
    async fn launched_named(
        &self,
        bus: &gio::DBusConnection,
        id: &str,
        name: Option<String>,
        context: &gio::AppLaunchContext,
        token: Option<&str>,
        asked: u64,
    ) -> Result<(), launch::Error> {
        let started = match name {
            Some(name) => launch::activate(bus, &name, token).await,
            None => Err(launch::Error::Activatable { id: id.to_owned() }),
        };
        if let Err(error) = started {
            if let Some(token) = token {
                context.launch_failed(token);
            }
            return Err(error);
        }
        if self.closings() == asked {
            self.leave_overview();
        }
        Ok(())
    }

    /// The dock made again from what is known.
    fn refresh_dock(&self) {
        let imp = self.imp();
        let installed = imp.installed.borrow();
        let apps: Vec<App> = installed.iter().map(|known| known.app.clone()).collect();
        let items = dock::items(&apps, &imp.desktop.borrow(), &imp.launchers.borrow());
        // The same apps in the same order are updated in place, so that the
        // dock's buttons -- and a focus on one -- stay.
        let shown: Vec<AppItem> = imp.dock.iter::<AppItem>().filter_map(Result::ok).collect();
        if shown.len() == items.len()
            && shown
                .iter()
                .zip(&items)
                .all(|(shown, item)| shown.id() == item.id)
        {
            for (shown, item) in shown.iter().zip(&items) {
                shown.update(item);
            }
            return;
        }
        let made: Vec<AppItem> = items
            .iter()
            .map(|item| AppItem::of(item, &icon(&installed, &item.id)))
            .collect();
        imp.dock.remove_all();
        imp.dock.extend_from_slice(&made);
    }

    /// The workspaces made again.
    fn workspaces_changed(&self) {
        let desktop = self.imp().desktop.borrow();
        let active = desktop.active_workspace();
        let made: Vec<WorkspaceItem> = (0..desktop.workspace_count().min(MAX_WORKSPACES))
            .map(|index| {
                let name = filled(
                    &messages::text(&messages::WORKSPACE),
                    &[(u64::from(index) + 1).to_string()],
                );
                WorkspaceItem::new(index, &name, index == active)
            })
            .collect();
        self.imp().workspaces.remove_all();
        self.imp().workspaces.extend_from_slice(&made);
        drop(desktop);
        self.strip_changed();
    }

    /// The strip shown or hidden: shown for more than two workspaces, or
    /// while a window is dragged in the overview, as gnome-shell shows its
    /// thumbnails for a window's drag (`workspaceThumbnail.js`
    /// `_onDragBegin`, 51.0); and hidden while a search shows its results
    /// in the windows' place, as gnome-shell's `ControlsManager` hides its
    /// thumbnails for the search (`overviewControls.js:549`, main at
    /// 119761e5).
    fn strip_changed(&self) {
        let imp = self.imp();
        let desktop = imp.desktop.borrow();
        let shown = (workspaces::strip_shown(desktop.workspace_count())
            || desktop.window_dragged())
            && !imp.searching.get();
        drop(desktop);
        if imp.strip_shown.replace(shown) != shown {
            self.notify_strip_shown();
        }
    }

    /// The captions made again: one for each window the compositor says
    /// the overview shows, with its slot's width, from its opening until
    /// its leaving has ended; none while it is closed, so that nothing is
    /// drawn for a window nobody sees in it.
    fn captions_changed(&self) {
        let imp = self.imp();
        let desktop = imp.desktop.borrow();
        let installed = imp.installed.borrow();
        let made: Vec<CaptionItem> = desktop
            .captions()
            .iter()
            .filter_map(|(window, width)| Some((*window, *width, desktop.windows().get(window)?)))
            .map(|(window, width, shown)| {
                let id = format!("{}.desktop", shown.app_id);
                let known = installed.iter().find(|known| known.app.id == id);
                // A window of no title is captioned by its app's name, as
                // gnome-shell's `_getCaption` does (`windowPreview.js`).
                let title = if shown.title.is_empty() {
                    known.map_or("", |known| known.app.name.as_str())
                } else {
                    shown.title.as_str()
                };
                CaptionItem::new(window, title, &icon(&installed, &id), width)
            })
            .collect();
        // One change of the list: removed and added apart, every caption
        // would be said gone and handed again between them.
        imp.captions.splice(0, imp.captions.n_items(), &made);
    }

    /// The close dialog made again: shown over the window the compositor
    /// told, its title the window's app by its name -- the installed app's,
    /// else the window's title, else its identifier, as gnome-shell's
    /// window tracker names a window without an app by its title.
    fn close_dialog_changed(&self) {
        let imp = self.imp();
        let (window, name) = {
            let desktop = imp.desktop.borrow();
            let installed = imp.installed.borrow();
            match desktop.close_dialog() {
                Some((window, shown)) => {
                    let id = format!("{}.desktop", shown.app_id);
                    let name = installed
                        .iter()
                        .find(|known| known.app.id == id)
                        .map(|known| known.app.name.clone())
                        .or_else(|| (!shown.title.is_empty()).then(|| shown.title.clone()))
                        .unwrap_or_else(|| shown.app_id.clone());
                    (window, name)
                }
                None => (0, String::new()),
            }
        };
        imp.close_dialog.set(window);
        let title = if window == 0 {
            String::new()
        } else {
            filled(&messages::text(&messages::NOT_RESPONDING), &[name])
        };
        if imp.close_dialog_title.replace(title.clone()) != title {
            self.notify_close_dialog_title();
        }
        let shown = window != 0;
        if imp.close_dialog_shown.replace(shown) != shown {
            self.notify_close_dialog_shown();
        }
    }

    /// The switcher's entries and choice made again: an app's by its
    /// installed name, else its identifier; a program's -- a window of no
    /// app -- by its window's own title, which proves nothing, under the
    /// neutral program's icon, as the dock shows it.
    fn switcher_changed(&self) {
        let imp = self.imp();
        let desktop = imp.desktop.borrow();
        let installed = imp.installed.borrow();
        let made: Vec<AppItem> = desktop
            .switcher()
            .into_iter()
            .map(|entry| {
                if entry.app_id.is_empty() {
                    let id = format!("window:{}", entry.window);
                    return AppItem::new(&id, &entry.title, &icon(&installed, &id));
                }
                let id = format!("{}.desktop", entry.app_id);
                let name = installed
                    .iter()
                    .find(|known| known.app.id == id)
                    .map_or(entry.app_id.clone(), |known| known.app.name.clone());
                AppItem::new(&id, &name, &icon(&installed, &id))
            })
            .collect();
        let chosen = desktop.chosen();
        let name = chosen
            .and_then(|chosen| made.get(chosen))
            .map_or_default(AppItem::name);
        imp.switcher.remove_all();
        imp.switcher.extend_from_slice(&made);
        let position = chosen
            .and_then(|chosen| u32::try_from(chosen).ok())
            .unwrap_or(gtk::INVALID_LIST_POSITION);
        if imp.chosen.replace(position) != position {
            self.notify_chosen();
        }
        if imp.chosen_name.replace(name.clone()) != name {
            self.notify_chosen_name();
        }
    }
}

/// The most workspaces shown: GNOME's dynamic workspaces seldom pass a
/// handful, and a strip of more has no room.
const MAX_WORKSPACES: u32 = 36;

/// The icon of the app `id` among those installed, or the fallback.
fn icon(installed: &[Installed], id: &str) -> gio::Icon {
    installed
        .iter()
        .find(|known| known.app.id == id)
        .map_or_else(|| icon_of(None), |known| known.icon.clone())
}

#[cfg(test)]
mod tests {
    use glib::subclass::prelude::*;

    use super::State;

    #[test]
    fn the_state_is_said_by_what_it_was_told() {
        let state = State::new();
        let said = format!("{:?}", state.imp());
        assert!(
            said.starts_with("State { overview: false, desktop: "),
            "{said}"
        );
        assert!(said.ends_with(".. }"), "{said}");
    }
}
