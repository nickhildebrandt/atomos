// SPDX-License-Identifier: GPL-3.0-or-later

//! The Clocks as a provider of the shell (decision 0262), at the
//! application's object path on the session bus, as their desktop entry
//! declares (`Implements=`):
//!
//! - **live items** (`de.ts13.atomos.DesktopShell.LiveItems1`): every stopwatch
//!   that runs or holds a count. A running one's item says the moment on
//!   the boot clock its count would have been nought, and the shell counts
//!   up from it by itself; a paused one's what it holds. Its buttons are
//!   the application's actions, each taking the stopwatch's identifier:
//!   Pause while it runs, Start and Reset while it is paused
//!   ([`PAUSE_ACTION`], [`START_ACTION`], [`RESET_ACTION`]). It carries
//!   the label colour the person gave the stopwatch, where they gave one
//!   (decision 0267), as its row is marked. The timers and the alarms are
//!   their alarm service's, which says them itself.
//! - **date-menu entries** (`de.ts13.atomos.DesktopShell.DateMenu1`): the world
//!   clocks the settings keep, each its place's name and zone, whose time
//!   the shell shows. They are read from the settings, not the window, so
//!   that the bus, starting the Clocks without one for the shell, finds
//!   them.
//!
//! **A running stopwatch keeps the Clocks on the bus**: while one runs,
//! closing the window hides it rather than destroying it, so that the
//! application and its stopwatches stay -- and the shell's item with them
//! -- and the next activation shows the window as it was.

use std::cell::{OnceCell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_clocks_interface::messages::{PAUSE, RESET, START};
use atomos_clocks_model::stopwatch::State;
use atomos_desktop_kit::carried;
use atomos_gettext::Message;
use atomos_journal::message::clocks::{CLOCKS_SHELL_LISTS_NOT_SERVED, CLOCKS_SHELL_NOT_TOLD};
use atomos_journal::{Journal, Priority};
use atomos_palette::Accent;
use atomos_shell_interface::interface::Interface;
use atomos_shell_interface::serving::List;
use atomos_shell_model::provided::{self, Action, Button, Item, Time};

use crate::messages::{self, translated};
use crate::places;
use crate::settings::keys;
use crate::stopwatch_item::StopwatchItem;
use crate::window::Window;

/// The application's action that pauses a stopwatch, by its identifier.
pub const PAUSE_ACTION: &str = "pause-stopwatch";

/// The application's action that starts a paused stopwatch again, by its
/// identifier.
pub const START_ACTION: &str = "start-stopwatch";

/// The application's action that resets a paused stopwatch, by its
/// identifier.
pub const RESET_ACTION: &str = "reset-stopwatch";

/// The themed icon of a stopwatch's item, the stopwatch page's.
pub const STOPWATCH_ICON: &str = "stopwatch-symbolic";

/// The themed icon of a world clock's entry, the world page's.
pub const WORLD_ICON: &str = "globe-symbolic";

/// A list served at a path, each change said by `ItemsChanged` on the
/// connection: atomos-dbus's messages GDBus carries ([`carried`]).
#[derive(Debug)]
struct Served {
    /// The list.
    list: Rc<RefCell<List>>,
    /// The connection it is served on.
    connection: gio::DBusConnection,
    /// Its registration, withdrawn as it is dropped.
    _registration: carried::Served,
}

impl Served {
    /// `interface`'s list, empty, served at `path` on `connection`.
    fn on(
        connection: &gio::DBusConnection,
        path: &str,
        interface: Interface,
    ) -> Result<Self, carried::Error> {
        let list = Rc::new(RefCell::new(List::new(interface, path)));
        let served = carried::serve(connection, path, Rc::new(interface.object()?), list.clone())?;
        Ok(Self {
            list,
            connection: connection.clone(),
            _registration: served,
        })
    }

    /// The items served.
    fn items(&self) -> Vec<Item> {
        self.list.borrow().items().to_vec()
    }

    /// Serves `items` from now on: said whole where they changed, and
    /// whether they did.
    fn set(&self, items: Vec<Item>) -> Result<bool, carried::Error> {
        let said = self.list.borrow_mut().set(items)?;
        match said {
            Some(said) => carried::send(&self.connection, &said).map(|()| true),
            None => Ok(false),
        }
    }
}

/// What the Clocks serve the shell.
#[derive(Debug)]
pub struct Provider {
    /// The live items.
    live: Served,
    /// The date menu's entries.
    entries: Served,
    /// The settings the world clocks are followed in, kept while the
    /// provider is: GSettings says no change of a settings object gone.
    watched: OnceCell<gio::Settings>,
}

impl Provider {
    /// Serves both lists at `path` on `connection`, with nothing in them.
    ///
    /// # Errors
    ///
    /// [`carried::Error`], where either could not be served.
    pub fn on(connection: &gio::DBusConnection, path: &str) -> Result<Self, carried::Error> {
        Ok(Self {
            live: Served::on(connection, path, Interface::LiveItems)?,
            entries: Served::on(connection, path, Interface::DateMenu)?,
            watched: OnceCell::new(),
        })
    }

    /// The live items served.
    #[must_use]
    pub fn live_items(&self) -> Vec<Item> {
        self.live.items()
    }

    /// The date menu's entries served.
    #[must_use]
    pub fn entries(&self) -> Vec<Item> {
        self.entries.items()
    }

    /// Says the live items of the stopwatches of `windows`, the first
    /// window's first.
    pub fn stopwatches_changed(&self, windows: &[Window]) {
        let items: Vec<Item> = windows
            .iter()
            .flat_map(|window| window.stopwatch().stopwatches())
            .filter_map(|stopwatch| stopwatch_item(&stopwatch))
            .take(provided::ITEMS)
            .collect();
        told(
            &mut atomos_journal::Process,
            self.live.set(items),
            "the stopwatches could not be said to the desktop shell",
        );
    }

    /// Says the date menu's entries of the world clocks `identifiers`.
    pub fn world_changed(&self, identifiers: &glib::StrV) {
        let identifiers: Vec<String> = identifiers.iter().map(ToString::to_string).collect();
        told(
            &mut atomos_journal::Process,
            self.entries.set(world_items(&identifiers)),
            "the world clocks could not be said to the desktop shell",
        );
    }
}

/// Serves the Clocks' lists on `connection` at `path`, the application's
/// -- what the application serves as it registers on the bus, before its
/// connection is its own to ask for (`program::on_registration`) -- the
/// world clocks read from `settings`, the launch's, and followed, the
/// stopwatches of every window the application holds followed: the
/// provider; none where the lists could not be served, which the journal
/// says.
#[must_use]
pub fn provided_on(
    application: &adw::Application,
    connection: &gio::DBusConnection,
    path: &str,
    settings: &gio::Settings,
) -> Option<Rc<Provider>> {
    let provider = Rc::new(
        Provider::on(connection, path)
            .inspect_err(|error| {
                atomos_journal::say(
                    Priority::Error,
                    &CLOCKS_SHELL_LISTS_NOT_SERVED,
                    format_args!(
                        "the Clocks could not be served to the desktop shell: {}",
                        atomos_desktop_kit::journal::said(error)
                    ),
                );
            })
            .ok()?,
    );
    provider.world_changed(&settings.strv(keys::WORLD_CLOCKS));
    settings.connect_changed(
        Some(keys::WORLD_CLOCKS),
        glib::clone!(
            #[strong]
            provider,
            move |settings, key| provider.world_changed(&settings.strv(key))
        ),
    );
    let _ = provider.watched.set(settings.clone());
    application.connect_window_added(glib::clone!(
        #[strong]
        provider,
        move |application, window| {
            if let Some(window) = window.downcast_ref::<Window>() {
                let held = application.downgrade();
                window.stopwatch().connect_stopwatches_changed(glib::clone!(
                    #[strong]
                    provider,
                    move |_| {
                        if let Some(application) = held.upgrade() {
                            followed(&provider, &application);
                        }
                    }
                ));
                followed(&provider, application);
            }
        }
    ));
    application.connect_window_removed(glib::clone!(
        #[strong]
        provider,
        move |application, _| provider.stopwatches_changed(&windows_of(application))
    ));
    Some(provider)
}

/// A window's stopwatches changed: all are said anew. A window hides when it
/// is closed (its template's `hide-on-close`), so that the application, and
/// a running stopwatch's item, stay until the person quits.
fn followed(provider: &Provider, application: &adw::Application) {
    provider.stopwatches_changed(&windows_of(application));
}

/// The Clocks windows of `application`.
fn windows_of(application: &adw::Application) -> Vec<Window> {
    application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<Window>().ok())
        .collect()
}

/// The live item of `stopwatch`, where it runs or holds a count; none
/// where it is reset, or the kernel would not say the time since boot.
#[must_use]
pub fn stopwatch_item(stopwatch: &StopwatchItem) -> Option<Item> {
    let id = stopwatch.identifier();
    let (time, buttons) = match stopwatch.state() {
        State::Running => (
            Time::CountsUpFrom(stopwatch.counted_from()?),
            vec![button(PAUSE, PAUSE_ACTION, &id)],
        ),
        State::Stopped => (
            Time::StandsAt(nanoseconds(stopwatch.elapsed()?)),
            vec![
                button(START, START_ACTION, &id),
                button(RESET, RESET_ACTION, &id),
            ],
        ),
        State::Reset => return None,
    };
    Some(Item {
        id: format!("stopwatch-{id}"),
        title: stopwatch.title(),
        icon: Some(STOPWATCH_ICON.to_owned()),
        time: Some(time),
        colour: Accent::of_word(&stopwatch.colour()),
        buttons,
        ..Item::default()
    })
}

/// The date menu's entries of the world clocks `identifiers`: each place
/// the table knows, once, titled as its row is -- its name, and its state
/// where the table names one -- with its zone; at most as many as a list
/// holds ([`provided::ITEMS`]).
#[must_use]
pub fn world_items<S: AsRef<str>>(identifiers: &[S]) -> Vec<Item> {
    let mut items: Vec<Item> = Vec::new();
    for identifier in identifiers {
        if items.len() == provided::ITEMS {
            break;
        }
        let Some(place) = places::place(identifier.as_ref()) else {
            continue;
        };
        if items.iter().any(|item| item.id == place.identifier) {
            continue;
        }
        items.push(Item {
            id: place.identifier.to_owned(),
            title: messages::place_title(place),
            icon: Some(WORLD_ICON.to_owned()),
            time: Some(Time::Zone(place.zone.to_owned())),
            ..Item::default()
        });
    }
    items
}

/// A button saying `label` that runs the application's action `action` on
/// the identifier `id`.
fn button(label: Message, action: &str, id: &str) -> Button {
    Button {
        label: translated(label),
        action: Action {
            name: action.to_owned(),
            target: Some(id.to_owned()),
        },
    }
}

/// The nanoseconds of `duration`, as an item says a time; a duration past
/// `i64`'s, some 292 years, at its largest.
fn nanoseconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)
}

/// Says in `journal` that the shell was not told a change, after `what`,
/// where `result` is a failure: one the Clocks only report, which no test
/// makes on a working bus.
#[track_caller]
fn told<E: std::error::Error + 'static>(
    journal: &mut dyn Journal,
    result: Result<bool, E>,
    what: &str,
) {
    if let Err(error) = result {
        journal.say(
            Priority::Warning,
            &CLOCKS_SHELL_NOT_TOLD,
            format_args!("{what}: {}", atomos_desktop_kit::journal::said(&error)),
        );
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::Recording;
    use atomos_journal::message::clocks::CLOCKS_SHELL_NOT_TOLD;

    use super::told;

    /// Equivalence: a change told, or none to tell, says nothing; one not
    /// told is said with what it was and why, as an instance of its
    /// message.
    #[test]
    fn a_change_the_shell_was_not_told_is_said() {
        let mut journal = Recording::default();
        told(
            &mut journal,
            Ok::<bool, glib::Error>(true),
            "the stopwatches",
        );
        told(
            &mut journal,
            Ok::<bool, glib::Error>(false),
            "the stopwatches",
        );
        assert_eq!(journal.said(), Vec::<&str>::new());
        let closed = glib::Error::new(gio::IOErrorEnum::Closed, "The connection is closed");
        told(&mut journal, Err(closed), "the world clocks");
        assert_eq!(journal.said(), [CLOCKS_SHELL_NOT_TOLD.id]);
        assert!(journal.entries[0].text.starts_with("the world clocks"));
        assert!(
            journal.entries[0]
                .text
                .ends_with(": G_IO_ERROR_CLOSED (its text withheld)")
        );
    }
}
