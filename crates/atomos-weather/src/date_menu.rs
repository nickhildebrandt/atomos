// SPDX-License-Identifier: GPL-3.0-or-later

//! The Weather's entry in the shell's date menu (decision 0262):
//! `de.ts13.atomos.DesktopShell.DateMenu1` at the application's path, beside its
//! search provider, which the desktop entry declares by `Implements=`.
//!
//! The entry is the place the Weather shows -- its `shown` setting; with
//! none, the current location while the window knows it, else the first
//! place kept -- named as the search names it, described by the forecast
//! the forecast service holds for it, asked with `Held` alone: the date
//! menu never causes a request to MET. A click on it shows the place in the
//! window (`app.show-place`, the search's own action). Where nothing is
//! kept, there is no entry.
//!
//! GNOME Shell drew the weather itself, from libgweather, told the
//! Weather's places by `org.gnome.Shell.WeatherIntegration`; here the
//! Weather tells the shell what it would show, and the shell reads no
//! settings of the Weather's.
//!
//! The entry is worked out again when a setting it reads changes, when a
//! window's report changes -- a forecast fetched, the current location
//! found -- and when a window opens or closes; each time the service's
//! answer is waited for, and an answer overtaken by a later one is
//! dropped. The entry lives as long as the application: the handlers that
//! work it out again hold it.

use std::cell::Cell;
use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::carried;
use atomos_journal::Priority;
use atomos_journal::message::weather::{
    WEATHER_DATE_MENU_NOT_SERVED, WEATHER_DATE_MENU_NOT_UPDATED,
};
use atomos_shell_interface::interface::Interface;
use atomos_shell_interface::serving::List;
use atomos_shell_model::provided::{Action, Item};
use atomos_weather_model::kept::Kept;
use atomos_weather_model::search::{self, Found};
use atomos_weather_model::text::Text;

use crate::application::{Sources, open_window};
use crate::locale;
use crate::messages;
use crate::search_provider::{OBJECT, Places, Wanted, held};
use crate::settings::{SCHEMA, keys};
use crate::window::{Location, Window};

/// The action a click on the entry runs: the search's own, which shows a
/// result's place.
pub const SHOW_PLACE: &str = "show-place";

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

/// The Weather's date-menu entry, served.
#[derive(Debug)]
pub struct DateMenu {
    /// The list, at [`OBJECT`].
    served: Served,
    /// The application, whose window knows the current location.
    application: adw::Application,
    /// The forecast service and the time.
    sources: Sources,
    /// The settings and the table of places.
    places: Places,
    /// How many times the entry was asked for: an answer of an earlier
    /// asking is dropped.
    asked: Cell<u64>,
}

/// Serves the entry on `connection`, `application`'s, and works it out:
/// none where the application is on no bus, as a test's may be, and none
/// where it could not be served, which the journal says.
#[must_use]
pub fn registered(
    connection: Option<&gio::DBusConnection>,
    application: &adw::Application,
    sources: &Sources,
    places: Places,
) -> Option<Rc<DateMenu>> {
    DateMenu::on(connection?, application, sources, places)
        .inspect_err(|error| {
            atomos_journal::say(
                Priority::Error,
                &WEATHER_DATE_MENU_NOT_SERVED,
                format_args!(
                    "the date menu's entry could not be served: {}",
                    atomos_desktop_kit::journal::said(error)
                ),
            );
        })
        .ok()
}

impl DateMenu {
    /// Serves the entry at [`OBJECT`] on `connection`, follows what it is
    /// worked out from, and works it out.
    ///
    /// # Errors
    ///
    /// [`carried::Error`], where the object serves the interface already.
    pub fn on(
        connection: &gio::DBusConnection,
        application: &adw::Application,
        sources: &Sources,
        places: Places,
    ) -> Result<Rc<Self>, carried::Error> {
        let menu = Rc::new(Self {
            served: Served::on(connection, OBJECT, Interface::DateMenu)?,
            application: application.clone(),
            sources: sources.clone(),
            places,
            asked: Cell::new(0),
        });
        for key in [keys::PLACES, keys::SHOWN, keys::AUTOMATIC_LOCATION] {
            let followed = menu.clone();
            menu.places
                .settings
                .connect_changed(Some(key), move |_, _| followed.refresh());
        }
        let followed = menu.clone();
        application.connect_window_added(move |_, window| {
            if let Some(window) = window.downcast_ref::<Window>() {
                let reported = followed.clone();
                window.connect_report_notify(move |_| reported.refresh());
                // The current location found, or lost: its row says so.
                let located = followed.clone();
                window
                    .current_location()
                    .connect_description_notify(move |_| located.refresh());
            }
            followed.refresh();
        });
        let followed = menu.clone();
        application.connect_window_removed(move |_, _| followed.refresh());
        menu.refresh();
        Ok(menu)
    }

    /// The entries served now.
    #[must_use]
    pub fn items(&self) -> Vec<Item> {
        self.served.items()
    }

    /// Works the entry out again: at once where there is none, else once
    /// the service has answered for its place.
    pub fn refresh(self: &Rc<Self>) {
        let asking = self.asked.get() + 1;
        self.asked.set(asking);
        let Some(wanted) = self.wanted() else {
            self.serve(Vec::new());
            return;
        };
        let menu = self.clone();
        glib::spawn_future_local(async move {
            let forecast = held(&menu.sources, vec![wanted.at])
                .await
                .into_iter()
                .next()
                .flatten();
            if menu.asked.get() != asking {
                // A later asking's answer serves instead.
                return;
            }
            let described = forecast.as_ref().and_then(|forecast| {
                search::description(forecast, menu.sources.clock.now(), locale::units())
            });
            menu.serve(vec![entry(wanted, described.as_ref())]);
        });
    }

    /// The place the entry is of, where there is one: none where the table
    /// of places could not be read, which the search provider says when it
    /// is asked.
    fn wanted(&self) -> Option<Wanted> {
        let settings = &self.places.settings;
        let table = (self.places.table)()?;
        let located = settings
            .boolean(keys::AUTOMATIC_LOCATION)
            .then(|| open_window(&self.application))
            .flatten()
            .and_then(|window| match window.location() {
                Location::Located(at, city) => Some((at, city)),
                Location::Off | Location::Locating | Location::Unavailable => None,
            });
        let shown = settings.string(keys::SHOWN);
        let found = if !shown.is_empty() {
            Found::Place(shown.to_string())
        } else if located.is_some() {
            Found::Current
        } else {
            let setting: Vec<String> = settings
                .strv(keys::PLACES)
                .iter()
                .map(ToString::to_string)
                .collect();
            Found::Place(
                Kept::of(&setting, table)
                    .kept
                    .identifiers()
                    .first()?
                    .clone(),
            )
        };
        Some(Wanted::of(found.word(), Some(table), located))
    }

    /// Serves `items`; where the shell could not be told, the journal says
    /// so, and `GetItems` answers them all the same.
    fn serve(&self, items: Vec<Item>) {
        if let Err(error) = self.served.set(items) {
            atomos_journal::say(
                Priority::Warning,
                &WEATHER_DATE_MENU_NOT_UPDATED,
                format_args!(
                    "the date menu's entry could not be said: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
        }
    }
}

/// The entry of `wanted`, described by the forecast held where there is
/// one: its text and its condition's picture; a place without one held
/// shows the Weather's own picture, as its search result does.
fn entry(wanted: Wanted, described: Option<&(Text, &'static str)>) -> Item {
    Item {
        action: Some(Action {
            name: SHOW_PLACE.to_owned(),
            target: Some(wanted.word.clone()),
        }),
        icon: Some(described.map_or(SCHEMA.word(), |(_, icon)| icon).to_owned()),
        subtitle: described.map(|(text, _)| messages::text(text)),
        title: wanted.name,
        id: wanted.word,
        ..Item::default()
    }
}
