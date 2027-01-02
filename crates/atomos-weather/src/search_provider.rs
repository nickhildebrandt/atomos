// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider: `org.gnome.Shell.SearchProvider2` (version 2),
//! which the shell's search asks for the places kept and the current
//! location (GNOME Weather 50.0's `WeatherSearchProvider`,
//! `src/service/searchProvider.ts`; decision 0206 point 8).
//!
//! Upstream served it from a second process, `org.gnome.Weather.
//! BackgroundService`, which fetched the weather of every kept place for
//! each search; here the application serves it itself, from the moment it
//! registers on the bus -- the bus starts it for the shell's call, as it
//! starts every app (decision 0239) -- and a result's description is the
//! forecast the service holds, asked with `Held`, never `Forecast`:
//! nothing leaves the machine while a person types. Every description of
//! a call is waited for `Held`'s deadline ([`forecasts::deadline`]) at most,
//! together; a place without a forecast held is named without one. The
//! matching is the engine's ([`atomos_weather_model::search`]), each
//! result named by what it is (gw#209, gw#539, gw#110: upstream named them
//! by an index).
//!
//! The application holds itself while it answers a call, so that a
//! service-only instance does not end in the middle of one, and ends its
//! inactivity timeout after the last ([`crate::application::INACTIVITY`]).

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Instant;

use adw::prelude::*;
use atomos_dbus::served::Failure;
use atomos_dbus::specified::FAILED;
use atomos_desktop_kit::carried;
use atomos_forecasts_interface::call::Method;
use atomos_places::{Coordinates, Place, Table};
use atomos_shell_interface::search::{
    self as interface, Activate, Answer, Call, Initial, Launch, Metas, Owed, Subsearch,
};
use atomos_shell_model::provided::Meta;
use atomos_weather_model::forecast::Forecast;
use atomos_weather_model::kept::Kept;
use atomos_weather_model::search::{self, Candidate, Found, Searched};

use crate::application::{Sources, open_window};
use crate::forecasts::{self, Service};
use crate::locale;
use crate::messages::{self, translated};
use crate::places;
use crate::settings::{SCHEMA, keys};
use crate::window::Location;

/// The provider's object: the application's own path, where its
/// `org.freedesktop.Application` is, as the Desktop Entry Specification
/// asks of an interface the desktop entry declares by `Implements=`
/// (decision 0262). The date menu's entry is served there too
/// ([`crate::date_menu`]).
pub const OBJECT: &str = atomos_namespace::reverse_domain_path!("Weather");

/// What the provider answers from: the Weather's settings, the launch's,
/// which hold the places kept, and the table the places are found in. The
/// table may not read; a call then answers
/// `org.freedesktop.DBus.Error.Failed`, saying so.
#[derive(Debug, Clone)]
pub struct Places {
    /// The settings.
    pub settings: gio::Settings,
    /// The table, read the first time a call asks for it -- after the
    /// window's first frame (R16.2) -- or none where it does not read:
    /// [`places::table`] in the program.
    pub table: fn() -> Option<&'static Table>,
}

impl Places {
    /// The program's, on `settings`, the launch's: the table compiled in.
    #[must_use]
    pub fn of(settings: &gio::Settings) -> Self {
        Self {
            settings: settings.clone(),
            table: places::table,
        }
    }
}

/// What a call answers where the table of places does not read.
pub const UNREAD: &str = "the table of places could not be read";

/// Serves the search provider on `connection`, `application`'s, and its
/// registration; none where the application is on no bus, as a test's may
/// be, and none where it could not be served, which the journal says.
#[must_use]
pub fn registered(
    connection: Option<&gio::DBusConnection>,
    application: &adw::Application,
    sources: &Sources,
    places: Places,
) -> Option<carried::Served> {
    register(connection?, application, sources, places)
        .inspect_err(|error| {
            atomos_journal::desktop::search_provider_not_served(
                &mut atomos_journal::Process,
                format_args!(
                    "the search provider could not be served: {}",
                    atomos_desktop_kit::journal::said(error)
                ),
            );
        })
        .ok()
}

/// Serves the search provider at [`OBJECT`] on `connection`, the places
/// kept read from `places` at each call: each call read by the
/// interface's one description and answered in its own time, off the
/// call ([`interface::Provider`]), by atomos-dbus's messages GDBus
/// carries ([`carried`]).
///
/// # Errors
///
/// [`carried::Error`], where the object is served already.
pub fn register(
    connection: &gio::DBusConnection,
    application: &adw::Application,
    sources: &Sources,
    places: Places,
) -> Result<carried::Served, carried::Error> {
    let (application, sources, sending) =
        (application.clone(), sources.clone(), connection.clone());
    let provider = interface::Provider::new(move |call, owed: Owed| {
        let (application, sources, places, sending) = (
            application.clone(),
            sources.clone(),
            places.clone(),
            sending.clone(),
        );
        glib::spawn_future_local(async move {
            let _held = application.hold();
            let answer = answered(&application, &sources, &places, call).await;
            // Nothing is sent where no answer is owed (the call expected none).
            let owed = owed.answered(answer).ok().flatten();
            let _ = owed.map(|message| carried::send(&sending, &message));
        });
    });
    carried::serve(
        connection,
        OBJECT,
        Rc::new(interface::object()?),
        Rc::new(RefCell::new(provider)),
    )
}

/// The answer to `call`.
async fn answered(
    application: &adw::Application,
    sources: &Sources,
    places: &Places,
    call: Call,
) -> Result<Answer, Failure> {
    match call {
        Call::Initial(Initial { terms }) => {
            let results = searched(application, places, &|searched| {
                searched
                    .results(&terms, &messages::place_name)
                    .iter()
                    .map(Found::word)
                    .collect::<Vec<String>>()
            })?;
            Ok(Answer::Results(results))
        }
        Call::Subsearch(Subsearch { previous, terms }) => {
            let results = searched(application, places, &|searched| {
                searched.subsearch(&previous, &terms, &messages::place_name)
            })?;
            Ok(Answer::Results(results))
        }
        Call::Metas(Metas { identifiers }) => {
            let table = (places.table)();
            let located = open_window(application).and_then(|window| match window.location() {
                Location::Located(at, city) => Some((at, city)),
                Location::Off | Location::Locating | Location::Unavailable => None,
            });
            let wanted = identifiers
                .into_iter()
                .map(|word| Wanted::of(word, table, located))
                .collect();
            Ok(Answer::Metas(metas(sources, wanted).await))
        }
        Call::Activate(Activate { identifier, .. }) => {
            application.activate_action("show-place", Some(&identifier.to_variant()));
            Ok(Answer::Done)
        }
        Call::Launch(Launch { terms, .. }) => {
            application.activate_action("show-search", Some(&terms.join(" ").to_variant()));
            Ok(Answer::Done)
        }
    }
}

/// What `search` makes of the places kept and the current location's
/// city, as `places`' settings hold them now.
///
/// # Errors
///
/// `org.freedesktop.DBus.Error.Failed`, saying why, where the table does
/// not read.
fn searched<T>(
    application: &adw::Application,
    places: &Places,
    search: &dyn Fn(&Searched<'_>) -> T,
) -> Result<T, Failure> {
    let failed = |message: &str| Failure::new(FAILED, message);
    let settings = &places.settings;
    let table = (places.table)().ok_or_else(|| failed(UNREAD))?;
    let setting: Vec<String> = settings
        .strv(keys::PLACES)
        .iter()
        .map(ToString::to_string)
        .collect();
    let kept = Kept::of(&setting, table).kept;
    let current = settings
        .boolean(keys::AUTOMATIC_LOCATION)
        .then(|| open_window(application).and_then(|window| window.located_city()))
        .flatten();
    let candidates: Vec<Candidate<'_>> = current
        .map(|place| Candidate {
            current: true,
            place,
        })
        .into_iter()
        .chain(kept.identifiers().iter().filter_map(|identifier| {
            Some(Candidate {
                current: false,
                place: table.find(identifier)?,
            })
        }))
        .collect();
    let shown = settings.string(keys::SHOWN);
    let shown = if shown.is_empty() {
        current.map(|_| Found::Current)
    } else {
        Some(Found::Place(shown.to_string()))
    };
    let keywords: Vec<String> = translated(messages::KEYWORDS)
        .split(';')
        .filter(|keyword| !keyword.is_empty())
        .map(str::to_owned)
        .collect();
    Ok(search(&Searched {
        candidates,
        shown,
        keywords: &keywords,
    }))
}

/// A result whose meta the shell asks for: its identifier, its name, and
/// where its forecast is held.
#[derive(Debug, Clone, PartialEq)]
pub struct Wanted {
    /// The result's identifier, as the shell asks for it.
    pub word: String,
    /// Its name.
    pub name: String,
    /// The position the service holds its forecast for: a place's own, or
    /// the current location's as the portal said it -- kept in memory by
    /// the window, never on disk -- not its nearest city's, which lies in
    /// another cell; none where there is none.
    pub at: Option<Coordinates>,
}

impl Wanted {
    /// The result `word` names: a place of `table`, or the current location
    /// `located` -- its position and nearest city -- where it is known. The
    /// shell takes a meta for every identifier it asks for or none at all,
    /// so a result that no longer resolves is still named: the current
    /// location by "Current Location", a place by its identifier, anything
    /// else by its word.
    #[must_use]
    pub fn of(
        word: String,
        table: Option<&Table>,
        located: Option<(Coordinates, Option<&Place>)>,
    ) -> Self {
        let (name, at) = match word.parse::<Found>() {
            Ok(Found::Current) => (
                located.and_then(|(_, city)| city).map_or_else(
                    || translated(messages::CURRENT_LOCATION),
                    |city| messages::text(&search::name(city)),
                ),
                located.map(|(at, _)| at),
            ),
            Ok(Found::Place(identifier)) => match table.and_then(|table| table.find(&identifier)) {
                Some(place) => (messages::text(&search::name(place)), place.coordinates),
                None => (identifier, None),
            },
            Err(_) => (word.clone(), None),
        };
        Self { word, name, at }
    }
}

/// The metas of `wanted`, one for each in its order: its name, and the
/// forecast the service holds for it as its description and picture,
/// waited for `Held`'s deadline at most together.
async fn metas(sources: &Sources, wanted: Vec<Wanted>) -> Vec<Meta> {
    let held = held(sources, wanted.iter().map(|wanted| wanted.at).collect()).await;
    let now = sources.clock.now();
    let units = locale::units();
    wanted
        .into_iter()
        .zip(held.into_iter().chain(std::iter::repeat(None)))
        .map(|(Wanted { word, name, .. }, forecast)| {
            let described = forecast
                .as_ref()
                .and_then(|forecast| search::description(forecast, now, units));
            // A place without a forecast held shows the Weather's own
            // picture, as upstream's did.
            let icon = described.as_ref().map_or(SCHEMA.word(), |(_, icon)| icon);
            Meta {
                id: word,
                name,
                description: described.as_ref().map(|(text, _)| messages::text(text)),
                icon: Some(icon.to_owned()),
            }
        })
        .collect()
}

/// The forecast the service holds for each of `positions`, in its order --
/// none for a position that is none or whose forecast is not held --
/// asked with `Held` alone, never `Forecast`, and waited for `Held`'s
/// deadline at most, together: what a search's descriptions and the date
/// menu's entry say.
pub async fn held(sources: &Sources, positions: Vec<Option<Coordinates>>) -> Vec<Option<Forecast>> {
    let service: Service = sources.forecasts.clone();
    let deadline = Instant::now() + forecasts::deadline(Method::Held);
    gio::spawn_blocking(move || {
        positions
            .into_iter()
            .map(|at| service.ask(Method::Held, at?, deadline).ok())
            .collect()
    })
    .await
    .unwrap_or_default()
}
