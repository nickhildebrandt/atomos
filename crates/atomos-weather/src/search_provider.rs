// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider: `org.gnome.Shell.SearchProvider2` (version 2),
//! which the shell's search asks for the places kept and the current
//! location (GNOME Weather 50.0's `WeatherSearchProvider`,
//! `src/service/searchProvider.ts`; decision 0206 point 8).
//!
//! Upstream served it from a second process, `org.gnome.Weather.
//! BackgroundService`, which fetched the weather of every kept place for
//! each search; here the application serves it itself, from the moment it
//! starts -- the shell starts it with `--gapplication-service` -- and a
//! result's description is the forecast the service holds, asked with
//! `Held`, never `Forecast`: nothing leaves the machine while a person
//! types. Every description of a call is waited for `Held`'s deadline
//! ([`Method::deadline`]) at most, together; a place without a forecast held is named without one.
//! The matching is the engine's ([`atomos_weather_model::search`]), each
//! result named by what it is (gw#209, gw#539, gw#110: upstream named them
//! by an index).
//!
//! The application holds itself while it answers a call, so that a
//! service-only instance does not end in the middle of one, and ends its
//! inactivity timeout after the last ([`crate::application::INACTIVITY`]).

use std::collections::HashMap;
use std::time::Instant;

use adw::prelude::*;
use atomos_desktop_kit::settings;
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_SEARCH_PROVIDER_NOT_SERVED;
use atomos_places::{Coordinates, Place, Table};
use atomos_weather_model::forecast::Forecast;
use atomos_weather_model::kept::Kept;
use atomos_weather_model::search::{self, Candidate, Found, Searched};
use gio::prelude::DBusMethodCall;

use crate::application::{Sources, open_window};
use crate::forecasts::{Method, Service};
use crate::locale;
use crate::messages::{self, translated};
use crate::places;
use crate::settings::{SCHEMA, keys};
use crate::window::Location;

/// The interface.
pub const INTERFACE: &str = "org.gnome.Shell.SearchProvider2";

/// The provider's object: the application's own path, where its
/// `org.freedesktop.Application` is, as the Desktop Entry Specification
/// asks of an interface the desktop entry declares by `Implements=`
/// (decision 0262). The date menu's entry is served there too
/// ([`crate::date_menu`]).
pub const OBJECT: &str = "/de/ts13/atomos/Weather";

/// The interface's introspection, GNOME Shell's
/// `data/dbus-interfaces/org.gnome.Shell.SearchProvider2.xml`.
pub const INTROSPECTION: &str = r#"<node>
  <interface name="org.gnome.Shell.SearchProvider2">
    <method name="GetInitialResultSet">
      <arg type="as" name="terms" direction="in"/>
      <arg type="as" name="results" direction="out"/>
    </method>
    <method name="GetSubsearchResultSet">
      <arg type="as" name="previous_results" direction="in"/>
      <arg type="as" name="terms" direction="in"/>
      <arg type="as" name="results" direction="out"/>
    </method>
    <method name="GetResultMetas">
      <arg type="as" name="identifiers" direction="in"/>
      <arg type="aa{sv}" name="metas" direction="out"/>
    </method>
    <method name="ActivateResult">
      <arg type="s" name="identifier" direction="in"/>
      <arg type="as" name="terms" direction="in"/>
      <arg type="u" name="timestamp" direction="in"/>
    </method>
    <method name="LaunchSearch">
      <arg type="as" name="terms" direction="in"/>
      <arg type="u" name="timestamp" direction="in"/>
    </method>
  </interface>
</node>"#;

/// `GetInitialResultSet`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq, glib::Variant)]
pub struct Initial {
    /// The query's terms.
    pub terms: Vec<String>,
}

/// `GetSubsearchResultSet`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq, glib::Variant)]
pub struct Subsearch {
    /// The results of the wider query.
    pub previous: Vec<String>,
    /// The narrower query's terms.
    pub terms: Vec<String>,
}

/// `GetResultMetas`' arguments.
#[derive(Debug, Clone, PartialEq, Eq, glib::Variant)]
pub struct Metas {
    /// The results to describe.
    pub identifiers: Vec<String>,
}

/// `ActivateResult`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq, glib::Variant)]
pub struct Activate {
    /// The result.
    pub identifier: String,
    /// The query's terms.
    pub terms: Vec<String>,
    /// The time of the person's action.
    pub timestamp: u32,
}

/// `LaunchSearch`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq, glib::Variant)]
pub struct Launch {
    /// The query's terms.
    pub terms: Vec<String>,
    /// The time of the person's action.
    pub timestamp: u32,
}

/// A call of the interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// `GetInitialResultSet`.
    Initial(Initial),
    /// `GetSubsearchResultSet`.
    Subsearch(Subsearch),
    /// `GetResultMetas`.
    Metas(Metas),
    /// `ActivateResult`.
    Activate(Activate),
    /// `LaunchSearch`.
    Launch(Launch),
}

/// The arguments of `method`, read from `parameters`.
fn arguments<T: FromVariant>(method: &str, parameters: &glib::Variant) -> Result<T, glib::Error> {
    parameters.get::<T>().ok_or_else(|| {
        glib::Error::new(
            gio::DBusError::InvalidArgs,
            &format!(
                "{method} takes {}, not {}",
                T::static_variant_type(),
                parameters.type_()
            ),
        )
    })
}

impl DBusMethodCall for Call {
    fn parse_call(
        _object: &str,
        _interface: Option<&str>,
        method: &str,
        parameters: glib::Variant,
    ) -> Result<Self, glib::Error> {
        match method {
            "GetInitialResultSet" => arguments(method, &parameters).map(Self::Initial),
            "GetSubsearchResultSet" => arguments(method, &parameters).map(Self::Subsearch),
            "GetResultMetas" => arguments(method, &parameters).map(Self::Metas),
            "ActivateResult" => arguments(method, &parameters).map(Self::Activate),
            "LaunchSearch" => arguments(method, &parameters).map(Self::Launch),
            _ => Err(glib::Error::new(
                gio::DBusError::UnknownMethod,
                &format!("{INTERFACE} has no method {method}"),
            )),
        }
    }
}

/// What the provider answers from: the Weather's settings, which hold the
/// places kept, and the table the places are found in. Each may be
/// missing; a call then answers `org.freedesktop.DBus.Error.Failed`,
/// saying which.
#[derive(Debug, Clone)]
pub struct Places {
    /// The settings, or why they could not be opened.
    pub settings: Result<gio::Settings, settings::Error>,
    /// The table, read the first time a call asks for it -- after the
    /// window's first frame (R16.2) -- or none where it does not read:
    /// [`places::table`] in the program.
    pub table: fn() -> Option<&'static Table>,
}

impl Places {
    /// The program's: the Weather's settings, and the table compiled in.
    #[must_use]
    pub fn system() -> Self {
        Self {
            settings: settings::open(SCHEMA),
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
) -> Option<gio::RegistrationId> {
    register(connection?, application, sources, places)
        .inspect_err(|error| {
            atomos_journal::say(
                Priority::Error,
                &APP_SEARCH_PROVIDER_NOT_SERVED,
                format_args!(
                    "the search provider could not be served: {}",
                    atomos_error::said(error)
                ),
            );
        })
        .ok()
}

/// The interface's description in the introspection `xml`.
///
/// # Errors
///
/// GIO's, where `xml` does not read, and
/// `org.freedesktop.DBus.Error.UnknownInterface` where it does not
/// describe [`INTERFACE`].
pub fn interface(xml: &str) -> Result<gio::DBusInterfaceInfo, glib::Error> {
    gio::DBusNodeInfo::for_xml(xml)?
        .lookup_interface(INTERFACE)
        .ok_or_else(|| glib::Error::new(gio::DBusError::UnknownInterface, INTERFACE))
}

/// Serves the search provider at [`OBJECT`] on `connection`, the places
/// kept read from `places` at each call.
///
/// # Errors
///
/// GIO's, where the introspection does not read or the object is served
/// already.
pub fn register(
    connection: &gio::DBusConnection,
    application: &adw::Application,
    sources: &Sources,
    places: Places,
) -> Result<gio::RegistrationId, glib::Error> {
    let interface = interface(INTROSPECTION)?;
    // The registration holds the application: both last as long as the
    // process.
    let application = application.clone();
    let sources = sources.clone();
    connection
        .register_object(OBJECT, &interface)
        .typed_method_call::<Call>()
        .invoke_and_return_future_local(move |_, _, call| {
            let (application, sources, places) =
                (application.clone(), sources.clone(), places.clone());
            async move {
                let _held = application.hold();
                answered(&application, &sources, &places, call).await
            }
        })
        .build()
}

/// The answer to `call`.
async fn answered(
    application: &adw::Application,
    sources: &Sources,
    places: &Places,
    call: Call,
) -> Result<Option<glib::Variant>, glib::Error> {
    match call {
        Call::Initial(Initial { terms }) => {
            let results = searched(application, places, &|searched| {
                searched
                    .results(&terms, &messages::place_name)
                    .iter()
                    .map(Found::word)
                    .collect::<Vec<String>>()
            })?;
            Ok(Some((results,).to_variant()))
        }
        Call::Subsearch(Subsearch { previous, terms }) => {
            let results = searched(application, places, &|searched| {
                searched.subsearch(&previous, &terms, &messages::place_name)
            })?;
            Ok(Some((results,).to_variant()))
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
            Ok(Some((metas(sources, wanted).await,).to_variant()))
        }
        Call::Activate(Activate { identifier, .. }) => {
            application.activate_action("show-place", Some(&identifier.to_variant()));
            Ok(None)
        }
        Call::Launch(Launch { terms, .. }) => {
            application.activate_action("show-search", Some(&terms.join(" ").to_variant()));
            Ok(None)
        }
    }
}

/// What `search` makes of the places kept and the current location's
/// city, as `places`' settings hold them now.
///
/// # Errors
///
/// `org.freedesktop.DBus.Error.Failed`, saying why, where the settings
/// could not be opened or the table does not read.
fn searched<T>(
    application: &adw::Application,
    places: &Places,
    search: &dyn Fn(&Searched<'_>) -> T,
) -> Result<T, glib::Error> {
    let failed = |message: &str| glib::Error::new(gio::DBusError::Failed, message);
    let settings = places
        .settings
        .as_ref()
        .map_err(|error| failed(&atomos_error::said(error)))?;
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
async fn metas(sources: &Sources, wanted: Vec<Wanted>) -> Vec<HashMap<String, glib::Variant>> {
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
            let icon = described.as_ref().map_or(SCHEMA, |(_, icon)| icon);
            let mut meta = HashMap::new();
            meta.insert("id".to_owned(), word.to_variant());
            meta.insert("name".to_owned(), name.to_variant());
            if let Some((text, _)) = &described {
                meta.insert("description".to_owned(), messages::text(text).to_variant());
            }
            meta.extend(
                gio::ThemedIcon::new(icon)
                    .serialize()
                    .map(|icon| ("icon".to_owned(), icon)),
            );
            meta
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
    let deadline = Instant::now() + Method::Held.deadline();
    gio::spawn_blocking(move || {
        positions
            .into_iter()
            .map(|at| service.ask(Method::Held, at?, deadline).ok())
            .collect()
    })
    .await
    .unwrap_or_default()
}
