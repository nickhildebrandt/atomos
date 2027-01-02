// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider: `org.gnome.Shell.SearchProvider2`, which the
//! shell's search asks for the time at a place (decision 0262; the owner,
//! 2026-12-20 ~23:42: "Clocks provides times and zones"; GNOME Clocks
//! 51.0's `src/search-provider.vala`, which the port had left out),
//! declared by the desktop entry's `Implements=` and served at the
//! application's own path.
//!
//! A query names a place -- "Berlin", "time in Berlin", a zone written out
//! as `Europe/Berlin` -- and finds it in the one table of places
//! ([`atomos_clocks_model::search`]); a result is the place by its
//! identifier, described by its name and its time there now, with its day
//! where that is not today's and its offset from here, as its world
//! clock's row says them. The zones are files, read off the main thread
//! (R12.4). Activating a result is the application's own action
//! `add-location`, upstream's: the Clocks shown at the place's clock,
//! added to the world clocks where it is not one of them; the search
//! launched from the shell shows the world clocks.
//!
//! The application holds itself while it answers a call, so that an
//! instance the bus started for the call does not end in the middle of
//! one; started by the bus as a `GApplication` service, it draws no window
//! until a result is activated, and ends [`IDLE`] after the last call
//! (`program::ends_idle_as_a_service`), as upstream's service
//! ends.

use std::cell::{OnceCell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_clocks_model::clock_face;
use atomos_clocks_model::search::{self, Asking};
use atomos_clocks_model::world;
use atomos_dbus::served::Failure;
use atomos_dbus::specified::FAILED;
use atomos_desktop_kit::carried;
use atomos_journal::Priority;
use atomos_places::Place;
use atomos_shell_interface::search::{
    self as interface, Activate, Answer, Call, Initial, Owed, Subsearch,
};
use atomos_shell_model::provided::Meta;

use crate::clock::Clock;
use crate::locale;
use crate::messages::{self, translated};
use crate::places;
use crate::provider::WORLD_ICON;
use crate::zones;

/// The provider's object: the application's own path, where its
/// `org.freedesktop.Application` is (decision 0262 point 1).
pub const OBJECT: &str = "/de/ts13/atomos/Clocks";

/// The application's action that shows a place's clock, added where it is
/// not kept: upstream's.
pub const ADD_LOCATION: &str = "add-location";

/// The application's action that shows the world clocks, which
/// `LaunchSearch` runs.
pub const SHOW_WORLD: &str = "show-world";

/// How long an instance the bus started as a service runs after the last
/// call: upstream's ten seconds as a service (GNOME Clocks 51.0's
/// `src/application.vala`, lines 106-107), which each search renews
/// (`src/search-provider.vala`, lines 181-185).
pub const IDLE: Duration = Duration::from_secs(10);

/// What the journal says where the search's clock could not be started.
const UNSTARTED: &str = "the search's clock could not be started";

/// The clock the results' times are read on: the system's, made the
/// first time a description is asked for; a test's own.
#[derive(Clone)]
pub struct Times(Rc<dyn Fn() -> Option<Clock>>);

impl std::fmt::Debug for Times {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Times")
    }
}

impl Times {
    /// The system's clock, made at the first call that asks for a time;
    /// where it cannot be watched, no time, which the journal says once.
    #[must_use]
    pub fn system() -> Self {
        let made: Rc<OnceCell<Option<Clock>>> = Rc::default();
        Self(Rc::new(move || {
            made.get_or_init(|| {
                let clock = Clock::system(locale::words());
                let made = clock.as_ref().ok().cloned();
                if let Err(error) = &clock {
                    crate::journal::kernel_clock_refused(
                        &mut atomos_journal::Process,
                        Priority::Error,
                        format_args!("{UNSTARTED}: {}", atomos_desktop_kit::journal::said(error)),
                    );
                }
                made
            })
            .clone()
        }))
    }

    /// `clock`, always.
    #[must_use]
    pub fn of(clock: Clock) -> Self {
        Self(Rc::new(move || Some(clock.clone())))
    }
}

/// Serves the search provider on `connection`, `application`'s, at
/// `path`, the application's own, its times read on `times`; none where
/// the application is on no bus, as a test's may be, and none where it
/// could not be served, which the journal says.
#[must_use]
pub fn registered(
    connection: Option<&gio::DBusConnection>,
    path: &str,
    application: &adw::Application,
    times: Times,
) -> Option<carried::Served> {
    register(connection?, path, application, times)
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

/// Serves the search provider at `path` on `connection`: the
/// application's own path as GIO exports it -- [`OBJECT`] for the Clocks'
/// identifier -- so that another application of the process, on the same
/// connection, serves its own and takes no other's.
///
/// Each call is read by the interface's one description and answered in
/// its own time, off the call ([`interface::Provider`]), by atomos-dbus's
/// messages GDBus carries ([`carried`]).
///
/// # Errors
///
/// [`carried::Error`], where the object is served already.
pub fn register(
    connection: &gio::DBusConnection,
    path: &str,
    application: &adw::Application,
    times: Times,
) -> Result<carried::Served, carried::Error> {
    let (application, sending) = (application.clone(), connection.clone());
    let provider = interface::Provider::new(move |call, owed: Owed| {
        let (application, times, sending) = (application.clone(), times.clone(), sending.clone());
        glib::spawn_future_local(async move {
            let _held = application.hold();
            let answer = answered(&application, &times, call).await;
            // Nothing is sent where no answer is owed (the call expected none).
            let owed = owed.answered(answer).ok().flatten();
            let _ = owed.map(|message| carried::send(&sending, &message));
        });
    });
    carried::serve(
        connection,
        path,
        Rc::new(interface::object()?),
        Rc::new(RefCell::new(provider)),
    )
}

/// What a call answers where the table of places does not read.
pub const UNREAD: &str = "the table of places could not be read";

/// The answer to `call`.
async fn answered(
    application: &adw::Application,
    times: &Times,
    call: Call,
) -> Result<Answer, Failure> {
    let table = || places::table().ok_or_else(|| Failure::new(FAILED, UNREAD));
    let localised = |name: &atomos_places::Name| messages::place_name(name);
    match call {
        Call::Initial(Initial { terms }) => Ok(Answer::Results(identifiers(&search::found(
            table()?,
            &terms,
            &asking(),
            &localised,
        )))),
        Call::Subsearch(Subsearch { previous, terms }) => Ok(Answer::Results(identifiers(
            &search::narrowed(table()?, &previous, &terms, &asking(), &localised),
        ))),
        Call::Metas(interface::Metas { identifiers }) => Ok(Answer::Metas(
            metas(identifiers, (times.0)().as_ref()).await,
        )),
        Call::Activate(Activate { identifier, .. }) => {
            application.activate_action(ADD_LOCATION, Some(&identifier.to_variant()));
            Ok(Answer::Done)
        }
        Call::Launch(_) => {
            application.activate_action(SHOW_WORLD, None);
            Ok(Answer::Done)
        }
    }
}

/// The words a query asks in: the Clocks' search keywords and the joining
/// word, in English and in the person's language.
#[must_use]
pub fn asking() -> Asking {
    Asking::of(&[
        messages::KEYWORDS.identifier,
        &translated(messages::KEYWORDS),
        messages::SEARCH_IN.identifier,
        &translated(messages::SEARCH_IN),
    ])
}

/// The identifiers of `places`, the results.
fn identifiers(places: &[&Place]) -> Vec<String> {
    places
        .iter()
        .map(|place| place.identifier.to_owned())
        .collect()
}

/// The descriptions of `identifiers`, in their order: a place's name and
/// its time on `clock`, read once its zone is; a place without a zone the
/// system holds, or without a clock, by its name alone. The shell takes a
/// description for every identifier it asks for or none at all, so one
/// that names no place is named by itself.
async fn metas(identifiers: Vec<String>, clock: Option<&Clock>) -> Vec<Meta> {
    let known: Vec<&'static Place> = identifiers
        .iter()
        .filter_map(|identifier| places::place(identifier))
        .collect();
    let located = zones::located(known).await.unwrap_or_default();
    identifiers
        .into_iter()
        .map(|identifier| {
            let Some(place) = places::place(&identifier) else {
                return Meta {
                    name: identifier.clone(),
                    id: identifier,
                    description: None,
                    icon: None,
                };
            };
            let zone = located
                .iter()
                .find(|(found, _)| found.identifier == place.identifier)
                .and_then(|(_, zone)| zone.as_ref().ok());
            Meta {
                name: messages::place_title(place),
                description: clock
                    .zip(zone)
                    .map(|(clock, zone)| time_there(place, zone, clock)),
                icon: Some(WORLD_ICON.to_owned()),
                id: identifier,
            }
        })
        .collect()
}

/// The time at `place`, whose zone is `zone`, on `clock`: the time in the
/// clock's format, its day where it is not today's, and its offset from
/// here -- its world clock's row's words.
#[must_use]
pub fn time_there(place: &Place, zone: &atomos_clocks_model::TimeZone, clock: &Clock) -> String {
    let words = clock.words();
    let reading = world::read(place, zone, &clock.zone(), clock.timestamp(), words.radix);
    let time = clock_face::written(reading.time, clock.format(), false, &words);
    let difference = messages::text(&reading.difference);
    match reading.day.as_ref().map(messages::text) {
        Some(day) => format!("{time} \u{2022} {day} \u{2022} {difference}"),
        None => format!("{time} \u{2022} {difference}"),
    }
}
