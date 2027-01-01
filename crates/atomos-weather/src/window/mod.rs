// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/window.ts`, `data/window.ui`, `src/app/city.ts`,
//! `data/city.ui`, `data/weather-widget.ui`; ported to Rust, its forecasts asked of the forecast
//! service, the trends, the details and the source added.
//!
//! The window (GNOME Weather's `MainWindow`, `src/app/window.ts`,
//! `data/window.ui`, with the place's page of `src/app/city.ts` and
//! `data/weather-widget.ui`): the welcome page, the spinner of a first
//! fetch, and the place's page -- its conditions, trends, hourly and daily
//! views, details, the time of the forecast and its source -- under the
//! header's Refresh, view switcher and primary menu, and the banner that
//! says why no forecast, or no current one, is shown.
//!
//! What is shown is written when it changes (`shown`, empty for the
//! current location: gw#430), the view as it is switched (`view`: gw#231,
//! gw#314); the window's size is the compositor's to keep (R23.13). The
//! places are read after the first frame (R16.2), and with them the city
//! of the system's zone the welcome page offers (D4).
//!
//! A forecast is asked of the service off the main thread
//! ([`crate::forecasts::asked`]); a fetch that no longer matters -- the
//! place changed, the window closed -- is aborted (R12.3). A forecast is
//! asked again when it expires, by one timer at its expiry, never by
//! polling (R22.4); "Updated ..." is written again each minute while the
//! window is mapped. The current location is the portal's
//! ([`crate::portal`]), asked only while `automatic-location` is on.

mod imp;

use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_forecasts_interface::call::Method;
use atomos_journal::Priority;
use atomos_journal::message::weather::{
    WEATHER_FORECAST_NOT_PLACED, WEATHER_FORECAST_NOT_RECEIVED, WEATHER_KEPT_PLACES_MENDED,
    WEATHER_LOCATION_UNKNOWN, WEATHER_PLACE_NOT_KEPT,
};
use atomos_places::{Coordinates, Place, UnknownZone};
use atomos_weather_model::forecast::Forecast;
use atomos_weather_model::kept::{self, Kept, Row};
use jiff::Timestamp;
use jiff::tz::TimeZone;

use crate::application::Sources;
use crate::day_row::DayRow;
use crate::forecasts;
use crate::locale;
use crate::messages::{self, translated};
use crate::place_item::PlaceItem;
use crate::places;
use crate::places_popover::PlacesPopover;
use crate::portal;
use crate::report::{Reading, Report};
use crate::settings::{self, keys};

pub use imp::{Location, Shown};

glib::wrapper! {
    /// The window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

/// How often "Updated ..." is written again, in seconds: it counts in
/// minutes.
pub const TICK: u32 = 60;

/// The longest a refresh is set for: a day. A forecast expires within
/// hours; GLib counts a timeout's milliseconds in 32 bits, which a longer
/// delay would wrap.
pub const REFRESH_LIMIT: Duration = Duration::from_hours(24);

/// The wait before asking again after a failed or out-of-date answer: a
/// minute, each next wait twice the last, up to [`RETRY_LIMIT`] -- one
/// timer at a time, never a poll.
pub const RETRY_FIRST: Duration = Duration::from_mins(1);

/// The longest wait between two retries: half an hour.
pub const RETRY_LIMIT: Duration = Duration::from_mins(30);

/// The wait before the retry after `failures` failed or out-of-date
/// answers in a row.
#[must_use]
pub fn retry_after(failures: u32) -> Duration {
    let doubled = 2_u32
        .checked_pow(failures.saturating_sub(1))
        .unwrap_or(u32::MAX);
    RETRY_FIRST.saturating_mul(doubled).min(RETRY_LIMIT)
}

/// The wait from `now` until a forecast that `expires` is asked again: none
/// where it has, a day at most.
#[must_use]
pub fn refresh_in(now: Timestamp, expires: Timestamp) -> Duration {
    Duration::try_from(expires.duration_since(now))
        .unwrap_or_default()
        .min(REFRESH_LIMIT)
}

/// The prefix of the tokens the portal's sessions and requests are named
/// by, each watch's numbered after it.
pub const PORTAL_TOKEN: &str = "atomos_weather";

/// The place a forecast is asked for: its name, where it is, and the zone
/// its hours and days are in.
#[derive(Debug, Clone)]
struct Target {
    /// The name the page shows.
    name: String,
    /// Where the forecast is asked for.
    at: Coordinates,
    /// The zone of its hours and days.
    zone: TimeZone,
}

impl Target {
    /// The forecast of `at`, named by `place` and in its zone: the place
    /// itself, or the city nearest the current location.
    ///
    /// # Errors
    ///
    /// [`UnknownZone`] where the system's tz database does not hold the
    /// place's zone: its hours and days cannot be placed, and no other
    /// zone stands in for it (the places' tests hold every zone of the
    /// table to the tz database, so it is a defect of the machine's).
    fn of(place: &Place, at: Coordinates) -> Result<Self, UnknownZone> {
        Ok(Self {
            name: places::name_and_country(place),
            at,
            zone: place.time_zone()?,
        })
    }

    /// The forecast of the current location `at`, named by `city`, the
    /// city nearest it; where none is, "Current location" in the machine's
    /// zone, as `machine` reads it -- the clock's zone a test fixed, or the
    /// system's.
    ///
    /// # Errors
    ///
    /// [`Unplaced`] where the city's zone is not held ([`Target::of`]), or
    /// the machine's zone could not be read: no other zone stands in.
    fn current(
        at: Coordinates,
        city: Option<&Place>,
        machine: impl FnOnce() -> Result<TimeZone, jiff::Error>,
    ) -> Result<Self, Unplaced> {
        match city {
            Some(city) => Ok(Self::of(city, at)?),
            None => Ok(Self {
                name: translated(messages::CURRENT_LOCATION),
                at,
                zone: machine().map_err(Unplaced::Machine)?,
            }),
        }
    }
}

/// The forecast `target` of the place `identifier` -- the current location
/// for none -- shown by `show`; or, where it has no zone, not shown: that is
/// said to the journal, as the Clocks say a place whose zone they lack and
/// show its name alone, without the difference only a zone gives.
fn placed(identifier: &str, target: Result<Target, Unplaced>, show: impl FnOnce(Target)) {
    match target {
        Ok(target) => show(target),
        Err(error) => {
            let place = if identifier.is_empty() {
                "the current location"
            } else {
                identifier
            };
            atomos_journal::say(
                Priority::Warning,
                &WEATHER_FORECAST_NOT_PLACED,
                format_args!(
                    "the forecast of {place} is not shown: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
        }
    }
}

/// Why a forecast has no zone to place its hours and days in.
#[derive(Debug, thiserror::Error)]
enum Unplaced {
    /// The place's zone is not in the system's tz database.
    #[error(transparent)]
    Place(#[from] UnknownZone),
    /// The machine's own zone could not be read.
    #[error("the machine's time zone could not be read")]
    Machine(#[source] jiff::Error),
}

/// The value the hourly view pages to from `value`, a page of `page`
/// pixels within `lower` and `upper`, towards earlier hours or later ones.
/// Time runs from the start of the text: earlier is to the right where the
/// text runs from right to left.
#[must_use]
pub fn paged(value: f64, lower: f64, upper: f64, page: f64, earlier: bool, mirrored: bool) -> f64 {
    let step = if earlier == mirrored { page } else { -page };
    (value + step).clamp(lower, (upper - page).max(lower))
}

/// Whether the hourly view can page towards earlier hours or later ones.
#[must_use]
pub fn can_page(
    value: f64,
    lower: f64,
    upper: f64,
    page: f64,
    earlier: bool,
    mirrored: bool,
) -> bool {
    (paged(value, lower, upper, page, earlier, mirrored) - value).abs() > 0.5
}

impl Window {
    /// The window of `application`, its places kept in `settings`, its
    /// forecasts asked of `sources`' service at `sources`' time.
    #[must_use]
    pub fn new(
        application: &adw::Application,
        settings: &gio::Settings,
        sources: &Sources,
    ) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .build();
        let imp = window.imp();
        let _ = imp.settings.set(settings.clone());
        let _ = imp.sources.set(sources.clone());
        let _ = imp.interface.set(crate::clock::desktop_interface());
        settings
            .bind(keys::VIEW, &*imp.forecast_stack, "visible-child-name")
            .build();
        // The switch's action, its state the setting's: an action of the
        // window's own, not the setting's (`create_action`), whose state
        // changes would reach the window after it is gone.
        let action = gio::SimpleAction::new_stateful(
            keys::AUTOMATIC_LOCATION,
            None,
            &settings.boolean(keys::AUTOMATIC_LOCATION).to_variant(),
        );
        action.connect_change_state(glib::clone!(
            #[weak]
            settings,
            move |_, state| {
                if let Some(on) = state.and_then(glib::Variant::get::<bool>) {
                    settings::written(settings.set_boolean(keys::AUTOMATIC_LOCATION, on));
                }
            }
        ));
        window.add_action(&action);
        let changed = settings.connect_changed(
            Some(keys::AUTOMATIC_LOCATION),
            glib::clone!(
                #[weak]
                window,
                move |settings, key| {
                    action.set_state(&settings.boolean(key).to_variant());
                    window.follow_location(settings);
                }
            ),
        );
        imp.location_changed
            .replace(Some((settings.clone(), changed)));
        let settings = settings.clone();
        window.add_tick_callback(move |window, _| {
            window.start(&settings);
            glib::ControlFlow::Break
        });
        window
    }

    /// Connects the lists, the paging and the minute's tick (from
    /// `constructed`).
    fn wire(&self) {
        let imp = self.imp();
        imp.pages.set_visible_child_name("loading");
        let adjustment = imp.hourly_scroller.hadjustment();
        for property in ["value", "upper", "page-size"] {
            adjustment.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move |_, _| window.paging_shown()
                ),
            );
        }
        imp.forecast_stack
            .connect_visible_child_name_notify(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_| window.paging_shown()
            ));
        let style = adw::StyleManager::for_display(&gtk::prelude::WidgetExt::display(self));
        style.connect_dark_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |style| window.styled(style)
        ));
        self.styled(&style);
        self.connect_map(|window| window.tick(true));
        self.connect_unmap(|window| window.tick(false));
        self.paging_shown();
    }

    /// What the window shows first, once its first frame is drawn: the
    /// places kept and the one shown last, the current location where
    /// `automatic-location` is on, and the city the welcome page offers.
    fn start(&self, settings: &gio::Settings) {
        let imp = self.imp();
        let table = places::table();
        let setting: Vec<String> = settings
            .strv(keys::PLACES)
            .iter()
            .map(ToString::to_string)
            .collect();
        let reading = table.map_or_default(|table| Kept::of(&setting, table));
        for (what, identifiers) in [
            (
                "unknown places were dropped from the setting",
                &reading.unknown,
            ),
            (
                "places held twice in the setting are kept once",
                &reading.repeated,
            ),
            (
                "places beyond those that may be kept were dropped",
                &reading.beyond,
            ),
        ] {
            if !identifiers.is_empty() {
                atomos_journal::say(
                    Priority::Warning,
                    &WEATHER_KEPT_PLACES_MENDED,
                    format_args!("{what}: {}", identifiers.join(", ")),
                );
            }
        }
        imp.kept.replace(reading.kept);
        self.listed();
        self.show_first(settings);
        self.follow_location(settings);
        self.look_for_offer();
    }

    /// Shows what the window shows first: the place shown last, or the
    /// first kept, or the welcome page. A place shown before the first
    /// frame -- the shell's search asked for it (`app.show-place`) --
    /// stays. Where the current location was shown last, it is shown once
    /// the portal says a position, and until then what would be without
    /// it: the window never waits on the portal (F11).
    fn show_first(&self, settings: &gio::Settings) {
        let imp = self.imp();
        if self.shown() != Shown::Nothing {
            return;
        }
        let shown = settings.string(keys::SHOWN);
        let first = imp.kept.borrow().identifiers().first().cloned();
        let awaiting = shown.is_empty() && settings.boolean(keys::AUTOMATIC_LOCATION);
        if imp.kept.borrow().holds(&shown) {
            self.show(&shown);
        } else if let Some(first) = first {
            self.show(&first);
        } else {
            self.welcome();
        }
        if awaiting {
            imp.awaiting_current.set(true);
            // The setting keeps the current location until a place is
            // chosen.
            settings::written(settings.set_string(keys::SHOWN, ""));
        }
    }

    /// Ends what runs for the window: the fetch, the search for the offer,
    /// the timers and the portal's session (as it is disposed).
    fn stop(&self) {
        let imp = self.imp();
        for task in [imp.fetch.take(), imp.offering.take()]
            .into_iter()
            .flatten()
        {
            task.abort();
        }
        for source in [imp.expiry.take(), imp.ticker.take()].into_iter().flatten() {
            source.remove();
        }
        imp.watch.replace(None);
        if let Some((settings, changed)) = imp.location_changed.take() {
            settings.disconnect(changed);
        }
    }

    /// The sources.
    fn sources(&self) -> Sources {
        self.imp()
            .sources
            .get()
            .cloned()
            .unwrap_or_else(Sources::system)
    }

    /// Lists the current location's row and the places kept, each marked
    /// where it is shown; the current location's row is always listed, as
    /// it carries the switch of `automatic-location`.
    fn listed(&self) {
        let imp = self.imp();
        let shown = imp.shown.borrow().clone();
        imp.current.set_shown(shown == Shown::Current);
        let rows: Vec<PlaceItem> = imp
            .kept
            .borrow()
            .rows(true)
            .into_iter()
            .filter_map(|row| match row {
                Row::Current => Some(imp.current.clone()),
                Row::Place(identifier) => places::place(&identifier).map(|place| {
                    let item = PlaceItem::of_place(place, true);
                    item.set_shown(shown == Shown::Place(identifier));
                    item
                }),
            })
            .collect();
        imp.places.splice(0, imp.places.n_items(), &rows);
    }

    /// Writes the places kept.
    fn keep(&self) {
        if let Some(settings) = self.imp().settings.get() {
            let kept = self.imp().kept.borrow();
            let identifiers: Vec<&str> = kept.identifiers().iter().map(String::as_str).collect();
            settings::written(settings.set_strv(keys::PLACES, identifiers));
        }
        self.listed();
    }

    /// Shows the place `identifier` names, kept or not: the current
    /// location for none (`win.show-place`).
    ///
    /// A place whose zone the system's tz database does not hold is not
    /// shown, and that is said to the journal, as the Clocks say such a
    /// place and show its name alone, without its difference: the
    /// forecast's hours and days, all of it, have no zone to be placed in.
    pub fn show(&self, identifier: &str) {
        let (shown, target) = if identifier.is_empty() {
            let Location::Located(at, city) = self.location() else {
                return;
            };
            (
                Shown::Current,
                Target::current(at, city, || {
                    self.sources()
                        .clock
                        .fixed_zone()
                        .map_or_else(TimeZone::try_system, Ok)
                }),
            )
        } else {
            let Some((place, at)) =
                places::place(identifier).and_then(|place| Some((place, place.coordinates?)))
            else {
                return;
            };
            (
                Shown::Place(identifier.to_owned()),
                Target::of(place, at).map_err(Unplaced::from),
            )
        };
        placed(identifier, target, |target| self.show_what(shown, target));
    }

    /// Keeps the place `identifier` names, and shows it (`win.add-place`).
    pub fn add(&self, identifier: &str) {
        // Without its table, no place is known.
        let unknown = kept::Error::Unknown {
            identifier: identifier.to_owned(),
        };
        let added = places::table()
            .ok_or(unknown)
            .and_then(|table| self.imp().kept.borrow_mut().add(identifier, table));
        match added {
            Ok(()) => {
                self.keep();
                self.show(identifier);
            }
            Err(kept::Error::Full) => self.toast(&translated(messages::PLACES_FULL)),
            Err(error) => atomos_journal::say(
                Priority::Warning,
                &WEATHER_PLACE_NOT_KEPT,
                format_args!(
                    "a place could not be kept: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            ),
        }
    }

    /// No longer keeps the place `identifier` names; where it was shown,
    /// the first place kept is, the current location, or the welcome page
    /// (`win.remove-place`).
    pub fn remove(&self, identifier: &str) {
        if !self.imp().kept.borrow_mut().remove(identifier) {
            return;
        }
        self.keep();
        if *self.imp().shown.borrow() == Shown::Place(identifier.to_owned()) {
            self.show_next();
        }
    }

    /// Shows the first place kept, the current location where it is
    /// known, or the welcome page.
    fn show_next(&self) {
        let first = self.imp().kept.borrow().identifiers().first().cloned();
        match (first, self.imp().location.get()) {
            (Some(first), _) => self.show(&first),
            (None, Location::Located(..)) => self.show(""),
            (None, _) => self.welcome(),
        }
    }

    /// Shows the welcome page.
    fn welcome(&self) {
        let imp = self.imp();
        if let Some(fetch) = imp.fetch.take() {
            fetch.abort();
        }
        imp.shown.replace(Shown::Nothing);
        imp.target.replace(None);
        self.set_report(None);
        self.set_banner(None);
        imp.pages.set_visible_child_name("welcome");
        self.set_place_shown(false);
        self.listed();
    }

    /// Shows `shown`, and asks for the forecast of `target`, its place.
    fn show_what(&self, shown: Shown, target: Target) {
        let imp = self.imp();
        let identifier = match &shown {
            Shown::Place(identifier) => identifier.clone(),
            Shown::Current | Shown::Nothing => String::new(),
        };
        if let Some(settings) = imp.settings.get() {
            settings::written(settings.set_string(keys::SHOWN, &identifier));
        }
        let same = *imp.shown.borrow() == shown;
        if matches!(shown, Shown::Place(_)) {
            // A place chosen: the current location no longer replaces it.
            imp.awaiting_current.set(false);
        }
        imp.shown.replace(shown);
        imp.target.replace(Some(target.clone()));
        self.listed();
        if !same {
            imp.failures.set(0);
            self.set_report(None);
            self.set_banner(None);
            imp.pages.set_visible_child_name("loading");
        }
        self.fetch(target);
    }

    /// What is shown.
    #[must_use]
    pub fn shown(&self) -> Shown {
        self.imp().shown.borrow().clone()
    }

    /// Where the current location stands.
    #[must_use]
    pub fn location(&self) -> Location {
        self.imp().location.get()
    }

    /// Asks the service for the forecast of `target`, the place shown; a
    /// fetch under way is aborted.
    fn fetch(&self, target: Target) {
        let imp = self.imp();
        if let Some(fetch) = imp.fetch.take() {
            fetch.abort();
        }
        if let Some(expiry) = imp.expiry.take() {
            expiry.remove();
        }
        imp.planned.set(None);
        self.set_refresh_face("spinner");
        let service = self.sources().forecasts;
        let task = glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                let answer = forecasts::asked(service, Method::Forecast, target.at).await;
                window.imp().fetch.replace(None);
                window.received(target, answer);
            }
        ));
        imp.fetch.replace(Some(task));
    }

    /// The service's answer for `target`: its forecast shown, and a refresh
    /// at its expiry; a forecast no longer current under a banner, or why
    /// none came over what was shown, and a retry after a wait that doubles
    /// with each such answer in a row.
    fn received(&self, target: Target, answer: Result<Forecast, forecasts::Error>) {
        let Target { name, at, zone } = target;
        let imp = self.imp();
        self.set_refresh_face("icon");
        let units = locale::units();
        match answer {
            Ok(forecast) => {
                let now = self.sources().clock.now();
                let current = forecast.is_current(now);
                let expires = forecast.expires;
                let interface = imp.interface.get().cloned().flatten();
                self.set_report(Some(Report::new(Reading {
                    place: name,
                    coordinates: at,
                    zone,
                    forecast,
                    now,
                    units,
                    clock: crate::clock::format(interface.as_ref()),
                })));
                self.set_banner((!current).then_some(messages::STALE));
                if current {
                    imp.failures.set(0);
                    self.plan(refresh_in(now, expires));
                } else {
                    self.retry();
                }
            }
            Err(error) => {
                atomos_journal::say(
                    Priority::Warning,
                    &WEATHER_FORECAST_NOT_RECEIVED,
                    format_args!(
                        "no forecast came: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                if self.report().is_none() {
                    self.set_report(Some(Report::empty(name, units)));
                }
                self.set_banner(Some(messages::failure(&error)));
                self.retry();
            }
        }
        imp.pages.set_visible_child_name("place");
        self.set_place_shown(true);
    }

    /// Counts a failed or out-of-date answer, and asks again after the wait
    /// its count calls for.
    fn retry(&self) {
        let failures = self.imp().failures.get().saturating_add(1);
        self.imp().failures.set(failures);
        self.plan(retry_after(failures));
    }

    /// Asks again after `wait`: one timer at a time, the one before
    /// removed as the fetch began ([`Window::fetch`]).
    fn plan(&self, wait: Duration) {
        let imp = self.imp();
        imp.planned.set(Some(wait));
        let source = glib::timeout_add_local_once(
            wait,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move || {
                    window.imp().expiry.replace(None);
                    window.refresh();
                }
            ),
        );
        imp.expiry.replace(Some(source));
    }

    /// How long after the last answer the refresh planned comes: at the
    /// forecast's expiry, or the retry's wait; none while a fetch is under
    /// way.
    #[must_use]
    pub fn planned(&self) -> Option<Duration> {
        self.imp().planned.get()
    }

    /// Asks again for the forecast shown (`win.refresh`, the banner's
    /// button, the forecast's expiry).
    pub fn refresh(&self) {
        let target = self.imp().target.borrow().clone();
        if let Some(target) = target {
            self.fetch(target);
        }
    }

    /// Opens the places search, with `text` (`win.search`, Ctrl+F, and the
    /// shell's `app.show-search`).
    pub fn search(&self, text: &str) {
        self.popover().search_for(text);
    }

    /// The places popover of the page shown: the place's, or the welcome
    /// page's.
    #[must_use]
    pub fn popover(&self) -> PlacesPopover {
        let imp = self.imp();
        if self.place_shown() {
            imp.places_popover.get()
        } else {
            imp.welcome_popover.get()
        }
    }

    /// Keeps and shows the city the welcome page offers
    /// (`win.show-offer`).
    pub fn take_offer(&self) {
        if let Some(place) = self.imp().offered_place.get() {
            self.add(place.identifier);
        }
    }

    /// Looks, off the main thread, for the city of the system's zone, which
    /// the welcome page offers (D4): none where the zone names none.
    fn look_for_offer(&self) {
        let fixed = self.sources().clock.fixed_zone();
        let task = glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                let found = gio::spawn_blocking(move || {
                    let zone = fixed.map_or_else(TimeZone::try_system, Ok).ok()?;
                    places::table()?.of_zone(zone.iana_name()?)
                })
                .await;
                window.imp().offering.replace(None);
                window.offered_city(found.ok().flatten());
            }
        ));
        self.imp().offering.replace(Some(task));
    }

    /// Offers `place` on the welcome page.
    fn offered_city(&self, place: Option<&'static Place>) {
        let imp = self.imp();
        imp.offered_place.set(place);
        if let Some(place) = place {
            imp.offer.replace(atomos_gettext::filled(
                &translated(messages::OFFER),
                &[places::name_and_country(place)],
            ));
            self.notify_offer();
        }
        imp.offered.set(place.is_some());
        self.notify_offered();
    }

    /// Asks the portal for the current location while
    /// `automatic-location` is on, and closes its session when it goes
    /// off; the current location shown then gives way.
    fn follow_location(&self, settings: &gio::Settings) {
        let imp = self.imp();
        let on = settings.boolean(keys::AUTOMATIC_LOCATION);
        imp.watch.replace(None);
        if !on {
            self.set_location(Location::Off);
            if self.shown() == Shown::Current {
                self.show_next();
            }
            return;
        }
        let connection = self
            .application()
            .and_then(|application| application.dbus_connection());
        let Some(connection) = connection else {
            self.set_location(Location::Unavailable);
            return;
        };
        self.set_location(Location::Locating);
        let watch = portal::watch(
            &connection,
            PORTAL_TOKEN,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |update| window.located(update)
            ),
        );
        imp.watch.replace(Some(watch));
    }

    /// What the portal said: a position, whose nearest city names it, and
    /// which is shown where nothing else is; or why none comes.
    pub fn located(&self, update: portal::Update) {
        match update {
            Ok(at) => {
                let city = places::table().and_then(|table| table.nearest(at));
                self.set_location(Location::Located(at, city));
                let awaited = self.imp().awaiting_current.replace(false);
                if awaited || matches!(self.shown(), Shown::Nothing | Shown::Current) {
                    self.show("");
                }
            }
            Err(error) => {
                atomos_journal::say(
                    Priority::Notice,
                    &WEATHER_LOCATION_UNKNOWN,
                    format_args!(
                        "the current location is not known: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                self.set_location(Location::Unavailable);
                self.imp().awaiting_current.set(false);
                if matches!(self.shown(), Shown::Nothing | Shown::Current) {
                    self.show_next();
                }
            }
        }
    }

    /// Sets where the current location stands, and what its row says.
    fn set_location(&self, location: Location) {
        let imp = self.imp();
        imp.location.set(location);
        let description = match location {
            Location::Off => String::new(),
            Location::Locating => translated(messages::LOCATING),
            Location::Located(_, Some(city)) => places::name_and_country(city),
            Location::Located(_, None) => {
                messages::text(&atomos_weather_model::text::Text::missing())
            }
            Location::Unavailable => translated(messages::NOT_AVAILABLE),
        };
        imp.current.set_description(description);
    }

    /// Writes "Updated ..." each minute while the window is mapped.
    fn tick(&self, mapped: bool) {
        let imp = self.imp();
        if let Some(ticker) = imp.ticker.take() {
            ticker.remove();
        }
        if !mapped {
            return;
        }
        self.aged();
        let source = glib::timeout_add_seconds_local(
            TICK,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[upgrade_or]
                glib::ControlFlow::Break,
                move || {
                    window.aged();
                    glib::ControlFlow::Continue
                }
            ),
        );
        imp.ticker.replace(Some(source));
    }

    /// Writes "Updated ..." for the time now; where the place's date or the
    /// step in force has changed, the report of the same forecast for now.
    pub fn aged(&self) {
        let now = self.sources().clock.now();
        if let Some(report) = self.report() {
            match report.at(now) {
                Some(again) => self.set_report(Some(again)),
                None => report.age(now),
            }
        }
    }

    /// Pages the hourly view to earlier hours, or to later ones
    /// (`win.page-earlier`, `win.page-later`), animated.
    pub fn page(&self, earlier: bool) {
        let imp = self.imp();
        let adjustment = imp.hourly_scroller.hadjustment();
        let to = paged(
            adjustment.value(),
            adjustment.lower(),
            adjustment.upper(),
            adjustment.page_size(),
            earlier,
            self.direction() == gtk::TextDirection::Rtl,
        );
        imp.paging
            .get_or_init(|| {
                atomos_desktop_kit::motion::Move::new(&*imp.hourly_scroller, &adjustment, "value")
            })
            .play(adjustment.value(), to);
    }

    /// Shows the paging buttons over the hourly view where it can page.
    //
    // A mirror, not a binding: which button shows depends on the
    // adjustment's three values, the view shown and the text's direction
    // (R4.5).
    fn paging_shown(&self) {
        let imp = self.imp();
        let adjustment = imp.hourly_scroller.hadjustment();
        let hourly = imp.forecast_stack.visible_child_name().as_deref() == Some("hourly");
        let mirrored = self.direction() == gtk::TextDirection::Rtl;
        let can = |earlier: bool| {
            hourly
                && can_page(
                    adjustment.value(),
                    adjustment.lower(),
                    adjustment.upper(),
                    adjustment.page_size(),
                    earlier,
                    mirrored,
                )
        };
        imp.earlier_button.set_visible(can(true));
        imp.later_button.set_visible(can(false));
    }

    /// Shows `report`, its days and trends listed, its hours drawn, and
    /// the hourly view at its start.
    fn set_report(&self, report: Option<Report>) {
        let imp = self.imp();
        let days = report.as_ref().and_then(Report::days);
        imp.daily_list
            .bind_model(days.as_ref(), |item| DayRow::of(item).upcast());
        let trends = report.as_ref().and_then(Report::trends);
        imp.trends.bind_model(trends.as_ref(), |item| {
            let label = gtk::Label::builder()
                .label(item.property::<String>("string"))
                .xalign(0.0)
                .wrap(true)
                .margin_top(12)
                .margin_bottom(12)
                .margin_start(12)
                .margin_end(12)
                .build();
            // A trend is read, not acted on: its row takes no focus, and a
            // screen reader reads it with the list.
            gtk::ListBoxRow::builder()
                .child(&label)
                .activatable(false)
                .focusable(false)
                .build()
                .upcast()
        });
        imp.report.replace(report);
        self.notify_report();
        let adjustment = imp.hourly_scroller.hadjustment();
        let start = if self.direction() == gtk::TextDirection::Rtl {
            adjustment.upper()
        } else {
            adjustment.lower()
        };
        adjustment.set_value(start);
    }

    /// Shows the banner with `message`, or hides it.
    fn set_banner(&self, message: Option<atomos_gettext::Message>) {
        let imp = self.imp();
        if let Some(message) = message {
            imp.banner.replace(translated(message));
            self.notify_banner();
        }
        imp.banner_shown.set(message.is_some());
        self.notify_banner_shown();
    }

    /// Whether a place's page is shown.
    fn set_place_shown(&self, shown: bool) {
        self.imp().place_shown.set(shown);
        self.notify_place_shown();
    }

    /// The refresh button's face.
    fn set_refresh_face(&self, face: &str) {
        self.imp().refresh_face.replace(face.to_owned());
        self.notify_refresh_face();
    }

    /// Marks the window `dark` while libadwaita's style is, for the
    /// stylesheet's dark colours (upstream's `style-dark.css`; GTK 4.18
    /// reads no `prefers-color-scheme`).
    //
    // A mirror, not a binding: a style class has no property to bind
    // (R4.5).
    fn styled(&self, style: &adw::StyleManager) {
        if style.is_dark() {
            self.add_css_class("dark");
        } else {
            self.remove_css_class("dark");
        }
    }

    /// Shows a toast saying `text`.
    fn toast(&self, text: &str) {
        self.imp().toast_overlay.add_toast(adw::Toast::new(text));
    }

    /// Whether the window is still at work: a forecast fetched, the city of
    /// the system's zone looked for, or the first frame not yet drawn.
    #[must_use]
    pub fn busy(&self) -> bool {
        let imp = self.imp();
        imp.fetch.borrow().is_some()
            || imp.offering.borrow().is_some()
            || self.page_name().as_deref() == Some("loading")
    }

    /// The page shown: `welcome`, `loading` or `place`.
    #[must_use]
    pub fn page_name(&self) -> Option<glib::GString> {
        self.imp().pages.visible_child_name()
    }

    /// The paging buttons' visibility: the earlier's and the later's.
    #[must_use]
    pub fn paging_buttons(&self) -> (bool, bool) {
        let imp = self.imp();
        (
            imp.earlier_button.is_visible(),
            imp.later_button.is_visible(),
        )
    }

    /// The current location's row.
    #[must_use]
    pub fn current_location(&self) -> PlaceItem {
        self.imp().current.clone()
    }

    /// The city nearest the current location, where it is known: what the
    /// search provider offers as the current location.
    #[must_use]
    pub fn located_city(&self) -> Option<&'static Place> {
        match self.location() {
            Location::Located(_, city) => city,
            Location::Off | Location::Locating | Location::Unavailable => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::tz::TimeZone;
    use jiff::{SignedDuration, Timestamp};

    use super::{
        REFRESH_LIMIT, RETRY_FIRST, RETRY_LIMIT, Target, Unplaced, can_page, paged, placed,
        refresh_in, retry_after,
    };

    /// A place's forecast is placed in its own zone, the current location's
    /// with no city near in the machine's; a place whose zone the system's tz
    /// database does not hold, or a machine whose zone could not be read, has
    /// none: its error names why, and no other zone stands in (partition: a
    /// zone held, one not, the machine's read and not; oracle: the tz
    /// database's own answer).
    #[test]
    fn a_place_s_forecast_is_in_its_zone_and_one_not_held_is_refused() {
        use atomos_places::{Coordinates, Kind, Name, Place};

        let at = Coordinates {
            latitude: 52.5,
            longitude: 13.4,
        };
        let mut place = Place {
            identifier: "DE/Berlin",
            kind: Kind::City,
            name: Name {
                english: "Berlin",
                context: None,
            },
            state: None,
            country: None,
            country_code: Some("DE"),
            zone: "Europe/Berlin",
            coordinates: Some(at),
        };
        let target = Target::of(&place, at).expect("Europe/Berlin is held");
        assert_eq!(target.zone.iana_name(), Some("Europe/Berlin"));
        assert_eq!(
            Target::current(at, Some(&place), || Ok(TimeZone::UTC))
                .expect("held")
                .zone
                .iana_name(),
            Some("Europe/Berlin")
        );
        place.zone = "Nowhere/Atlantis";
        let said = atomos_error::said(&Target::of(&place, at).expect_err("not held"));
        assert!(
            said.starts_with("the time zone Nowhere/Atlantis is not in the system's tz database: "),
            "{said}"
        );
        assert!(Target::current(at, Some(&place), || Ok(TimeZone::UTC)).is_err());
        // No city near: the machine's zone, as its clock keeps it.
        let tokyo = TimeZone::get("Asia/Tokyo").expect("Asia/Tokyo is held");
        assert_eq!(
            Target::current(at, None, || Ok(tokyo))
                .expect("no city")
                .zone
                .iana_name(),
            Some("Asia/Tokyo")
        );
        // A machine's zone that could not be read: none stands in.
        let unread = Target::current(at, None, || TimeZone::get("Nowhere/Atlantis"))
            .expect_err("the machine's zone unread");
        let said = atomos_error::said(&unread);
        assert!(
            said.starts_with("the machine's time zone could not be read: "),
            "{said}"
        );
        // Not shown, and said: none; shown where it has its zone.
        let shown = std::cell::Cell::new(0);
        placed("", Err(unread), |_| shown.set(shown.get() + 1));
        placed(
            "DE/Berlin",
            Target::of(&place, at).map_err(Unplaced::from),
            |_| shown.set(shown.get() + 1),
        );
        assert_eq!(shown.get(), 0, "a forecast with no zone shown");
        place.zone = "Europe/Berlin";
        placed(
            "DE/Berlin",
            Target::of(&place, at).map_err(Unplaced::from),
            |target| {
                assert_eq!(target.zone.iana_name(), Some("Europe/Berlin"));
                shown.set(shown.get() + 1);
            },
        );
        assert_eq!(shown.get(), 1, "the forecast in its zone not shown");
    }

    #[test]
    fn a_retry_waits_twice_as_long_each_time_up_to_its_limit() {
        assert_eq!(retry_after(0), RETRY_FIRST);
        assert_eq!(retry_after(1), RETRY_FIRST);
        assert_eq!(retry_after(2), RETRY_FIRST * 2);
        assert_eq!(retry_after(5), RETRY_FIRST * 16);
        assert_eq!(retry_after(6), RETRY_LIMIT);
        assert_eq!(retry_after(u32::MAX), RETRY_LIMIT);
    }

    #[test]
    fn a_refresh_comes_at_the_expiry_a_day_at_most() {
        let now = Timestamp::from_second(1_797_850_800).expect("a time");
        let span = |wait| SignedDuration::try_from(wait).expect("a span");
        assert_eq!(
            refresh_in(now, now - span(RETRY_FIRST)),
            std::time::Duration::ZERO
        );
        assert_eq!(refresh_in(now, now + span(RETRY_FIRST)), RETRY_FIRST);
        assert_eq!(
            refresh_in(now, now + span(REFRESH_LIMIT * 30)),
            REFRESH_LIMIT
        );
    }

    #[test]
    fn the_hourly_view_pages_from_the_start_of_the_text() {
        assert!((paged(0.0, 0.0, 1000.0, 300.0, false, false) - 300.0).abs() < 1e-9);
        assert!((paged(600.0, 0.0, 1000.0, 300.0, false, false) - 700.0).abs() < 1e-9);
        assert!((paged(300.0, 0.0, 1000.0, 300.0, true, false)).abs() < 1e-9);
        assert!((paged(700.0, 0.0, 1000.0, 300.0, true, true) - 700.0).abs() < 1e-9);
        assert!((paged(700.0, 0.0, 1000.0, 300.0, false, true) - 400.0).abs() < 1e-9);
        assert!(!can_page(0.0, 0.0, 1000.0, 300.0, true, false));
        assert!(can_page(0.0, 0.0, 1000.0, 300.0, false, false));
        assert!(!can_page(0.0, 0.0, 200.0, 300.0, false, false));
    }
}
