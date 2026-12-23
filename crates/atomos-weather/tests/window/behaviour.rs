// SPDX-License-Identifier: GPL-3.0-or-later

//! What the window does: places kept, shown and removed through its
//! actions and its popover; the forecast refreshed by Refresh and at its
//! expiry; the banner over a forecast out of date and over every failure
//! of the service; "Updated ..." as time passes; the hourly view's paging;
//! the current location's row and setting; the keys, the shortcuts dialog
//! and the window's size.

use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_kit::empty_state::EmptyState;
use atomos_desktop_kit::operations::{Operation, Scope, State};
use atomos_desktop_kit::{shortcuts, window_state};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::typing;
use atomos_places::Coordinates;
use atomos_weather::application::{PROGRAM, Sources};
use atomos_weather::clock::Clock;
use atomos_weather::day_item::DayItem;
use atomos_weather::forecasts::Service;
use atomos_weather::hourly_graph::HourlyGraph;
use atomos_weather::messages::DOMAIN;
use atomos_weather::place_row::PlaceRow;
use atomos_weather::settings::keys as setting;
use atomos_weather::window::{Location, REFRESH_LIMIT, RETRY_FIRST, RETRY_LIMIT, Shown, Window};
use atomos_weather_model::kept::LIMIT;
use serde_json::json;

use crate::service::{self, Answer, fake};
use crate::{
    OSLO, act, drained, drawn_as, fresh_settings, in_oslo, now, of_type, operations, part,
    registered, said, scratch, sources, test, toasted, until_undrained, window, window_on,
    window_with,
};

/// The tests of the window's behaviour.
pub(crate) fn behaviour_tests() -> Vec<Test> {
    vec![
        test("a_place_found_is_kept_and_shown", added),
        test("a_place_is_removed_whatever_is_shown", removed),
        test("the_settings_are_read_against_the_table", read_back),
        test("refresh_asks_again_and_expiry_too", refreshed),
        test("an_out_of_date_forecast_is_said", stale),
        test("every_failure_of_the_service_has_its_sentence", failures),
        test("updated_is_written_again_as_time_passes", aged),
        test("the_hourly_view_pages", paging),
        test("the_current_location_follows_its_setting", location),
        test("the_keys_open_the_search_and_refresh", keys_pressed),
        test("the_view_is_kept", view_kept),
        test("the_window_s_size_and_state_are_kept", size_kept),
        test("the_shortcuts_dialog_lists_every_key_set", shortcuts_dialog),
        test("every_view_of_the_schema_is_a_page", enumerations),
        test("a_closed_window_is_freed_and_its_fetch_ended", closed),
        test(
            "a_forecast_s_load_is_an_operation_the_loading_page_follows",
            load_operation,
        ),
        test(
            "a_load_cancelled_shows_the_place_and_refresh_asks_again",
            load_cancelled,
        ),
        test("a_window_without_its_settings_writes_none", unsettled),
        test("a_place_shown_before_the_first_frame_stays", shown_first),
        test("a_zone_without_a_city_offers_none", no_offer),
        test("a_failure_is_retried_less_and_less_often", backed_off),
        test("the_polar_day_and_night_are_said", polar),
    ]
}

/// A place found in the popover is kept, first, and shown; Enter picks the
/// first place found for what is typed, at once; a place the table does
/// not hold, or more than may be kept, is not.
fn added() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let settings = in_oslo("hourly");
    let window = window_with(&settings);
    let popover = window.popover();
    popover.popup();
    // Enter pressed in the turn "Bergen" is typed, before GTK says the
    // text changed, picks the first place of what is typed.
    popover.entry().set_text("Bergen");
    assert!(typing::enter(&popover.entry()));
    drained();
    until_undrained("Bergen's forecast", || !window.busy());
    let kept: Vec<String> = settings
        .strv(setting::PLACES)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(kept.len(), 2, "{kept:?}");
    assert_eq!(kept[1], OSLO);
    assert!(kept[0].contains("Bergen"), "{kept:?}");
    assert_eq!(window.shown(), Shown::Place(kept[0].clone()));
    assert_eq!(settings.string(setting::SHOWN), kept[0]);
    // A row of the places list shows its place.
    window.popover().popup();
    drained();
    let rows = of_type::<PlaceRow>(&window.popover());
    let oslo = rows
        .iter()
        .find(|row| row.item().is_some_and(|item| item.identifier() == OSLO))
        .unwrap_or_else(|| panic!("no row of Oslo"));
    oslo.activate();
    drained();
    until_undrained("Oslo's forecast", || !window.busy());
    assert_eq!(window.shown(), Shown::Place(OSLO.to_owned()));
    // Enter with nothing found picks nothing.
    window.popover().pick_first();
    act(
        &window,
        "win.add-place",
        Some(&"Nowhere/Atlantis".to_variant()),
    );
    act(
        &window,
        "win.show-place",
        Some(&"Nowhere/Atlantis".to_variant()),
    );
    act(&window, "win.show-place", Some(&"@UTC".to_variant()));
    assert_eq!(window.shown(), Shown::Place(OSLO.to_owned()));
    // As many as may be kept, and one more.
    let table = atomos_places::Table::embedded().unwrap_or_else(|error| panic!("{}", said(&error)));
    let many: Vec<&str> = table
        .places()
        .iter()
        .filter(|place| place.coordinates.is_some())
        .map(|place| place.identifier)
        .take(LIMIT)
        .collect();
    settings
        .set_strv(setting::PLACES, many.as_slice())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    let window = window_with(&settings);
    let extra = table
        .places()
        .iter()
        .filter(|place| place.coordinates.is_some())
        .nth(LIMIT)
        .map_or_else(|| panic!("a place more"), |place| place.identifier);
    act(&window, "win.add-place", Some(&extra.to_variant()));
    toasted(&window, "No more places can be kept");
    window.destroy();
}

/// Removing the place shown shows the next one, and the welcome page after
/// the last; removing another keeps the one shown.
fn removed() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let settings = in_oslo("hourly");
    settings
        .set_strv(setting::PLACES, [OSLO, "NO/Bergen"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_with(&settings);
    assert_eq!(window.shown(), Shown::Place(OSLO.to_owned()));
    act(&window, "win.remove-place", Some(&"NO/Bergen".to_variant()));
    assert_eq!(window.shown(), Shown::Place(OSLO.to_owned()));
    act(&window, "win.remove-place", Some(&"NO/Bergen".to_variant()));
    act(&window, "win.add-place", Some(&"NO/Bergen".to_variant()));
    until_undrained("Bergen's forecast", || !window.busy());
    act(&window, "win.show-place", Some(&OSLO.to_variant()));
    until_undrained("Oslo's forecast", || !window.busy());
    act(&window, "win.remove-place", Some(&OSLO.to_variant()));
    until_undrained("Bergen's forecast", || !window.busy());
    assert_eq!(window.shown(), Shown::Place("NO/Bergen".to_owned()));
    // The row's own button removes its place.
    window.popover().popup();
    drained();
    let rows = of_type::<PlaceRow>(&window.popover());
    let bergen = rows
        .iter()
        .find(|row| {
            row.item()
                .is_some_and(|item| item.identifier() == "NO/Bergen")
        })
        .unwrap_or_else(|| panic!("no row of Bergen"));
    let remove: gtk::Button = part(bergen, "remove_button");
    remove.emit_clicked();
    drained();
    assert_eq!(window.shown(), Shown::Nothing);
    assert_eq!(window.page_name().as_deref(), Some("welcome"));
    assert!(settings.strv(setting::PLACES).is_empty());
    window.destroy();
}

/// Unknown, repeated and surplus identifiers of the setting are dropped
/// and said; a place shown last that is not kept gives way to the first
/// kept; without automatic location and without a place, the welcome page.
fn read_back() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let settings = fresh_settings();
    let table = atomos_places::Table::embedded().unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut setting_places = vec!["Nowhere/Atlantis", OSLO, OSLO];
    setting_places.extend(
        table
            .places()
            .iter()
            .filter(|place| place.identifier != OSLO)
            .map(|place| place.identifier)
            .take(LIMIT),
    );
    settings
        .set_strv(setting::PLACES, setting_places.as_slice())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settings
        .set_string(setting::SHOWN, "NO/Bergen")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_with(&settings);
    assert_eq!(window.shown(), Shown::Place(OSLO.to_owned()));
    window.destroy();
    let settings = fresh_settings();
    settings
        .set_boolean(setting::AUTOMATIC_LOCATION, false)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_with(&settings);
    assert_eq!(window.page_name().as_deref(), Some("welcome"));
    assert_eq!(window.location(), Location::Off);
    window.destroy();
}

/// Refresh asks the service again, keeping the page; so does the forecast's
/// expiry, by one timer. Each window asks a fake service of its own, which
/// no other party's asking reaches (the service's module says why).
fn refreshed() {
    let own = service::own();
    let sources = crate::sources_of(&own);
    let shown = window_on(&in_oslo("hourly"), &sources);
    own.answer(Answer::CURRENT, Answer::CURRENT);
    // The spinner is shown as the action runs, before the main loop does:
    // once it runs, the fake's answer may already have come.
    WidgetExt::activate_action(&shown, "win.refresh", None)
        .unwrap_or_else(|error| panic!("win.refresh: {}", said(&error)));
    assert_eq!(shown.refresh_face(), "spinner");
    until_undrained("the forecast again", || !shown.busy());
    assert_eq!(shown.refresh_face(), "icon");
    assert_eq!(own.seen(), vec!["de.ts13.atomos.Forecasts.Forecast"]);
    shown.destroy();
    // A forecast that expires a moment after it arrives is asked again.
    let own = service::own();
    let sources = crate::sources_of(&own);
    own.answer(Answer::Forecast { age: 300, left: 1 }, Answer::CURRENT);
    let expiring = window_on(&in_oslo("hourly"), &sources);
    own.answer(Answer::CURRENT, Answer::CURRENT);
    until_undrained("the expired forecast asked again", || {
        !own.seen().is_empty() && !expiring.busy()
    });
    assert_eq!(own.seen(), vec!["de.ts13.atomos.Forecasts.Forecast"]);
    expiring.destroy();
    // Without a place, Refresh asks nothing.
    let own = service::own();
    let welcome = window_on(&fresh_settings(), &crate::sources_of(&own));
    own.answer(Answer::CURRENT, Answer::CURRENT);
    welcome.refresh();
    drained();
    assert_eq!(own.seen(), Vec::<String>::new());
    welcome.destroy();
}

/// A forecast past its expiry -- no newer one could be fetched -- is shown
/// with the banner that says so.
fn stale() {
    fake().answer(
        Answer::Forecast {
            age: 7200,
            left: -3600,
        },
        Answer::CURRENT,
    );
    let window = window("hourly");
    assert!(window.banner_shown());
    assert_eq!(
        window.banner(),
        "This forecast is out of date: no newer one could be fetched"
    );
    crate::looks(&window, "stale");
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    act(&window, "win.refresh", None);
    until_undrained("the current forecast", || !window.busy());
    assert!(!window.banner_shown());
    window.destroy();
}

/// Each failure of the service is said in its own sentence; a failure
/// after a forecast keeps the forecast under the banner.
fn failures() {
    let cases = [
        (
            Answer::Error("Unavailable", json!({ "cause": "throttled" })),
            "MET Norway is not answering this computer for now. Try again later.",
        ),
        (
            Answer::Error("TooMany", json!({})),
            "Too many forecasts were asked for. Try again later.",
        ),
        (Answer::Garbage, "The forecast received could not be read"),
        (
            Answer::Error("Broken", json!({})),
            "The forecast received could not be read",
        ),
    ];
    let window = window("hourly");
    let temperature = window.report().map(|report| report.temperature());
    for (answer, sentence) in cases {
        fake().answer(answer, Answer::CURRENT);
        act(&window, "win.refresh", None);
        until_undrained("the answer", || !window.busy());
        assert!(window.banner_shown());
        assert_eq!(window.banner(), sentence);
        assert_eq!(
            window.report().map(|report| report.temperature()),
            temperature,
            "the forecast stays"
        );
    }
    window.destroy();
    // No service at all.
    let directory = scratch("none-");
    let nowhere = Sources {
        forecasts: Service::at(&directory.path().join("socket")),
        clock: sources().clock,
    };
    let window = window_on(&in_oslo("hourly"), &nowhere);
    assert_eq!(
        window.banner(),
        "The forecast service is not running, and no forecast can be shown"
    );
    window.destroy();
    fake().answer(Answer::CURRENT, Answer::CURRENT);
}

/// "Updated ..." counts the minutes since the forecast was fetched as the
/// clock moves, and is not written while the window is hidden.
fn aged() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let clock = sources().clock;
    let window = window("hourly");
    let hour = jiff::SignedDuration::from_hours(1);
    let report = window.report().unwrap_or_else(|| panic!("no report"));
    assert_eq!(report.updated(), "Updated 5 minutes ago.");
    let graph: HourlyGraph = part(&window, "hourly_graph");
    let hours = graph.columns();
    // Within the step in force: the same report, its age written again.
    clock.set(now() + hour / 2);
    window.aged();
    assert_eq!(window.report().as_ref(), Some(&report));
    assert_eq!(report.updated(), "Updated 35 minutes ago.");
    // The next step: the report of the same forecast for the time now,
    // its hours from that step.
    clock.set(now() + hour);
    window.aged();
    let later = window.report().unwrap_or_else(|| panic!("no report"));
    assert_ne!(later, report);
    assert_eq!(later.updated(), "Updated 1 hour ago.");
    let columns = graph.columns();
    assert_eq!(columns[0].label, "Now");
    assert_eq!(columns[0].temperature, hours[1].temperature);
    window.set_visible(false);
    drained();
    window.set_visible(true);
    drained();
    // The next day: today is Tuesday, not Monday.
    let weekday = |window: &Window| {
        window
            .report()
            .and_then(|report| report.days())
            .and_then(|days| days.item(0))
            .and_downcast::<DayItem>()
            .map(|day| day.weekday())
    };
    assert_eq!(weekday(&window).as_deref(), Some("Mon"));
    clock.set(now() + hour * 24);
    window.aged();
    assert_eq!(weekday(&window).as_deref(), Some("Tue"));
    clock.set(now());
    window.aged();
    assert_eq!(
        window.report().map(|report| report.updated()).as_deref(),
        Some("Updated 5 minutes ago.")
    );
    window.destroy();
}

/// The hourly view pages to later hours and back, its buttons shown where
/// it can; the daily view shows none.
fn paging() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let window = window("hourly");
    let scroller: gtk::ScrolledWindow = part(&window, "hourly_scroller");
    let adjustment = scroller.hadjustment();
    assert_eq!(window.paging_buttons(), (false, true));
    act(&window, "win.page-later", None);
    until_undrained("a page later", || adjustment.value() > 0.0);
    assert_eq!(window.paging_buttons(), (true, true));
    window.page(false);
    window.page(true);
    window.page(true);
    until_undrained("back to the start", || adjustment.value() < 1.0);
    act(&window, "win.page-earlier", None);
    assert_eq!(window.paging_buttons(), (false, true));
    let stack: adw::ViewStack = part(&window, "forecast_stack");
    stack.set_visible_child_name("daily");
    drained();
    assert_eq!(window.paging_buttons(), (false, false));
    window.destroy();
}

/// The current location: without a portal it is not available, and the
/// window shows the places kept; a position the portal says is shown with
/// its city's name; turning the setting off ends it, and on asks again.
fn location() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let settings = fresh_settings();
    let window = window_with(&settings);
    answered_by_the_portal(&window);
    assert_eq!(window.location(), Location::Unavailable);
    assert_eq!(
        window.current_location().description(),
        "Not available on this computer"
    );
    act(&window, "win.show-place", Some(&"".to_variant()));
    assert_eq!(window.shown(), Shown::Nothing);
    let oslo = Coordinates {
        latitude: 59.91,
        longitude: 10.75,
    };
    window.located(Ok(oslo));
    until_undrained("the current location's forecast", || !window.busy());
    assert_eq!(window.shown(), Shown::Current);
    assert_eq!(window.current_location().description(), "Oslo, Norway");
    assert!(window.current_location().shown());
    assert_eq!(settings.string(setting::SHOWN), "");
    assert_eq!(
        window.located_city().map(|city| city.identifier),
        Some(OSLO)
    );
    // Where no city is near, the position is named "Current Location".
    window.located(Ok(Coordinates {
        latitude: -89.0,
        longitude: 0.0,
    }));
    until_undrained("the pole's forecast", || !window.busy());
    // The portal's failure gives way to the places kept, or the welcome.
    window.located(Err(atomos_weather::portal::Error::Refused(2)));
    assert_eq!(window.location(), Location::Unavailable);
    assert_eq!(window.page_name().as_deref(), Some("welcome"));
    window.located(Ok(oslo));
    until_undrained("the current location's forecast", || !window.busy());
    act(&window, "win.add-place", Some(&OSLO.to_variant()));
    until_undrained("Oslo's forecast", || !window.busy());
    act(&window, "win.show-place", Some(&"".to_variant()));
    until_undrained("the current location's forecast", || !window.busy());
    act(&window, "win.remove-place", Some(&OSLO.to_variant()));
    // The switch's action is the setting's.
    act(&window, "win.automatic-location", None);
    assert!(!settings.boolean(setting::AUTOMATIC_LOCATION));
    drained();
    assert_eq!(window.location(), Location::Off);
    assert_eq!(window.current_location().description(), "");
    assert_eq!(window.page_name().as_deref(), Some("welcome"));
    // With a place kept, turning it on asks the portal again, whose
    // failure gives way to the place; turning it off shows the place too.
    window.located(Ok(oslo));
    until_undrained("the current location's forecast", || !window.busy());
    act(&window, "win.add-place", Some(&"NO/Bergen".to_variant()));
    act(&window, "win.show-place", Some(&"".to_variant()));
    until_undrained("the current location's forecast", || !window.busy());
    settings
        .set_boolean(setting::AUTOMATIC_LOCATION, true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    answered_by_the_portal(&window);
    assert_eq!(window.location(), Location::Unavailable);
    until_undrained("Bergen's forecast", || !window.busy());
    assert_eq!(window.shown(), Shown::Place("NO/Bergen".to_owned()));
    window.located(Ok(oslo));
    act(&window, "win.show-place", Some(&"".to_variant()));
    until_undrained("the current location's forecast", || !window.busy());
    assert_eq!(window.shown(), Shown::Current);
    settings
        .set_boolean(setting::AUTOMATIC_LOCATION, false)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("Bergen's forecast", || !window.busy());
    assert_eq!(window.shown(), Shown::Place("NO/Bergen".to_owned()));
    // Removing the last place with the current location known shows it.
    settings
        .set_boolean(setting::AUTOMATIC_LOCATION, true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    answered_by_the_portal(&window);
    window.located(Ok(oslo));
    until_undrained("the current location's forecast", || !window.busy());
    act(&window, "win.show-place", Some(&"NO/Bergen".to_variant()));
    until_undrained("Bergen's forecast", || !window.busy());
    act(&window, "win.remove-place", Some(&"NO/Bergen".to_variant()));
    until_undrained("the current location's forecast", || !window.busy());
    assert_eq!(window.shown(), Shown::Current);
    window.destroy();
    // A window without an application has no bus to ask the portal on.
    let lone = atomos_weather::window::Window::new(&registered(), &fresh_settings(), &sources());
    lone.set_application(None::<&gtk::Application>);
    settings
        .set_boolean(setting::AUTOMATIC_LOCATION, false)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settings
        .set_boolean(setting::AUTOMATIC_LOCATION, true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(lone.location(), Location::Unavailable);
    lone.destroy();
}

/// Runs the main context until the portal `window` asks has answered: the
/// tests' bus has none, and its failure comes back from the bus, the one
/// answer it gives -- so the wait is for `Unavailable` itself, which no
/// window here holds before it asks, not for the end of `Locating`, which
/// also holds before the setting's change has reached the window. A
/// position the test hands the window before then is cleared by that
/// failure when it comes.
fn answered_by_the_portal(window: &Window) {
    until_undrained("the portal's answer", || {
        window.location() == Location::Unavailable
    });
}

/// Ctrl+F's action opens the places search of the page shown; Refresh's
/// keys are the table's.
fn keys_pressed() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let window = window("hourly");
    act(&window, "win.search", None);
    let popover = window.popover();
    until_undrained("the places popover", || popover.is_visible());
    popover.popdown();
    window.destroy();
    let window = window_with(&fresh_settings());
    window.search("Troms\u{f8}");
    let popover = window.popover();
    until_undrained("the welcome page's popover", || popover.is_visible());
    assert_eq!(popover.entry().text(), "Troms\u{f8}");
    assert_eq!(popover.page().as_deref(), Some("results"));
    popover.popdown();
    drained();
    assert_eq!(popover.entry().text(), "", "closing clears the search");
    window.destroy();
}

/// The view shown is written as it is switched, and shown by the next
/// window.
fn view_kept() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let settings = in_oslo("hourly");
    let window = window_with(&settings);
    let stack: adw::ViewStack = part(&window, "forecast_stack");
    stack.set_visible_child_name("daily");
    drained();
    assert_eq!(settings.string(setting::VIEW), "daily");
    window.destroy();
    let window = window_with(&settings);
    let stack: adw::ViewStack = part(&window, "forecast_stack");
    assert_eq!(stack.visible_child_name().as_deref(), Some("daily"));
    window.destroy();
}

/// The window opens at its template's size, and the kit writes its size as
/// it closes, for the next window.
fn size_kept() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let settings = in_oslo("hourly");
    let window = window_with(&settings);
    assert_eq!(window.default_size(), (1050, 650));
    window.set_default_size(720, 520);
    window.close();
    drained();
    assert_eq!(
        (
            settings.int(window_state::WIDTH),
            settings.int(window_state::HEIGHT)
        ),
        (720, 520)
    );
    let next = window_with(&settings);
    assert_eq!(next.default_size(), (720, 520));
    next.destroy();
}

/// The shortcuts dialog shows every key of the whole table -- the kit's
/// common rows and the Weather's own -- each action's keys the
/// application's.
fn shortcuts_dialog() {
    let application = registered();
    let window = window("hourly");
    application.activate_action("shortcuts", None);
    atomos_desktop_testkit::picture::presented(&window)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no shortcuts dialog"));
    let tree = atomos_desktop_testkit::accessibility::tree(&dialog);
    atomos_desktop_testkit::accessibility::compare(&tree, &crate::golden("shortcuts", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let whole = shortcuts::table(&PROGRAM);
    for row in &whole {
        if let Some(action) = row.action {
            assert_eq!(
                application
                    .accels_for_action(action)
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                row.keys
                    .iter()
                    .map(|key| (*key).to_owned())
                    .collect::<Vec<_>>(),
                "{action}"
            );
        }
    }
    assert_eq!(shortcuts::sections(DOMAIN, &whole).len(), 1);
    dialog.force_close();
    window.destroy();
}

/// Every view the schema's enumeration names is a page of the window's,
/// shown as the setting names it: the window binds the setting by its word.
fn enumerations() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let settings = in_oslo("hourly");
    let range = settings
        .settings_schema()
        .and_then(|schema| {
            schema
                .key(setting::VIEW)
                .range()
                .get::<(String, glib::Variant)>()
        })
        .unwrap_or_else(|| panic!("no range of the view"));
    assert_eq!(range.0, "enum");
    let nicks = range
        .1
        .get::<Vec<String>>()
        .unwrap_or_else(|| panic!("no nicks"));
    assert_eq!(nicks, ["hourly", "daily"]);
    let window = window_with(&settings);
    let stack: adw::ViewStack = part(&window, "forecast_stack");
    for nick in nicks {
        settings
            .set_string(setting::VIEW, &nick)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        drained();
        assert_eq!(stack.visible_child_name().as_deref(), Some(nick.as_str()));
    }
    window.destroy();
}

/// A window closed while its forecast is fetched is freed: the fetch is
/// ended with it, and nothing of the window's holds it.
fn closed() {
    fake().answer(Answer::Silent, Answer::CURRENT);
    let window = Window::new(&registered(), &in_oslo("hourly"), &sources());
    // Presented, not waited for: the spinner of the fetch never lets the
    // window settle.
    window.present();
    until_undrained("the fetch under way", || window.refresh_face() == "spinner");
    let gone = window.downgrade();
    window.destroy();
    drop(window);
    until_undrained("the window freed", || gone.upgrade().is_none());
    // The last place removed while its forecast is fetched: the welcome
    // page ends the fetch.
    let window = Window::new(&registered(), &in_oslo("hourly"), &sources());
    window.present();
    until_undrained("the fetch under way", || window.refresh_face() == "spinner");
    window.remove(OSLO);
    assert_eq!(window.page_name().as_deref(), Some("welcome"));
    until_undrained("the fetch ended", || !window.busy());
    window.destroy();
    fake().answer(Answer::CURRENT, Answer::CURRENT);
}

/// A forecast's load is an operation for the view (R23.5, R23.6): while it
/// runs the loading page is the kit's empty state following it -- a
/// spinner and "Loading the Forecast" -- and the operations indicator
/// lists it; a load in place of the one that runs ends that one as
/// cancelled, and a load answered is done. Oracle: the rulebook's R23.5
/// and R23.6; technique: state-transition testing over the load's running
/// and ended states.
fn load_operation() {
    fake().answer(Answer::Silent, Answer::CURRENT);
    let window = Window::new(&registered(), &in_oslo("hourly"), &sources());
    // Presented, not waited for: the load never ends unanswered.
    window.present();
    until_undrained("the fetch under way", || window.refresh_face() == "spinner");
    assert_eq!(window.page_name().as_deref(), Some("loading"));
    let loading: EmptyState = part(&window, "loading_page");
    assert!(
        loading
            .status_page()
            .paintable()
            .is_some_and(|paintable| paintable.is::<adw::SpinnerPaintable>()),
        "a spinner while the load runs"
    );
    assert_eq!(loading.status_page().title(), "Loading the Forecast");
    atomos_desktop_testkit::picture::stilled(&loading.status_page());
    drawn_as(&loading, "loading");
    let operation = loading
        .operation()
        .unwrap_or_else(|| panic!("the load is no operation"));
    assert_eq!(operation.title(), "Loading the Forecast");
    assert_eq!(operation.scope(), Scope::View);
    assert_eq!(operation.state(), State::Running);
    let operations = operations();
    until_undrained("the indicator lists the load", || {
        operations
            .model()
            .iter::<Operation>()
            .flatten()
            .any(|shown| shown == operation)
    });
    assert_eq!(operation.state(), State::Running);
    // Asked again, answered: the load before is cancelled, the new one
    // done.
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    window.refresh();
    assert_eq!(operation.state(), State::Cancelled);
    let again = loading
        .operation()
        .unwrap_or_else(|| panic!("the load is no operation"));
    assert_eq!(again.state(), State::Running);
    until_undrained("the forecast", || !window.busy());
    assert_eq!(window.page_name().as_deref(), Some("place"));
    assert_eq!(again.state(), State::Finished);
    window.destroy();
}

/// A load the person cancels in the operations indicator (R23.5) ends
/// the fetch and shows the place's page as it was -- dashes where nothing
/// was shown yet, the forecast shown before where there was one -- with
/// Refresh to ask again; a Cancel that comes after a load ended changes
/// nothing. Oracle: the rulebook's R23.5 (the work listens to its Cancel);
/// technique: state-transition testing.
fn load_cancelled() {
    fake().answer(Answer::Silent, Answer::CURRENT);
    let window = Window::new(&registered(), &in_oslo("hourly"), &sources());
    window.present();
    until_undrained("the fetch under way", || window.refresh_face() == "spinner");
    let loading: EmptyState = part(&window, "loading_page");
    let first = loading
        .operation()
        .unwrap_or_else(|| panic!("the load is no operation"));
    first.cancel();
    assert_eq!(first.state(), State::Cancelled);
    assert_eq!(window.page_name().as_deref(), Some("place"));
    assert!(window.place_shown());
    assert_eq!(window.refresh_face(), "icon");
    assert!(window.report().is_some(), "the place's page, of dashes");
    // Asked again by Refresh, answered.
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    window.refresh();
    let answered = loading
        .operation()
        .unwrap_or_else(|| panic!("the load is no operation"));
    until_undrained("the forecast", || !window.busy());
    assert_eq!(answered.state(), State::Finished);
    let shown = window
        .report()
        .unwrap_or_else(|| panic!("no forecast shown"));
    // A Cancel after the load ended is nobody's.
    answered.cancel();
    assert_eq!(answered.state(), State::Finished);
    assert_eq!(window.report(), Some(shown.clone()));
    // A refresh cancelled keeps the forecast shown.
    fake().answer(Answer::Silent, Answer::CURRENT);
    window.refresh();
    let refreshing = loading
        .operation()
        .unwrap_or_else(|| panic!("the load is no operation"));
    refreshing.cancel();
    assert_eq!(refreshing.state(), State::Cancelled);
    assert_eq!(window.page_name().as_deref(), Some("place"));
    assert_eq!(window.report(), Some(shown));
    window.destroy();
    fake().answer(Answer::CURRENT, Answer::CURRENT);
}

/// A window made without its settings -- as a template would make it --
/// keeps and shows a place, and writes nothing.
fn unsettled() {
    let settings = fresh_settings();
    let window: Window = glib::Object::builder()
        .property("application", registered())
        .property("operations", operations())
        .build();
    window.add(OSLO);
    assert_eq!(window.shown(), Shown::Place(OSLO.to_owned()));
    assert_eq!(
        settings.strv(setting::PLACES),
        glib::StrV::new(),
        "nothing written"
    );
    assert_eq!(settings.string(setting::SHOWN), "");
    // No offer was looked for: taking it keeps nothing.
    window.remove(OSLO);
    window.take_offer();
    assert_eq!(window.shown(), Shown::Nothing);
    window.destroy();
}

/// A place the shell's search shows before the window's first frame
/// stays shown: the place shown last does not replace it.
fn shown_first() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let settings = in_oslo("hourly");
    let window = Window::new(&registered(), &settings, &sources());
    window.show("NO/Bergen");
    window.present();
    // The window's start has run once it offers the zone's city.
    until_undrained("Bergen's forecast, after the window's start", || {
        window.page_name().as_deref() == Some("place") && !window.busy() && window.offered()
    });
    assert_eq!(window.shown(), Shown::Place("NO/Bergen".to_owned()));
    assert_eq!(
        window.report().map(|report| report.place()).as_deref(),
        Some("Bergen, Norway")
    );
    window.destroy();
}

/// A system's zone that names no city -- UTC -- offers none on the
/// welcome page, and taking the offer keeps nothing.
fn no_offer() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let utc = Sources {
        clock: Clock::fixed(now()).in_zone(jiff::tz::TimeZone::UTC),
        ..sources()
    };
    let window = window_on(&fresh_settings(), &utc);
    assert_eq!(window.page_name().as_deref(), Some("welcome"));
    assert!(!window.offered());
    assert_eq!(window.offer(), "");
    window.take_offer();
    assert_eq!(window.shown(), Shown::Nothing);
    assert_eq!(window.page_name().as_deref(), Some("welcome"));
    window.destroy();
}

/// A failed or out-of-date answer is asked again after a minute, then
/// after twice as long each time, half an hour at most; a current one at
/// its expiry, a day at most, and the next failure after a minute again.
fn backed_off() {
    let failed = || Answer::Error("Unavailable", json!({ "cause": "network" }));
    fake().answer(failed(), Answer::CURRENT);
    let window = window("hourly");
    assert_eq!(window.planned(), Some(RETRY_FIRST));
    let asked_again = |answer: Answer| {
        fake().answer(answer, Answer::CURRENT);
        act(&window, "win.refresh", None);
        until_undrained("the answer", || !window.busy());
        window.planned()
    };
    assert_eq!(asked_again(failed()), Some(RETRY_FIRST * 2));
    let stale = Answer::Forecast {
        age: 7200,
        left: -3600,
    };
    assert_eq!(asked_again(stale), Some(RETRY_FIRST * 4));
    for _ in 0..8 {
        asked_again(failed());
    }
    assert_eq!(window.planned(), Some(RETRY_LIMIT));
    let Answer::Forecast { left, .. } = Answer::CURRENT else {
        unreachable!("the current answer is a forecast")
    };
    let expiry = Duration::from_secs(u64::try_from(left).unwrap_or_default());
    assert_eq!(asked_again(Answer::CURRENT), Some(expiry));
    let far = Answer::Forecast {
        age: 300,
        left: 30 * 86_400,
    };
    assert_eq!(asked_again(far), Some(REFRESH_LIMIT));
    assert_eq!(asked_again(failed()), Some(RETRY_FIRST));
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    window.destroy();
}

/// A day the sun does not rise -- Troms\u{f8} in December -- says "Polar
/// night" for its sunrise and sunset, and one it does not set -- the South
/// Pole -- "Polar day".
fn polar() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let window = window("hourly");
    for (place, said) in [
        ("NO/Troms\u{f8}", "Polar night"),
        ("AQ/Amundsen-Scott South Pole Station", "Polar day"),
    ] {
        window.show(place);
        until_undrained("the place's forecast", || {
            !window.busy() && window.shown() == Shown::Place(place.to_owned())
        });
        let report = window.report().unwrap_or_else(|| panic!("no report"));
        assert_eq!(
            (report.sunrise(), report.sunset()),
            (said.to_owned(), said.to_owned())
        );
    }
    window.destroy();
}
