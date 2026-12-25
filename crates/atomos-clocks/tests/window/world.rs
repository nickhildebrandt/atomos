// SPDX-License-Identifier: GPL-3.0-or-later

//! The world clocks: the face and its rows, the dialog that adds a place,
//! and the standalone page, on the fixed clock (Tuesday, 5 March 2024,
//! 09:41 in Berlin).

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use adw::prelude::*;
use atomos_clocks::binding;
use atomos_clocks::clock::Clock;
use atomos_clocks::location_dialog::LocationDialog;
use atomos_clocks::location_item::LocationItem;
use atomos_clocks::location_row::LocationRow;
use atomos_clocks::settings::keys as setting;
use atomos_clocks::window::Window;
use atomos_clocks::world_face::WorldFace;
use atomos_clocks::world_item::WorldItem;
use atomos_clocks::world_row::WorldRow;
use atomos_clocks::world_standalone::WorldStandalone;
use atomos_clocks_model::TimeZone;
use atomos_desktop_kit::empty_state::EmptyState;
use atomos_desktop_kit::window_state;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{motion, picture};
use atomos_places::{Kind, Name, Place};

use crate::{
    MINUTE, act, bus_drained, clock, dialog, fresh_settings, key_pressed, looks, narrowest,
    of_type, said, test, until_undrained, window_unread, window_with,
};

/// Berlin's identifier.
const BERLIN: &str = "DE/Berlin/Berlin";
/// Tokyo's.
const TOKYO: &str = "JP/Tokyo";
/// Honolulu's.
const HONOLULU: &str = "US/Hawaii/Honolulu";
/// The named zone UTC's, a place without coordinates.
const UTC: &str = "@UTC";
/// Sao Paulo's, the city's in the state of its name.
const SAO_PAULO: &str = "BR/S\u{e3}o Paulo/S\u{e3}o Paulo";

/// The tests of the world clocks.
pub(crate) fn tests() -> Vec<Test> {
    vec![
        test("the_world_clocks_are_drawn_in_their_order_and_light", drawn),
        test(
            "the_world_clocks_are_kept_in_the_settings_by_their_places",
            kept,
        ),
        test("the_world_clocks_follow_the_clock", followed),
        test(
            "the_world_page_without_a_clock_offers_one_in_the_kit_s_empty_state",
            empty_page,
        ),
        test(
            "the_location_dialog_searches_ranks_and_says_what_it_found",
            searched,
        ),
        test(
            "activating_a_place_adds_its_clock_and_never_an_added_one",
            chosen,
        ),
        test(
            "the_location_dialog_s_search_fills_its_width_and_adds_what_is_chosen",
            added,
        ),
        test(
            "escape_closes_the_location_dialog_and_adds_nothing",
            cancelled,
        ),
        test("a_world_clock_is_shown_alone_with_its_seconds", standalone),
        test(
            "a_place_located_before_the_zones_are_read_is_shown_once_they_are",
            located_unread,
        ),
        test(
            "a_narrow_standalone_page_shows_the_small_time",
            standalone_small,
        ),
        test(
            "a_world_face_without_a_clock_shows_and_adds_nothing",
            unattached,
        ),
        test(
            "a_result_of_a_place_whose_zone_is_unknown_names_it_alone",
            unknown_zone,
        ),
        test("an_object_of_another_type_gets_an_empty_row", other_objects),
    ]
}

/// A window on `clock` showing the world clocks of `places`.
fn world_window(clock: &Clock, places: &[&str]) -> Window {
    let settings = fresh_settings();
    settings
        .set_string(setting::PANEL, "world")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settings
        .set_strv(setting::WORLD_CLOCKS, places)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window_with(clock, &settings)
}

/// The places the settings keep.
fn stored(settings: &gio::Settings) -> Vec<String> {
    settings
        .strv(setting::WORLD_CLOCKS)
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// The one descendant of a widget of a type.
fn descendant<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> T {
    of_type::<T>(root)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no {}", T::static_type().name()))
}

/// The identifiers of the world rows, in the order shown.
fn shown(window: &Window) -> Vec<String> {
    of_type::<WorldRow>(&window.world())
        .iter()
        .filter_map(WorldRow::item)
        .map(|item| item.identifier())
        .collect()
}

/// The clock of a place on the face.
fn item(window: &Window, identifier: &str) -> WorldItem {
    window
        .world()
        .item(identifier)
        .unwrap_or_else(|| panic!("no clock of {identifier}"))
}

/// The world clocks of four zones, sorted by their offsets, each row in the
/// light of its place.
fn drawn() {
    let window = world_window(&clock(), &[BERLIN, TOKYO, UTC, HONOLULU]);
    looks(&window, "world-clocks");
    narrowest(&window, "world-clocks");
    assert_eq!(shown(&window), [HONOLULU, UTC, BERLIN, TOKYO]);
    let honolulu = item(&window, HONOLULU);
    assert_eq!(honolulu.time_label(), "22\u{200e}\u{2236}41");
    assert_eq!(honolulu.day_label(), "Yesterday");
    assert!(
        honolulu.subtitle().starts_with("Yesterday \u{2022} "),
        "{}",
        honolulu.subtitle()
    );
    assert_eq!(honolulu.sun_state(), "night");
    let berlin = item(&window, BERLIN);
    assert_eq!(berlin.day_label(), "");
    assert_eq!(berlin.subtitle(), "Current timezone");
    assert_eq!(berlin.sun_state(), "day");
    assert_eq!(berlin.title(), "Berlin, Berlin");
    assert_eq!(berlin.country_name().as_deref(), Some("Germany"));
    assert_eq!(berlin.place().map(|place| place.identifier), Some(BERLIN));
    let utc = item(&window, UTC);
    assert_eq!(utc.sun_state(), "none");
    assert_eq!(utc.sunrise_label(), "-");
    assert_eq!(utc.sunset_label(), "-");
    assert_eq!(utc.title(), utc.name());
    assert_eq!(utc.offset(), 0);
    assert_eq!(item(&window, TOKYO).offset(), 9 * 3600);
    for row in of_type::<WorldRow>(&window.world()) {
        let item = row
            .item()
            .unwrap_or_else(|| panic!("a row without a clock"));
        let state = item.sun_state();
        assert!(row.has_css_class(&state), "{}: {state}", item.identifier());
    }
    window.destroy();
}

/// The settings hold the places' identifiers, in the order they were
/// added; a place the table does not know is left out; a place is added
/// once.
fn kept() {
    let clock = clock();
    let settings = fresh_settings();
    settings
        .set_strv(setting::WORLD_CLOCKS, ["XX/Nowhere/Atlantis", BERLIN])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_with(&clock, &settings);
    let face = window.world();
    let identifiers = |face: &WorldFace| -> Vec<String> {
        face.clocks().iter().map(WorldItem::identifier).collect()
    };
    assert_eq!(identifiers(&face), [BERLIN]);
    face.add(TOKYO);
    // Added again while its zone is read: once.
    face.add(TOKYO);
    face.add(BERLIN);
    until_undrained("the zones read", || face.is_ready());
    bus_drained();
    assert_eq!(identifiers(&face), [BERLIN, TOKYO]);
    assert_eq!(stored(&settings), [BERLIN, TOKYO]);
    face.add("XX/Nowhere/Atlantis");
    assert_eq!(identifiers(&face), [BERLIN, TOKYO]);
    act(&face, "world.remove", Some(&"XX/Nowhere".to_variant()));
    assert_eq!(identifiers(&face), [BERLIN, TOKYO]);
    act(&face, "world.remove", Some(&BERLIN.to_variant()));
    assert_eq!(stored(&settings), [TOKYO]);
    assert!(face.item(BERLIN).is_none());
    act(&face, "world.remove", Some(&TOKYO.to_variant()));
    assert_eq!(stored(&settings), Vec::<String>::new());
    assert_eq!(of_type::<WorldRow>(&face), Vec::<WorldRow>::new());
    window.destroy();
    // A second window reads what the first wrote.
    let next = window_with(&clock, &settings);
    assert_eq!(next.world().clocks(), Vec::<WorldItem>::new());
    next.destroy();
}

/// Moving the clock moves the rows' times, their days and their light.
fn followed() {
    let clock = clock();
    let window = world_window(&clock, &[BERLIN, TOKYO]);
    let berlin = item(&window, BERLIN);
    let tokyo = item(&window, TOKYO);
    let row = of_type::<WorldRow>(&window.world())
        .into_iter()
        .find(|row| row.item().as_ref() == Some(&berlin))
        .unwrap_or_else(|| panic!("no row of Berlin"));
    assert!(row.has_css_class("day"));
    let sunrise = berlin.sunrise_label();
    // 21:41 in Berlin, 05:41 the next day in Tokyo.
    clock.advance(MINUTE * 60 * 12);
    bus_drained();
    assert_eq!(berlin.time_label(), "21\u{200e}\u{2236}41");
    assert_eq!(tokyo.day_label(), "Tomorrow");
    assert_eq!(berlin.sun_state(), "night");
    assert!(row.has_css_class("night"));
    assert!(!row.has_css_class("day"));
    assert_eq!(berlin.sunrise_label(), sunrise, "the same day's sunrise");
    // The next day in Berlin: the sunrise is that day's.
    clock.advance(MINUTE * 60 * 12);
    bus_drained();
    assert_eq!(berlin.time_label(), "09\u{200e}\u{2236}41");
    assert_ne!(berlin.sunrise_label(), sunrise, "the next day's sunrise");
    // The 12-hour clock writes every time anew.
    clock.set_twelve_hour(true);
    bus_drained();
    assert!(
        berlin.time_label().ends_with("AM"),
        "{}",
        berlin.time_label()
    );
    window.destroy();
}

/// The world page without a clock is the kit's empty state, the same as
/// every list's: its icon, "No World Clocks" and the button that adds one,
/// as the header's "+" does; gone with the first clock added.
fn empty_page() {
    let clock = clock();
    let window = world_window(&clock, &[]);
    let world = window.world();
    let empty: EmptyState = descendant(&world);
    let stack: adw::ViewStack = descendant(&world);
    assert_eq!(stack.visible_child_name().as_deref(), Some("empty"));
    assert!(empty.is_drawable(), "the empty page is shown");
    assert_eq!(
        (empty.icon_name(), empty.title(), empty.label()),
        (
            "globe-centered-symbolic".to_owned(),
            "No World Clocks".to_owned(),
            "_Add World Clock".to_owned()
        )
    );
    empty.button().emit_clicked();
    bus_drained();
    let dialog: LocationDialog = dialog(&window);
    dialog.force_close();
    closed(&window);
    // A clock added: the list, and the empty page no longer shown.
    world.add(TOKYO);
    until_undrained("Tokyo's zone", || {
        world.is_ready() && world.item(TOKYO).is_some()
    });
    bus_drained();
    assert_eq!(stack.visible_child_name().as_deref(), Some("clocks"));
    window.destroy();
}

/// Searches the dialog for `text`, and waits for the results: their zones
/// are read off the main thread.
fn found_for(dialog: &LocationDialog, text: &str) {
    dialog.search(text);
    until_undrained("the search's results", || !dialog.is_searching());
}

/// The location dialog of a window, opened by `win.new` on the world face.
fn opened(window: &Window) -> LocationDialog {
    act(window, "win.new", None);
    dialog::<LocationDialog>(window)
}

/// The search shows its empty page, no results, or the results ranked,
/// twelve at most; the entry searches as it is typed into.
fn searched() {
    let window = world_window(&clock(), &[BERLIN]);
    let dialog = opened(&window);
    assert_eq!(dialog.page().as_deref(), Some("empty"));
    assert_eq!(motion::violations(&dialog), Vec::<String>::new());
    // A search typed over is dropped: only the last one's results show.
    dialog.search("Qxzqxz");
    found_for(&dialog, "Lon");
    let results = dialog.results();
    assert_eq!(dialog.page().as_deref(), Some("results"));
    assert!(
        !results.is_empty() && results.len() <= 12,
        "{}",
        results.len()
    );
    assert_eq!(results[0].name(), "London");
    let gb = results
        .iter()
        .find(|item| item.identifier() == "GB/East and South East England/London")
        .unwrap_or_else(|| panic!("no London of England"));
    assert_eq!(gb.country().as_deref(), Some("United Kingdom"));
    assert_eq!(gb.description(), "Europe/London \u{2022} 1 hour behind");
    found_for(&dialog, "Sao Paulo");
    assert!(
        dialog
            .results()
            .iter()
            .any(|item| item.identifier() == SAO_PAULO),
        "Sao Paulo finds S\u{e3}o Paulo"
    );
    found_for(&dialog, "Qxzqxz");
    assert_eq!(dialog.page().as_deref(), Some("none"));
    assert_eq!(dialog.results(), Vec::<LocationItem>::new());
    found_for(&dialog, "");
    assert_eq!(dialog.page().as_deref(), Some("empty"));
    // The entry searches what is typed.
    let entry: gtk::SearchEntry = descendant(&dialog);
    entry.set_text("Tokyo");
    entry.emit_by_name::<()>("search-changed", &[]);
    until_undrained("the search's results", || !dialog.is_searching());
    assert_eq!(
        dialog
            .results()
            .first()
            .map(LocationItem::identifier)
            .as_deref(),
        Some(TOKYO)
    );
    let row: LocationRow = descendant(&dialog);
    let shown = row
        .item()
        .unwrap_or_else(|| panic!("a row without a place"));
    assert_eq!(shown.identifier(), TOKYO);
    assert!(
        shown
            .description()
            .starts_with("Asia/Tokyo \u{2022} 8 hours"),
        "{}",
        shown.description()
    );
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    bus_drained();
    looks(&window, "world-dialog");
    dialog.force_close();
    window.destroy();
}

/// Activating a result adds its place at once and closes the dialog; a
/// place that has a clock is marked, and activating it adds nothing.
fn chosen() {
    let window = world_window(&clock(), &[BERLIN]);
    let dialog = opened(&window);
    let heard = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
    dialog.connect_location_added({
        let heard = heard.clone();
        move |_, identifier| heard.borrow_mut().push(identifier)
    });
    found_for(&dialog, "Berlin");
    let results = dialog.results();
    let berlin = results
        .iter()
        .find(|item| item.identifier() == BERLIN)
        .unwrap_or_else(|| panic!("no Berlin"));
    assert!(berlin.added());
    dialog.choose(berlin);
    assert!(
        heard.borrow().is_empty(),
        "an added place is not added again"
    );
    // A row that carries no result adds nothing.
    let rows: Vec<LocationRow> = of_type(&dialog);
    let listbox = rows[0]
        .parent()
        .and_downcast::<gtk::ListBox>()
        .unwrap_or_else(|| panic!("a row outside a list"));
    listbox.emit_by_name::<()>("row-activated", &[&gtk::ListBoxRow::new()]);
    bus_drained();
    assert!(heard.borrow().is_empty());
    found_for(&dialog, "Lon");
    let results = dialog.results();
    let first = results
        .iter()
        .find(|item| !item.added())
        .unwrap_or_else(|| panic!("no place to add"));
    // Activating a row adds its place.
    let rows: Vec<LocationRow> = of_type(&dialog);
    let row = rows
        .iter()
        .find(|row| row.item().as_ref() == Some(first))
        .unwrap_or_else(|| panic!("no row of {}", first.identifier()));
    listbox.emit_by_name::<()>("row-activated", &[row]);
    closed(&window);
    assert_eq!(*heard.borrow(), [first.identifier()]);
    until_undrained("the clock's zone", || window.world().is_ready());
    assert!(window.world().item(&first.identifier()).is_some());
    window.destroy();
}

/// The search entry fills the dialog's width, which has neither Cancel nor
/// Add; the place chosen is added, the settings keep it, and the dialog
/// closes.
fn added() {
    let settings = fresh_settings();
    let window = window_with(&clock(), &settings);
    let dialog = opened(&window);
    // Laid out and drawn first, as a measure of a dialog just opened reads
    // no width yet.
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let entry: gtk::SearchEntry = descendant(&dialog);
    let content = entry
        .parent()
        .unwrap_or_else(|| panic!("an entry outside the dialog"));
    assert!(content.width() > 0, "the dialog laid out");
    let drawn = entry
        .compute_bounds(&content)
        .unwrap_or_else(|| panic!("the entry is not drawn"));
    assert!(entry.hexpands());
    assert_eq!(
        (f64::from(drawn.x()), f64::from(drawn.width())),
        (12.0, f64::from(content.width() - 24)),
        "the search fills the width, but for its margins"
    );
    assert!(
        of_type::<gtk::Button>(&dialog)
            .iter()
            .all(|button| button.label().is_none()),
        "no Cancel, no Add"
    );
    found_for(&dialog, "Tokyo");
    let tokyo = dialog
        .results()
        .into_iter()
        .find(|item| item.identifier() == TOKYO)
        .unwrap_or_else(|| panic!("no Tokyo"));
    dialog.choose(&tokyo);
    closed(&window);
    until_undrained("Tokyo's zone", || window.world().is_ready());
    assert!(window.world().item(TOKYO).is_some());
    assert_eq!(stored(&settings), [TOKYO]);
    window.destroy();
}

/// Escape in the search closes the dialog and adds nothing; a place said
/// added is added and the dialog closes; a dialog closed while it searches
/// ends its search.
fn cancelled() {
    let window = world_window(&clock(), &[]);
    let dialog = opened(&window);
    let entry: gtk::SearchEntry = descendant(&dialog);
    entry.emit_by_name::<()>("stop-search", &[]);
    closed(&window);
    assert_eq!(window.world().clocks(), Vec::<WorldItem>::new());
    let dialog = opened(&window);
    let heard = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
    dialog.connect_location_added({
        let heard = heard.clone();
        move |_, identifier| heard.replace(identifier).clear()
    });
    dialog.emit_by_name::<()>("location-added", &[&UTC]);
    closed(&window);
    assert_eq!(*heard.borrow(), UTC);
    until_undrained("UTC's zone", || window.world().is_ready());
    assert!(window.world().item(UTC).is_some());
    // Closed while a search is under way: the search ends with the dialog.
    let dialog = opened(&window);
    dialog.search("Lon");
    assert!(dialog.is_searching());
    dialog.force_close();
    drop(dialog);
    closed(&window);
    bus_drained();
    assert!(window.visible_dialog().is_none());
    window.destroy();
}

/// Runs the main context until the window shows no dialog.
fn closed(window: &Window) {
    until_undrained("the dialog closing", || window.visible_dialog().is_none());
}

/// `world.show` pushes the standalone page, the clock ticking every second;
/// Escape leaves it and the seconds stop.
fn standalone() {
    let clock = clock();
    let window = world_window(&clock, &[BERLIN, UTC]);
    let face = window.world();
    act(&face, "world.show", Some(&"XX/Nowhere".to_variant()));
    assert_eq!(window.page(), "main");
    act(&face, "world.show", Some(&BERLIN.to_variant()));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    bus_drained();
    assert_eq!(window.page(), "standalone");
    assert!(clock.seconds());
    assert_eq!(window.title().as_deref(), Some("Berlin, Berlin"));
    let page: WorldStandalone = descendant(&window);
    assert_eq!(
        page.item().map(|item| item.identifier()).as_deref(),
        Some(BERLIN)
    );
    assert!(!page.is_small());
    looks(&window, "world-standalone");
    assert!(key_pressed(
        &window,
        gtk::gdk::Key::Escape,
        gtk::gdk::ModifierType::empty()
    ));
    until_undrained("the main page, the seconds stopped", || {
        window.page() == "main" && !clock.seconds()
    });
    assert_eq!(window.page(), "main");
    assert!(!clock.seconds());
    window.destroy();
}

/// Verifies: R21.6. Technique: state transition (a place located while the
/// kept clocks' zones are still read, then the read handed over). Oracle:
/// specification (`WorldFace::locate`: asked before the clocks kept are
/// read, it is done once they are). The zones are handed over only when the
/// main context runs, which it has not between the window's making and the
/// ask: the order is the test's, never the clock's.
fn located_unread() {
    let clock = clock();
    let settings = fresh_settings();
    settings
        .set_strv(setting::WORLD_CLOCKS, [BERLIN])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_unread(&clock, &settings);
    let world = window.world();
    assert!(!world.is_ready(), "the zones are not read yet");
    world.locate(BERLIN);
    assert_eq!(window.page(), "main", "nothing shown before the read");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the zones read", || world.is_ready());
    bus_drained();
    assert_eq!(window.page(), "standalone");
    let page: WorldStandalone = descendant(&window);
    assert_eq!(
        page.item().map(|item| item.identifier()).as_deref(),
        Some(BERLIN)
    );
    window.destroy();
}

/// Below 400 sp the standalone page shows the small time.
fn standalone_small() {
    let clock = clock();
    let settings = fresh_settings();
    settings
        .set_strv(setting::WORLD_CLOCKS, [UTC])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for (key, size) in [(window_state::WIDTH, 360), (window_state::HEIGHT, 600)] {
        settings
            .set_int(key, size)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let window = window_with(&clock, &settings);
    act(&window.world(), "world.show", Some(&UTC.to_variant()));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    bus_drained();
    let page: WorldStandalone = descendant(&window);
    assert!(page.is_small());
    looks(&window, "world-standalone-small");
    window.destroy();
}

/// A face never attached to a clock has no clocks, adds and removes none,
/// and opens no dialog.
fn unattached() {
    let face: WorldFace = glib::Object::new();
    assert_eq!(face.clocks(), Vec::<WorldItem>::new());
    face.add(BERLIN);
    face.remove(BERLIN);
    assert!(face.item(BERLIN).is_none());
    assert!(face.activate_new().is_none());
}

/// A place whose zone the system does not hold.
fn atlantis() -> &'static Place {
    Box::leak(Box::new(Place {
        identifier: "XX/Atlantis",
        kind: Kind::City,
        name: Name {
            english: "Atlantis",
            context: None,
        },
        state: None,
        country: None,
        country_code: None,
        zone: "Nowhere/Lost_City",
        coordinates: None,
    }))
}

/// A search result of a place of an unknown zone names its zone alone,
/// its underscores spaces; a clock made of no place reads nothing.
fn unknown_zone() {
    let clock = clock();
    let bare: WorldItem = glib::Object::new();
    bare.update(&clock);
    assert!(bare.place().is_none());
    assert_eq!(bare.time_label(), "");
    let place = atlantis();
    let unknown = place.time_zone();
    assert!(unknown.is_err(), "Atlantis has a zone");
    let result = LocationItem::new(place, unknown.as_ref(), &clock, false);
    assert_eq!(result.description(), "Nowhere/Lost City");
    assert_eq!(result.name(), "Atlantis");
    assert_eq!(result.country(), None);
    assert!(!result.added());
}

/// A list of world clocks given another object shows an empty label, and
/// a row made without its item shows nothing and binds nothing.
fn other_objects() {
    let bare: WorldRow = glib::Object::new();
    assert!(bare.item().is_none());
    assert!(bare.action_target_value().is_none());
    let bare: LocationRow = glib::Object::new();
    assert!(bare.item().is_none());
    let stranger: glib::Object =
        LocationItem::new(atlantis(), Ok(&TimeZone::UTC), &clock(), true).upcast();
    let row = binding::row_of(&stranger, WorldRow::new);
    let label = row
        .downcast::<gtk::Label>()
        .unwrap_or_else(|row| panic!("a {} for a stranger", row.type_().name()));
    assert_eq!(label.label(), "");
}
