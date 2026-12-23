// SPDX-License-Identifier: GPL-3.0-or-later

//! The window as a person and a screen reader meet it: the welcome page,
//! a place's page in its hourly and daily views, its details, the places
//! popover, the banner, a day's parts; each main view in English, German,
//! the dark and the high-contrast styles, large text and the smallest
//! size; the keyboard's walk through every control.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::empty_state::{EmptyState, Kind};
use atomos_desktop_kit::motion::Transition;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::{accessibility, conformance, picture, translations};
use atomos_journal::Priority;
use atomos_weather::application::PROGRAM;
use atomos_weather::day_row::DayRow;
use atomos_weather::hourly_graph::HourlyGraph;
use atomos_weather::place_row::{PlaceRow, remove_name};
use atomos_weather::places_popover::PlacesPopover;
use atomos_weather::range_bar::RangeBar;
use atomos_weather::report::{Reading, Report};
use atomos_weather::window::Window;
use serde_json::json;

use crate::service::{Answer, fake};
use crate::{
    act, descendants, drained, fresh_settings, golden, looks, narrowest, of_type, part, registered,
    said, test, until_undrained, window, window_with,
};

/// A main view's window, made.
type Made = fn() -> Window;

/// The main views: the topic of their goldens, and the window of each.
const VIEWS: [(&str, Made); 3] = [("welcome", welcome), ("hourly", hourly), ("daily", daily)];

/// The welcome page: no place kept, and no current location.
fn welcome() -> Window {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    window_with(&fresh_settings())
}

/// Oslo's page, in the hourly view.
fn hourly() -> Window {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    window("hourly")
}

/// Oslo's page, in the daily view.
fn daily() -> Window {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    window("daily")
}

/// The tests of the views.
pub(crate) fn view_tests() -> Vec<Test> {
    vec![
        test("every_template_is_built_and_conforms", conforms),
        test("each_view_and_state_moves_as_the_kit_has_it", moves),
        test("the_welcome_page_offers_the_city_of_the_zone", welcome_page),
        test("the_hourly_view_draws_the_next_hours", hourly_view),
        test("the_daily_view_lists_ten_days", daily_view),
        test("the_details_say_every_value", details),
        test("the_places_popover_searches", popover),
        test("a_failure_is_said_in_the_banner", failure),
        test("a_day_s_parts_are_shown_in_a_popover", day_parts),
        test("the_main_views_fit_the_smallest_window", smallest),
        test("the_keyboard_reaches_every_control", keyboard_walk),
        test("the_dark_style_is_drawn", dark),
        test("the_high_contrast_style_is_drawn", high_contrast),
        test("the_window_speaks_german", german),
        test("text_from_right_to_left_mirrors_the_graphs", mirrored),
        test("a_sparse_forecast_draws_what_it_has", sparse_graph),
        test("a_graph_without_hours_draws_nothing", empty_graph),
        test("the_hours_follow_the_desktop_s_clock_format", clock_format),
        test(
            "the_apparent_temperature_is_said_where_it_reads_otherwise",
            apparent,
        ),
        test("a_forecast_without_a_step_is_an_empty_state", stepless),
        test("past_the_hourly_range_the_hourly_view_says_so", hourless),
    ]
}

/// The tests that run after every other: GTK, its text scaled once, draws
/// text a little differently even after it is scaled back.
pub(crate) fn last_tests() -> Vec<Test> {
    vec![test(
        "large_text_is_neither_cut_off_nor_outside",
        large_text,
    )]
}

/// The welcome, loading and place pages, the hourly and daily forecasts and
/// each places popover's places, results and "No Results" are views and
/// states of views, which crossfade; the refresh button's icon and spinner
/// are a control's face, which changes at once.
fn moves() {
    let window = hourly();
    let kind = |widget: &gtk::Widget| Transition::of(widget);
    let pages: adw::ViewStack = part(&window, "pages");
    assert_eq!(kind(pages.upcast_ref()), Some(Transition::Content));
    assert_eq!(pages.visible_child_name().as_deref(), Some("place"));
    let forecasts: adw::ViewStack = part(&window, "forecast_stack");
    assert_eq!(kind(forecasts.upcast_ref()), Some(Transition::Content));
    let refresh: gtk::Stack = part(&window, "refresh_stack");
    assert_eq!(kind(refresh.upcast_ref()), Some(Transition::Instant));
    let popovers = of_type::<PlacesPopover>(&window);
    assert_eq!(popovers.len(), 2, "the welcome page's and the header's");
    for popover in popovers {
        let stack: adw::ViewStack = part(&popover, "stack");
        assert_eq!(kind(stack.upcast_ref()), Some(Transition::Content));
        popover.search("Berl");
        assert_eq!(stack.visible_child_name().as_deref(), Some("results"));
        popover.search("Qqqqzzz");
        assert_eq!(stack.visible_child_name().as_deref(), Some("none"));
        popover.search("");
        assert_eq!(stack.visible_child_name().as_deref(), Some("places"));
    }
    window.destroy();
}

/// Every template is built -- the window's, the popovers', the rows' --
/// and the window holds to the desktop's conformance.
fn conforms() {
    let window = hourly();
    assert_eq!(
        conformance::violations(
            &PROGRAM,
            &registered(),
            &window,
            Path::new(env!("CARGO_MANIFEST_DIR"))
        ),
        Vec::<String>::new()
    );
    assert_ne!(of_type::<HourlyGraph>(&window).len(), 0);
    window.destroy();
    let window = daily();
    assert_ne!(of_type::<DayRow>(&window).len(), 0);
    assert_ne!(of_type::<RangeBar>(&window).len(), 0);
    window.destroy();
}

/// The welcome page, the kit's empty state of no place kept (R23.6,
/// decision 0267), whose button opens the places search at itself, its
/// offer of Oslo -- the zone's city -- and its picture; taking the offer
/// keeps and shows Oslo.
fn welcome_page() {
    let window = welcome();
    assert_eq!(window.page_name().as_deref(), Some("welcome"));
    let state: EmptyState = part(&window, "welcome");
    assert_eq!(state.kind(), Kind::Empty);
    assert_eq!(state.icon_name(), "de.ts13.atomos.Weather-symbolic");
    assert_eq!(state.title(), "No Places");
    assert_eq!(state.label(), "_Add Place");
    assert_eq!(state.action_name().as_deref(), Some("win.search"));
    assert!(state.button().is_visible());
    assert!(window.offered());
    assert_eq!(window.offer(), "Show Weather for Oslo, Norway");
    assert!(!window.place_shown());
    looks(&window, "welcome");
    let popover = window.popover();
    assert_eq!(
        popover.parent(),
        Some(state.button().upcast::<gtk::Widget>())
    );
    state.button().emit_clicked();
    until_undrained("the places search", || popover.is_visible());
    popover.popdown();
    drained();
    window.take_offer();
    until_undrained("Oslo's forecast", || !window.busy());
    assert_eq!(window.page_name().as_deref(), Some("place"));
    assert_eq!(
        window.report().map(|report| report.place()).as_deref(),
        Some("Oslo, Norway")
    );
    window.destroy();
}

/// Oslo's page in the hourly view: the conditions, the graph's 48 hours
/// from now, and its picture.
fn hourly_view() {
    let window = hourly();
    assert_eq!(window.page_name().as_deref(), Some("place"));
    let report = window.report().unwrap_or_else(|| panic!("no report"));
    assert_eq!(report.place(), "Oslo, Norway");
    assert_eq!(report.updated(), "Updated 5 minutes ago.");
    assert!(
        report.temperature().ends_with('\u{b0}'),
        "{}",
        report.temperature()
    );
    let graph: HourlyGraph = part(&window, "hourly_graph");
    let columns = graph.columns();
    assert_eq!(
        columns.first().map(|column| column.label.as_str()),
        Some("Now")
    );
    assert!(columns.len() > 40, "{}", columns.len());
    assert_eq!(
        graph.accessible_role(),
        gtk::AccessibleRole::Img,
        "the graph is a picture"
    );
    assert_eq!(window.paging_buttons(), (false, true));
    looks(&window, "hourly");
    window.destroy();
}

/// Oslo's page in the daily view: ten days from today, and its picture.
fn daily_view() {
    let window = daily();
    let rows = of_type::<DayRow>(&window);
    assert_eq!(rows.len(), 10);
    let first = rows[0].item().unwrap_or_else(|| panic!("no day"));
    assert_eq!(first.weekday(), "Mon");
    assert_eq!(first.date(), "Dec 21");
    // A screen reader hears each day's date, condition, low and high.
    let description = first.description();
    assert!(
        description.starts_with("Dec 21: ")
            && description.contains(&format!(", low {}, high {}", first.low(), first.high())),
        "{description}"
    );
    for row in &rows {
        assert!(gtk::test_accessible_has_property(
            row,
            gtk::AccessibleProperty::Description
        ));
    }
    assert_eq!(window.paging_buttons(), (false, false));
    looks(&window, "daily");
    window.destroy();
}

/// The details, drawn on their own: every value with its unit.
fn details() {
    let window = hourly();
    let details: gtk::Box = part(&window, "details");
    let report = window.report().unwrap_or_else(|| panic!("no report"));
    for value in [
        report.wind(),
        report.humidity(),
        report.pressure(),
        report.dew_point(),
        report.ultraviolet(),
        report.fog(),
        report.sunrise(),
        report.sunset(),
    ] {
        assert!(!value.is_empty() && value != "\u{2014}", "{value:?}");
    }
    assert_eq!(report.sunrise(), "09:18");
    // Two columns side by side at the window's width; one below the
    // two-column breakpoint (R23.7).
    assert_eq!(details.orientation(), gtk::Orientation::Horizontal);
    window.set_default_size(700, 650);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the details in one column", || {
        details.orientation() == gtk::Orientation::Vertical
    });
    window.set_default_size(1050, 650);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the details in two columns", || {
        details.orientation() == gtk::Orientation::Horizontal
    });
    let drawn = picture::rendered(&details).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("details", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
}

/// What a popover shows: its child, which a picture of the popover's own
/// surface would not hold.
fn shown(popover: &impl IsA<gtk::Popover>) -> gtk::Widget {
    let child = popover
        .as_ref()
        .child()
        .unwrap_or_else(|| panic!("a popover without a child"));
    until_undrained("the popover drawn", || {
        child.is_mapped() && child.width() > 0
    });
    child
}

/// The places popover: the current location and Oslo listed, then the
/// places a search finds, and "No Results" -- the kit's empty state,
/// compact -- each drawn and named as its goldens hold it.
fn popover() {
    let window = hourly();
    let popover = window.popover();
    // The test's compositor grants no grab without a person's input: a
    // popover that hides itself on a click elsewhere is not shown.
    popover.set_autohide(false);
    popover.popup();
    drained();
    assert_eq!(popover.page().as_deref(), Some("places"));
    // The place shown is the row checked; each remove button names its
    // place.
    let rows = of_type::<PlaceRow>(&popover);
    let oslo = rows
        .iter()
        .find(|row| {
            row.item()
                .is_some_and(|item| item.identifier() == "NO/Oslo")
        })
        .unwrap_or_else(|| panic!("no row of Oslo"));
    assert!(gtk::test_accessible_has_state(
        oslo,
        gtk::AccessibleState::Checked
    ));
    assert_eq!(remove_name("Oslo"), "Remove Oslo");
    // An item of another kind makes a row of nothing.
    assert_eq!(
        PlaceRow::of(&glib::Object::new::<glib::Object>()).item(),
        None
    );
    assert_eq!(
        DayRow::of(&glib::Object::new::<glib::Object>()).item(),
        None
    );
    looks(&shown(&popover), "popover");
    popover.entry().set_text("Berl");
    until_undrained("the places found", || {
        popover.page().as_deref() == Some("results")
    });
    assert!(
        popover.results().iter().any(|item| item.name() == "Berlin"),
        "Berlin found"
    );
    // A row that holds no place -- which no list of the popover's makes --
    // chooses nothing.
    let results: gtk::ListBox = part(&popover, "results_list");
    results.emit_by_name::<()>("row-activated", &[&gtk::ListBoxRow::new()]);
    assert!(popover.is_visible(), "the popover stays");
    looks(&shown(&popover), "results");
    popover.search("Qqqqzzz");
    assert_eq!(popover.page().as_deref(), Some("none"));
    let none = of_type::<EmptyState>(&popover)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no state of a search without results"));
    assert_eq!(none.kind(), Kind::NoResults);
    assert_eq!(none.title(), "No Results");
    assert!(none.compact());
    looks(&shown(&popover), "none");
    popover.search("  ");
    assert_eq!(popover.page().as_deref(), Some("places"));
    popover.popdown();
    window.destroy();
}

/// The service's failure is said in the banner, over a page of em dashes
/// where no forecast was shown, and with its Refresh button, and in the
/// journal.
fn failure() {
    fake().answer(
        Answer::Error("Unavailable", json!({ "cause": "network" })),
        Answer::CURRENT,
    );
    let window = window("hourly");
    assert!(window.banner_shown());
    assert_eq!(
        window.banner(),
        "No forecast could be fetched. Check the network connection."
    );
    let failure = journal::awaited(Sought::Failure("no forecast came"));
    assert_eq!(failure.priority(), Priority::Warning);
    let report = window.report().unwrap_or_else(|| panic!("no report"));
    assert_eq!(report.temperature(), "\u{2014}");
    assert_eq!(report.updated(), "");
    assert!(!report.held());
    looks(&window, "failed");
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    window.destroy();
}

/// Activating a day shows the popover of its four parts.
fn day_parts() {
    let window = daily();
    let rows = of_type::<DayRow>(&window);
    let row = &rows[1];
    row.parts().set_autohide(false);
    row.activate();
    drained();
    let parts = row.parts();
    until_undrained("the parts' popover", || parts.is_visible());
    assert!(
        row.item()
            .is_some_and(|item| !item.afternoon_temperature().is_empty())
    );
    looks(&shown(&parts), "parts");
    parts.popdown();
    // The list's activation of a row, as a click makes it, opens it as
    // well: the row is the action's.
    assert_eq!(
        rows[2].action_name().as_deref(),
        Some(atomos_weather::day_row::SHOW_PARTS)
    );
    rows[2].parts().set_autohide(false);
    act(&rows[2], atomos_weather::day_row::SHOW_PARTS, None);
    until_undrained("the parts' popover", || rows[2].parts().is_visible());
    rows[2].parts().popdown();
    window.destroy();
}

/// Every main view at the rulebook's smallest size.
fn smallest() {
    for (topic, made) in VIEWS {
        let window = made();
        narrowest(&window, topic);
        window.destroy();
    }
}

/// Whether a widget is a control a person acts on, shown and enabled.
fn is_control(widget: &gtk::Widget) -> bool {
    accessibility::CONTROLS.contains(&widget.accessible_role())
        && widget.is_visible()
        && widget.is_sensitive()
        && widget.is_child_visible()
        && widget.is_focusable()
        && widget.can_focus()
}

/// The controls under a widget, shown and enabled.
fn controls(root: &gtk::Widget, found: &mut Vec<gtk::Widget>) {
    if !root.is_visible() || !root.is_child_visible() {
        return;
    }
    if is_control(root) && root.is_mapped() {
        found.push(root.clone());
    }
    let mut child = root.first_child();
    while let Some(widget) = child {
        controls(&widget, found);
        child = widget.next_sibling();
    }
}

/// One press of Tab in the window, entering a list's row as Tab does in an
/// active window (the test's compositor activates none).
fn tab(window: &Window) {
    let before = GtkWindowExt::focus(window);
    if !window.child_focus(gtk::DirectionType::TabForward) {
        GtkWindowExt::set_focus(window, None::<&gtk::Widget>);
        return;
    }
    let row = before
        .filter(|before| GtkWindowExt::focus(window).as_ref() == Some(before))
        .and_then(|before| before.downcast::<gtk::ListBoxRow>().ok());
    if let Some(child) = row.and_then(|row| row.child()) {
        child.child_focus(gtk::DirectionType::TabForward);
    }
}

/// Tab from the window around once, in every main view: every control is
/// reached.
fn keyboard_walk() {
    for (topic, made) in VIEWS {
        let window = made();
        let mut wanted = Vec::new();
        controls(window.upcast_ref(), &mut wanted);
        assert!(!wanted.is_empty(), "{topic}");
        let mut reached: Vec<gtk::Widget> = Vec::new();
        for _ in 0..2000 {
            tab(&window);
            drained();
            let Some(focused) = GtkWindowExt::focus(&window) else {
                continue;
            };
            let control = std::iter::successors(Some(focused), gtk::Widget::parent)
                .find(|widget| wanted.contains(widget));
            if let Some(control) = control.filter(|control| !reached.contains(control)) {
                reached.push(control);
            }
            if reached.len() == wanted.len() {
                break;
            }
        }
        let missed: Vec<String> = wanted
            .iter()
            .filter(|widget| !reached.contains(widget))
            .map(|widget| format!("{} {:?}", widget.type_().name(), widget.buildable_id()))
            .collect();
        assert!(missed.is_empty(), "{topic}: not reached by Tab: {missed:?}");
        window.destroy();
    }
}

/// Every main view drawn in a style, compared with the goldens of
/// `<style>-<view>`.
fn drawn_in(style: &str) {
    for (topic, made) in VIEWS {
        let window = made();
        let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(
            window.has_css_class("high-contrast"),
            style == "high-contrast"
        );
        window.destroy();
        picture::compare(&drawn, &golden(&format!("{style}-{topic}"), "window.png"))
            .unwrap_or_else(|error| panic!("{style} {topic}: {}", said(&error)));
    }
}

/// The dark style.
fn dark() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    drained();
    assert!(styles.is_dark());
    drawn_in("dark");
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
}

/// The high-contrast style, which the window follows while it is open.
fn high_contrast() {
    // Without a portal, libadwaita reads the desktop's own setting.
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    settings
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(adw::StyleManager::default().is_high_contrast());
    drawn_in("high-contrast");
    let window = hourly();
    assert!(window.has_css_class("high-contrast"));
    settings.reset("high-contrast");
    drained();
    assert!(!window.has_css_class("high-contrast"));
    window.destroy();
}

/// Every main view in German: its picture, its tree, and every control
/// named, a menu button's toggle by its button.
fn german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_weather::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    PROGRAM.translate_from(compiled.path());
    let mut seen = Vec::new();
    for (topic, made) in VIEWS {
        let window = made();
        seen.push((
            topic,
            picture::rendered(&window),
            accessibility::tree(&window),
            accessibility::unnamed(&window),
        ));
        window.destroy();
    }
    PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    for (topic, drawn, tree, unnamed) in seen {
        assert_eq!(unnamed, Vec::<String>::new(), "german-{topic}");
        let drawn = drawn.unwrap_or_else(|error| panic!("{}", said(&error)));
        let topic = format!("german-{topic}");
        picture::compare(&drawn, &golden(&topic, "window.png"))
            .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
        accessibility::compare(&tree, &golden(&topic, "tree.txt"))
            .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    }
}

/// Text from right to left: the hourly graph starts at the right, its
/// paging mirrored, and the range bars fill from the right.
fn mirrored() {
    let window = hourly();
    window.set_direction(gtk::TextDirection::Rtl);
    for widget in descendants(window.upcast_ref()) {
        widget.set_direction(gtk::TextDirection::Rtl);
    }
    window.set_default_size(600, 500);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let scroller: gtk::ScrolledWindow = part(&window, "hourly_scroller");
    let adjustment = scroller.hadjustment();
    // A forecast shown from right to left starts at the right.
    adjustment.set_value(adjustment.lower());
    act(&window, "win.refresh", None);
    until_undrained("the forecast again", || !window.busy());
    drained();
    assert_eq!(window.paging_buttons(), (false, true));
    window.page(false);
    until_undrained("the later hours", || {
        adjustment.value() < adjustment.upper() - adjustment.page_size() - 1.0
    });
    window.page(true);
    drained();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&scroller).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("mirrored", "hourly.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    let window = daily();
    for widget in descendants(window.upcast_ref()) {
        widget.set_direction(gtk::TextDirection::Rtl);
    }
    drained();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let bar = of_type::<RangeBar>(&window)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no range bar"));
    let drawn = picture::rendered(&bar).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("mirrored", "range.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
}

/// GTK's dots per inch, in 1024ths, of text scaled by one and a half.
const LARGE_TEXT_DPI: i32 = 96 * 1024 * 3 / 2;

/// GTK's text scaled by one and a half: in every main view no label is cut
/// short, ellipsized or drawn outside the window, unless a list scrolls it.
fn large_text() {
    let display = gtk::gdk::Display::default().unwrap_or_else(|| panic!("no display"));
    let gtk_settings = gtk::Settings::for_display(&display);
    gtk_settings.set_gtk_xft_dpi(LARGE_TEXT_DPI);
    drained();
    for (topic, made) in VIEWS {
        let window = made();
        looks(&window, &format!("large-text-{topic}"));
        let cut: Vec<String> = descendants(window.upcast_ref())
            .iter()
            .filter_map(|widget| widget.downcast_ref::<gtk::Label>())
            .filter(|label| label.is_drawable() && !label.text().is_empty())
            .filter(|label| cut_off(&window, label))
            .map(|label| label.text().to_string())
            .collect();
        assert!(cut.is_empty(), "{topic}: cut off at 1.5: {cut:?}");
        window.destroy();
    }
    gtk_settings.set_gtk_xft_dpi(-1);
    drained();
}

/// Whether a label is drawn narrower than its text, ellipsized, or outside
/// the window where no scroller scrolls it into view.
fn cut_off(window: &Window, label: &gtk::Label) -> bool {
    let Some(bounds) = label.compute_bounds(window) else {
        return true;
    };
    let (wide, ..) = label.measure(gtk::Orientation::Horizontal, -1);
    let wide = wide - label.margin_start() - label.margin_end();
    if f64::from(bounds.width()) < f64::from(wide) || label.layout().is_ellipsized() {
        return true;
    }
    if label.ancestor(gtk::ScrolledWindow::static_type()).is_some() {
        return false;
    }
    let (width, height) = (f64::from(window.width()), f64::from(window.height()));
    bounds.x() < 0.0
        || bounds.y() < 0.0
        || f64::from(bounds.x() + bounds.width()) > width
        || f64::from(bounds.y() + bounds.height()) > height
}

/// A forecast thinned as MET's later steps are: the graph ends where the
/// hours end, an hour without its amount has no bar, a band is drawn only
/// between two columns that both have their percentiles, and the band
/// shows.
fn sparse_graph() {
    let mut drawn = Vec::new();
    for banded in [true, false] {
        fake().answer(Answer::Sparse { banded }, Answer::CURRENT);
        let window = window("hourly");
        let graph: HourlyGraph = part(&window, "hourly_graph");
        let columns = graph.columns();
        assert_eq!(columns[0].band.is_some(), banded);
        assert_eq!(columns[1].band.is_some(), banded);
        assert_eq!(columns.len(), 2, "the hours end at the third");
        assert_eq!(columns[1].precipitation, None);
        assert!(columns[0].precipitation.is_some());
        picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
        drawn.push(picture::rendered(&graph).unwrap_or_else(|error| panic!("{}", said(&error))));
        window.destroy();
    }
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    assert!(
        picture::difference(&drawn[0], &drawn[1]).is_some(),
        "the band is drawn"
    );
}

/// A graph without a report has no columns, and draws nothing.
fn empty_graph() {
    let graph = HourlyGraph::default();
    graph.set_size_request(64, 64);
    let window = gtk::Window::builder().child(&graph).build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(graph.columns(), Vec::new());
    assert!(
        matches!(picture::rendered(&graph), Err(picture::Error::Empty)),
        "an empty graph drew"
    );
    window.destroy();
}

/// The hours are written as the desktop's clock is set: on the 12-hour
/// clock, 13:00 in Oslo is written with the locale's word for after noon.
fn clock_format() {
    let interface = gio::Settings::new(atomos_weather::clock::DESKTOP_INTERFACE);
    interface
        .set_string(atomos_weather::clock::CLOCK_FORMAT, "12h")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = hourly();
    let graph: HourlyGraph = part(&window, "hourly_graph");
    let written = graph.columns()[1].label.clone();
    window.destroy();
    let expected = atomos_weather::messages::text(&atomos_weather_model::text::Text::Time {
        time: jiff::civil::time(13, 0, 0, 0),
        clock: atomos_weather::clock::format(Some(&interface)),
    });
    interface.reset(atomos_weather::clock::CLOCK_FORMAT);
    assert_eq!(written, expected);
    assert_ne!(written, "13:00");
}

/// The report of Oslo at the tests' time, its step in force felt `colder`
/// degrees colder than it is.
fn felt(colder: f64) -> Report {
    let mut parameters = crate::service::forecast(300, 1800);
    let steps = parameters["forecast"]["steps"]
        .as_array_mut()
        .unwrap_or_else(|| panic!("the fixture has no steps"));
    for step in steps {
        if step["time"] == crate::NOW {
            let temperature = step["temperature"].as_f64().unwrap_or_default();
            step["apparent_temperature"] = (temperature - colder).into();
        }
    }
    let forecast = atomos_weather_model::forecast::read(&parameters)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let zone =
        jiff::tz::TimeZone::get("Europe/Oslo").unwrap_or_else(|error| panic!("{}", said(&error)));
    Report::new(Reading {
        place: "Oslo, Norway".to_owned(),
        coordinates: atomos_places::Coordinates {
            latitude: 59.91,
            longitude: 10.75,
        },
        zone,
        forecast,
        now: crate::now(),
        units: atomos_weather::locale::units(),
        clock: atomos_weather_model::text::Clock::TwentyFourHour,
    })
}

/// "Feels like" is said where the apparent temperature reads otherwise
/// than the temperature, and not where it reads the same.
fn apparent() {
    assert_eq!(felt(0.0).apparent(), "");
    let colder = felt(8.0).apparent();
    assert!(colder.starts_with("Feels like"), "{colder}");
}

/// A forecast without a step shows the place's empty state, and no empty
/// views.
fn stepless() {
    fake().answer(Answer::Stepless, Answer::CURRENT);
    let window = window("hourly");
    let report = window.report().unwrap_or_else(|| panic!("no report"));
    assert!(report.stepless());
    assert!(!report.held());
    let empty: gtk::Box = part(&window, "stepless_page");
    assert!(empty.is_visible());
    let stack: adw::ViewStack = part(&window, "forecast_stack");
    assert!(!stack.parent().is_some_and(|overlay| overlay.is_visible()));
    looks(&window, "stepless");
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    window.destroy();
}

/// A forecast whose step in force has no hour of its own -- past MET's
/// hourly range -- has no hours to draw: the hourly view says so, and the
/// daily view still lists the days.
fn hourless() {
    fake().answer(Answer::Hourless, Answer::CURRENT);
    let window = window("hourly");
    let report = window.report().unwrap_or_else(|| panic!("no report"));
    assert!(report.hourless() && !report.hourly() && report.held());
    let graph: HourlyGraph = part(&window, "hourly_graph");
    assert_eq!(graph.columns(), Vec::new());
    let label: gtk::Label = part(&window, "hourless_label");
    assert!(label.is_visible());
    let scroller: gtk::ScrolledWindow = part(&window, "hourly_scroller");
    assert!(!scroller.is_visible());
    assert_eq!(window.paging_buttons(), (false, false));
    looks(&window, "hourless");
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    window.destroy();
    let daily = daily();
    assert_eq!(of_type::<DayRow>(&daily).len(), 10);
    daily.destroy();
}
