// SPDX-License-Identifier: GPL-3.0-or-later

//! The overview: shown while the compositor says so, its search focused
//! and cleared; each window's caption under its slot; the dock with every
//! app, its running dots and its launcher entries; the search's results;
//! the areas it leaves the compositor and the input region it keeps; and
//! each of its commands as the request it sends.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{activation, typing};
use atomos_shell::app_item::AppItem;
use atomos_shell::caption_item::CaptionItem;
use atomos_shell::connection::Request;
use atomos_shell::launcher_entry;
use atomos_shell::overview::Overview;
use atomos_shell::role::Role;
use atomos_shell::state::{Installed, State};
use atomos_shell_model::desktop::{Area, Client, Event};
use atomos_shell_model::dock::App;
use atomos_shell_model::launcher::Value;

use crate::{looks, registered, said, settled, slot, state, test, texts, told, until, window};

/// The requests asked, but the areas, which every allocation may tell.
fn commands(asked: &std::rc::Rc<std::cell::RefCell<Vec<Request>>>) -> Vec<Request> {
    asked
        .borrow()
        .iter()
        .filter(|request| !matches!(request, Request::OverviewAreas(..)))
        .cloned()
        .collect()
}

pub(crate) fn overview_tests() -> Vec<Test> {
    vec![
        test(
            "overview::windows_captions_and_the_dock",
            windows_captions_and_the_dock,
        ),
        test(
            "overview::a_search_and_its_results",
            a_search_and_its_results,
        ),
        test(
            "overview::the_dock_activates_and_launches",
            the_dock_activates_and_launches,
        ),
        test(
            "overview::the_strip_switches_workspaces",
            the_strip_switches_workspaces,
        ),
        test(
            "overview::launcher_entries_arrive_on_the_bus",
            launcher_entries_arrive_on_the_bus,
        ),
        test(
            "overview::launcher_entries_leave_with_their_sender",
            launcher_entries_leave_with_their_sender,
        ),
        test("overview::started_hidden", overview_started_hidden),
        test(
            "overview::a_launch_that_fails_is_said",
            a_launch_that_fails_is_said,
        ),
        test(
            "overview::the_areas_are_told_once_per_change",
            the_areas_are_told_once_per_change,
        ),
        test("overview::the_state_alone", the_state_alone),
        test(
            "overview::the_strip_shows_for_more_than_two_workspaces",
            the_strip_shows_for_more_than_two_workspaces,
        ),
        test(
            "overview::the_favourites_come_first_in_their_order",
            the_favourites_come_first_in_their_order,
        ),
        test(
            "overview::the_shell_s_schema_is_the_compiled_fixture_s",
            the_shell_s_schema_is_the_compiled_fixture_s,
        ),
    ]
}

/// The overview, as the compositor makes it: the output's size.
fn overview(state: &State) -> Overview {
    let overview = Overview::new(&registered(), state);
    overview.set_default_size(1024, 640);
    overview
}

/// The desktop of the overview's tests: two windows with slots, a third
/// on the other workspace, Clocks focused, the overview shown.
fn told_shown(state: &State, client: &mut Client) {
    told(
        state,
        client,
        vec![
            window(1, "test.atomos.Files", "Home", 0),
            window(2, "test.atomos.Clocks", "World Clocks", 0),
            window(3, "test.atomos.Games", "Chess", 1),
            slot(1, 120, 160, 360, 260),
            slot(2, 540, 180, 360, 220),
            Event::Workspaces {
                count: 3,
                active: 0,
            },
            Event::Focus { window: 2 },
            Event::Overview { shown: 1 },
        ],
    );
}

/// The search's list of results.
fn results(overview: &Overview) -> gtk::ListView {
    crate::descendants(overview.upcast_ref())
        .into_iter()
        .find(|widget| widget.has_css_class("search-results"))
        .and_downcast::<gtk::ListView>()
        .unwrap_or_else(|| panic!("no results"))
}

/// The dock's items, by name, with whether each runs.
fn dock(state: &State) -> Vec<(String, bool)> {
    state
        .dock()
        .iter::<AppItem>()
        .filter_map(Result::ok)
        .map(|item| (item.name(), item.running()))
        .collect()
}

fn windows_captions_and_the_dock() {
    let (state, asked) = state();
    state
        .launcher_update(
            ":1.42",
            "application://test.atomos.Music.desktop",
            &[
                ("progress", Value::Double(0.4)),
                ("progress-visible", Value::Boolean(true)),
                ("count", Value::Integer(3)),
                ("count-visible", Value::Boolean(true)),
            ],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let overview = overview(&state);
    assert!(!overview.is_visible());
    let mut client = Client::new();
    told_shown(&state, &mut client);
    until("the overview shown", || overview.is_visible());
    let search = overview.search();
    until("the search focused", || {
        gtk::prelude::RootExt::focus(&overview).is_some_and(|focus| focus.is_ancestor(&search))
    });
    assert_eq!(
        dock(&state),
        [
            ("Clocks", true),
            ("Files", true),
            ("Games", true),
            ("Music", false),
            ("Pictures", false),
            ("Printers", false),
        ]
        .map(|(name, running)| (name.to_owned(), running))
    );
    let captions: Vec<(u32, String)> = state
        .captions()
        .iter::<CaptionItem>()
        .filter_map(Result::ok)
        .map(|caption| (caption.window(), caption.title()))
        .collect();
    assert_eq!(
        captions,
        [(1, "Home".to_owned()), (2, "World Clocks".to_owned())]
    );
    looks(&overview, "overview");
    // Its search stands below the top bar, which stays over the overview,
    // as gnome-shell lays the overview in the work area the panel leaves.
    let (panel, _, _) = crate::panel::panel(&state);
    until("the bar laid out", || panel.height() > 0);
    let entry = search
        .compute_bounds(&overview)
        .unwrap_or_else(|| panic!("the search is not laid out"));
    assert!(
        f64::from(entry.y()) >= f64::from(panel.height()),
        "the search at {} is under the bar of {}",
        entry.y(),
        panel.height()
    );
    panel.destroy();
    let texts = texts(&overview.captions());
    assert_eq!(texts, ["Home", "World Clocks"]);
    // The compositor was told the windows' area and the strip's, and the
    // window takes input only where its widgets are.
    let areas = overview.areas().unwrap_or_else(|| panic!("no areas"));
    assert!(areas.0.width > 0 && areas.0.height > 0 && areas.1.height > 0);
    assert!(
        asked
            .borrow()
            .contains(&Request::OverviewAreas(areas.0, areas.1))
    );
    let region = overview.input_region();
    assert_eq!(region.len(), 3);
    assert!(
        region
            .iter()
            .all(|area| area.width < 1024 || area.height < 100)
    );
    // A slot moved moves its caption; the overview left hides the window.
    told(&state, &mut client, vec![slot(1, 100, 100, 300, 200)]);
    assert_eq!(state.captions().n_items(), 2);
    told(&state, &mut client, vec![Event::Overview { shown: 0 }]);
    assert!(!overview.is_visible());
    overview.destroy();
}

fn a_search_and_its_results() {
    let (state, asked) = state();
    let overview = overview(&state);
    let mut client = Client::new();
    told_shown(&state, &mut client);
    until("the overview shown", || overview.is_visible());
    let search = overview.search();
    search.set_text("c");
    until("searching", || state.searching());
    // A letter more narrows the results; the search goes on.
    search.set_text("cl");
    until("the search's results", || state.results().n_items() == 1);
    let found: Vec<String> = state
        .results()
        .iter::<AppItem>()
        .filter_map(Result::ok)
        .map(|item| item.name())
        .collect();
    assert_eq!(found, ["Clocks"]);
    assert!(state.searching() && !state.windows_shown() && !state.no_results());
    looks(&overview, "overview-search");
    // While searching, the windows have no area.
    let areas = overview.areas().unwrap_or_else(|| panic!("no areas"));
    assert!(!areas.0.is_some());
    assert_eq!(overview.input_region().len(), 4);
    // Enter launches the first result -- the fixture's Clocks, which the
    // test's fake app answers for on the bus -- and leaves the overview.
    let clocks = activation::App::served("test.atomos.Clocks")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    asked.borrow_mut().clear();
    assert!(typing::enter(&search));
    until("the app activated", || {
        commands(&asked) == [Request::SetOverview(false)]
    });
    assert_eq!(clocks.activated().len(), 1);
    // A result clicked is launched the same way.
    asked.borrow_mut().clear();
    results(&overview).emit_by_name::<()>("activate", &[&0_u32]);
    until("the app activated", || {
        commands(&asked) == [Request::SetOverview(false)]
    });
    assert_eq!(clocks.activated().len(), 2);
    search.set_text("zzzz");
    until("no results", || state.no_results());
    assert!(texts(&overview).contains(&"No results".to_owned()));
    // Enter without a result launches nothing.
    asked.borrow_mut().clear();
    assert!(typing::enter(&search));
    settled();
    assert_eq!(commands(&asked), []);
    // Enter pressed in the turn "cl" is typed, before GTK says the text
    // changed, launches the first result of what is typed.
    search.set_text("cl");
    assert!(typing::enter(&search));
    until("the app activated", || {
        commands(&asked) == [Request::SetOverview(false)]
    });
    assert_eq!(clocks.activated().len(), 3);
    drop(clocks);
    // Escape clears the text, then leaves the overview.
    asked.borrow_mut().clear();
    search.emit_by_name::<()>("stop-search", &[]);
    until("the search cleared", || !state.searching());
    assert_eq!(search.text(), "");
    search.emit_by_name::<()>("stop-search", &[]);
    assert_eq!(commands(&asked), [Request::SetOverview(false)]);
    // A hidden app is no result.
    state.search("Hidden");
    assert_eq!(state.results().n_items(), 0);
    // A search narrowed goes on searching.
    state.search("Hidd");
    assert!(state.searching() && state.no_results());
    overview.destroy();
}

fn the_dock_activates_and_launches() {
    let (state, asked) = state();
    let overview = overview(&state);
    let mut client = Client::new();
    told_shown(&state, &mut client);
    until("the overview shown", || overview.is_visible());
    asked.borrow_mut().clear();
    // Clocks runs: the compositor brings it to the front.
    overview.dock().emit_by_name::<()>("activate", &[&0_u32]);
    settled();
    assert_eq!(
        commands(&asked),
        [Request::ActivateApplication(
            "test.atomos.Clocks".to_owned()
        )]
    );
    asked.borrow_mut().clear();
    // Music does not: it is activated on the bus, and the overview left.
    let music = activation::App::served("test.atomos.Music")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    overview.dock().emit_by_name::<()>("activate", &[&3_u32]);
    until("the app activated", || {
        commands(&asked) == [Request::SetOverview(false)]
    });
    assert_eq!(music.activated().len(), 1);
    drop(music);
    // A position past the dock does nothing; an app without a desktop
    // entry cannot be launched, which the journal is told.
    asked.borrow_mut().clear();
    overview.dock().emit_by_name::<()>("activate", &[&99_u32]);
    let gone = AppItem::new(
        "gone.desktop",
        "Gone",
        &atomos_shell::app_item::icon_of(None),
    );
    let context = gio::AppLaunchContext::new();
    let launched = glib::MainContext::default().block_on(state.activate(&gone, &context));
    assert!(
        matches!(launched, Err(atomos_shell::launch::Error::Entry { .. })),
        "{launched:?}"
    );
    assert_eq!(commands(&asked), []);
    overview.destroy();
}

fn the_strip_switches_workspaces() {
    let (state, asked) = state();
    let overview = overview(&state);
    let mut client = Client::new();
    told_shown(&state, &mut client);
    until("the overview shown", || overview.is_visible());
    asked.borrow_mut().clear();
    let strip = crate::descendants(overview.upcast_ref())
        .into_iter()
        .find(|widget| widget.has_css_class("workspace-strip"))
        .and_downcast::<gtk::ListView>()
        .unwrap_or_else(|| panic!("no strip"));
    strip.emit_by_name::<()>("activate", &[&1_u32]);
    settled();
    assert_eq!(commands(&asked), [Request::SwitchWorkspace(1)]);
    let _ = overview.activate_action("overview.leave", None);
    assert_eq!(commands(&asked).last(), Some(&Request::SetOverview(false)));
    overview.destroy();
}

fn launcher_entries_arrive_on_the_bus() {
    let (state, _) = state();
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    let _subscription = launcher_entry::listen(&bus, &state);
    let dictionary = glib::VariantDict::new(None);
    dictionary.insert_value("urgent", &true.to_variant());
    dictionary.insert_value("count", &7_i64.to_variant());
    dictionary.insert_value("count-visible", &true.to_variant());
    let parameters = glib::Variant::tuple_from_iter([
        "application://test.atomos.Games.desktop".to_variant(),
        dictionary.end(),
    ]);
    // Another app's connection sends it, as an app does.
    let sender = app_connection();
    // The subscription's match rule reaches the bus before the signal.
    bus.flush_sync(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    sender
        .emit_signal(
            None,
            "/test",
            launcher_entry::INTERFACE,
            launcher_entry::SIGNAL,
            Some(&parameters),
        )
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    let games = || {
        state
            .dock()
            .iter::<AppItem>()
            .filter_map(Result::ok)
            .find(|item| item.id() == "test.atomos.Games.desktop")
    };
    until("the count on the dock", || {
        games().is_some_and(|item| item.count_visible())
    });
    let item = games().unwrap_or_else(|| panic!("no Games"));
    assert_eq!(item.count_label(), "7");
    assert!(item.urgent());
    // Neither a wrong signature nor a refused update changes anything.
    launcher_entry::heard(&state, ":1.42", &"x".to_variant());
    let refused = glib::VariantDict::new(None);
    refused.insert_value("progress", &f64::NAN.to_variant());
    launcher_entry::heard(
        &state,
        ":1.42",
        &glib::Variant::tuple_from_iter([
            "application://test.atomos.Games.desktop".to_variant(),
            refused.end(),
        ]),
    );
    assert!(!item.progress_visible());
}

/// An app's connection to the test's session bus, as an app has one.
fn app_connection() -> gio::DBusConnection {
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    gio::DBusConnection::for_address_sync(
        &address,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .unwrap_or_else(|error| panic!("{}", crate::said(&error)))
}

/// A stranger on the session bus saying, as the bus would, that `sender`'s
/// unique name has no owner -- broadcast, and sent to the shell on `bus`
/// --, then updating an entry of its own: once the shell shows that, in
/// the order the bus keeps, it has heard the forgeries too. The stranger
/// gone again.
fn forged_departure(state: &State, bus: &gio::DBusConnection, sender: &str) {
    let stranger = app_connection();
    let leaving = (sender, sender, "").to_variant();
    let shell = bus.unique_name().map(|name| name.to_string());
    for to in [None, shell.as_deref()] {
        stranger
            .emit_signal(
                to,
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameOwnerChanged",
                Some(&leaving),
            )
            .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    }
    let counted = glib::VariantDict::new(None);
    counted.insert_value("count", &3_i64.to_variant());
    counted.insert_value("count-visible", &true.to_variant());
    stranger
        .emit_signal(
            None,
            "/test",
            launcher_entry::INTERFACE,
            launcher_entry::SIGNAL,
            Some(&glib::Variant::tuple_from_iter([
                "application://test.atomos.Games.desktop".to_variant(),
                counted.end(),
            ])),
        )
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    until("the stranger's count on the dock", || {
        state
            .dock()
            .iter::<AppItem>()
            .filter_map(Result::ok)
            .any(|item| item.id() == "test.atomos.Games.desktop" && item.count_visible())
    });
    stranger
        .close_sync(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
}

/// An app that crashed mid-download leaves no progress on the dock: its
/// connection closed, the bus says its unique name has no owner, and the
/// entries it last updated are dropped -- another app's are kept.
fn launcher_entries_leave_with_their_sender() {
    let (state, _) = state();
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    atomos_shell::application::listen_on(&state, Ok(bus.clone()));
    let progress = |progress: f64| {
        let dictionary = glib::VariantDict::new(None);
        dictionary.insert_value("progress", &progress.to_variant());
        dictionary.insert_value("progress-visible", &true.to_variant());
        dictionary.end()
    };
    // The subscriptions' match rules reach the bus before the signals.
    bus.flush_sync(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    let crashing = app_connection();
    let staying = app_connection();
    for (sender, app, shown) in [
        (&crashing, "test.atomos.Music", 0.3),
        (&staying, "test.atomos.Pictures", 0.6),
    ] {
        sender
            .emit_signal(
                None,
                "/test",
                launcher_entry::INTERFACE,
                launcher_entry::SIGNAL,
                Some(&glib::Variant::tuple_from_iter([
                    format!("application://{app}.desktop").to_variant(),
                    progress(shown),
                ])),
            )
            .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    }
    let shown = || -> Vec<(String, bool)> {
        state
            .dock()
            .iter::<AppItem>()
            .filter_map(Result::ok)
            .map(|item| (item.name(), item.progress_visible()))
            .filter(|(name, _)| name == "Music" || name == "Pictures")
            .collect()
    };
    let both = [("Music", true), ("Pictures", true)].map(|(name, on)| (name.to_owned(), on));
    until("both progress bars on the dock", || shown() == both);
    // Each sender that holds an entry is followed, and nobody else.
    let unique = |connection: &gio::DBusConnection| {
        connection
            .unique_name()
            .map(|name| name.to_string())
            .expect("a unique name")
    };
    let mut both_senders = vec![unique(&crashing), unique(&staying)];
    both_senders.sort();
    assert_eq!(state.launchers_followed(), both_senders);
    // A name that held no entry leaving changes nothing.
    state.launcher_vanished(":1.999999");
    assert_eq!(shown(), both);
    assert_eq!(state.launchers_followed(), both_senders);
    // A stranger saying, as the bus would, that the crashing app's name
    // has no owner is no word of the bus's: its entry stays.
    forged_departure(&state, &bus, &unique(&crashing));
    assert_eq!(shown(), both);
    until("the stranger no longer followed", || {
        state.launchers_followed() == both_senders
    });
    crashing
        .close_sync(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    until("the crashed app's progress gone", || {
        shown() == [("Music", false), ("Pictures", true)].map(|(name, on)| (name.to_owned(), on))
    });
    assert_eq!(state.launchers_followed(), [unique(&staying)]);
    // Listening again: the last listening's followers end with it, and the
    // new one follows each sender that holds an entry.
    atomos_shell::application::listen_on(&state, Ok(bus.clone()));
    assert_eq!(state.launchers_followed(), [unique(&staying)]);
    staying
        .close_sync(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    until("the other app's progress gone", || {
        shown() == [("Music", false), ("Pictures", false)].map(|(name, on)| (name.to_owned(), on))
    });
}

fn overview_started_hidden() {
    let application = registered();
    for window in application.windows() {
        window.destroy();
    }
    let state = atomos_shell::application::start(
        &application,
        Role::Overview,
        None,
        &crate::fixture("data"),
        atomos_shell::handed::Handed::HERS,
    );
    until("the apps read", || state.dock().n_items() == 6);
    let shown: Vec<Overview> = application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<Overview>().ok())
        .collect();
    assert_eq!(shown.len(), 1);
    assert!(!shown[0].is_visible());
    for window in shown {
        window.destroy();
    }
}

fn a_launch_that_fails_is_said() {
    let (state, asked) = state();
    // An app the dock knows whose desktop entry is gone.
    state.set_apps(
        vec![Installed {
            app: App {
                id: "test.atomos.Gone.desktop".to_owned(),
                name: "Gone".to_owned(),
            },
            icon: atomos_shell::app_item::icon_of(None),
        }],
        Vec::new(),
    );
    let overview = overview(&state);
    let mut client = Client::new();
    told(&state, &mut client, vec![Event::Overview { shown: 1 }]);
    until("the overview shown", || overview.is_visible());
    asked.borrow_mut().clear();
    overview.dock().emit_by_name::<()>("activate", &[&0_u32]);
    settled();
    // Not launched, the overview stays.
    assert_eq!(commands(&asked), []);
    assert!(overview.is_visible());
    overview.destroy();
}

fn the_areas_are_told_once_per_change() {
    let (state, asked) = state();
    // Laid out before it is ever shown, it has no surface to take input
    // on, and tells its areas all the same.
    let overview = overview(&state);
    let _ = overview.measure(gtk::Orientation::Horizontal, -1);
    let _ = overview.measure(gtk::Orientation::Vertical, 1024);
    overview.allocate(1024, 640, -1, None);
    let told_areas = || {
        asked
            .borrow()
            .iter()
            .filter(|request| matches!(request, Request::OverviewAreas(..)))
            .count()
    };
    assert_eq!(told_areas(), 1);
    // Laid out again the same, it tells nothing new.
    overview.allocate(1024, 640, -1, None);
    assert_eq!(told_areas(), 1);
    overview.destroy();
}

fn the_state_alone() {
    // Without a connection, a request goes nowhere.
    let state = State::new();
    state.request(&Request::SetOverview(true));
    assert!(!state.overview());
    // Without a session bus, the dock shows no progress, said to the
    // journal.
    let refused = glib::Error::new(gio::IOErrorEnum::NotFound, "no session bus");
    atomos_shell::application::listen_on(&state, Err(refused));
    assert!(
        state
            .dock()
            .iter::<AppItem>()
            .all(|item| item.is_ok_and(|item| !item.progress_visible()))
    );
}

fn the_strip_shows_for_more_than_two_workspaces() {
    // gnome-shell's ThumbnailsBox, with dynamic workspaces
    // (js/ui/workspaceThumbnail.js:703-707): no strip for two or fewer.
    let (state, asked) = state();
    let overview = overview(&state);
    let mut client = Client::new();
    told(
        &state,
        &mut client,
        vec![
            Event::Workspaces {
                count: 2,
                active: 0,
            },
            Event::Overview { shown: 1 },
        ],
    );
    until("the overview shown", || overview.is_visible());
    let strip = crate::descendants(overview.upcast_ref())
        .into_iter()
        .find(|widget| widget.has_css_class("workspace-strip"))
        .unwrap_or_else(|| panic!("no strip"));
    until("the areas told", || overview.areas().is_some());
    let areas = overview.areas().unwrap_or_else(|| panic!("no areas"));
    assert!(!state.strip_shown());
    assert!(!strip.is_drawable());
    // A strip of no size: the compositor draws none.
    assert_eq!(areas.1, Area::default());
    assert!(areas.0.is_some());
    assert!(
        asked
            .borrow()
            .contains(&Request::OverviewAreas(areas.0, Area::default()))
    );
    assert_eq!(overview.input_region().len(), 2);
    // A third workspace: the strip shows, and its area is told.
    told(
        &state,
        &mut client,
        vec![Event::Workspaces {
            count: 3,
            active: 0,
        }],
    );
    until("the strip told", || {
        overview.areas().is_some_and(|areas| areas.1.is_some())
    });
    assert!(state.strip_shown());
    assert!(strip.is_drawable());
    let areas = overview.areas().unwrap_or_else(|| panic!("no areas"));
    assert!(areas.1.width > 0 && areas.1.height > 0);
    assert!(
        asked
            .borrow()
            .contains(&Request::OverviewAreas(areas.0, areas.1))
    );
    assert_eq!(overview.input_region().len(), 3);
    overview.destroy();
}

fn the_favourites_come_first_in_their_order() {
    // The shell's own schema, from the compiled fixture: GNOME's list by
    // default, none of it installed here.
    let settings = atomos_desktop_kit::settings::open(atomos_shell::application::IDENTIFIER)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        atomos_shell::application::favourites(Ok(settings.clone())),
        [
            "org.gnome.Epiphany.desktop",
            "org.gnome.Calendar.desktop",
            "org.gnome.Nautilus.desktop",
            "org.gnome.Software.desktop",
            "org.gnome.TextEditor.desktop",
            "org.gnome.Calculator.desktop",
        ]
    );
    settings
        .set_strv(
            atomos_shell::application::FAVOURITES,
            ["test.atomos.Pictures.desktop", "test.atomos.Music.desktop"],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (state, _) = state();
    settings.reset(atomos_shell::application::FAVOURITES);
    let names: Vec<String> = state
        .dock()
        .iter::<AppItem>()
        .filter_map(Result::ok)
        .map(|item| item.name())
        .collect();
    assert_eq!(
        names,
        ["Pictures", "Music", "Clocks", "Files", "Games", "Printers"]
    );
    // Without the schema, the dock has no favourites, which is said.
    let missing = Err(atomos_desktop_kit::settings::Error::Missing {
        schema: atomos_shell::application::IDENTIFIER.to_owned(),
    });
    assert_eq!(
        atomos_shell::application::favourites(missing),
        Vec::<String>::new()
    );
}

/// The committed compiled schema is what `glib-compile-schemas` makes of
/// the shell's schema.
fn the_shell_s_schema_is_the_compiled_fixture_s() {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let output = atomos_testkit::run::Run::new("/usr/bin/glib-compile-schemas")
        .args([
            std::ffi::OsStr::new("--strict"),
            std::ffi::OsStr::new("--targetdir"),
            directory.path().as_os_str(),
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("data")
                .as_os_str(),
        ])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(output.status.success(), "glib-compile-schemas: {output:?}");
    let compiled = |path: &std::path::Path| {
        std::fs::read(path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
    };
    assert!(
        compiled(&directory.path().join("gschemas.compiled"))
            == compiled(&crate::fixture("settings").join("gschemas.compiled")),
        "the committed gschemas.compiled is not the schema's: run tests/fixtures/settings/make-fixtures.sh"
    );
}
