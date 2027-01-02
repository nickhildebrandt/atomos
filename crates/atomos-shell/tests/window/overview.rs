// SPDX-License-Identifier: GPL-3.0-or-later

//! The overview: shown while the compositor says so, its search focused
//! and cleared; each window's caption drawn and handed to the compositor,
//! again only where it changed, and said gone with its window; the dock with every
//! app, its running dots and its launcher entries; the search's results;
//! the areas it leaves the compositor and the input region it keeps; and
//! each of its commands as the request it sends.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::picture::Renderer;
use atomos_desktop_testkit::{activation, picture, typing};
use atomos_journal::message::shell::{
    SHELL_APP_NOT_STARTED, SHELL_BUS_NOT_REACHED, SHELL_LAUNCHER_UPDATE_REFUSED,
};
use atomos_journal::{Priority, Recording};
use atomos_shell::app_item::AppItem;
use atomos_shell::caption_item::CaptionItem;
use atomos_shell::connection::{Picture, Request};
use atomos_shell::launcher_entry;
use atomos_shell::overview::Overview;
use atomos_shell::role::Role;
use atomos_shell::state::{Installed, State};
use atomos_shell_model::desktop::{Area, Client, Event};
use atomos_shell_model::dock::App;
use atomos_shell_model::launcher::{Heard, Identity, Refused, Value};
use atomos_shell_model::overview as rule;

use crate::{
    captions_of, drained, looks, overview_told, registered, said, state, test, texts, told,
    until_undrained, window,
};

/// The requests asked, but the areas, which every allocation may tell, and
/// the captions, which every window's change may hand.
fn commands(asked: &std::rc::Rc<std::cell::RefCell<Vec<Request>>>) -> Vec<Request> {
    asked
        .borrow()
        .iter()
        .filter(|request| {
            !matches!(
                request,
                Request::OverviewAreas(..) | Request::Caption { .. } | Request::CaptionGone(_)
            )
        })
        .cloned()
        .collect()
}

/// A caption handed: its window's number, with its icon and its title, or
/// none where the caption is gone.
type Handed = (u32, Option<(Option<Picture>, Option<Picture>)>);

/// The captions handed, in the order they were.
fn handed(asked: &std::rc::Rc<std::cell::RefCell<Vec<Request>>>) -> Vec<Handed> {
    asked
        .borrow()
        .iter()
        .filter_map(|request| match request {
            Request::Caption {
                window,
                icon,
                title,
            } => Some((*window, Some((icon.clone(), title.clone())))),
            Request::CaptionGone(window) => Some((*window, None)),
            _ => None,
        })
        .collect()
}

/// Whether `picture` is drawn at a whole display's scale of `logical`'s
/// size, its pixels whole, and not blank.
fn drawn(picture: &Picture, logical: (i32, i32)) -> bool {
    let scale = picture.width / logical.0;
    picture.logical == logical
        && scale >= 1
        && picture.height == logical.1 * scale
        && usize::try_from(picture.width * picture.height * 4) == Ok(picture.pixels.len())
        && picture.pixels.chunks(4).any(|pixel| pixel[3] > 0)
}

pub(crate) fn overview_tests() -> Vec<Test> {
    vec![
        test(
            "overview::windows_captions_and_the_dock",
            windows_captions_and_the_dock,
        ),
        test(
            "overview::each_caption_is_handed_once_and_again_only_where_it_changed",
            each_caption_is_handed_once_and_again_only_where_it_changed,
        ),
        test(
            "overview::the_captions_at_the_windows_bound_stay_within_their_budget",
            the_captions_at_the_windows_bound_stay_within_their_budget,
        ),
        test(
            "overview::a_search_and_its_results",
            a_search_and_its_results,
        ),
        test(
            "overview::the_search_looks_as_gnome_main_s",
            the_search_looks_as_gnome_main_s,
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
        test(
            "overview::a_sender_under_check_leaves_with_its_waiting_updates",
            a_sender_under_check_leaves_with_its_waiting_updates,
        ),
        test("overview::started_held_ready", overview_started_held_ready),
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
            "overview::the_dock_holds_every_app_by_its_name",
            the_dock_holds_every_app_by_its_name,
        ),
        test(
            "overview::the_parts_are_laid_by_gnome_s_rule_at_every_size",
            the_parts_are_laid_by_gnome_s_rule_at_every_size,
        ),
        test("overview::the_overview_at_full_hd", the_overview_at_full_hd),
        test(
            "overview::the_component_draws_its_parts_whole_however_far_the_overview_is_open",
            the_component_draws_its_parts_whole_however_far_the_overview_is_open,
        ),
        test(
            "overview::the_dash_keeps_its_place_and_is_out_of_reach_while_searching",
            the_dash_keeps_its_place_and_is_out_of_reach_while_searching,
        ),
        test(
            "overview::the_results_paint_nothing_into_the_dash_s_band",
            the_results_paint_nothing_into_the_dash_s_band,
        ),
        test(
            "overview::the_apps_read_off_the_main_thread_are_those_read_on_it",
            the_apps_read_off_the_main_thread_are_those_read_on_it,
        ),
        test(
            "overview::a_press_on_the_dock_awaiting_its_apps_opens_its_app_once_they_are_in",
            a_press_on_the_dock_awaiting_its_apps_opens_its_app_once_they_are_in,
        ),
        test(
            "overview::the_window_is_held_ready_at_once_its_dock_awaiting_its_apps",
            the_window_is_held_ready_at_once_its_dock_awaiting_its_apps,
        ),
        test(
            "overview::a_press_at_once_on_a_component_just_started_reaches_its_app",
            a_press_at_once_on_a_component_just_started_reaches_its_app,
        ),
    ]
}

/// Verifies: R21.7, R12.4. Technique: state-transition. Oracle:
/// specification. Escape: ESC-130.
///
/// The coordinator, 2027-01-02 16:09, form (a'): the overview's component
/// holds its window ready -- its first picture the one the compositor
/// counts it ready by -- the moment it starts, before the apps installed
/// are read off the main thread, its dock saying it awaits them: after a
/// restart of the component the compositor asks for that picture at once,
/// and a window drawn then with a plain empty dock took a click on it
/// right after Super and opened nothing (the desktop machine's first
/// click, round 6). Shown at once with no app and its dock's spinner, it
/// shows every app of the dock once they are in, and no longer awaits
/// them.
fn the_window_is_held_ready_at_once_its_dock_awaiting_its_apps() {
    let state = State::new();
    state.set_sink(Box::new(|_| {}));
    let overview = overview(&state);
    atomos_shell::application::hold_ready_awaiting_apps(
        &overview,
        &state,
        &atomos_shell::application::Reads::default(),
    );
    assert!(overview.is_visible());
    assert_eq!(state.dock().n_items(), 0);
    assert!(spinning(&overview));
    until_undrained("the apps in", || state.dock().n_items() == 6);
    until_undrained("the dock no longer awaiting", || !spinning(&overview));
    // Its apps in, a press is the dock's own again.
    assert!(!overview.keep_press((0.0, 0.0)));
    overview.destroy();
}

/// Verifies: R21.7, R12.4. Technique: state-transition. Oracle:
/// specification. Escape: ESC-130.
///
/// The coordinator, 2027-01-02 16:09: the desktop machine's first click,
/// round 7 -- the component restarted, the pointer resting on the dock,
/// Super and a click on Clocks' item at once. The component's window is
/// held ready as it starts, before its apps are read, so that the opening
/// finds its picture ready and never awaits it (an opening that awaits
/// its component lost a press whose pointer rests, the compositor's own
/// fault, brief 02-awaitedpress); and the press, made on the dock before
/// the apps are in, is kept and reaches the app under its point, Clocks,
/// once they are -- once, and nothing else opened.
fn a_press_at_once_on_a_component_just_started_reaches_its_app() {
    // Where Clocks' item lies once the dock holds its apps: the first of
    // its rows, in a window of the same size.
    let (laid, _) = state();
    let reference = overview(&laid);
    reference.present();
    until_undrained("the dock laid out", || {
        rows_of(&reference).is_some_and(|rows| rows.len() == 6)
    });
    let first = rows_of(&reference)
        .unwrap_or_default()
        .into_iter()
        .min_by(|a, b| a.x().total_cmp(&b.x()))
        .unwrap_or_else(|| panic!("no row"));
    let point = (
        f64::from(first.x() + first.width() / 2.0),
        f64::from(first.y() + first.height() / 2.0),
    );
    reference.destroy();
    // The component started anew: no app read yet.
    let state = State::new();
    let asked = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let recorded = asked.clone();
    state.set_sink(Box::new(move |request| {
        recorded.borrow_mut().push(request.clone());
    }));
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    state.set_bus(&bus);
    let overview = overview(&state);
    atomos_shell::application::hold_ready_awaiting_apps(
        &overview,
        &state,
        &atomos_shell::application::Reads::default(),
    );
    // Its picture needs no app: shown at once, the opening finds it
    // ready.
    assert!(overview.is_visible());
    assert_eq!(state.dock().n_items(), 0);
    // The press at once, as Super opens the overview, the apps not in.
    assert!(overview.keep_press(point));
    let mut client = Client::new();
    told_shown(&state, &mut client);
    let opened = || {
        commands(&asked)
            .into_iter()
            .filter(|request| matches!(request, Request::ActivateApplication(_)))
            .collect::<Vec<_>>()
    };
    let in_front = [Request::ActivateApplication(
        "test.atomos.Clocks".to_owned(),
    )];
    until_undrained("the press handed to Clocks", || opened() == in_front);
    drained();
    assert_eq!(opened(), in_front);
    assert_eq!(state.dock().n_items(), 6);
    overview.destroy();
}

/// Whether the dock of `overview` shows its spinner, awaiting its apps.
fn spinning(overview: &Overview) -> bool {
    crate::descendants(overview.dash().upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Spinner>().ok())
        .any(|spinner| spinner.is_visible() && spinner.is_spinning())
}

/// Where the rows of the dock of `overview` lie in its window, once each
/// is laid out.
fn rows_of(overview: &Overview) -> Option<Vec<gtk::graphene::Rect>> {
    crate::descendants(overview.dock().upcast_ref())
        .into_iter()
        .filter(|widget| widget.css_name() == "row" && widget.is_visible())
        .map(|row| row.compute_bounds(overview))
        .collect::<Option<Vec<_>>>()
        .filter(|rows| rows.iter().all(|bounds| bounds.width() > 0.0))
}

/// Verifies: R21.7, R12.4. Technique: equivalence. Oracle: the same apps
/// read on the main thread.
///
/// The apps installed read off the main thread, as the components read
/// them (`application::read_apps_aside`), are those read on it, each with
/// its name and its icon, in the dock's order; `then` is called once they
/// are in.
fn the_apps_read_off_the_main_thread_are_those_read_on_it() {
    let (at_once, _) = state();
    let aside = State::new();
    let done = std::rc::Rc::new(std::cell::Cell::new(false));
    let called = done.clone();
    atomos_shell::application::read_apps_aside(
        &aside,
        &atomos_shell::application::Reads::default(),
        move || called.set(true),
    );
    until_undrained("the apps read aside", || done.get());
    let apps = |state: &State| -> Vec<(String, String, Option<glib::Variant>)> {
        state
            .dock()
            .iter::<AppItem>()
            .filter_map(Result::ok)
            .map(|item| {
                (
                    item.id(),
                    item.name(),
                    item.icon().and_then(|icon| icon.serialize()),
                )
            })
            .collect()
    };
    assert_eq!(apps(&aside), apps(&at_once));
    assert_eq!(apps(&aside).len(), 6);
}

/// Verifies: R21.7. Technique: state-transition. Oracle: specification.
/// Escape: ESC-130.
///
/// The coordinator, 2027-01-02 09:00: the overview's window shown before
/// the apps installed are in -- their read past its bound, or the overview
/// opened meanwhile -- says so by its dock's own state, and a press on it
/// then waits for the apps and is not lost. Kept while they are awaited,
/// the press opens nothing yet; once they are in, the app under its point
/// is activated as a click there does -- Clocks, which runs, brought to
/// the front. Not awaited, a press is not kept; leaving the overview drops
/// the one kept.
fn a_press_on_the_dock_awaiting_its_apps_opens_its_app_once_they_are_in() {
    let (state, asked) = state();
    let overview = overview(&state);
    let mut client = Client::new();
    told_shown(&state, &mut client);
    until_undrained("the overview shown", || overview.is_visible());
    let dock = overview.dock();
    let rows = || -> Vec<gtk::graphene::Rect> {
        crate::descendants(dock.upcast_ref())
            .into_iter()
            .filter(|widget| widget.css_name() == "row" && widget.is_visible())
            .filter_map(|row| row.compute_bounds(&overview))
            .filter(|bounds| bounds.width() > 0.0)
            .collect()
    };
    until_undrained("the dock laid out", || rows().len() == 6);
    let first = rows()
        .into_iter()
        .min_by(|a, b| a.x().total_cmp(&b.x()))
        .unwrap_or_else(|| panic!("no row"));
    let point = (
        f64::from(first.x() + first.width() / 2.0),
        f64::from(first.y() + first.height() / 2.0),
    );
    assert!(!spinning(&overview));
    // Not awaited: a press is the dock's own.
    assert!(!overview.keep_press(point));
    overview.await_apps();
    assert!(spinning(&overview));
    asked.borrow_mut().clear();
    assert!(overview.keep_press(point));
    drained();
    assert_eq!(commands(&asked), []);
    overview.apps_in();
    assert!(!spinning(&overview));
    let in_front = [Request::ActivateApplication(
        "test.atomos.Clocks".to_owned(),
    )];
    until_undrained("the press kept handed to Clocks", || {
        commands(&asked) == in_front
    });
    // Once in, the apps are no longer awaited: nothing more is kept.
    assert!(!overview.keep_press(point));
    // A press kept in an overview left is dropped with it.
    overview.await_apps();
    assert!(overview.keep_press(point));
    told(&state, &mut client, vec![overview_told(0)]);
    asked.borrow_mut().clear();
    overview.apps_in();
    drained();
    assert!(
        !commands(&asked)
            .iter()
            .any(|request| matches!(request, Request::ActivateApplication(_))),
        "{:?}",
        commands(&asked)
    );
    overview.destroy();
}

/// The component draws its parts whole however far the compositor says
/// the overview is open, at each frame its passage moves, under the
/// person's fingers too: the compositor draws its surface as far as the
/// overview is open (atomos-desktop-shell-v1.xml's `overview`; the review
/// of block workspacesfull, decision 6), and a part the component faded
/// as well would be faded twice. A window whose every part is wholly
/// transparent is drawn by GTK not at all, and the compositor waits for
/// the component's first picture as it opens.
fn the_component_draws_its_parts_whole_however_far_the_overview_is_open() {
    let (state, _) = state();
    let overview = overview(&state);
    let mut client = Client::new();
    told_shown(&state, &mut client);
    for progress in [64, 200, 0, 300] {
        told(
            &state,
            &mut client,
            vec![Event::Overview { shown: 1, progress }],
        );
        assert!(overview.is_visible(), "{progress}");
        assert!(
            (overview.search().opacity() - 1.0).abs() < f64::EPSILON,
            "{progress}"
        );
        assert!(
            (overview.opacity() - 1.0).abs() < f64::EPSILON,
            "{progress}"
        );
    }
}

/// The overview, as the compositor makes it: the output's size.
fn overview(state: &State) -> Overview {
    let overview = Overview::new(&registered(), state);
    overview.set_default_size(1024, 640);
    overview
}

/// The desktop of the overview's tests: two windows, a third on the other
/// workspace wanting the person's attention, Clocks focused, the overview
/// shown.
fn told_shown(state: &State, client: &mut Client) {
    told(
        state,
        client,
        vec![
            window(1, "test.atomos.Files", "Home", 0),
            window(2, "test.atomos.Clocks", "World Clocks", 0),
            Event::Window {
                window: 3,
                app_id: "test.atomos.Games".to_owned(),
                title: "Chess".to_owned(),
                workspace: 1,
                attention: 1,
                program: 0,
            },
            Event::Workspaces {
                count: 3,
                active: 0,
                position: 0,
            },
            Event::Focus { window: 2 },
            overview_told(1),
            // The overview shows the workspace shown's windows, with the
            // widths of their slots.
            captions_of(&[(1, 400), (2, 300)]),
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
    assert_eq!(
        state.launcher_heard(
            ":1.42",
            "application://test.atomos.Music.desktop",
            &[
                ("progress", Value::Double(0.4)),
                ("progress-visible", Value::Boolean(true)),
                ("count", Value::Integer(3)),
                ("count-visible", Value::Boolean(true)),
            ],
        ),
        Heard::Ask
    );
    assert_eq!(
        state.launcher_told(":1.42", Identity::App("test.atomos.Music".to_owned())),
        [Ok("test.atomos.Music.desktop".to_owned())]
    );
    // Who a sender is, told where none was asked about, merges nothing.
    assert_eq!(
        state.launcher_told(":1.43", Identity::NoApp),
        Vec::<Result<String, Refused>>::new()
    );
    let overview = overview(&state);
    assert!(!overview.is_visible());
    let mut client = Client::new();
    told_shown(&state, &mut client);
    until_undrained("the overview shown", || overview.is_visible());
    let search = overview.search();
    until_undrained("the search focused", || {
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
    // The app whose window wants the person's attention is marked urgent.
    let urgent: Vec<String> = state
        .dock()
        .iter::<AppItem>()
        .filter_map(Result::ok)
        .filter(AppItem::urgent)
        .map(|item| item.name())
        .collect();
    assert_eq!(urgent, ["Games"]);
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
    until_undrained("the bar laid out", || panel.height() > 0);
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
    assert!(!texts(&overview).iter().any(|text| text == "Home"));
    // The compositor was told the windows' area, the strip's and the
    // dock's, beneath the windows', and the window takes input only where
    // its widgets are.
    let areas = overview.areas().unwrap_or_else(|| panic!("no areas"));
    assert!(areas.0.width > 0 && areas.0.height > 0 && areas.1.height > 0);
    assert!(areas.2.is_some() && areas.2.y >= areas.0.y + areas.0.height);
    assert!(
        asked
            .borrow()
            .contains(&Request::OverviewAreas(areas.0, areas.1, areas.2))
    );
    let region = overview.input_region();
    assert_eq!(region.len(), 3);
    assert!(
        region
            .iter()
            .all(|area| area.width < 1024 || area.height < 100)
    );
    // The overview left keeps the window shown -- the compositor hides it
    // and holds it ready (its `ready`) -- and makes it what the next opening
    // shows: what was typed cleared.
    search.set_text("clo");
    told(&state, &mut client, vec![overview_told(0)]);
    assert!(overview.is_visible());
    assert_eq!(search.text(), "");
    overview.destroy();
}

/// Verifies: R21.7. Technique: state-transition. Oracle: specification.
///
/// D-20261224-1450 (Nick, 2026-12-24 14:50): captions drawn by the
/// overview, shown by the compositor with their windows, over a window's
/// life -- shown, told again unchanged, retitled, its slot narrowed, shown
/// no more, untitled -- the apps read again, and the overview left. The
/// specification is atomos-desktop-shell-v1.xml's `set_caption` and `captions`:
/// one caption a window the overview shows, its title no wider than its
/// slot, its pictures at the display's scale, none while the overview is
/// closed, and gnome-shell's `_getCaption` for a window of no title.
fn each_caption_is_handed_once_and_again_only_where_it_changed() {
    let (state, asked) = state();
    let overview = overview(&state);
    let mut client = Client::new();
    told_shown(&state, &mut client);
    until_undrained("the overview shown", || overview.is_visible());
    // Each window the compositor wants a caption of -- the workspace
    // shown's, not window 3 on another -- is handed one once: its icon 64
    // logical pixels square, its title a line no wider than its slot. The
    // overview draws neither: the compositor shows them with their windows.
    let captions = handed(&asked);
    assert_eq!(
        captions
            .iter()
            .map(|(window, _)| *window)
            .collect::<Vec<_>>(),
        [1, 2]
    );
    for ((window, caption), slot) in captions.iter().zip([400, 300]) {
        let (icon, title) = caption
            .as_ref()
            .unwrap_or_else(|| panic!("{window}: no caption"));
        assert!(
            icon.as_ref().is_some_and(|icon| drawn(icon, (64, 64))),
            "{window}: {icon:?}"
        );
        let title = title
            .as_ref()
            .unwrap_or_else(|| panic!("{window}: no title"));
        assert!(
            drawn(title, title.logical)
                && title.logical.0 <= slot
                && (20..64).contains(&title.logical.1),
            "{window}: {title:?}"
        );
    }
    // A window told again unchanged hands nothing again; a title changed
    // is drawn anew, wider for a longer one; a slot narrowed draws the
    // title within it.
    asked.borrow_mut().clear();
    told(
        &state,
        &mut client,
        vec![window(1, "test.atomos.Files", "Home", 0)],
    );
    assert_eq!(handed(&asked), []);
    let long = "Home and Documents and Downloads and Pictures";
    told(
        &state,
        &mut client,
        vec![window(1, "test.atomos.Files", long, 0)],
    );
    let longer = title_of(&handed(&asked), 1);
    assert!(longer.logical.0 > title_of(&captions, 1).logical.0);
    asked.borrow_mut().clear();
    told(
        &state,
        &mut client,
        vec![captions_of(&[(1, 120), (2, 300)])],
    );
    let narrowed = title_of(&handed(&asked), 1);
    assert!(narrowed.logical.0 <= 120 && narrowed.logical.0 < longer.logical.0);
    assert_eq!(handed(&asked).len(), 1, "only the narrowed slot's caption");
    // A window the overview shows no more has its caption said gone.
    asked.borrow_mut().clear();
    told(&state, &mut client, vec![captions_of(&[(1, 120)])]);
    assert_eq!(handed(&asked), [(2, None)]);
    caption_kept_with_apps_and_scales(&state, &overview, &mut client, &asked);
    // The overview's leaving ended: every caption is said gone, and none
    // is drawn again while it is closed, however the windows change.
    asked.borrow_mut().clear();
    told(&state, &mut client, vec![overview_told(0)]);
    told(&state, &mut client, vec![captions_of(&[])]);
    assert_eq!(handed(&asked), [(1, None), (4, None)]);
    asked.borrow_mut().clear();
    told(
        &state,
        &mut client,
        vec![window(1, "test.atomos.Files", "Home", 0)],
    );
    assert_eq!(handed(&asked), []);
    overview.destroy();
}

/// One application's windows the compositor tells of at most,
/// `atomos-wayland`'s `TOLD_WINDOWS_PER_CLIENT`.
const WINDOWS_PER_CLIENT: u16 = 512;

/// The full width of each slot of [`WINDOWS_PER_CLIENT`] windows laid out
/// in the overview of a 1920-pixel-wide display: 23 columns of a square
/// grid -- the widest the compositor's layout gives so many.
const CROWDED_SLOT: u16 = 1920 / 23;

/// What [`WINDOWS_PER_CLIENT`] captions may hold, in bytes, at 100 %:
/// each icon 64 pixels square and each title at most its slot wide and 64
/// tall, four bytes a pixel. At 200 % four times as much.
const CAPTIONS_BUDGET: usize =
    WINDOWS_PER_CLIENT as usize * 4 * (64 * 64 + CROWDED_SLOT as usize * 64);

/// The bytes `pictures` hold.
fn bytes_of<'a>(pictures: impl IntoIterator<Item = &'a Picture>) -> usize {
    pictures
        .into_iter()
        .map(|picture| picture.pixels.len())
        .sum()
}

/// Verifies: R22.7. Technique: boundary-value. Oracle: specification
/// (atomos-desktop-shell-v1.xml's `captions`, and the budget of
/// [`CAPTIONS_BUDGET`]).
///
/// One application's windows at the bound, each of the longest title:
/// nothing is drawn while the overview is closed; opened, each caption is
/// drawn once, its title within its slot, all of them within the budget
/// at 100 % and, drawn at 200 %, within four times it; left, every one is
/// let go.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_captions_at_the_windows_bound_stay_within_their_budget() {
    let (state, asked) = state();
    let overview = overview(&state);
    let mut client = Client::new();
    let title = "Terminal ".repeat(114);
    let windows: Vec<Event> = (1..=u32::from(WINDOWS_PER_CLIENT))
        .map(|number| window(number, "test.atomos.Files", &title, 0))
        .collect();
    told(&state, &mut client, windows);
    assert_eq!(handed(&asked), [], "drawn while the overview is closed");
    let wanted: Vec<(u32, u32)> = (1..=u32::from(WINDOWS_PER_CLIENT))
        .map(|number| (number, u32::from(CROWDED_SLOT)))
        .collect();
    told(
        &state,
        &mut client,
        vec![overview_told(1), captions_of(&wanted)],
    );
    let captions = handed(&asked);
    assert_eq!(captions.len(), usize::from(WINDOWS_PER_CLIENT));
    let pictures: Vec<&Picture> = captions
        .iter()
        .filter_map(|(_, caption)| caption.as_ref())
        .flat_map(|(icon, title)| icon.iter().chain(title.iter()))
        .collect();
    assert!(
        pictures
            .iter()
            .all(|picture| picture.logical.0 <= i32::from(CROWDED_SLOT).max(64))
    );
    let held = bytes_of(pictures.iter().copied());
    assert!(
        held <= CAPTIONS_BUDGET,
        "{held} bytes past {CAPTIONS_BUDGET}"
    );
    // Drawn at 200 %, as on a display of that scale.
    let display = gtk::prelude::WidgetExt::display(&overview);
    let context = overview.create_pango_context();
    let icon = gio::ThemedIcon::new("application-x-executable").upcast::<gio::Icon>();
    let one = bytes_of(
        atomos_shell::caption::icon(&display, &icon, 2.0)
            .iter()
            .chain(
                atomos_shell::caption::title(
                    &display,
                    &context,
                    &title,
                    i32::from(CROWDED_SLOT),
                    2.0,
                )
                .iter(),
            ),
    );
    let doubled = one * usize::from(WINDOWS_PER_CLIENT);
    assert!(
        doubled <= 4 * CAPTIONS_BUDGET,
        "{doubled} bytes past {}",
        4 * CAPTIONS_BUDGET
    );
    println!(
        "{WINDOWS_PER_CLIENT} captions hold {held} bytes at 100 % and {doubled} at 200 %; the budget {CAPTIONS_BUDGET} and {}",
        4 * CAPTIONS_BUDGET
    );
    asked.borrow_mut().clear();
    told(
        &state,
        &mut client,
        vec![overview_told(0), captions_of(&[])],
    );
    let gone = handed(&asked);
    assert!(
        gone.len() == usize::from(WINDOWS_PER_CLIENT)
            && gone.iter().all(|(_, caption)| caption.is_none())
    );
    overview.destroy();
}

/// The title handed in `handed` for `window`.
fn title_of(handed: &[Handed], window: u32) -> Picture {
    handed
        .iter()
        .find_map(|(handed, caption)| {
            caption
                .as_ref()
                .filter(|_| *handed == window)
                .and_then(|(_, title)| title.clone())
        })
        .unwrap_or_else(|| panic!("no title of {window} in {handed:?}"))
}

/// A window of no title captioned by its app's name, and every caption
/// drawn again as the apps are read again, the display's monitors change
/// or a monitor's scale.
fn caption_kept_with_apps_and_scales(
    state: &State,
    overview: &Overview,
    client: &mut Client,
    asked: &std::rc::Rc<std::cell::RefCell<Vec<Request>>>,
) {
    told(
        state,
        client,
        vec![
            window(4, "test.atomos.Clocks", "", 0),
            captions_of(&[(1, 120), (4, 200)]),
        ],
    );
    let titles: Vec<(u32, String)> = state
        .captions()
        .iter::<CaptionItem>()
        .filter_map(Result::ok)
        .map(|caption| (caption.window(), caption.title()))
        .collect();
    assert!(titles.contains(&(4, "Clocks".to_owned())), "{titles:?}");
    // The generic icon with no apps, its own again.
    asked.borrow_mut().clear();
    state.set_apps(Vec::new());
    assert_eq!(handed(asked).len(), 2);
    asked.borrow_mut().clear();
    atomos_shell::application::read_apps(state);
    assert_eq!(handed(asked).len(), 2);
    let monitors = gtk::prelude::WidgetExt::display(overview).monitors();
    asked.borrow_mut().clear();
    monitors.items_changed(0, 0, 0);
    assert_eq!(handed(asked).len(), 2);
    let monitor = monitors
        .item(0)
        .and_downcast::<gtk::gdk::Monitor>()
        .unwrap_or_else(|| panic!("the display has no monitor"));
    asked.borrow_mut().clear();
    monitor.notify("scale");
    assert_eq!(handed(asked).len(), 2);
}

fn a_search_and_its_results() {
    let (state, asked) = state();
    let overview = overview(&state);
    let mut client = Client::new();
    told_shown(&state, &mut client);
    until_undrained("the overview shown", || overview.is_visible());
    let search = overview.search();
    search.set_text("c");
    until_undrained("searching", || state.searching());
    // A letter more narrows the results; the search goes on.
    search.set_text("cl");
    until_undrained("the search's results", || state.results().n_items() == 1);
    let found: Vec<String> = state
        .results()
        .iter::<AppItem>()
        .filter_map(Result::ok)
        .map(|item| item.name())
        .collect();
    assert_eq!(found, ["Clocks"]);
    assert!(state.searching() && !state.no_results());
    looks(&overview, "overview-search");
    // While searching, the windows have no area, and the strip none: it
    // is hidden, and the input region is the entry, the results and the
    // dock.
    let areas = overview.areas().unwrap_or_else(|| panic!("no areas"));
    assert!(!areas.0.is_some() && !areas.1.is_some());
    assert_eq!(overview.input_region().len(), 3);
    // Enter activates the first result -- the fixture's Clocks, which
    // runs: the compositor brings it to the front and leaves the overview;
    // nothing is launched, so that the app opens no second window.
    let clocks = activation::App::served("test.atomos.Clocks")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let in_front = [Request::ActivateApplication(
        "test.atomos.Clocks".to_owned(),
    )];
    asked.borrow_mut().clear();
    assert!(typing::enter(&search));
    until_undrained("the app brought to the front", || {
        commands(&asked) == in_front
    });
    // A result clicked is activated the same way.
    asked.borrow_mut().clear();
    results(&overview).emit_by_name::<()>("activate", &[&0_u32]);
    until_undrained("the app brought to the front", || {
        commands(&asked) == in_front
    });
    assert_eq!(clocks.activated().len(), 0);
    drop(clocks);
    search.set_text("zzzz");
    until_undrained("no results", || state.no_results());
    assert!(texts(&overview).contains(&"No results".to_owned()));
    // Enter without a result launches nothing.
    asked.borrow_mut().clear();
    assert!(typing::enter(&search));
    drained();
    assert_eq!(commands(&asked), []);
    // Enter pressed in the turn "music" is typed, before GTK says the text
    // changed, launches the first result of what is typed: the Music,
    // which does not run, activated on the bus, and the overview left.
    let music = activation::App::served("test.atomos.Music")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    search.set_text("music");
    assert!(typing::enter(&search));
    until_undrained("the app activated", || {
        commands(&asked) == [Request::SetOverview(false)]
    });
    assert_eq!(music.activated().len(), 1);
    drop(music);
    // Escape clears the text, then leaves the overview.
    asked.borrow_mut().clear();
    search.emit_by_name::<()>("stop-search", &[]);
    until_undrained("the search cleared", || !state.searching());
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

/// The overview's background as the compositor draws it beneath the
/// shell's transparent window -- `#overviewGroup`'s `$system_base_color`
/// #222226 (gnome-shell's `_overview.scss:7-9`) -- on the display while it
/// lives: a picture of the search as a person sees it.
struct Beneath(gtk::CssProvider);

impl Beneath {
    fn laid() -> Self {
        let provider = gtk::CssProvider::new();
        provider.load_from_string("window.overview-window { background-color: #222226; }");
        if let Some(display) = gtk::gdk::Display::default() {
            gtk::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk::STYLE_PROVIDER_PRIORITY_USER,
            );
        }
        Self(provider)
    }
}

impl Drop for Beneath {
    fn drop(&mut self) {
        if let Some(display) = gtk::gdk::Display::default() {
            gtk::style_context_remove_provider_for_display(&display, &self.0);
        }
    }
}

/// Holds `widget`'s picture at `scale`, drawn by Cairo, to the golden
/// `topic`.
fn pictured(widget: &impl IsA<gtk::Widget>, scale: f32, topic: &str) {
    let drawn = picture::rendered_scaled(widget, scale, Renderer::Cairo)
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    picture::compare(&drawn, &crate::golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
}

/// The first widget under `root` of the style class `class`.
fn styled(root: &impl IsA<gtk::Widget>, class: &str) -> gtk::Widget {
    crate::descendants(root.upcast_ref())
        .into_iter()
        .find(|widget| widget.has_css_class(class))
        .unwrap_or_else(|| panic!("no .{class}"))
}

/// The centre of `widget` in `root`'s coordinates.
fn centre(widget: &gtk::Widget, root: &impl IsA<gtk::Widget>) -> (f32, f32) {
    let bounds = widget
        .compute_bounds(root)
        .unwrap_or_else(|| panic!("{widget:?} is not laid out"));
    (
        bounds.x() + bounds.width() / 2.0,
        bounds.y() + bounds.height() / 2.0,
    )
}

/// Verifies: R21.7. Technique: partition. Oracle: specification.
///
/// D-20261224-1450 (Nick, 2026-12-24 14:50): "bring its shape, size,
/// place, focus, typing and results to GNOME's newest look or better".
/// Partitions over the search's state -- empty
/// and focused with its placeholder, a text typed, results, nothing found
/// -- and over the display -- small 800x600, the goldens' 1024x640, large
/// 1280x1024, the headless display's whole, which no window outgrows --
/// one picture of each class: every state on the middle display, the
/// empty and the results states on the other two, and the entry alone,
/// empty and typed, at twice the scale, where its ring and its icon show
/// to the pixel.
/// Oracle: gnome-shell main's stylesheet (119761e), whose values
/// `style.css` names by file and line -- the pill of
/// `_search-entry.scss:2-15` and `entry()` of `_drawing.scss:85-156`, the
/// results' sections and cards of `_search-results.scss`, the default
/// result `:selected` while the entry has the focus
/// (`search.js:904-941`), and "No results" in the middle of the results'
/// place on no card (`search.js:623-637`) -- held as goldens, on the
/// compositor's background ([`Beneath`]).
fn the_search_looks_as_gnome_main_s() {
    let _beneath = Beneath::laid();
    for (width, height, display) in [
        (1024, 640, ""),
        (1280, 1024, "-large"),
        (800, 600, "-small"),
    ] {
        let (state, _) = state();
        let overview = overview(&state);
        overview.set_default_size(width, height);
        let mut client = Client::new();
        told_shown(&state, &mut client);
        until_undrained("the overview shown", || overview.is_visible());
        let search = overview.search();
        until_undrained("the search focused", || {
            gtk::prelude::RootExt::focus(&overview).is_some_and(|focus| focus.is_ancestor(&search))
        });
        picture::presented(&overview).unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!((overview.width(), overview.height()), (width, height));
        // Empty: the placeholder in the focused pill.
        pictured(&overview, 1.0, &format!("overview-search-empty{display}"));
        if display.is_empty() {
            pictured(&search, 2.0, "overview-search-entry-empty-2x");
        }
        // Typed: the text in the pill, the apps' results bare beneath it,
        // the first -- which Enter opens -- marked.
        search.set_text("cl");
        until_undrained("the search's results", || state.results().n_items() == 1);
        assert!(!state.no_results());
        pictured(&overview, 1.0, &format!("overview-search-results{display}"));
        if display.is_empty() {
            pictured(&search, 2.0, "overview-search-entry-typed-2x");
            // Nothing found: "No results" alone, in the middle of the
            // results' place.
            search.set_text("zzzz");
            until_undrained("no results", || state.no_results());
            let said_none = styled(&overview, "search-statustext");
            until_undrained("No results shown", || said_none.is_drawable());
            assert!(!styled(&overview, "search-section").is_visible());
            // The picture's frame lays the label out where it is measured.
            pictured(&overview, 1.0, "overview-search-none");
            let (label, middle) = (
                centre(&said_none, &overview),
                centre(
                    &styled(&overview, "search-results-view")
                        .parent()
                        .unwrap_or_else(|| panic!("no results' place")),
                    &overview,
                ),
            );
            assert!(
                (label.0 - middle.0).abs() <= 1.0 && (label.1 - middle.1).abs() <= 1.0,
                "{label:?} {middle:?}"
            );
        }
        overview.destroy();
    }
}

fn the_dock_activates_and_launches() {
    let (state, asked) = state();
    let overview = overview(&state);
    let mut client = Client::new();
    told_shown(&state, &mut client);
    until_undrained("the overview shown", || overview.is_visible());
    asked.borrow_mut().clear();
    // Clocks runs: the compositor brings it to the front.
    overview.dock().emit_by_name::<()>("activate", &[&0_u32]);
    drained();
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
    until_undrained("the app activated", || {
        commands(&asked) == [Request::SetOverview(false)]
    });
    assert_eq!(music.activated().len(), 1);
    drop(music);
    // A result of the search for Clocks, an item that knows nothing of
    // its windows, brings it to the front as well: it runs by the windows
    // the compositor told, and starts no second window.
    asked.borrow_mut().clear();
    let found = AppItem::new(
        "test.atomos.Clocks.desktop",
        "Clocks",
        &atomos_shell::app_item::icon_of(None),
    );
    let context = gio::AppLaunchContext::new();
    let activated = glib::MainContext::default().block_on(state.activate(&found, &context));
    assert!(activated.is_ok(), "{activated:?}");
    assert_eq!(
        commands(&asked),
        [Request::ActivateApplication(
            "test.atomos.Clocks".to_owned()
        )]
    );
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
    until_undrained("the overview shown", || overview.is_visible());
    asked.borrow_mut().clear();
    let strip = crate::descendants(overview.upcast_ref())
        .into_iter()
        .find(|widget| widget.has_css_class("workspace-strip"))
        .and_downcast::<gtk::ListView>()
        .unwrap_or_else(|| panic!("no strip"));
    strip.emit_by_name::<()>("activate", &[&1_u32]);
    drained();
    assert_eq!(commands(&asked), [Request::SwitchWorkspace(1)]);
    let _ = overview.activate_action("overview.leave", None);
    assert_eq!(commands(&asked).last(), Some(&Request::SetOverview(false)));
    overview.destroy();
}

/// Process files under `directory` that say this process runs in the own
/// unit of the app `app`: where a launcher entry's sender is read.
fn running_as(directory: &std::path::Path, app: &str) -> std::path::PathBuf {
    let uid = atomos_syscall::process::getuid().as_raw();
    let processes = directory.join("processes");
    let process = processes.join(std::process::id().to_string());
    std::fs::create_dir_all(&process).unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    std::fs::write(
        process.join("cgroup"),
        format!("0::/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/app-{app}.service\n"),
    )
    .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    processes
}

/// An update of `app`'s entry of `properties`, as an app sends it.
fn launcher_update(app: &str, properties: &[(&str, glib::Variant)]) -> glib::Variant {
    let dictionary = glib::VariantDict::new(None);
    for (key, value) in properties {
        dictionary.insert_value(key, value);
    }
    glib::Variant::tuple_from_iter([
        format!("application://{app}.desktop").to_variant(),
        dictionary.end(),
    ])
}

/// `connection` sends `update`, as an app does.
fn sent(connection: &gio::DBusConnection, update: &glib::Variant) {
    connection
        .emit_signal(
            None,
            "/test",
            launcher_entry::INTERFACE,
            launcher_entry::SIGNAL,
            Some(update),
        )
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
}

/// Verifies: REQ-PERM-97, R22.35. Technique: example, on the test's bus, the
/// sender's process placed by its pidfd in the files of the test's own.
/// Oracle: specification -- the owner's Q-629 b: the dock accepts an
/// update only for the app whose identity is verified, the sender's unit;
/// an update for another app is ignored.
fn launcher_entries_arrive_on_the_bus() {
    let (state, _) = state();
    let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    state.set_processes(running_as(directory.path(), "test.atomos.Games"));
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
    until_undrained("the count on the dock", || {
        games().is_some_and(|item| item.count_visible())
    });
    let item = games().unwrap_or_else(|| panic!("no Games"));
    assert_eq!(item.count_label(), "7");
    assert!(item.urgent());
    // Neither a wrong signature nor a refused update changes anything; each
    // is said, naming its sender.
    let named = sender
        .unique_name()
        .unwrap_or_else(|| panic!("the app's connection has no name"));
    let mut journal = Recording::default();
    launcher_entry::heard(&state, &bus, &named, &"x".to_variant(), &mut journal);
    launcher_entry::heard(
        &state,
        &bus,
        &named,
        &launcher_update("test.atomos.Games", &[("progress", f64::NAN.to_variant())]),
        &mut journal,
    );
    assert!(!item.progress_visible());
    assert_eq!(
        journal.said(),
        [
            "shell-launcher-update-refused",
            "shell-launcher-update-refused"
        ]
    );
    for entry in journal.of(&SHELL_LAUNCHER_UPDATE_REFUSED) {
        assert_eq!(entry.priority, Priority::Notice);
        assert!(entry.text.contains(named.as_str()), "{}", entry.text);
    }
    another_app_s_entry_is_ignored(&state, &sender, &item);
    // A new sender's second update, heard before the bus and the kernel
    // tell who the first's sender is, waits, and is merged after it.
    let another = app_connection();
    let unnamed = another
        .unique_name()
        .unwrap_or_else(|| panic!("the app's connection has no name"));
    for count in [9_i64, 10] {
        launcher_entry::heard(
            &state,
            &bus,
            &unnamed,
            &launcher_update("test.atomos.Games", &[("count", count.to_variant())]),
            &mut journal,
        );
    }
    until_undrained("the waiting update merged after the first", || {
        item.count_label() == "10"
    });
}

/// The app Games, sending as `sender`, sets the entry of the app Music:
/// ignored. Its own next update, heard after it, shows on `games`, its
/// item, that it was heard (the owner's Q-629 b).
fn another_app_s_entry_is_ignored(state: &State, sender: &gio::DBusConnection, games: &AppItem) {
    let music = || {
        state
            .dock()
            .iter::<AppItem>()
            .filter_map(Result::ok)
            .find(|item| item.id() == "test.atomos.Music.desktop")
    };
    sent(
        sender,
        &launcher_update(
            "test.atomos.Music",
            &[
                ("count", 5_i64.to_variant()),
                ("count-visible", true.to_variant()),
            ],
        ),
    );
    sent(
        sender,
        &launcher_update("test.atomos.Games", &[("count", 8_i64.to_variant())]),
    );
    until_undrained("the Games' next count on the dock", || {
        games.count_label() == "8"
    });
    assert!(music().is_some_and(|item| !item.count_visible()));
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
/// --, then updating an entry of its own, as the app Games its files
/// under `directory` say it runs as: once the shell shows that, in the
/// order the bus keeps, it has heard the forgeries too. The stranger gone
/// again.
fn forged_departure(
    state: &State,
    bus: &gio::DBusConnection,
    sender: &str,
    directory: &std::path::Path,
) {
    state.set_processes(running_as(directory, "test.atomos.Games"));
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
    until_undrained("the stranger's count on the dock", || {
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
    let mut journal = Recording::default();
    atomos_shell::application::listen_on(&state, Ok(bus.clone()), &mut journal);
    assert_eq!(journal, Recording::default(), "a bus reached says nothing");
    // Each sender is told once, at its first update: as Music, then -- the
    // files changed between -- as Pictures.
    let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", crate::said(&error)));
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
    let shown = || -> Vec<(String, bool)> {
        state
            .dock()
            .iter::<AppItem>()
            .filter_map(Result::ok)
            .map(|item| (item.name(), item.progress_visible()))
            .filter(|(name, _)| name == "Music" || name == "Pictures")
            .collect()
    };
    for (sender, app, at, name) in [
        (&crashing, "test.atomos.Music", 0.3, "Music"),
        (&staying, "test.atomos.Pictures", 0.6, "Pictures"),
    ] {
        state.set_processes(running_as(directory.path(), app));
        sender
            .emit_signal(
                None,
                "/test",
                launcher_entry::INTERFACE,
                launcher_entry::SIGNAL,
                Some(&glib::Variant::tuple_from_iter([
                    format!("application://{app}.desktop").to_variant(),
                    progress(at),
                ])),
            )
            .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
        until_undrained("the progress bar on the dock", || {
            shown().contains(&(name.to_owned(), true))
        });
    }
    let both = [("Music", true), ("Pictures", true)].map(|(name, on)| (name.to_owned(), on));
    assert_eq!(shown(), both);
    // Each sender told -- each holding an entry here -- is followed, and
    // nobody else.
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
    forged_departure(&state, &bus, &unique(&crashing), directory.path());
    assert_eq!(shown(), both);
    until_undrained("the stranger no longer followed", || {
        state.launchers_followed() == both_senders
    });
    crashing
        .close_sync(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    until_undrained("the crashed app's progress gone", || {
        shown() == [("Music", false), ("Pictures", true)].map(|(name, on)| (name.to_owned(), on))
    });
    assert_eq!(state.launchers_followed(), [unique(&staying)]);
    // Listening again: the last listening's followers end with it, and the
    // new one follows each sender told.
    atomos_shell::application::listen_on(&state, Ok(bus.clone()), &mut journal);
    assert_eq!(state.launchers_followed(), [unique(&staying)]);
    staying
        .close_sync(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    until_undrained("the other app's progress gone", || {
        shown() == [("Music", false), ("Pictures", false)].map(|(name, on)| (name.to_owned(), on))
    });
}

/// Verifies: REQ-PERM-97, R22.35. Technique: state transition, on the test's
/// bus -- the sender leaves while it is being told, the bus asked nothing
/// of it so that it stays so. Oracle: invariant -- an app that ended
/// leaves no progress on the dock, whenever the bus's answer comes: the
/// shell hears its leaving and its updates that waited go with it.
fn a_sender_under_check_leaves_with_its_waiting_updates() {
    let (state, _) = state();
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    atomos_shell::application::listen_on(&state, Ok(bus.clone()), &mut Recording::default());
    let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    state.set_processes(running_as(directory.path(), "test.atomos.Games"));
    let leaving = app_connection();
    let sender = leaving.unique_name().map_or_else(
        || panic!("the app's connection has no name"),
        |name| name.to_string(),
    );
    let games = "application://test.atomos.Games.desktop";
    let counted = [
        ("count", Value::Integer(4)),
        ("count-visible", Value::Boolean(true)),
    ];
    // Heard as the bus hands it on, but asked about by nobody: the sender
    // stays under check, its updates waiting, and is followed.
    assert_eq!(state.launcher_heard(&sender, games, &counted), Heard::Ask);
    assert_eq!(
        state.launcher_heard(&sender, games, &counted),
        Heard::Waiting
    );
    assert_eq!(state.launchers_followed(), std::slice::from_ref(&sender));
    leaving
        .close_sync(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    until_undrained("the sender under check no longer followed", || {
        state.launchers_followed().is_empty()
    });
    // What the bus and the kernel say of it after finds nothing waiting.
    assert_eq!(
        state.launcher_told(&sender, Identity::App("test.atomos.Games".to_owned())),
        []
    );
    assert_eq!(state.launchers_followed(), Vec::<String>::new());
    assert!(
        !state
            .dock()
            .iter::<AppItem>()
            .filter_map(Result::ok)
            .any(|item| item.id() == "test.atomos.Games.desktop" && item.count_visible())
    );
}

/// Verifies: R21.7, M22.738. Technique: state-transition. Oracle:
/// specification.
///
/// The component draws its window whole as it starts, before the overview
/// is ever shown -- the owner's of 2026-12-29: the first opening as whole
/// as every later one --: mapped and laid out, the areas told the
/// compositor, which hides it until the overview opens, and its dock's
/// apps read off the main thread, its dock awaiting them meanwhile
/// (R12.4).
fn overview_started_held_ready() {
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
    // Read off the main thread -- none as it starts --, and drawn once
    // they are in.
    assert_eq!(state.dock().n_items(), 0);
    until_undrained("the dock's apps read", || state.dock().n_items() == 6);
    let shown: Vec<Overview> = application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<Overview>().ok())
        .collect();
    assert_eq!(shown.len(), 1);
    assert!(!state.overview());
    until_undrained("the window drawn unseen", || {
        shown[0].is_mapped() && shown[0].areas().is_some()
    });
    assert_eq!(shown[0].search().text(), "");
    for window in shown {
        window.destroy();
    }
}

fn a_launch_that_fails_is_said() {
    let (state, asked) = state();
    // An app the dock knows whose desktop entry is gone.
    state.set_apps(vec![Installed {
        app: App {
            id: "test.atomos.Gone.desktop".to_owned(),
            name: "Gone".to_owned(),
        },
        icon: atomos_shell::app_item::icon_of(None),
    }]);
    let overview = overview(&state);
    let mut client = Client::new();
    told(&state, &mut client, vec![overview_told(1)]);
    until_undrained("the overview shown", || overview.is_visible());
    asked.borrow_mut().clear();
    overview.dock().emit_by_name::<()>("activate", &[&0_u32]);
    drained();
    // Said to the journal, with the reason.
    let failure = journal::awaited(Sought::Message(&SHELL_APP_NOT_STARTED));
    assert_eq!(failure.priority, Priority::Warning);
    assert_eq!(
        failure.text,
        "the app test.atomos.Gone.desktop could not be launched: no desktop entry \
         test.atomos.Gone.desktop"
    );
    // Not launched, the overview stays, and says so to the person: the
    // app's name and why.
    assert_eq!(commands(&asked), []);
    assert!(overview.is_visible());
    until_undrained("the failure shown", || {
        overview.launch_failure().is_visible()
    });
    assert_eq!(
        overview.launch_failure().text(),
        "Failed to launch “Gone”\nThe app is no longer installed"
    );
    overview.destroy();
}

/// Verifies: R21.7. Technique: state-transition. Oracle: specification.
///
/// The owner's words of 2026-12-29 20:49 on the dock; the specification is
/// atomos-desktop-shell-v1.xml's `set_overview_areas`.
///
/// While the search shows its results, the dash keeps its place in the
/// layout -- its rectangle told unchanged, by which the compositor moves
/// it out below -- and takes neither the pointer nor the keyboard's focus,
/// which Tab never brings there; emptied, it takes both again.
fn the_dash_keeps_its_place_and_is_out_of_reach_while_searching() {
    let (state, _asked) = state();
    let overview = overview(&state);
    let mut client = Client::new();
    told_shown(&state, &mut client);
    until_undrained("the overview shown", || overview.is_visible());
    until_undrained("the areas told", || {
        overview.areas().is_some_and(|areas| areas.2.is_some())
    });
    let dash = overview.dash();
    // The first layout sizes the dash's icons by the overview's rule, which
    // the next frame lays out: its place is read once the window's frames
    // have settled.
    picture::presented(&overview).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (windows, _, dock) = overview.areas().unwrap_or_else(|| panic!("no areas"));
    assert!(dock.y >= windows.y + windows.height && dock.y + dock.height <= overview.height());
    assert!(dash.can_target() && dash.can_focus());
    overview.search().set_text("cl");
    until_undrained("the results in the windows' place", || {
        overview.areas().is_some_and(|areas| !areas.0.is_some())
    });
    let (_, _, searched) = overview.areas().unwrap_or_else(|| panic!("no areas"));
    assert_eq!(searched, dock);
    assert!(!dash.can_target() && !dash.can_focus());
    for _ in 0..24 {
        let _ = overview.child_focus(gtk::DirectionType::TabForward);
        let focus = gtk::prelude::GtkWindowExt::focus(&overview);
        assert!(
            !focus.is_some_and(|focus| focus.is_ancestor(&dash)),
            "Tab reached the dash while it is out"
        );
    }
    overview.search().set_text("");
    until_undrained("the search emptied", || !state.searching());
    assert!(dash.can_target() && dash.can_focus());
    assert_eq!(overview.areas().map(|areas| areas.2), Some(dock));
    overview.destroy();
}

/// The rows of `overview`'s picture from the logical row `top` down, as
/// straight RGBA bytes.
fn rows_from(overview: &Overview, top: i32) -> Vec<u8> {
    let texture = picture::rendered(overview).unwrap_or_else(|error| panic!("{}", said(&error)));
    let scale = texture.height() / overview.height();
    let mut downloader = gtk::gdk::TextureDownloader::new(&texture);
    downloader.set_format(gtk::gdk::MemoryFormat::R8g8b8a8);
    let (bytes, stride) = downloader.download_bytes();
    let first = usize::try_from(top * scale).unwrap_or_else(|_| panic!("a row above the top"));
    bytes[first * stride..].to_vec()
}

/// Verifies: R21.7. Technique: boundary. Oracle: specification.
///
/// The specification is atomos-desktop-shell-v1.xml's
/// `set_overview_areas`: the component draws nothing in the band from its
/// dock's top edge to the output's bottom edge but its dock, which the
/// compositor moves out below while the results show.
///
/// On an output too low for the search's results -- they reach past the
/// windows' place they are held to -- nothing of them is painted at or
/// below the dash's top edge: the band is the same as when the search
/// finds nothing.
fn the_results_paint_nothing_into_the_dash_s_band() {
    let (state, _asked) = state();
    let overview = overview(&state);
    overview.set_default_size(1024, 300);
    let mut client = Client::new();
    told_shown(&state, &mut client);
    until_undrained("the overview shown", || overview.is_visible());
    picture::presented(&overview).unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the areas told", || {
        overview.areas().is_some_and(|areas| areas.2.is_some())
    });
    let dock = overview
        .areas()
        .map_or_else(|| panic!("no dock's area"), |areas| areas.2);
    let search = overview.search();
    search.set_text("zzzz");
    until_undrained("no results", || state.no_results());
    let found_none = rows_from(&overview, dock.y);
    search.set_text("s");
    until_undrained("the search's results", || state.results().n_items() > 2);
    let view = styled(&overview, "search-results-view");
    let place = view.parent().unwrap_or_else(|| panic!("no results' place"));
    let (_, natural, _, _) = view.measure(gtk::Orientation::Vertical, view.width());
    assert!(
        natural > place.height(),
        "the results, {natural} high, fit the windows' place of {}",
        place.height()
    );
    assert!(rows_from(&overview, dock.y) == found_none);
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
    let mut journal = Recording::default();
    atomos_shell::application::listen_on(&state, Err(refused), &mut journal);
    assert!(
        state
            .dock()
            .iter::<AppItem>()
            .all(|item| item.is_ok_and(|item| !item.progress_visible()))
    );
    assert_eq!(journal.said(), ["shell-bus-not-reached"]);
    let unreached = &journal.of(&SHELL_BUS_NOT_REACHED)[0];
    assert_eq!(unreached.priority, Priority::Warning);
    // GLib's text withheld, its code said (REQ-SEC-250).
    assert_eq!(
        unreached.text,
        "the session bus could not be reached for the dock's progress: G_IO_ERROR_NOT_FOUND \
         (its text withheld)"
    );
}

fn the_strip_shows_for_more_than_two_workspaces() {
    // gnome-shell's ThumbnailsBox, with dynamic workspaces
    // (js/ui/workspaceThumbnail.js:703-707): no strip for two or fewer --
    // but for a window dragged in the overview.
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
                position: 0,
            },
            overview_told(1),
        ],
    );
    until_undrained("the overview shown", || overview.is_visible());
    let strip = crate::descendants(overview.upcast_ref())
        .into_iter()
        .find(|widget| widget.has_css_class("workspace-strip"))
        .unwrap_or_else(|| panic!("no strip"));
    until_undrained("the areas told", || overview.areas().is_some());
    let areas = overview.areas().unwrap_or_else(|| panic!("no areas"));
    assert!(!state.strip_shown());
    assert!(!strip.is_drawable());
    // A strip of no size: the compositor draws none.
    assert_eq!(areas.1, Area::default());
    assert!(areas.0.is_some());
    assert!(
        asked
            .borrow()
            .contains(&Request::OverviewAreas(areas.0, Area::default(), areas.2))
    );
    assert_eq!(overview.input_region().len(), 2);
    // A window dragged in the overview shows it however many there are,
    // until the drag ends (the compositor's grip, roadmap M22.7).
    told(&state, &mut client, vec![overview_told(2)]);
    until_undrained("the strip shown for the drag", || {
        state.strip_shown() && strip.is_drawable()
    });
    assert!(overview.is_visible());
    told(&state, &mut client, vec![overview_told(1)]);
    until_undrained("the strip hidden after the drag", || {
        !state.strip_shown() && !strip.is_drawable()
    });
    // A third workspace: the strip shows, and its area is told.
    told(
        &state,
        &mut client,
        vec![Event::Workspaces {
            count: 3,
            active: 0,
            position: 0,
        }],
    );
    until_undrained("the strip told", || {
        overview.areas().is_some_and(|areas| areas.1.is_some())
    });
    assert!(state.strip_shown());
    assert!(strip.is_drawable());
    let areas = overview.areas().unwrap_or_else(|| panic!("no areas"));
    assert!(areas.1.width > 0 && areas.1.height > 0);
    assert!(
        asked
            .borrow()
            .contains(&Request::OverviewAreas(areas.0, areas.1, areas.2))
    );
    assert_eq!(overview.input_region().len(), 3);
    // A search hides it, as gnome-shell's ControlsManager hides its
    // thumbnails while searching (js/ui/overviewControls.js:549, main at
    // 119761e5); cleared, it shows again.
    overview.search().set_text("cl");
    until_undrained("the strip hidden", || !state.strip_shown());
    until_undrained("hidden", || !strip.is_drawable());
    overview.search().set_text("");
    until_undrained("the strip shown again", || state.strip_shown());
    until_undrained("drawn again", || strip.is_drawable());
    overview.destroy();
}

/// Verifies: R21.7. Technique: partition. Oracle: specification.
///
/// D-20261224-1450-2 (Nick, 2026-12-24 14:50): the dock's fixed order, by
/// name, whatever order the system lists the apps in.
fn the_dock_holds_every_app_by_its_name() {
    // The fixture's apps, as the shell reads them from the data directory:
    // by their names alone, whatever order the system lists them in.
    let (state, _) = state();
    atomos_shell::application::read_apps(&state);
    let names: Vec<String> = state
        .dock()
        .iter::<AppItem>()
        .filter_map(Result::ok)
        .map(|item| item.name())
        .collect();
    assert_eq!(
        names,
        ["Clocks", "Files", "Games", "Music", "Pictures", "Printers"]
    );
}

/// The outputs the overview is laid on, logically -- 1920 by 1080 and 2560
/// by 1440 at the scales 1, 1.25 and 2, and 1024 by 640 --, each with the
/// distances gnome-shell 51.0 sets there, worked by hand from
/// `overviewControls.js` and `dash.js` over the area below our top bar
/// (its height less 29): the space between the parts (`round(0.02 H)`),
/// the space under the search without a strip (`round(0.6 space)`), and
/// the dash's icons (the largest of 16, 22, 24, 32, 48 and 64 within
/// `round(0.16 H)` less the 48 pixels the dash takes beside them).
const OUTPUTS: [Spec; 7] = [
    Spec {
        width: 1920,
        height: 1080,
        space: 21,
        under_search: 13,
        icon: 64,
    },
    Spec {
        width: 1536,
        height: 864,
        space: 17,
        under_search: 10,
        icon: 64,
    },
    Spec {
        width: 960,
        height: 540,
        space: 10,
        under_search: 6,
        icon: 32,
    },
    Spec {
        width: 2560,
        height: 1440,
        space: 28,
        under_search: 17,
        icon: 64,
    },
    Spec {
        width: 2048,
        height: 1152,
        space: 22,
        under_search: 13,
        icon: 64,
    },
    Spec {
        width: 1280,
        height: 720,
        space: 14,
        under_search: 8,
        icon: 48,
    },
    // An app's progress shown under its icon in the dock (Music's) leaves
    // the dash as tall: its icons stay 48 here, where 6 pixels more of the
    // dash's would make them 32.
    Spec {
        width: 1024,
        height: 640,
        space: 12,
        under_search: 7,
        icon: 48,
    },
];

/// An output and gnome-shell's distances on it.
#[derive(Clone, Copy)]
struct Spec {
    width: i32,
    height: i32,
    space: i32,
    under_search: i32,
    icon: i32,
}

/// Holds `laid`, with `count` workspaces, to gnome-shell's distances
/// `spec`: the space between the parts, under the search and the strip,
/// above the dash, and the dash's icons.
fn gnome_s_distances(overview: &Overview, laid: &rule::Layout, spec: Spec, count: u32, case: &str) {
    let bottom = |area: Area| area.y + area.height;
    assert_eq!(laid.spacing, spec.space, "{case}");
    assert_eq!(laid.dash.y - bottom(laid.workspace), spec.space, "{case}");
    assert_eq!(laid.results.y - bottom(laid.search), spec.space, "{case}");
    if count == 1 {
        assert_eq!(
            laid.workspace.y - bottom(laid.search),
            spec.under_search,
            "{case}"
        );
    } else {
        assert_eq!(
            laid.strip.y - bottom(laid.search),
            spec.under_search,
            "{case}"
        );
        assert_eq!(
            laid.workspace.y - bottom(laid.strip),
            spec.space - spec.under_search,
            "{case}"
        );
    }
    assert_eq!(overview.dash_icon_size(), spec.icon, "{case}");
}

/// `widget`'s rectangle in `window`'s coordinates.
fn bounds_in(widget: &impl IsA<gtk::Widget>, window: &Overview) -> (f64, f64, f64, f64) {
    widget.compute_bounds(window).map_or_else(
        || panic!("{} not laid out", widget.type_().name()),
        |rect| {
            (
                f64::from(rect.x()),
                f64::from(rect.y()),
                f64::from(rect.width()),
                f64::from(rect.height()),
            )
        },
    )
}

/// Verifies: R21.7. Technique: partition over the outputs (1920 by 1080
/// and 2560 by 1440 at the scales 1, 1.25 and 2, logically, and 1024 by
/// 640 with an app's progress in the dock) and the strip (none for one
/// workspace, shown for three). Oracle: specification (the owner,
/// 2026-12-30 00:55: "read GNOME Shell's code again": gnome-shell 51.0's
/// distances worked by hand for each output, [`OUTPUTS`]; the parts where
/// `atomos_shell_model::overview::layout` lays them over the heights each
/// asks for) and invariant (each part drawn inside its own place, so that
/// none overlaps another, and the windows' area told the compositor is the
/// workspace's place exactly).
fn the_parts_are_laid_by_gnome_s_rule_at_every_size() {
    for spec in OUTPUTS {
        let (width, height) = (spec.width, spec.height);
        for count in [1, 3] {
            let (state, _) = state();
            let overview = Overview::new(&registered(), &state);
            // A display smaller than the output asked for bounds a window's
            // default size, never the size it requests.
            overview.set_default_size(width, height);
            overview.set_size_request(width, height);
            let mut client = Client::new();
            told(
                &state,
                &mut client,
                vec![
                    Event::Workspaces {
                        count,
                        active: 0,
                        position: 0,
                    },
                    overview_told(1),
                ],
            );
            until_undrained("the overview shown", || overview.is_visible());
            picture::presented(&overview).unwrap_or_else(|error| panic!("{}", said(&error)));
            until_undrained("the parts laid", || {
                overview.laid_out().is_some() && overview.areas().is_some()
            });
            let ((x, y), laid) = overview.laid_out().unwrap_or_else(|| panic!("not laid"));
            let area = styled(&overview, "overview");
            let (_, _, area_width, area_height) = bounds_in(&area, &overview);
            let case = format!("{width}x{height}, {count} workspace(s): {laid:?}");
            // The rule's, over what each part asks for now.
            let asked = |part: &gtk::Widget| {
                let (least, natural, _, _) =
                    part.measure(gtk::Orientation::Vertical, laid.search.width);
                rule::Asked { least, natural }
            };
            let search = overview.search();
            let strip = styled(&overview, "workspace-strip")
                .parent()
                .unwrap_or_else(|| panic!("no strip's part"));
            let dash = styled(&overview, "dash-background");
            assert_eq!(state.strip_shown(), count == 3, "{case}");
            #[expect(
                clippy::cast_possible_truncation,
                reason = "an area of a window, far within i32"
            )]
            let wanted_size = (area_width.round() as i32, area_height.round() as i32);
            assert_eq!(
                wanted_size,
                (laid.search.width, area_height_of(&laid)),
                "{case}"
            );
            assert_eq!(
                laid,
                rule::layout(
                    wanted_size.0,
                    wanted_size.1,
                    rule::Wanted {
                        search: asked(search.upcast_ref()).natural,
                        strip: (count == 3).then(|| asked(&strip)),
                        dash: asked(&dash),
                    }
                ),
                "{case}"
            );
            // Each part drawn inside its place.
            let inside = |part: &gtk::Widget, place: Area| {
                let (left, top, across, down) = bounds_in(part, &overview);
                let (place_x, place_y) = (f64::from(x + place.x), f64::from(y + place.y));
                left >= place_x - 0.5
                    && top >= place_y - 0.5
                    && left + across <= place_x + f64::from(place.width) + 0.5
                    && top + down <= place_y + f64::from(place.height) + 0.5
            };
            assert!(inside(search.upcast_ref(), laid.search), "{case}");
            assert!(inside(&dash, laid.dash), "{case}");
            if count == 3 {
                assert!(inside(&strip, laid.strip), "{case}");
            }
            // The windows' area told the compositor: the workspace's place.
            let (windows, told_strip, _dock) =
                overview.areas().unwrap_or_else(|| panic!("no areas"));
            assert_eq!(
                windows,
                Area {
                    x: x + laid.workspace.x,
                    y: y + laid.workspace.y,
                    width: laid.workspace.width,
                    height: laid.workspace.height,
                },
                "{case}"
            );
            assert_eq!(told_strip.is_some(), count == 3, "{case}");
            dash_icons_by_the_rule(&overview, &state, &dash, wanted_size, &case);
            gnome_s_distances(&overview, &laid, spec, count, &case);
            overview.destroy();
        }
    }
}

/// Holds the dash's icons, in `overview` laid in an area of `size`, to the
/// largest that fit its share of the height, by the rule.
fn dash_icons_by_the_rule(
    overview: &Overview,
    state: &State,
    dash: &gtk::Widget,
    size: (i32, i32),
    case: &str,
) {
    let icon = crate::descendants(overview.dock().upcast_ref())
        .into_iter()
        .find(|widget| widget.has_css_class("dash-icon"))
        .unwrap_or_else(|| panic!("no icon in the dock"));
    let (_, icon_height, _, _) = icon.measure(gtk::Orientation::Vertical, -1);
    assert_eq!(icon_height, overview.dash_icon_size(), "{case}");
    let (_, dash_height, _, _) = dash.measure(gtk::Orientation::Vertical, -1);
    let (_, dash_width, _, _) = dash.measure(gtk::Orientation::Horizontal, -1);
    let items = state.dock().n_items();
    let room = rule::DashRoom {
        height: dash_height - icon_height,
        width: dash_width
            - i32::try_from(items)
                .unwrap_or(i32::MAX)
                .saturating_mul(icon_height),
    };
    assert_eq!(
        overview.dash_icon_size(),
        rule::dash_icon_size(size.0, rule::dash_max_height(size.1), items, room),
        "{case}"
    );
}

/// The height of the area a layout was made for: its dash's bottom.
fn area_height_of(laid: &rule::Layout) -> i32 {
    laid.dash.y + laid.dash.height
}

/// Verifies: R21.7. Technique: partition (one workspace, three). Oracle:
/// golden pictures of the overview's layer at 1920 by 1080, the size the
/// owner looked at, on the compositor's background ([`Beneath`]): the
/// search, the strip with three, the dock -- the workspace's place between
/// them the compositor's.
fn the_overview_at_full_hd() {
    let _beneath = Beneath::laid();
    for (count, topic) in [(1, "overview-full-hd"), (3, "overview-full-hd-three")] {
        let (state, _) = state();
        let overview = Overview::new(&registered(), &state);
        // A display smaller than the output asked for bounds a window's
        // default size, never the size it requests.
        overview.set_default_size(1920, 1080);
        overview.set_size_request(1920, 1080);
        let mut client = Client::new();
        told(
            &state,
            &mut client,
            vec![
                Event::Workspaces {
                    count,
                    active: 0,
                    position: 0,
                },
                overview_told(1),
            ],
        );
        until_undrained("the overview shown", || overview.is_visible());
        picture::presented(&overview).unwrap_or_else(|error| panic!("{}", said(&error)));
        until_undrained("the areas told", || overview.areas().is_some());
        assert_eq!((overview.width(), overview.height()), (1920, 1080));
        pictured(&overview, 1.0, topic);
        overview.destroy();
    }
}
