// SPDX-License-Identifier: GPL-3.0-or-later

//! Escape leaves the overview wherever the keyboard is in it, and a launch
//! asked in one opening ends in that opening alone (roadmap M22.763, the
//! brief 00-overviewescape; laptopappstarts' guest runs 7 and 9, 2026-12-29: a
//! click on the dock took the keyboard from the search, whose own Escape
//! alone left the overview, and two Escapes left an overview saying
//! "Failed to launch" open).
//!
//! GTK makes no key event a test could hand a window, so a key is pressed
//! here as GTK 4 hands one on ([`key_handed_on`]): from the window down to the
//! widget with the keyboard and back up, each widget's controllers of the
//! phase asked in turn, until one takes it. The guest's own keyboard
//! presses the same Escape after a click on the dock in the QEMU claim
//! `desktop_session::escape_leaves_the_overview_a_failed_dock_launch_left_open`.

use adw::prelude::*;
use atomos_desktop_testkit::activation::App;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_journal::message::shell::SHELL_APP_NOT_STARTED;
use atomos_shell::app_item::AppItem;
use atomos_shell::connection::Request;
use atomos_shell::overview::Overview;
use atomos_shell::state::State;
use atomos_shell_model::desktop::{Client, Event};
use glib::translate::IntoGlib;
use gtk::gdk;

use crate::launching::{MUSIC_FAILED, told_at_once};
use crate::{descendants, drained, registered, said, state, test, told, until_undrained};

pub(crate) fn leaving_tests() -> Vec<Test> {
    vec![
        test(
            "leaving::escape_leaves_the_overview_wherever_the_keyboard_is",
            escape_leaves_the_overview_wherever_the_keyboard_is,
        ),
        test(
            "leaving::escape_clears_a_search_first_wherever_the_keyboard_is",
            escape_clears_a_search_first_wherever_the_keyboard_is,
        ),
        test(
            "leaving::a_launch_that_waits_holds_nothing_open",
            a_launch_that_waits_holds_nothing_open,
        ),
        test(
            "leaving::a_failed_launch_holds_nothing_open_and_is_shown_again_at_the_next_opening",
            a_failed_launch_holds_nothing_open_and_is_shown_again_at_the_next_opening,
        ),
        test(
            "leaving::a_failure_goes_once_its_app_came_up",
            a_failure_goes_once_its_app_came_up,
        ),
        test(
            "leaving::a_failure_seen_goes_with_a_launch_that_leaves",
            a_failure_seen_goes_with_a_launch_that_leaves,
        ),
        test(
            "leaving::a_kept_failure_goes_once_its_app_came_up_after_the_leaving",
            a_kept_failure_goes_once_its_app_came_up_after_the_leaving,
        ),
        test(
            "leaving::a_kept_failure_stays_where_another_app_came_up_after_the_leaving",
            a_kept_failure_stays_where_another_app_came_up_after_the_leaving,
        ),
        test(
            "leaving::a_failure_that_comes_once_the_overview_is_left_is_shown_at_the_next_opening",
            a_failure_that_comes_once_the_overview_is_left_is_shown_at_the_next_opening,
        ),
        test(
            "leaving::a_launch_asked_before_the_overview_was_heard_open_leaves_it",
            a_launch_asked_before_the_overview_was_heard_open_leaves_it,
        ),
    ]
}

/// The Music's name on the test's bus, and its desktop file ID.
const MUSIC: &str = "test.atomos.Music";

/// Presses `key`, no modifier held, in `window` as GTK 4 hands a key on
/// (`gtk_propagate_event`): the widget with the keyboard -- the window
/// itself where none has it -- is the target; each widget from the window
/// down to it runs its controllers of the capture phase, the target those
/// of the target phase, and each from the target up to the window those
/// of the bubble phase, until one takes the key. A controller hears only
/// a target of its own native (GTK's `SAME_NATIVE` limit, every
/// controller's here): a menu's keys are the menu's. A key controller is
/// asked by its `key-pressed`, a shortcut controller of the widget's own
/// scope by each shortcut of `key` alone, whose action runs. Whether one
/// took it.
fn key_handed_on(window: &impl IsA<gtk::Window>, key: gdk::Key) -> bool {
    let window = window.upcast_ref::<gtk::Window>();
    let target = GtkWindowExt::focus(window).unwrap_or_else(|| window.clone().upcast());
    let mut path = vec![target.clone()];
    while let Some(parent) = path.last().and_then(WidgetExt::parent) {
        path.push(parent);
    }
    let native = target.native();
    let heard = |widget: &gtk::Widget, phase: gtk::PropagationPhase| {
        widget
            .observe_controllers()
            .iter::<glib::Object>()
            .filter_map(Result::ok)
            .filter_map(|controller| controller.downcast::<gtk::EventController>().ok())
            .filter(|controller| controller.propagation_phase() == phase)
            .filter(|controller| {
                controller.propagation_limit() == gtk::PropagationLimit::None
                    || widget.native() == native
            })
            .any(|controller| took(&controller, widget, key))
    };
    path.iter()
        .rev()
        .any(|widget| heard(widget, gtk::PropagationPhase::Capture))
        || heard(&target, gtk::PropagationPhase::Target)
        || path
            .iter()
            .any(|widget| heard(widget, gtk::PropagationPhase::Bubble))
}

/// Whether `controller` of `widget` takes `key`, no modifier held.
fn took(controller: &gtk::EventController, widget: &gtk::Widget, key: gdk::Key) -> bool {
    if let Some(keys) = controller.downcast_ref::<gtk::EventControllerKey>() {
        return keys.emit_by_name::<bool>(
            "key-pressed",
            &[&key.into_glib(), &0_u32, &gdk::ModifierType::empty()],
        );
    }
    let Some(shortcuts) = controller
        .downcast_ref::<gtk::ShortcutController>()
        .filter(|shortcuts| shortcuts.scope() == gtk::ShortcutScope::Local)
    else {
        return false;
    };
    shortcuts
        .iter::<glib::Object>()
        .filter_map(Result::ok)
        .filter_map(|shortcut| shortcut.downcast::<gtk::Shortcut>().ok())
        .filter(|shortcut| {
            shortcut
                .trigger()
                .and_downcast::<gtk::KeyvalTrigger>()
                .is_some_and(|trigger| trigger.keyval() == key && trigger.modifiers().is_empty())
        })
        .any(|shortcut| {
            shortcut.action().is_some_and(|action| {
                action.activate(
                    gtk::ShortcutActionFlags::empty(),
                    widget,
                    shortcut.arguments().as_ref(),
                )
            })
        })
}

/// The overview of `state`, as the compositor makes it, shown by its word
/// on three workspaces -- so that its strip shows -- with Clocks' window
/// focused on the first.
fn overview_on_three_workspaces(state: &State, client: &mut Client) -> Overview {
    let overview = Overview::new(&registered(), state);
    overview.set_default_size(1024, 640);
    told(
        state,
        client,
        vec![
            crate::window(2, "test.atomos.Clocks", "World Clocks", 0),
            Event::Workspaces {
                count: 3,
                active: 0,
            },
            Event::Focus { window: 2 },
            Event::Overview { shown: 1 },
        ],
    );
    until_undrained("the overview shown", || {
        overview.is_visible() && state.strip_shown()
    });
    overview
}

/// The requests to open or leave the overview among those `asked`.
fn openings(asked: &std::rc::Rc<std::cell::RefCell<Vec<Request>>>) -> Vec<Request> {
    asked
        .borrow()
        .iter()
        .filter(|request| matches!(request, Request::SetOverview(_)))
        .cloned()
        .collect()
}

/// What the keyboard goes to in the list of `overview`'s with the style
/// class `class`: its first item shown that takes the focus, as a click on
/// it gives it -- the dock's and the results' --, else the list itself,
/// whose items take none -- the strip's, whose workspaces the keyboard
/// reaches through the list.
fn item_of(overview: &Overview, class: &str) -> gtk::Widget {
    let list = descendants(overview.upcast_ref())
        .into_iter()
        .find(|widget| widget.has_css_class(class))
        .unwrap_or_else(|| panic!("no list {class}"));
    let takes =
        |widget: &gtk::Widget| widget.is_focusable() && widget.can_focus() && widget.is_mapped();
    descendants(&list)
        .into_iter()
        .find(|widget| *widget != list && takes(widget))
        .or_else(|| takes(&list).then(|| list.clone()))
        .unwrap_or_else(|| panic!("nothing of {class} takes the keyboard"))
}

/// Gives the keyboard to `widget`, as a click on it does.
fn focused_on(overview: &Overview, widget: &gtk::Widget) {
    assert!(widget.grab_focus(), "{widget:?} takes no focus");
    let focus = GtkWindowExt::focus(overview);
    assert!(
        focus
            .as_ref()
            .is_some_and(|focus| focus == widget || focus.is_ancestor(widget)),
        "the keyboard on {focus:?}, not in {widget:?}"
    );
}

/// The dock's position of the app `id`.
fn dock_position(state: &State, id: &str) -> u32 {
    state
        .dock()
        .iter::<AppItem>()
        .position(|item| item.is_ok_and(|item| item.id() == id))
        .and_then(|position| u32::try_from(position).ok())
        .unwrap_or_else(|| panic!("no {id} in the dock"))
}

/// The Music's dock item clicked in `overview`: the keyboard goes to the
/// dock's item, as GTK's list gives it at a click, and the launch is
/// asked.
fn music_clicked(state: &State, overview: &Overview) {
    let position = dock_position(state, &format!("{MUSIC}.desktop"));
    focused_on(overview, &item_of(overview, "dash"));
    overview.dock().emit_by_name::<()>("activate", &[&position]);
}

/// Verifies: M22.763. Technique: partition. Oracle: specification.
///
/// Escape with no text searched leaves the overview wherever the keyboard
/// is in it (gnome-shell's `_onStageKeyPress`): the classes of the
/// keyboard's place -- the search, the dock, an app found, a workspace of
/// the strip, nothing of the overview's own (a press on a window's
/// picture or beside every window is the compositor's, and moves no
/// keyboard of the window's) --, each judged by the request to leave.
fn escape_leaves_the_overview_wherever_the_keyboard_is() {
    let (state, asked) = state();
    let mut client = Client::new();
    let overview = overview_on_three_workspaces(&state, &mut client);
    let search = overview.search();
    let places: Vec<(&str, Option<gtk::Widget>)> = vec![
        ("the search", search.delegate().map(Cast::upcast)),
        ("the dock", Some(item_of(&overview, "dash"))),
        ("a workspace", Some(item_of(&overview, "workspace-strip"))),
        ("nothing", None),
    ];
    for (place, widget) in places {
        asked.borrow_mut().clear();
        if let Some(widget) = widget {
            focused_on(&overview, &widget);
        } else {
            GtkWindowExt::set_focus(&overview, None::<&gtk::Widget>);
            assert_eq!(GtkWindowExt::focus(&overview), None);
        }
        assert!(key_handed_on(&overview, gdk::Key::Escape), "{place}");
        assert_eq!(
            openings(&asked),
            [Request::SetOverview(false)],
            "Escape on {place}"
        );
    }
    // An app found: the results shown for a text, the text cleared by the
    // first Escape on the result and the overview left by the second.
    search.set_text("cl");
    until_undrained("Clocks found", || state.results().n_items() > 0);
    let found = item_of(&overview, "search-results");
    focused_on(&overview, &found);
    asked.borrow_mut().clear();
    assert!(key_handed_on(&overview, gdk::Key::Escape));
    assert_eq!(search.text(), "");
    assert_eq!(openings(&asked), []);
    assert!(key_handed_on(&overview, gdk::Key::Escape));
    assert_eq!(openings(&asked), [Request::SetOverview(false)]);
    overview.destroy();
}

/// Verifies: M22.763. Technique: state-transition. Oracle: specification.
///
/// Escape with a text searched clears it, and only the next leaves; the
/// keyboard goes back into the search, so that what is typed next is
/// searched: the entry's text and focus, and the requests.
fn escape_clears_a_search_first_wherever_the_keyboard_is() {
    let (state, asked) = state();
    let mut client = Client::new();
    let overview = overview_on_three_workspaces(&state, &mut client);
    let search = overview.search();
    search.set_text("zz");
    until_undrained("the search shown", || state.searching());
    // The keyboard out of the search: on nothing of the overview's own, as
    // the dock takes no focus while the search shows (decision 0257,
    // amended 2026-12-29).
    GtkWindowExt::set_focus(&overview, None::<&gtk::Widget>);
    assert_eq!(GtkWindowExt::focus(&overview), None);
    asked.borrow_mut().clear();
    assert!(key_handed_on(&overview, gdk::Key::Escape));
    assert_eq!(search.text(), "");
    let focus = GtkWindowExt::focus(&overview);
    assert!(
        focus
            .as_ref()
            .is_some_and(|focus| focus.is_ancestor(&search)),
        "the keyboard back in the search: {focus:?}"
    );
    assert_eq!(openings(&asked), []);
    until_undrained("the search ended", || !state.searching());
    assert!(key_handed_on(&overview, gdk::Key::Escape));
    assert_eq!(openings(&asked), [Request::SetOverview(false)]);
    overview.destroy();
}

/// Verifies: M22.763. Technique: state-transition. Oracle: specification.
///
/// A launch that waits for its app holds nothing open, and its app come up
/// later leaves no overview it was not asked in -- the overview left and
/// opened again in the same turn of the main loop as the click, before
/// the launch's future first ran: the launch is counted from the click.
/// Come up in the overview it was asked in, it leaves it.
fn a_launch_that_waits_holds_nothing_open() {
    let (state, asked) = state();
    let app = App::served(MUSIC).unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut client = Client::new();
    let overview = overview_on_three_workspaces(&state, &mut client);
    asked.borrow_mut().clear();
    music_clicked(&state, &overview);
    assert!(key_handed_on(&overview, gdk::Key::Escape));
    assert_eq!(openings(&asked), [Request::SetOverview(false)]);
    told_at_once(&state, &mut client, 0);
    told_at_once(&state, &mut client, 1);
    assert!(app.activated().is_empty(), "the launch not yet asked");
    until_undrained("the app asked", || !app.activated().is_empty());
    drained();
    assert_eq!(openings(&asked), [Request::SetOverview(false)]);
    asked.borrow_mut().clear();
    music_clicked(&state, &overview);
    until_undrained("the overview left", || {
        openings(&asked) == [Request::SetOverview(false)]
    });
    assert_eq!(app.activated().len(), 2);
    overview.destroy();
}

/// Whether `overview` says the Music's failed launch now: its line, the
/// app's name and why -- refused, it did not start.
fn music_failure_shown(overview: &Overview) -> bool {
    let failure = overview.launch_failure();
    failure.is_visible() && failure.text() == MUSIC_FAILED
}

/// Verifies: M22.763. Technique: scenario. Oracle: specification.
///
/// A failed launch holds nothing open, and Escape takes nothing unread
/// away -- the guest's runs: a click on the dock, the app's refusal said,
/// Escape with the keyboard on the dock --: what the overview said stays
/// for the next opening, which says it once more, and is gone at the
/// leaving after it.
fn a_failed_launch_holds_nothing_open_and_is_shown_again_at_the_next_opening() {
    let (state, asked) = state();
    let app = App::served(MUSIC).unwrap_or_else(|error| panic!("{}", said(&error)));
    app.refuse(true);
    let mut client = Client::new();
    let overview = overview_on_three_workspaces(&state, &mut client);
    asked.borrow_mut().clear();
    music_clicked(&state, &overview);
    until_undrained("the failure said", || music_failure_shown(&overview));
    assert!(key_handed_on(&overview, gdk::Key::Escape));
    assert_eq!(openings(&asked), [Request::SetOverview(false)]);
    told(&state, &mut client, vec![Event::Overview { shown: 0 }]);
    assert!(music_failure_shown(&overview), "kept for the next opening");
    told(&state, &mut client, vec![Event::Overview { shown: 1 }]);
    assert!(music_failure_shown(&overview), "said at the next opening");
    told(&state, &mut client, vec![Event::Overview { shown: 0 }]);
    assert!(!overview.launch_failure().is_visible());
    told(&state, &mut client, vec![Event::Overview { shown: 1 }]);
    assert!(
        !overview.launch_failure().is_visible(),
        "said once more, no more"
    );
    overview.destroy();
}

/// Verifies: M22.763. Technique: state-transition. Oracle: specification.
///
/// A failure said, and the same app then started from the dock and come
/// up: what was said is no longer true, and is gone at once -- in the
/// opening after the one it was said in, as in that one --, and the
/// launch leaves the overview.
fn a_failure_goes_once_its_app_came_up() {
    let (state, asked) = state();
    let app = App::served(MUSIC).unwrap_or_else(|error| panic!("{}", said(&error)));
    app.refuse(true);
    let mut client = Client::new();
    let overview = overview_on_three_workspaces(&state, &mut client);
    music_clicked(&state, &overview);
    until_undrained("the failure said", || music_failure_shown(&overview));
    assert!(key_handed_on(&overview, gdk::Key::Escape));
    told(&state, &mut client, vec![Event::Overview { shown: 0 }]);
    told(&state, &mut client, vec![Event::Overview { shown: 1 }]);
    assert!(music_failure_shown(&overview));
    app.refuse(false);
    asked.borrow_mut().clear();
    music_clicked(&state, &overview);
    until_undrained("the overview left", || {
        openings(&asked) == [Request::SetOverview(false)]
    });
    assert!(!overview.launch_failure().is_visible());
    told(&state, &mut client, vec![Event::Overview { shown: 0 }]);
    told(&state, &mut client, vec![Event::Overview { shown: 1 }]);
    assert!(!overview.launch_failure().is_visible());
    overview.destroy();
}

/// Verifies: M22.763. Technique: state-transition. Oracle: specification.
///
/// A failure of another app's launch, said in the opening a later launch
/// came up in and left: it was seen there, and is not said again.
fn a_failure_seen_goes_with_a_launch_that_leaves() {
    let (state, asked) = state();
    let app = App::served(MUSIC).unwrap_or_else(|error| panic!("{}", said(&error)));
    let clocks =
        App::served("test.atomos.Clocks").unwrap_or_else(|error| panic!("{}", said(&error)));
    app.refuse(true);
    let mut client = Client::new();
    let overview = overview_on_three_workspaces(&state, &mut client);
    music_clicked(&state, &overview);
    until_undrained("the failure said", || music_failure_shown(&overview));
    // Clocks' window gone, so that its item starts it.
    told(&state, &mut client, vec![Event::WindowClosed { window: 2 }]);
    asked.borrow_mut().clear();
    let position = dock_position(&state, "test.atomos.Clocks.desktop");
    overview.dock().emit_by_name::<()>("activate", &[&position]);
    until_undrained("the overview left", || {
        openings(&asked) == [Request::SetOverview(false)]
    });
    assert_eq!(clocks.activated().len(), 1);
    assert!(!overview.launch_failure().is_visible());
    told(&state, &mut client, vec![Event::Overview { shown: 0 }]);
    told(&state, &mut client, vec![Event::Overview { shown: 1 }]);
    assert!(!overview.launch_failure().is_visible());
    overview.destroy();
}

/// Verifies: M22.763. Technique: state-transition. Oracle: specification.
///
/// A failure kept for the next opening goes where its own app comes up
/// meanwhile -- asked again in the opening it failed in, come up once
/// that was left --: what it says is no longer true.
fn a_kept_failure_goes_once_its_app_came_up_after_the_leaving() {
    let (state, _) = state();
    let app = App::served(MUSIC).unwrap_or_else(|error| panic!("{}", said(&error)));
    app.refuse(true);
    let mut client = Client::new();
    let overview = overview_on_three_workspaces(&state, &mut client);
    music_clicked(&state, &overview);
    until_undrained("the failure shown", || music_failure_shown(&overview));
    app.refuse(false);
    music_clicked(&state, &overview);
    assert!(key_handed_on(&overview, gdk::Key::Escape));
    told_at_once(&state, &mut client, 0);
    until_undrained("the failure gone", || {
        !overview.launch_failure().is_visible()
    });
    assert_eq!(app.activated().len(), 2);
    told(&state, &mut client, vec![Event::Overview { shown: 1 }]);
    assert!(
        !overview.launch_failure().is_visible(),
        "gone at the next opening"
    );
    overview.destroy();
}

/// Verifies: M22.763. Technique: state-transition. Oracle: specification.
///
/// A failure kept for the next opening stays where another app comes up
/// meanwhile -- asked in the opening the failure was shown in, come up
/// once that was left --: the failure is shown at the next opening.
fn a_kept_failure_stays_where_another_app_came_up_after_the_leaving() {
    let (state, _) = state();
    let app = App::served(MUSIC).unwrap_or_else(|error| panic!("{}", said(&error)));
    let clocks =
        App::served("test.atomos.Clocks").unwrap_or_else(|error| panic!("{}", said(&error)));
    app.refuse(true);
    let mut client = Client::new();
    let overview = overview_on_three_workspaces(&state, &mut client);
    music_clicked(&state, &overview);
    until_undrained("the failure shown", || music_failure_shown(&overview));
    // Clocks' window gone, so that its item starts it.
    told(&state, &mut client, vec![Event::WindowClosed { window: 2 }]);
    let position = dock_position(&state, "test.atomos.Clocks.desktop");
    overview.dock().emit_by_name::<()>("activate", &[&position]);
    assert!(key_handed_on(&overview, gdk::Key::Escape));
    told_at_once(&state, &mut client, 0);
    drained();
    // Asked of Clocks after the first on the same connection, a second
    // launch is answered after it: at its end, the first came up.
    let info: gio::AppInfo = gio_unix::DesktopAppInfo::new("test.atomos.Clocks.desktop")
        .unwrap_or_else(|| panic!("no entry of the Clocks"))
        .upcast();
    glib::MainContext::default()
        .block_on(state.start(
            &crate::launching::bus(),
            &info,
            &gio::AppLaunchContext::new(),
            None,
        ))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(clocks.activated().len(), 2);
    told(&state, &mut client, vec![Event::Overview { shown: 1 }]);
    assert!(music_failure_shown(&overview), "shown at the next opening");
    overview.destroy();
}

/// Verifies: M22.763. Technique: state-transition. Oracle: specification.
///
/// A failure that comes after the overview it was asked in was left is
/// said at the next opening, once, and the journal has it with its reason.
fn a_failure_that_comes_once_the_overview_is_left_is_shown_at_the_next_opening() {
    let (state, asked) = state();
    let app = App::served(MUSIC).unwrap_or_else(|error| panic!("{}", said(&error)));
    app.refuse(true);
    let mut client = Client::new();
    let overview = overview_on_three_workspaces(&state, &mut client);
    asked.borrow_mut().clear();
    music_clicked(&state, &overview);
    assert!(key_handed_on(&overview, gdk::Key::Escape));
    told_at_once(&state, &mut client, 0);
    let failure = journal::awaited(Sought::Message(&SHELL_APP_NOT_STARTED));
    assert!(failure.text.contains(MUSIC), "{}", failure.text);
    until_undrained("the failure kept", || music_failure_shown(&overview));
    told(&state, &mut client, vec![Event::Overview { shown: 1 }]);
    assert!(music_failure_shown(&overview), "said at the next opening");
    told(&state, &mut client, vec![Event::Overview { shown: 0 }]);
    told(&state, &mut client, vec![Event::Overview { shown: 1 }]);
    assert!(!overview.launch_failure().is_visible(), "said once");
    assert_eq!(openings(&asked), [Request::SetOverview(false)]);
    overview.destroy();
}

/// Verifies: M22.763. Technique: boundary-value. Oracle: specification.
///
/// A launch asked before the shell heard the overview opened -- keys typed
/// at once after Super, handed on as the component takes the keyboard --
/// belongs to that overview: come up, it leaves it.
fn a_launch_asked_before_the_overview_was_heard_open_leaves_it() {
    let (state, asked) = state();
    let app = App::served(MUSIC).unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut client = Client::new();
    assert!(!state.overview());
    let info: gio::AppInfo = gio_unix::DesktopAppInfo::new(&format!("{MUSIC}.desktop"))
        .unwrap_or_else(|| panic!("no entry of the Music"))
        .upcast();
    let launched = state.start(
        &crate::launching::bus(),
        &info,
        &gio::AppLaunchContext::new(),
        None,
    );
    told_at_once(&state, &mut client, 1);
    glib::MainContext::default()
        .block_on(launched)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(app.activated().len(), 1);
    assert_eq!(openings(&asked), [Request::SetOverview(false)]);
}
