// SPDX-License-Identifier: GPL-3.0-or-later

//! Apps launched by D-Bus activation (decision 0238): the shell forks
//! nothing and makes no unit, it asks the app itself on the session bus to
//! come up, `org.freedesktop.Application.Activate` with the activation
//! token. The test's bus starts no app; a fake of the testkit's owns the
//! Music's name on it, records each call and answers it, or refuses it
//! where the test says so. An entry that is not activatable -- the
//! fixture's Terminal, reached by its command alone -- is neither offered
//! nor started.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::activation::{self, App, tokens};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_journal::Priority;
use atomos_journal::message::shell::SHELL_APP_NOT_STARTED;
use atomos_shell::app_item::AppItem;
use atomos_shell::connection::Request;
use atomos_shell::launch::Error;
use atomos_shell::overview::Overview;
use atomos_shell::state::State;
use atomos_shell_model::desktop::{Client, Event};

use crate::{drained, registered, said, state, test, told, until_undrained};

pub(crate) fn launching_tests() -> Vec<Test> {
    vec![
        test(
            "launching::an_app_comes_up_by_activation_handed_its_token",
            an_app_comes_up_by_activation_handed_its_token,
        ),
        test(
            "launching::an_app_that_does_not_come_up_withdraws_its_token",
            an_app_that_does_not_come_up_withdraws_its_token,
        ),
        test(
            "launching::a_refusal_is_said_and_the_overview_stays",
            a_refusal_is_said_and_the_overview_stays,
        ),
        test(
            "launching::without_a_bus_nothing_starts",
            without_a_bus_nothing_starts,
        ),
        test(
            "launching::without_a_bus_the_overview_says_the_launch_failed",
            without_a_bus_the_overview_says_the_launch_failed,
        ),
        test(
            "launching::a_failure_that_comes_in_a_later_opening_is_said_there_once",
            a_failure_that_comes_in_a_later_opening_is_said_there_once,
        ),
        test(
            "launching::an_entry_that_is_not_activatable_is_neither_offered_nor_started",
            an_entry_that_is_not_activatable_is_neither_offered_nor_started,
        ),
    ]
}

/// The Music's name on the bus: its desktop file ID without `.desktop`.
const MUSIC: &str = "test.atomos.Music";

/// The Music's desktop file ID.
const MUSIC_ENTRY: &str = "test.atomos.Music.desktop";

/// The Terminal's, which is not activatable.
const TERMINAL_ENTRY: &str = "test.atomos.Terminal.desktop";

/// The fake Music, serving on the test's bus.
fn music() -> App {
    App::served(MUSIC).unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The dock's item of the app `id`.
fn item(state: &State, id: &str) -> AppItem {
    state
        .dock()
        .iter::<AppItem>()
        .filter_map(Result::ok)
        .find(|item| item.id() == id)
        .unwrap_or_else(|| panic!("no {id} in the dock"))
}

/// The desktop entry `id` of the fixture's, as an app.
fn info(id: &str) -> gio::AppInfo {
    gio_unix::DesktopAppInfo::new(id)
        .unwrap_or_else(|| panic!("no entry {id}"))
        .upcast()
}

/// The session bus of the test's.
pub(crate) fn bus() -> gio::DBusConnection {
    gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// An icon for an item the test makes.
fn icon() -> gio::Icon {
    gio::ThemedIcon::new("application-x-executable").upcast()
}

/// A launch context that records the tokens it withdraws.
fn withdrawing() -> (gio::AppLaunchContext, Rc<RefCell<Vec<String>>>) {
    let context = gio::AppLaunchContext::new();
    let withdrawn = Rc::new(RefCell::new(Vec::new()));
    context.connect_launch_failed({
        let withdrawn = withdrawn.clone();
        move |_, token| withdrawn.borrow_mut().push(token.to_owned())
    });
    (context, withdrawn)
}

fn an_app_comes_up_by_activation_handed_its_token() {
    let (state, asked) = state();
    let app = music();
    // The name is the app's alone: a second app is refused it.
    let second = App::served(MUSIC).map(drop).map_err(|error| said(&error));
    assert_eq!(second, Err(format!("the name {MUSIC} is another's")));
    // From the dock, the overview shown: the headless display gives no
    // token, and none is handed on.
    told(
        &state,
        &mut Client::new(),
        vec![Event::Overview { shown: 1 }],
    );
    asked.borrow_mut().clear();
    let context = gio::AppLaunchContext::new();
    glib::MainContext::default()
        .block_on(state.activate(&item(&state, MUSIC_ENTRY), &context))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let activated = app.activated();
    assert_eq!(activated.len(), 1);
    assert_eq!(tokens(&activated[0]), (None, None));
    assert_eq!(activated[0].end().n_children(), 0);
    // Come up, the overview is left.
    assert_eq!(*asked.borrow(), [Request::SetOverview(false)]);
    // A token, as a compositor with activation gives one, under both keys.
    let (context, withdrawn) = withdrawing();
    glib::MainContext::default()
        .block_on(state.start(&bus(), &info(MUSIC_ENTRY), &context, Some("token-1")))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let activated = app.activated();
    assert_eq!(activated.len(), 2);
    let token = Some("token-1".to_owned());
    assert_eq!(tokens(&activated[1]), (token.clone(), token));
    assert!(withdrawn.borrow().is_empty());
    // Activated, never asked to open anything.
    assert!(app.opened().is_empty());
}

fn an_app_that_does_not_come_up_withdraws_its_token() {
    let (state, asked) = state();
    let (context, withdrawn) = withdrawing();
    // Refused, the token is withdrawn, and the overview is not left.
    let app = music();
    app.refuse(true);
    let refused = glib::MainContext::default().block_on(state.start(
        &bus(),
        &info(MUSIC_ENTRY),
        &context,
        Some("token-2"),
    ));
    let Err(error @ Error::Activate { .. }) = refused else {
        panic!("not refused: {refused:?}");
    };
    let text = said(&error);
    assert!(
        text.starts_with(&format!("{MUSIC} did not come up: "))
            && text.contains(activation::REFUSAL)
            && text.contains("Refused by the test."),
        "{text}"
    );
    assert_eq!(app.activated().len(), 1);
    assert_eq!(*withdrawn.borrow(), ["token-2"]);
    // Not on the bus, and the bus has no service to start it by: the
    // same.
    drop(app);
    let unknown = glib::MainContext::default().block_on(state.start(
        &bus(),
        &info(MUSIC_ENTRY),
        &context,
        Some("token-3"),
    ));
    assert!(
        matches!(unknown, Err(Error::Activate { .. })),
        "{unknown:?}"
    );
    assert_eq!(*withdrawn.borrow(), ["token-2", "token-3"]);
    assert!(asked.borrow().is_empty());
}

fn a_refusal_is_said_and_the_overview_stays() {
    let (state, asked) = state();
    let app = music();
    app.refuse(true);
    // Through the overview, it is said to the journal, and the overview
    // stays.
    let overview = Overview::new(&registered(), &state);
    overview.set_default_size(1024, 640);
    let mut client = Client::new();
    told(&state, &mut client, vec![Event::Overview { shown: 1 }]);
    until_undrained("the overview shown", || overview.is_visible());
    asked.borrow_mut().clear();
    let position = state
        .dock()
        .iter::<AppItem>()
        .position(|item| item.is_ok_and(|item| item.id() == MUSIC_ENTRY))
        .and_then(|position| u32::try_from(position).ok())
        .unwrap_or_else(|| panic!("no Music in the dock"));
    overview.dock().emit_by_name::<()>("activate", &[&position]);
    until_undrained("the app asked", || !app.activated().is_empty());
    // The refusal comes back on the bus after the ask: its reply is the
    // event the failure is said on.
    until_undrained("the launch's failure said", || {
        overview.launch_failure().is_visible()
    });
    let refusal = journal::awaited(Sought::Message(&SHELL_APP_NOT_STARTED));
    assert_eq!(refusal.priority, Priority::Warning);
    assert!(overview.is_visible());
    assert!(
        !asked.borrow().contains(&Request::SetOverview(false)),
        "{:?}",
        asked.borrow()
    );
    // And to the person, in gnome-shell's words, and why in a sentence of
    // the port's; the details are the journal's. Said once the app's refusal has come back, which is after
    // its request: waited for itself, never assumed by the time the request
    // has (2026-12-23: "failure.is_visible()" on a busy machine).
    let failure = overview.launch_failure();
    until_undrained("the refusal said", || failure.is_visible());
    assert_eq!(failure.text(), MUSIC_FAILED);
    overview.destroy();
}

/// The overview `state` told by the compositor that it is `shown`, the
/// main context not run: what a launch already asked for has not yet
/// answered.
pub(crate) fn told_at_once(state: &State, client: &mut Client, shown: u32) {
    client
        .receive(Event::Overview { shown })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let changes = client.done();
    state.apply(client.desktop(), changes);
}

fn a_failure_that_comes_in_a_later_opening_is_said_there_once() {
    // Requirement: a launch's failure is said to the person whatever was
    // left meanwhile (roadmap M22.763): one that comes in an opening after
    // the one it was asked in is said there, once. Technique: state
    // transition -- the overview left and opened again while the launch is
    // still on its way; oracle: the failure said to the journal as a
    // warning, which is the launch's end, and the label, shown then and
    // gone at the next leaving.
    let state = State::new();
    atomos_shell::application::read_apps(&state);
    let mut client = Client::new();
    let overview = overview_shown(&state, &mut client);
    let position = state
        .dock()
        .iter::<AppItem>()
        .position(|item| item.is_ok_and(|item| item.id() == MUSIC_ENTRY))
        .and_then(|position| u32::try_from(position).ok())
        .unwrap_or_else(|| panic!("no Music in the dock"));
    overview.dock().emit_by_name::<()>("activate", &[&position]);
    told_at_once(&state, &mut client, 0);
    told_at_once(&state, &mut client, 1);
    drained();
    let failure = journal::awaited(Sought::Message(&SHELL_APP_NOT_STARTED));
    assert_eq!(failure.priority, Priority::Warning);
    assert!(overview.is_visible());
    until_undrained("the failure said", || {
        overview.launch_failure().is_visible()
    });
    assert_eq!(overview.launch_failure().text(), MUSIC_FAILED_WITHOUT_A_BUS);
    told(&state, &mut client, vec![Event::Overview { shown: 0 }]);
    assert!(!overview.launch_failure().is_visible());
    overview.destroy();
}

/// What the person is told of the Music's failed launch where it refused:
/// gnome-shell's words, and why.
pub(crate) const MUSIC_FAILED: &str = "Failed to launch “Music”\nThe app did not start";

/// What the person is told of the Music's failed launch with no session
/// bus reached.
const MUSIC_FAILED_WITHOUT_A_BUS: &str =
    "Failed to launch “Music”\nThe session's services cannot be reached";

/// The overview of `state`, shown by the compositor's word.
fn overview_shown(state: &State, client: &mut Client) -> Overview {
    let overview = Overview::new(&registered(), state);
    overview.set_default_size(1024, 640);
    told(state, client, vec![Event::Overview { shown: 1 }]);
    until_undrained("the overview shown", || overview.is_visible());
    overview
}

fn without_a_bus_the_overview_says_the_launch_failed() {
    // Requirement: the panel's launches report a missing bus plainly (the
    // shellglue brief, item 4). Technique: error guessing on the one
    // dependency a launch has; oracle: the label the person reads, in
    // gnome-shell's words and why, kept for the next opening and gone at
    // the leaving after it, and the failure said to the journal as a
    // warning.
    let state = State::new();
    let asked = Rc::new(RefCell::new(Vec::new()));
    state.set_sink(Box::new({
        let asked = asked.clone();
        move |request| asked.borrow_mut().push(request.clone())
    }));
    atomos_shell::application::read_apps(&state);
    let app = music();
    let mut client = Client::new();
    let overview = overview_shown(&state, &mut client);
    assert!(!overview.launch_failure().is_visible());
    let position = state
        .dock()
        .iter::<AppItem>()
        .position(|item| item.is_ok_and(|item| item.id() == MUSIC_ENTRY))
        .and_then(|position| u32::try_from(position).ok())
        .unwrap_or_else(|| panic!("no Music in the dock"));
    overview.dock().emit_by_name::<()>("activate", &[&position]);
    until_undrained("the failure said", || {
        overview.launch_failure().is_visible()
    });
    let failure = journal::awaited(Sought::Message(&SHELL_APP_NOT_STARTED));
    assert_eq!(failure.priority, Priority::Warning);
    assert_eq!(overview.launch_failure().text(), MUSIC_FAILED_WITHOUT_A_BUS);
    assert!(app.activated().is_empty());
    assert!(overview.is_visible());
    assert!(
        !asked.borrow().contains(&Request::SetOverview(false)),
        "{:?}",
        asked.borrow()
    );
    // Left, the window held ready for the next opening -- shown still,
    // hidden by the compositor --: what was said is kept for the next
    // opening, which says it once more (roadmap M22.763), and is gone at
    // the leaving after it.
    told(&state, &mut client, vec![Event::Overview { shown: 0 }]);
    assert!(overview.is_visible());
    assert!(overview.launch_failure().is_visible());
    told(&state, &mut client, vec![Event::Overview { shown: 1 }]);
    assert!(state.overview());
    assert_eq!(overview.launch_failure().text(), MUSIC_FAILED_WITHOUT_A_BUS);
    told(&state, &mut client, vec![Event::Overview { shown: 0 }]);
    assert!(!overview.launch_failure().is_visible());
    overview.destroy();
}

fn without_a_bus_nothing_starts() {
    let state = State::new();
    atomos_shell::application::read_apps(&state);
    let app = music();
    let context = gio::AppLaunchContext::new();
    let started =
        glib::MainContext::default().block_on(state.activate(&item(&state, MUSIC_ENTRY), &context));
    assert!(matches!(started, Err(Error::Bus)), "{started:?}");
    assert!(app.activated().is_empty());
}

fn an_entry_that_is_not_activatable_is_neither_offered_nor_started() {
    let (state, asked) = state();
    // GIO lists it; the shell offers it neither in the dock nor in the
    // search.
    assert!(
        gio::AppInfo::all()
            .iter()
            .any(|info| info.id().is_some_and(|id| id == TERMINAL_ENTRY))
    );
    let docked: Vec<String> = state
        .dock()
        .iter::<AppItem>()
        .filter_map(Result::ok)
        .map(|item| item.id())
        .collect();
    assert!(docked.iter().any(|id| id == MUSIC_ENTRY), "{docked:?}");
    assert!(!docked.iter().any(|id| id == TERMINAL_ENTRY), "{docked:?}");
    state.search("Terminal");
    assert!(state.searching() && state.no_results());
    state.search("");
    // Asked for all the same, it is not started, and the token is
    // withdrawn.
    let (context, withdrawn) = withdrawing();
    let terminal = AppItem::new(TERMINAL_ENTRY, "Terminal", &icon());
    let refused = glib::MainContext::default().block_on(state.activate(&terminal, &context));
    assert_eq!(
        refused.map_err(|error| said(&error)),
        Err(format!(
            "the desktop entry {TERMINAL_ENTRY} is not D-Bus activatable"
        ))
    );
    let refused = glib::MainContext::default().block_on(state.start(
        &bus(),
        &info(TERMINAL_ENTRY),
        &context,
        Some("token-4"),
    ));
    assert!(
        matches!(refused, Err(Error::Activatable { .. })),
        "{refused:?}"
    );
    assert_eq!(*withdrawn.borrow(), ["token-4"]);
    // An entry that says it is activatable, but whose ID is no well-known
    // name -- here none at all -- is not started either.
    let file = glib::KeyFile::new();
    file.load_from_data(
        "[Desktop Entry]\nType=Application\nName=Test\nDBusActivatable=true\n",
        glib::KeyFileFlags::NONE,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let nameless: gio::AppInfo = gio_unix::DesktopAppInfo::from_keyfile(&file)
        .unwrap_or_else(|| panic!("no entry"))
        .upcast();
    let refused =
        glib::MainContext::default().block_on(state.start(&bus(), &nameless, &context, None));
    assert_eq!(
        refused.map_err(|error| said(&error)),
        Err("the desktop entry  is not D-Bus activatable".to_owned())
    );
    // An entry that is gone.
    let gone = AppItem::new("test.atomos.Gone.desktop", "Gone", &icon());
    let refused = glib::MainContext::default().block_on(state.activate(&gone, &context));
    assert_eq!(
        refused.map_err(|error| said(&error)),
        Err("no desktop entry test.atomos.Gone.desktop".to_owned())
    );
    assert!(asked.borrow().is_empty());
}
