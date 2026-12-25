// SPDX-License-Identifier: GPL-3.0-or-later

//! The Date & Time page's synchronisation, as the time service says it over
//! its interface, `de.ts13.atomos.Time` (decision 0207, D-20261224-1329-4):
//! followed by `Watch` and heard as it changes -- every standing of the
//! clock the interface says, the service stopped and started again on its
//! held socket -- against the one server the time service serves it by; a
//! watch the service cuts off, watched again with nothing said meanwhile;
//! and a service that refuses the account, or says what cannot be read.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::Ordering;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_system_settings::page::Page;
use atomos_system_settings::varlink::PERMISSION_DENIED;
use atomos_system_settings_model::datetime::Synchronisation;
use atomos_system_settings_model::panel::Panel;
use atomos_system_settings_model::text::Text;
use atomos_system_settings_model::view::Kind;
use atomos_time_interface::{Standing, WATCH};
use atomos_varlink::message::Reply;

use super::pages::fed;
use super::services::{Listening, reply};
use super::{
    Place, Service, TimeService, drained, nowhere, scratch, standing, texts, until, until_telling,
    window_on,
};

/// The tests of this module.
pub(crate) fn time_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_clock_s_synchronisation_is_heard_from_the_time_service_as_it_changes",
            heard,
        ),
        Test::new(
            "a_watch_the_time_service_cuts_off_is_watched_again_with_nothing_shown_meanwhile",
            watched_again,
        ),
        Test::new(
            "a_time_service_that_refuses_the_account_or_says_nothing_readable_is_shown_so",
            refused_and_unreadable,
        ),
    ]
}

/// Every state the synchronisation's row can say, in the model's order.
const SAYABLE: [Synchronisation; 6] = [
    Synchronisation::Asked,
    Synchronisation::Synchronised,
    Synchronisation::Unsynchronised,
    Synchronisation::Unsettable,
    Synchronisation::Unreachable,
    Synchronisation::Denied,
];

/// The synchronisation `page`'s row says, by its value and its line; none
/// where the page shows no such row.
fn synchronisation(page: &Page) -> Option<Synchronisation> {
    let view = page.view();
    let row = view.row("date-time", "synchronisation")?;
    SAYABLE.into_iter().find(|said| {
        row.kind == Kind::Value(said.said().map(Text::of))
            && row.subtitle == Some(Text::of(said.line()))
    })
}

/// The synchronisations `page` shows from now on, each as it comes to be
/// shown -- the one shown now first -- a view that says the same again not
/// counted: a minute's redraw, or a change of the clock format.
fn shown_in_turn(page: &Page) -> Rc<RefCell<Vec<Option<Synchronisation>>>> {
    let shown = Rc::new(RefCell::new(vec![synchronisation(page)]));
    let kept = Rc::clone(&shown);
    page.connect_local("view-shown", false, move |values| {
        let page = values
            .first()
            .and_then(|value| value.get::<Page>().ok())
            .unwrap_or_else(|| panic!("view-shown without its page"));
        let now = synchronisation(&page);
        let mut shown = kept.borrow_mut();
        if shown.last() != Some(&now) {
            shown.push(now);
        }
        None
    });
    shown
}

/// Verifies: R22.4. Technique: state-transition. Oracle: specification.
///
/// The page follows the time service's word as it changes, published by
/// the server the time service serves by: the clock not yet set,
/// synchronised, in holdover, with nothing that can set it, and, the
/// service stopped and started again on the socket systemd holds,
/// synchronised -- each shown in turn, and nothing else between. The
/// page's only writer of what its row says is the watch
/// (`feeds::time_fed`); its minute's timer draws again what it holds.
fn heard() {
    let mut time = TimeService::start(standing(Standing::Unset));
    let directory = scratch("sources-");
    let mut sources = nowhere(directory.path());
    sources.time = time.address();
    let window = window_on(sources);
    let page = fed(&window, Panel::DateTime);
    until("a clock not set yet is said", || {
        synchronisation(&page) == Some(Synchronisation::Unsynchronised)
    });
    let shown = shown_in_turn(&page);
    let told = time.told();
    for (now, said) in [
        (Standing::Synchronised, Synchronisation::Synchronised),
        (Standing::Holdover, Synchronisation::Unsynchronised),
        (
            Standing::Unsettable {
                reason: String::from("no server to ask, and no hypervisor's clock"),
            },
            Synchronisation::Unsettable,
        ),
    ] {
        time.publish(standing(now.clone()));
        until_telling(
            &format!("{now:?} is heard"),
            || synchronisation(&page) == Some(said),
            &told,
        );
    }
    assert!(
        texts(&page)
            .iter()
            .any(|text| text == "Nothing this machine reaches can set the clock"),
        "{:?}",
        texts(&page)
    );
    // Stopped, its socket held as systemd holds it: the watch it ended is
    // called again at once, and waits in the socket until the service is
    // started again -- nothing said between.
    time.stop();
    time.started(standing(Standing::Synchronised));
    until_telling(
        "the service started again is followed",
        || synchronisation(&page) == Some(Synchronisation::Synchronised),
        &told,
    );
    assert_eq!(
        *shown.borrow(),
        [
            Synchronisation::Unsynchronised,
            Synchronisation::Synchronised,
            Synchronisation::Unsynchronised,
            Synchronisation::Unsettable,
            Synchronisation::Synchronised,
        ]
        .map(Some)
    );
    window.destroy();
    drained();
}

/// Verifies: R22.4. Technique: scenario. Oracle: specification.
///
/// A time service that answers the first watch and then ends it, as its
/// server cuts off a watcher fallen behind, and holds the second open: the
/// page watches again and says nothing between -- not that the service
/// does not answer -- the synchronised clock shown throughout; and once the
/// second watch answered, the page asks nothing more, its answer and the
/// minute's redraws passing: it holds the second watch open. The listener
/// takes connections in the order they came: the test's own, made once
/// the page's loop has settled, is answered after any watch the page asked
/// before it, with the count, and how many of the watches it holds the
/// page holds open -- a watch the page let go, to ask again after a wait
/// however long, is closed at once.
fn watched_again() {
    let place = Place::new();
    let listening = Listening::started(place.address());
    let directory = scratch("sources-");
    let mut sources = nowhere(directory.path());
    sources.time = place.address();
    let window = window_on(sources);
    let page = fed(&window, Panel::DateTime);
    let shown = shown_in_turn(&page);
    let drawn = Rc::new(Cell::new(0_usize));
    {
        let drawn = Rc::clone(&drawn);
        page.connect_local("view-shown", false, move |_| {
            drawn.set(drawn.get() + 1);
            None
        });
    }
    until("the page watches again", || {
        listening.accepted.load(Ordering::SeqCst) >= 2
    });
    until("the watch's answer is shown", || {
        synchronisation(&page) == Some(Synchronisation::Synchronised)
    });
    // The tests' clock stands a second before a minute's start: the
    // minute's timer draws the page again each second.
    let before = drawn.get();
    until("the minute's timer draws the page twice", || {
        drawn.get() >= before + 2
    });
    drained();
    assert_eq!(
        listening.probed(),
        (2, 1),
        "the watches the page asked for, and those it holds open"
    );
    let said_in_turn: Vec<Option<Synchronisation>> = shown
        .borrow()
        .iter()
        .copied()
        .skip_while(|said| *said == Some(Synchronisation::Asked))
        .collect();
    assert_eq!(said_in_turn, [Some(Synchronisation::Synchronised)]);
    window.destroy();
    drained();
}

/// Verifies: R22.4. Technique: fault-injection. Oracle: specification.
///
/// A time service that refuses this account (Varlink's `PermissionDenied`)
/// is said so on the row and followed no further (decision 0217 as amended
/// 2026-12-24: a refusal ends the follow), and one that says what is no
/// synchronisation is said not to answer; the zone stands meanwhile, and
/// the page asked nothing but `Watch`. The time service's own server
/// refuses no call -- a connection over its account's share it ends
/// unanswered, which the row says as no answer -- so a scripted service
/// says the refusal: it is the Settings' rule for every service it
/// follows.
fn refused_and_unreadable() {
    let refusing =
        Service::start(|_| vec![Reply::failed(PERMISSION_DENIED, atomos_json::Map::new())]);
    let directory = scratch("sources-");
    let mut sources = nowhere(directory.path());
    sources.time = refusing.address();
    let window = window_on(sources);
    let page = fed(&window, Panel::DateTime);
    until("the refusal is said", || {
        synchronisation(&page) == Some(Synchronisation::Denied)
    });
    assert!(texts(&page).iter().any(
        |text| text == "The service that owns this setting does not let this account read it."
    ));
    assert!(texts(&page).iter().any(|text| text == "Europe/Berlin"));
    drained();
    let watched = |service: &Service| {
        service
            .asked()
            .iter()
            .all(|(method, parameters)| method == WATCH && *parameters == atomos_json::json!({}))
    };
    assert!(watched(&refusing), "{:?}", refusing.asked());
    assert_eq!(refusing.asked().len(), 1, "{:?}", refusing.asked());
    window.destroy();
    drained();
    let unreadable = Service::start(|_| {
        vec![reply(
            r#"{"synchronisation": {"standing": "drifting"}}"#,
            true,
        )]
    });
    let mut sources = nowhere(directory.path());
    sources.time = unreadable.address();
    let window = window_on(sources);
    let page = fed(&window, Panel::DateTime);
    until("what cannot be read is said as no answer", || {
        synchronisation(&page) == Some(Synchronisation::Unreachable)
    });
    assert!(texts(&page).iter().any(|text| text == "Europe/Berlin"));
    assert!(watched(&unreadable), "{:?}", unreadable.asked());
    window.destroy();
}
