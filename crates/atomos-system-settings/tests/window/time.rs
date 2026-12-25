// SPDX-License-Identifier: GPL-3.0-or-later

//! The Date & Time page's synchronisation, as the time service says it over
//! its interface, `de.ts13.atomos.Time` (decision 0207, D-20261224-1329-4):
//! followed by `Watch` and heard as it changes -- every standing of the
//! clock the interface says, the service stopped and started again behind
//! its socket, and gone with it -- against the one server the time service
//! serves it by; a watch the service cuts off, watched again with nothing
//! said meanwhile; a service that refuses the account; and one that says
//! what cannot be read. The page follows as decision 0217 as amended
//! 2026-12-24 has every page follow a service: with no timer.

use std::cell::{Cell, RefCell};
use std::io::{BufRead as _, BufReader, ErrorKind, Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_system_settings::page::Page;
use atomos_system_settings::varlink::PERMISSION_DENIED;
use atomos_system_settings_model::datetime::{self, ClockFormat, Synchronisation};
use atomos_system_settings_model::panel::Panel;
use atomos_testkit::timeout::Timeout;
use atomos_time_interface::{Standing, WATCH};
use atomos_varlink::message::Reply;

use super::pages::fed;
use super::services::reply;
use super::{
    Place, Service, TimeService, drained, nowhere, said, scratch, standing, texts, until,
    until_telling, window_on,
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
            "a_time_service_that_refuses_the_account_is_shown_so_and_asked_no_more",
            asked_no_more,
        ),
        Test::new(
            "a_time_service_that_answers_nothing_readable_is_shown_not_to_answer",
            unreadable,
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

/// The synchronisation `page`'s row says, by its value and its line -- the
/// row the page's model shows for each -- none where the page shows no
/// such row.
fn synchronisation(page: &Page) -> Option<Synchronisation> {
    let view = page.view();
    let row = view.row("date-time", "synchronisation")?;
    SAYABLE.into_iter().find(|said| {
        let modelled = datetime::view(*said, "", None, ClockFormat::Hours24);
        modelled
            .row("date-time", "synchronisation")
            .is_some_and(|shown| shown.kind == row.kind && shown.subtitle == row.subtitle)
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
/// synchronised, in holdover, with nothing that can set it; the service
/// stopped and started again behind its socket, which systemd holds -- the
/// watch called again at once, its call waiting in the socket's queue, and
/// nothing shown between -- and the service gone with its socket, said not
/// to answer. Each is shown in turn, and nothing else between. The page's
/// only writer of what its row says is the watch (`feeds::time_fed`); its
/// minute's timer draws again what it holds.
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
    time.stop();
    time.started(standing(Standing::Synchronised));
    until_telling(
        "the service started again is followed",
        || synchronisation(&page) == Some(Synchronisation::Synchronised),
        &told,
    );
    drop(time);
    until(
        "a service gone with its socket is said not to answer",
        || synchronisation(&page) == Some(Synchronisation::Unreachable),
    );
    assert_eq!(
        *shown.borrow(),
        [
            Synchronisation::Unsynchronised,
            Synchronisation::Synchronised,
            Synchronisation::Unsynchronised,
            Synchronisation::Unsettable,
            Synchronisation::Synchronised,
            Synchronisation::Unreachable,
        ]
        .map(Some)
    );
    window.destroy();
    drained();
}

/// A listener's thread of the test's own, ended and waited for as it is
/// dropped, however the test ends: told to end, the connections it took
/// shut down -- a read of a call the page never wrote, its main loop no
/// longer turning as a failed test unwinds, ends -- and its wait in accept
/// woken by a connection.
struct Listening {
    /// Where it listens.
    address: PathBuf,
    /// The watches it was asked for.
    accepted: Arc<AtomicUsize>,
    /// What it says on a connection that asks [`PROBE`].
    count: mpsc::Receiver<(usize, usize)>,
    /// Whether it is to end.
    ending: Arc<AtomicBool>,
    /// The connections it took.
    taken: Arc<Mutex<Vec<UnixStream>>>,
    /// The thread.
    thread: Option<JoinHandle<()>>,
}

impl Listening {
    /// A listener at `address` that answers the first watch with a
    /// synchronised clock and ends it, as the time service's server cuts
    /// off a watcher fallen behind, and answers each later one alike and
    /// holds it open, as a watch is.
    fn started(address: PathBuf) -> Self {
        let listener =
            UnixListener::bind(&address).unwrap_or_else(|error| panic!("{}", said(&error)));
        let accepted = Arc::new(AtomicUsize::new(0));
        let ending = Arc::new(AtomicBool::new(false));
        let taken = Arc::new(Mutex::new(Vec::new()));
        let (counted, count) = mpsc::channel();
        let thread = {
            let accepted = Arc::clone(&accepted);
            let ending = Arc::clone(&ending);
            let taken = Arc::clone(&taken);
            std::thread::spawn(move || listened(&listener, &accepted, &ending, &taken, &counted))
        };
        Self {
            address,
            accepted,
            count,
            ending,
            taken,
            thread: Some(thread),
        }
    }

    /// The watches the listener was asked for, and how many of those it
    /// holds the page holds open, asked on a connection of the test's own:
    /// the listener takes connections in the order they came, so that it
    /// answers after any watch asked before.
    fn probed(&self) -> (usize, usize) {
        let mut probe =
            UnixStream::connect(&self.address).unwrap_or_else(|error| panic!("{}", said(&error)));
        probe
            .write_all(PROBE)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        atomos_testkit::waited::received(&self.count, Timeout::Answer)
            .unwrap_or_else(|error| panic!("the listener did not say its count: {}", said(&error)))
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        {
            // Under the lock the thread keeps a connection by: one it takes
            // from now on is not read.
            let taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
            self.ending.store(true, Ordering::SeqCst);
            for taken in taken.iter() {
                let _ = taken.shutdown(Shutdown::Both);
            }
        }
        let _ = UnixStream::connect(&self.address);
        let _ = self.thread.take().map(JoinHandle::join);
    }
}

/// What the test asks the listener of [`watched_again`] on a connection of
/// its own: how many watches it was asked for by then.
const PROBE: &[u8] = b"how many watches\0";

/// The listener's thread: each connection `listener` takes kept in `taken`
/// until `ending`, its call read; [`PROBE`] answered on `counted`, each
/// watch counted in `accepted` and answered.
fn listened(
    listener: &UnixListener,
    accepted: &AtomicUsize,
    ending: &AtomicBool,
    taken: &Mutex<Vec<UnixStream>>,
    counted: &mpsc::Sender<(usize, usize)>,
) {
    let mut held = Vec::new();
    for stream in listener.incoming() {
        let stream = stream.unwrap_or_else(|error| panic!("{}", said(&error)));
        {
            let mut taken = taken.lock().unwrap_or_else(PoisonError::into_inner);
            if ending.load(Ordering::SeqCst) {
                return;
            }
            if let Ok(kept) = stream.try_clone() {
                taken.push(kept);
            }
        }
        let mut call = Vec::new();
        BufReader::new(&stream)
            .read_until(0, &mut call)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        if call == PROBE {
            let open = held.iter().filter(|held| still_open(held)).count();
            let _ = counted.send((accepted.load(Ordering::SeqCst), open));
            held.push(stream);
            continue;
        }
        // Counted before the answer is written: the page's reading of it,
        // on the main loop, comes after the count, and the wait on the
        // count is woken by that reading.
        let watches = accepted.fetch_add(1, Ordering::SeqCst);
        let mut written = standing(Standing::Synchronised).reply(true).json();
        written.push(0);
        (&stream)
            .write_all(&written)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        // The first watch ended as the server cuts one off -- shut down, its
        // kept twin holding it open otherwise -- the next held open, as a
        // watch is.
        if watches > 0 {
            held.push(stream);
        } else {
            stream
                .shutdown(Shutdown::Both)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        }
    }
}

/// Whether the page holds `watch` open: nothing to read, and no end.
fn still_open(watch: &UnixStream) -> bool {
    watch.set_nonblocking(true).is_ok()
        && matches!(
            (&*watch).read(&mut [0_u8; 1]),
            Err(error) if error.kind() == ErrorKind::WouldBlock
        )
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
/// is said so on the row, the zone standing meanwhile, and asked no more:
/// an answer that refuses the call ends the follow (decision 0217 as
/// amended 2026-12-24), so the page asked `Watch` once. The time service's
/// own server refuses no call -- a connection over its account's share it
/// ends unanswered -- so a scripted service says the refusal: it is the
/// Settings' rule for every service it follows.
fn asked_no_more() {
    let service =
        Service::start(|_| vec![Reply::failed(PERMISSION_DENIED, atomos_json::Map::new())]);
    let directory = scratch("sources-");
    let mut sources = nowhere(directory.path());
    sources.time = service.address();
    let window = window_on(sources);
    let page = fed(&window, Panel::DateTime);
    until("the refusal is said", || {
        synchronisation(&page) == Some(Synchronisation::Denied)
    });
    assert!(texts(&page).iter().any(
        |text| text == "The service that owns this setting does not let this account read it."
    ));
    assert!(texts(&page).iter().any(|text| text == "Europe/Berlin"));
    // The follow ended with the refusal it handed on: nothing is asked
    // after it.
    assert_eq!(
        service.asked(),
        [(String::from(WATCH), atomos_json::json!({}))]
    );
    window.destroy();
}

/// Verifies: R22.4. Technique: fault-injection. Oracle: specification.
///
/// A time service whose watch says what is no synchronisation is said not
/// to answer, the zone standing meanwhile, and the page asked nothing but
/// `Watch`.
fn unreadable() {
    let service = Service::start(|_| {
        vec![reply(
            r#"{"synchronisation": {"standing": "drifting"}}"#,
            true,
        )]
    });
    let directory = scratch("sources-");
    let mut sources = nowhere(directory.path());
    sources.time = service.address();
    let window = window_on(sources);
    let page = fed(&window, Panel::DateTime);
    until("what cannot be read is said as no answer", || {
        synchronisation(&page) == Some(Synchronisation::Unreachable)
    });
    assert!(texts(&page).iter().any(|text| text == "Europe/Berlin"));
    assert!(
        service
            .asked()
            .iter()
            .all(|(method, parameters)| method == WATCH && *parameters == atomos_json::json!({})),
        "{:?}",
        service.asked()
    );
    window.destroy();
}
