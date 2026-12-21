// SPDX-License-Identifier: Apache-2.0

//! When the service asks MET, and whom it tells what it holds, held to
//! MET's terms against a publisher on the loopback that stands for MET
//! (decision 0206, point 4): a precise position never reaches it; no
//! second request before the forecast held expires, and one after it asks
//! whether it changed; a cell whose request failed waits, longer with each
//! failure, across a start of the service; a 429 and a 403 are waited out
//! across a start; at most 60 cells an hour, and 40 to one user, `Held`'s
//! counted as `Forecast`'s and across a start; `Held` asks nothing, and
//! tells a forecast only to a user who asked for it; a cell's wait after a
//! failure is told only within a user's forty cells; a user who asked is
//! forgotten a day on, and out of the files at the next start; a clock set
//! back stretches no wait, forecast or count; a file held that does not
//! read is fetched again; a state that cannot be read or kept answers
//! `Unavailable` and asks MET nothing; a failure answers with what the
//! caller had held.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use atomos_forecasts::cache::{self, ASKED_FOR};
use atomos_forecasts::cell::Cell;
use atomos_forecasts::interface::{Cause, Request};
use atomos_forecasts::service::{
    Answer, CELLS_A_USER_AN_HOUR, CELLS_AN_HOUR, LIFETIME, REFUSED_FOR, Service, THROTTLED_FOR,
};
use atomos_testkit::published::{Document, Published};

use common::{
    MODIFIED, Moved, NOW, PATH, Said, asked, fetcher, forecast_document, oslo, path_of, service,
    status,
};

/// The user whose program calls, by its number.
const USER: u32 = 1_000;

/// Another user of the machine.
const OTHER: u32 = 2_000;

/// The forecast `answer` gives.
fn forecast(answer: &Answer) -> &atomos_forecasts::forecast::Forecast {
    let Answer::Forecast(forecast) = answer else {
        panic!("a forecast: {answer:?}");
    };
    forecast
}

/// Whether every number in the query of `path` has two decimals at most.
fn coarse(path: &str) -> bool {
    let Some((_, query)) = path.split_once('?') else {
        return false;
    };
    query.split(['&', '?']).all(|pair| {
        pair.split_once('=').is_some_and(|(_, value)| {
            value
                .split_once('.')
                .is_none_or(|(_, decimals)| decimals.len() <= 2)
        })
    })
}

/// The `index`-th of many cells, each a cell of its own.
fn cell(index: usize) -> Cell {
    Cell::of(f64::from(u32::try_from(index).expect("a count")) * 0.1, 0.0).expect("a cell")
}

/// A service again on `directory`'s cache: the program started anew.
fn service_again(
    directory: &tempfile::TempDir,
    published: &Published,
    clock: &Moved,
    said: &Said,
) -> Service {
    service(directory.path(), published, clock, said)
}

#[test]
fn a_precise_position_never_reaches_met_and_the_test_would_see_one() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    // A position as precise as a phone's, through the interface's reader.
    let call = atomos_varlink::message::Call::new(
        "org.atomos.Forecasts.Forecast",
        serde_json::json!({ "latitude": 59.913_868_4, "longitude": 10.752_245_1 })
            .as_object()
            .expect("an object")
            .clone(),
    );
    let request = atomos_forecasts::interface::called(&call).expect("a request");
    let answer = service.answer(request, USER);
    assert_eq!(
        (forecast(&answer).latitude, forecast(&answer).longitude),
        (59.92, 10.76)
    );
    assert_eq!(asked(&published), [format!("{PATH}?lat=59.92&lon=10.76")]);
    assert!(asked(&published).iter().all(|path| coarse(path)));
    assert!(!said.lines().contains("59.913"), "{}", said.lines());
    // The control: a request that carries a precise position is seen.
    let precise = atomos_forecasts::fetch::Fetcher::new(
        atomos_https::agent_trusting_only(
            atomos_forecasts::fetch::configuration(),
            published.pem(),
        )
        .expect("an agent"),
        &published.url(&format!("{PATH}?lat=59.913868&lon=10.752245&at")),
    );
    let _ = precise.fetch(&oslo(), None, NOW);
    let heard = asked(&published);
    assert_eq!(heard.len(), 2);
    assert!(!coarse(heard.last().expect("the control's")), "{heard:?}");
}

#[test]
fn no_request_is_made_before_the_forecast_expires_and_one_after_asks_whether_it_changed() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    let first = service.answer(Request::Forecast(oslo()), USER);
    // Published gives no Expires: half an hour.
    assert_eq!(forecast(&first).expires, NOW + LIFETIME);
    assert_eq!(forecast(&first).fetched, NOW);
    clock.to(LIFETIME - 1);
    assert_eq!(service.answer(Request::Forecast(oslo()), USER), first);
    assert_eq!(published.heard().len(), 1);
    // Past it: asked with the Last-Modified held, and 304 extends it.
    clock.to(LIFETIME);
    let extended = service.answer(Request::Forecast(oslo()), USER);
    let heard = published.heard();
    assert_eq!(heard.len(), 2);
    assert!(!heard[0].conditional);
    assert!(heard[1].conditional);
    assert_eq!(heard[1].status, 304);
    assert_eq!(forecast(&extended).expires, NOW + 2 * LIFETIME);
    assert_eq!(forecast(&extended).fetched, NOW + LIFETIME);
    assert_eq!(forecast(&extended).steps, forecast(&first).steps);
    // A start of the service holds it as the one before did.
    let restarted = service_again(&directory, &published, &clock, &said);
    clock.to(2 * LIFETIME - 1);
    assert_eq!(restarted.answer(Request::Forecast(oslo()), USER), extended);
    assert_eq!(published.heard().len(), 2);
    assert!(
        said.lines()
            .contains("<6>atomos-forecasts: MET answered 200, a forecast current for 1800 s\n"),
        "{}",
        said.lines()
    );
    assert!(
        said.lines().contains(
            "<6>atomos-forecasts: MET answered 304, the forecast held current for \
             1800 s\n"
        ),
        "{}",
        said.lines()
    );
    // The Last-Modified kept is MET's.
    let kept = std::fs::read(directory.path().join(oslo().file_name())).expect("kept");
    assert!(String::from_utf8_lossy(&kept).contains(MODIFIED));
}

#[test]
fn a_cell_whose_request_failed_waits_longer_with_each_failure_across_a_start() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), status(500));
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let mut serving = service(directory.path(), &published, &clock, &said);
    let unavailable = Answer::Unavailable(Cause::Network);
    // A minute, two, four: no request before each is over, one after --
    // and a start of the service in the middle lifts nothing.
    for (from, wait) in [(0, 60), (60, 120), (180, 240)] {
        clock.to(from);
        assert_eq!(serving.answer(Request::Forecast(oslo()), USER), unavailable);
        assert!(
            said.lines().contains(&format!(
                "<4>atomos-forecasts: the forecast could not be fetched, and is \
                 asked again in {wait} s: MET answered 500\n"
            )),
            "{}",
            said.lines()
        );
        let heard = published.heard().len();
        clock.to(from + wait - 1);
        assert_eq!(serving.answer(Request::Forecast(oslo()), USER), unavailable);
        assert_eq!(published.heard().len(), heard, "{from}");
        serving = service_again(&directory, &published, &clock, &said);
    }
    assert_eq!(published.heard().len(), 3);
    // A forecast lifts the wait: its next failure waits a minute again.
    published.publish(&path_of(&oslo()), forecast_document());
    clock.to(420);
    assert!(matches!(
        serving.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
    published.publish(&path_of(&oslo()), status(503));
    clock.to(420 + LIFETIME);
    let held = serving.answer(Request::Forecast(oslo()), USER);
    assert!(matches!(held, Answer::Forecast(_)));
    assert!(
        said.lines().ends_with(
            "<4>atomos-forecasts: the forecast could not be fetched, and is asked \
             again in 60 s: MET answered 503\n"
        ),
        "{}",
        said.lines()
    );
    assert_eq!(published.heard().len(), 5);
    // An answer that is no forecast waits out its own lifetime: half an
    // hour, where MET gave no Expires.
    let malformed = Published::start();
    malformed.publish(
        &path_of(&oslo()),
        Document {
            body: b"{\"type\":\"Feature\"}".to_vec(),
            ..Document::default()
        },
    );
    let unheld = tempfile::tempdir().expect("a directory");
    let refusing = service(unheld.path(), &malformed, &clock, &said);
    clock.to(0);
    assert_eq!(
        refusing.answer(Request::Forecast(oslo()), USER),
        Answer::Unavailable(Cause::Malformed)
    );
    assert!(
        said.lines().ends_with(
            "<4>atomos-forecasts: the forecast could not be fetched, and is asked \
             again in 1800 s: MET's answer is no forecast: answer.properties is missing\n"
        ),
        "{}",
        said.lines()
    );
    clock.to(LIFETIME - 1);
    assert_eq!(
        refusing.answer(Request::Forecast(oslo()), USER),
        Answer::Unavailable(Cause::Malformed)
    );
    assert_eq!(malformed.heard().len(), 1);
    clock.to(LIFETIME);
    let _ = refusing.answer(Request::Forecast(oslo()), USER);
    assert_eq!(malformed.heard().len(), 2);
}

#[test]
fn a_429_and_a_403_are_waited_out_across_a_start_of_the_service() {
    for (code, waited, cause) in [
        (429, THROTTLED_FOR, Cause::Throttled),
        (403, REFUSED_FOR, Cause::Refused),
    ] {
        let published = Published::start();
        published.publish(&path_of(&oslo()), status(code));
        let directory = tempfile::tempdir().expect("a directory");
        let (said, clock) = (Said::default(), Moved::new());
        let service = service(directory.path(), &published, &clock, &said);
        assert_eq!(
            service.answer(Request::Forecast(oslo()), USER),
            Answer::Unavailable(cause)
        );
        assert!(
            said.lines().contains(&format!(
                "<4>atomos-forecasts: MET answered {code}, and is asked nothing \
                 for {waited} s\n"
            )),
            "{}",
            said.lines()
        );
        // No request, for any cell, until it is waited out -- and a start
        // of the service does not lift it.
        drop(service);
        let restarted = service_again(&directory, &published, &clock, &said);
        clock.to(waited - 1);
        let berlin = Cell::of(52.52, 13.405).expect("a cell");
        assert_eq!(
            restarted.answer(Request::Forecast(berlin), USER),
            Answer::Unavailable(cause)
        );
        assert_eq!(published.heard().len(), 1, "{code}");
        clock.to(waited);
        published.publish(&path_of(&oslo()), forecast_document());
        assert!(matches!(
            restarted.answer(Request::Forecast(oslo()), USER),
            Answer::Forecast(_)
        ));
        assert_eq!(published.heard().len(), 2, "{code}");
    }
}

#[test]
fn a_failure_with_a_forecast_held_answers_with_it_and_its_expiry_says_so() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let holding = service(directory.path(), &published, &clock, &said);
    let held = holding.answer(Request::Forecast(oslo()), USER);
    published.publish(&path_of(&oslo()), status(500));
    clock.to(LIFETIME);
    let answer = holding.answer(Request::Forecast(oslo()), USER);
    assert_eq!(answer, held);
    assert!(forecast(&answer).expires <= NOW + LIFETIME);
    // Waiting after the failure: the held one, without a request.
    clock.to(LIFETIME + 59);
    assert_eq!(holding.answer(Request::Forecast(oslo()), USER), held);
    assert_eq!(published.heard().len(), 2);
    published.publish(&path_of(&oslo()), status(403));
    clock.to(LIFETIME + 60);
    assert_eq!(holding.answer(Request::Forecast(oslo()), USER), held);
    assert!(
        said.lines()
            .contains("MET answered 403, and is asked nothing for 3600 s"),
        "{}",
        said.lines()
    );
    // Refused with it held: the held one, without a request.
    clock.to(LIFETIME + 1_000);
    assert_eq!(holding.answer(Request::Forecast(oslo()), USER), held);
    assert_eq!(published.heard().len(), 3);
    // Without one held, the cause.
    let elsewhere = Published::start();
    elsewhere.publish(&path_of(&oslo()), status(500));
    let fresh = tempfile::tempdir().expect("a directory");
    let failing = service(fresh.path(), &elsewhere, &clock, &said);
    assert_eq!(
        failing.answer(Request::Forecast(oslo()), USER),
        Answer::Unavailable(Cause::Network)
    );
}

#[test]
fn held_is_told_only_to_a_user_whose_program_asked_for_it() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    let fetched = service.answer(Request::Forecast(oslo()), USER);
    assert_eq!(service.answer(Request::Held(oslo()), USER), fetched);
    // Another user learns nothing of it by Held.
    assert_eq!(
        service.answer(Request::Held(oslo()), OTHER),
        Answer::NotHeld
    );
    // Asking for it, it is given what is current, without a request, and
    // is told it by Held from then on.
    assert_eq!(service.answer(Request::Forecast(oslo()), OTHER), fetched);
    assert_eq!(published.heard().len(), 1);
    assert_eq!(service.answer(Request::Held(oslo()), OTHER), fetched);
    // Once it expired and MET fails, a third is given the failure, not the
    // forecast the others asked for, and Held tells it nothing.
    let third = 3_000;
    published.publish(&path_of(&oslo()), status(500));
    clock.to(LIFETIME);
    assert_eq!(
        service.answer(Request::Forecast(oslo()), third),
        Answer::Unavailable(Cause::Network)
    );
    assert_eq!(
        service.answer(Request::Held(oslo()), third),
        Answer::NotHeld
    );
    // Those who asked are given theirs, waiting after the failure.
    assert_eq!(service.answer(Request::Forecast(oslo()), USER), fetched);
    assert_eq!(published.heard().len(), 2);
}

#[test]
fn a_user_who_asked_is_forgotten_a_day_on_in_the_service_and_on_the_disk_after_a_start() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let serving = service(directory.path(), &published, &clock, &said);
    let fetched = serving.answer(Request::Forecast(oslo()), USER);
    let file = directory.path().join(oslo().file_name());
    let names_the_user = || {
        let kept = cache::read(&std::fs::read(&file).expect("the cell's file")).expect("read");
        kept.askers.iter().any(|asker| asker.uid == USER)
    };
    // A day less a second on, it is told what it asked, and a start of the
    // service keeps it named.
    clock.to(ASKED_FOR - 1);
    assert_eq!(serving.answer(Request::Held(oslo()), USER), fetched);
    let started = service_again(&directory, &published, &clock, &said);
    assert!(names_the_user());
    // A day on, Held tells it nothing, though the file still names it ...
    clock.to(ASKED_FOR);
    assert_eq!(started.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    assert!(names_the_user());
    // ... until the next start, which takes it out of the file, and says
    // so without naming it.
    let started = service_again(&directory, &published, &clock, &said);
    assert!(!names_the_user());
    assert!(
        said.lines().ends_with(
            "<6>atomos-forecasts: users who last asked a day ago or longer were forgotten: 1 \
                 files written again\n"
        ),
        "{}",
        said.lines()
    );
    assert!(!said.lines().contains(&USER.to_string()));
    assert_eq!(started.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    // Nothing is asked of MET for any of it.
    assert_eq!(published.heard().len(), 1);
}

#[test]
fn a_user_is_given_at_most_forty_cells_an_hour_held_or_fetched() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), OTHER),
        Answer::Forecast(_)
    ));
    // Forty cells for one user: nothing published, each a failure, and
    // each counted all the same.
    for index in 0..CELLS_A_USER_AN_HOUR {
        clock.to(i64::try_from(index).expect("a count"));
        assert_eq!(
            service.answer(Request::Forecast(cell(index)), USER),
            Answer::Unavailable(Cause::Network)
        );
    }
    assert_eq!(published.heard().len(), 1 + CELLS_A_USER_AN_HOUR);
    // A forty-first: neither fetched nor given from what is held.
    assert_eq!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::TooMany
    );
    assert_eq!(service.answer(Request::Held(oslo()), USER), Answer::TooMany);
    assert_eq!(
        service.answer(Request::Forecast(cell(CELLS_A_USER_AN_HOUR)), USER),
        Answer::TooMany
    );
    assert_eq!(published.heard().len(), 1 + CELLS_A_USER_AN_HOUR);
    assert!(
        said.lines().contains(
            "<5>atomos-forecasts: not given, as its caller was given 40 cells this \
             hour\n"
        ),
        "{}",
        said.lines()
    );
    // Another user is not held to it.
    assert_eq!(
        service.answer(Request::Forecast(cell(CELLS_A_USER_AN_HOUR)), OTHER),
        Answer::Unavailable(Cause::Network)
    );
    assert_eq!(published.heard().len(), 2 + CELLS_A_USER_AN_HOUR);
    // An hour on, it is given cells again: Oslo, asked whether it changed.
    clock.to(3_600);
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
    assert!(published.heard().last().expect("a request").conditional);
    assert!(matches!(
        service.answer(Request::Held(oslo()), USER),
        Answer::Forecast(_)
    ));
}

/// The cache, with how often anything of it was asked.
#[derive(Debug)]
struct Counted {
    cache: cache::Cache,
    calls: Arc<AtomicUsize>,
}

impl Counted {
    /// One more call.
    fn called(&self) -> &cache::Cache {
        self.calls.fetch_add(1, Ordering::SeqCst);
        &self.cache
    }
}

impl cache::Store for Counted {
    fn forget(&self, now: i64) -> Result<cache::Swept, cache::Error> {
        self.called().forget(now)
    }

    fn peek(&self, cell: &Cell, now: i64) -> Result<Option<cache::Kept>, cache::Error> {
        self.called().peek(cell, now)
    }

    fn held(&self, cell: &Cell, now: i64) -> Result<Option<cache::Kept>, cache::Error> {
        self.called().held(cell, now)
    }

    fn keep(&self, cell: &Cell, kept: &cache::Kept, now: i64) -> Result<(), cache::Error> {
        self.called().keep(cell, kept, now)
    }

    fn state(&self) -> Result<atomos_forecasts::state::State, cache::Error> {
        self.called().state()
    }

    fn keep_state(
        &self,
        state: &atomos_forecasts::state::State,
        now: i64,
    ) -> Result<(), cache::Error> {
        self.called().keep_state(state, now)
    }
}

#[test]
fn held_for_a_user_who_did_not_ask_touches_no_file() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let service = Service::new(
        Counted {
            cache: cache::Cache::new(directory.path().to_owned()),
            calls: Arc::clone(&calls),
        },
        fetcher(&published),
        clock.clock(),
        said.journal(),
    );
    let fetched = service.answer(Request::Forecast(oslo()), USER);
    assert!(matches!(fetched, Answer::Forecast(_)));
    // Another user's Held of the cell: no file opened, marked or written --
    // nothing whose time or trace says that the cell is held.
    calls.store(0, Ordering::SeqCst);
    assert_eq!(
        service.answer(Request::Held(oslo()), OTHER),
        Answer::NotHeld
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // The user's own reads its file, once; a file gone since is nothing
    // held.
    assert_eq!(service.answer(Request::Held(oslo()), USER), fetched);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    std::fs::remove_file(directory.path().join(oslo().file_name())).expect("removed");
    assert_eq!(service.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn held_counts_against_a_user_s_forty_cells_an_hour_across_a_start() {
    let published = Published::start();
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    // Forty cells asked with Held, none of them held: each counted.
    for index in 0..CELLS_A_USER_AN_HOUR {
        assert_eq!(
            service.answer(Request::Held(cell(index)), USER),
            Answer::NotHeld
        );
    }
    // A forty-first is refused, and a cell counted already is not counted
    // again.
    let next = cell(CELLS_A_USER_AN_HOUR);
    assert_eq!(service.answer(Request::Held(next), USER), Answer::TooMany);
    assert_eq!(
        service.answer(Request::Held(cell(0)), USER),
        Answer::NotHeld
    );
    // Held writes nothing of its own: its counts are kept at the run's end,
    // and the next start holds the user to them, for Forecast too.
    assert!(!directory.path().join(cache::STATE).exists());
    service.stopped();
    assert!(directory.path().join(cache::STATE).exists());
    let started = service_again(&directory, &published, &clock, &said);
    assert_eq!(
        started.answer(Request::Forecast(next), USER),
        Answer::TooMany
    );
    assert_eq!(published.heard().len(), 0);
    // An hour on, it is given cells again.
    clock.to(3_600);
    assert_eq!(
        started.answer(Request::Forecast(next), USER),
        Answer::Unavailable(Cause::Network)
    );
    assert_eq!(published.heard().len(), 1);
}

#[test]
fn a_cell_s_wait_is_told_only_within_a_user_s_forty_cells_an_hour() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), status(500));
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    // One user's request fails: Oslo waits a minute, which tells whoever
    // asks it in that minute that someone did.
    let waiting = Answer::Unavailable(Cause::Network);
    assert_eq!(service.answer(Request::Forecast(oslo()), USER), waiting);
    // Another user is told the wait, and it counts as one of its forty
    // cells; thirty-nine more, each a failure, spend them.
    assert_eq!(service.answer(Request::Forecast(oslo()), OTHER), waiting);
    for index in 1..CELLS_A_USER_AN_HOUR {
        assert_eq!(
            service.answer(Request::Forecast(cell(index)), OTHER),
            waiting
        );
    }
    // The first user's next request fails too: that cell waits as well.
    let next = cell(CELLS_A_USER_AN_HOUR);
    assert_eq!(service.answer(Request::Forecast(next), USER), waiting);
    let heard = published.heard().len();
    // Past its forty, the other user is told the same of a cell that
    // waits as of one nobody asked: too many, and nothing asked of MET.
    let unasked = Cell::of(59.0, 10.0).expect("a cell");
    assert_eq!(
        service.answer(Request::Forecast(next), OTHER),
        Answer::TooMany
    );
    assert_eq!(
        service.answer(Request::Forecast(unasked), OTHER),
        Answer::TooMany
    );
    assert_eq!(published.heard().len(), heard);
}

#[test]
fn a_clock_set_back_stretches_no_wait_no_forecast_and_no_count_by_its_step() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), status(500));
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    // A failure waits a minute; the clock is then set back seven hours:
    // the wait, seven hours and a minute ahead now, is over, and Oslo is
    // asked again.
    let step = 7 * 3_600;
    let unavailable = Answer::Unavailable(Cause::Network);
    assert_eq!(service.answer(Request::Forecast(oslo()), USER), unavailable);
    published.publish(&path_of(&oslo()), forecast_document());
    clock.to(-step);
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
    assert_eq!(published.heard().len(), 2);
    // The forecast fetched then, the clock set forward and back again by
    // the step: one expiring seven hours on is no longer current, and is
    // asked again.
    clock.to(0);
    let _ = service.answer(Request::Forecast(oslo()), USER);
    let heard = published.heard().len();
    clock.to(-step);
    let _ = service.answer(Request::Forecast(oslo()), USER);
    assert_eq!(published.heard().len(), heard + 1);
    assert!(published.heard().last().expect("a request").conditional);
    // Forty cells counted, then the clock set back: they are not counted
    // against the hour before them.
    clock.to(0);
    for index in 1..=CELLS_A_USER_AN_HOUR {
        let _ = service.answer(Request::Forecast(cell(index)), OTHER);
    }
    assert_eq!(
        service.answer(Request::Forecast(oslo()), OTHER),
        Answer::TooMany
    );
    clock.to(-step);
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), OTHER),
        Answer::Forecast(_)
    ));
}

#[test]
fn the_journal_names_no_cell_a_forecast_was_asked_for() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    // A fetch, a 304, a failure, MET's pause and a user's forty cells: each
    // said, and none with its cell.
    let _ = service.answer(Request::Forecast(oslo()), USER);
    clock.to(LIFETIME);
    let _ = service.answer(Request::Forecast(oslo()), USER);
    published.publish(&path_of(&oslo()), status(500));
    clock.to(2 * LIFETIME);
    let _ = service.answer(Request::Forecast(oslo()), USER);
    published.publish(&path_of(&cell(1)), status(429));
    let _ = service.answer(Request::Forecast(cell(1)), USER);
    clock.to(3 * LIFETIME);
    for index in 2..=CELLS_A_USER_AN_HOUR + 1 {
        let _ = service.answer(Request::Forecast(cell(index)), USER);
    }
    let lines = said.lines();
    for needed in [
        "MET answered 200",
        "MET answered 304",
        "MET answered 500",
        "MET answered 429",
        "not given",
    ] {
        assert!(lines.contains(needed), "{needed}: {lines}");
    }
    for asked in [oslo(), cell(1), cell(2)] {
        assert!(!lines.contains(&asked.to_string()), "{asked}: {lines}");
    }
}

#[test]
fn a_caller_asking_again_within_a_minute_writes_nothing() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    let file = directory.path().join(oslo().file_name());
    let asked_at = || {
        let kept = cache::read(&std::fs::read(&file).expect("the cell's file")).expect("read");
        kept.askers
            .iter()
            .find(|asker| asker.uid == USER)
            .map(|asker| asker.at)
    };
    let _ = service.answer(Request::Forecast(oslo()), USER);
    let first = asked_at();
    // Within the minute, the file stays as it was; a minute on, the ask
    // is written.
    clock.to(59);
    let _ = service.answer(Request::Forecast(oslo()), USER);
    assert_eq!(asked_at(), first);
    clock.to(60);
    let _ = service.answer(Request::Forecast(oslo()), USER);
    assert_eq!(asked_at(), first.map(|at| at + 60));
    assert_eq!(published.heard().len(), 1);
}

#[test]
fn at_most_sixty_cells_are_asked_of_met_in_an_hour_across_a_start() {
    let published = Published::start();
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    // Nothing is published: each is a failure, and counts all the same --
    // forty for one user, twenty for another.
    for index in 0..CELLS_AN_HOUR {
        clock.to(i64::try_from(index).expect("a count"));
        let user = if index < CELLS_A_USER_AN_HOUR {
            USER
        } else {
            OTHER
        };
        assert_eq!(
            service.answer(Request::Forecast(cell(index)), user),
            Answer::Unavailable(Cause::Network)
        );
    }
    assert_eq!(published.heard().len(), CELLS_AN_HOUR);
    let last = cell(CELLS_AN_HOUR);
    let third = 3_000;
    assert_eq!(
        service.answer(Request::Forecast(last), third),
        Answer::TooMany
    );
    assert_eq!(published.heard().len(), CELLS_AN_HOUR);
    assert!(
        said.lines()
            .contains("<5>atomos-forecasts: not fetched, as 60 cells were this hour\n"),
        "{}",
        said.lines()
    );
    // A cell asked this hour is asked again once its wait is over, and
    // not before.
    clock.to(64);
    assert_eq!(
        service.answer(Request::Forecast(cell(5)), USER),
        Answer::Unavailable(Cause::Network)
    );
    assert_eq!(published.heard().len(), CELLS_AN_HOUR);
    clock.to(65);
    assert_eq!(
        service.answer(Request::Forecast(cell(5)), USER),
        Answer::Unavailable(Cause::Network)
    );
    assert_eq!(published.heard().len(), CELLS_AN_HOUR + 1);
    // A start of the service counts them still.
    let restarted = service_again(&directory, &published, &clock, &said);
    assert_eq!(
        restarted.answer(Request::Forecast(last), third),
        Answer::TooMany
    );
    // An hour after the first, there is room for one.
    clock.to(3_600);
    assert_eq!(
        restarted.answer(Request::Forecast(last), third),
        Answer::Unavailable(Cause::Network)
    );
    assert_eq!(published.heard().len(), CELLS_AN_HOUR + 2);
    let crowded = Cell::of(-10.0, 0.0).expect("a cell");
    assert_eq!(
        restarted.answer(Request::Forecast(crowded), third),
        Answer::TooMany
    );
}

#[test]
fn held_never_asks_met() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    assert_eq!(service.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    assert_eq!(published.heard().len(), 0);
    let fetched = service.answer(Request::Forecast(oslo()), USER);
    // Long expired, it is the one held still, and nothing is asked.
    clock.to(5 * LIFETIME);
    assert_eq!(service.answer(Request::Held(oslo()), USER), fetched);
    assert_eq!(published.heard().len(), 1);
    // Older than seven days, nothing is held.
    clock.to(atomos_forecasts::cache::OLDEST + 1);
    assert_eq!(service.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    assert_eq!(published.heard().len(), 1);
}

#[test]
fn a_held_file_that_does_not_read_is_said_not_held_and_fetched_again() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let file = directory.path().join(oslo().file_name());
    // One a start finds is taken away by its sweep, and names nobody.
    std::fs::write(&file, b"{\"forecast\":[]}").expect("written");
    let started = service(directory.path(), &published, &clock, &said);
    assert!(!file.exists());
    assert_eq!(started.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    assert_eq!(said.lines(), "");
    // One that breaks after the user asked is read for the user, and said.
    let service = service_again(&directory, &published, &clock, &said);
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
    std::fs::write(&file, b"{\"forecast\":[]}").expect("written");
    assert_eq!(service.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    assert!(
        said.lines()
            .contains("<4>atomos-forecasts: the forecast held could not be read: "),
        "{}",
        said.lines()
    );
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
    assert_eq!(published.heard().len(), 2);
    assert!(!published.heard()[1].conditional);
    assert!(
        said.lines()
            .contains("the forecast held could not be read, and is fetched again: "),
        "{}",
        said.lines()
    );
}

#[test]
fn a_state_that_does_not_read_closes_the_service_for_an_hour_across_starts() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    std::fs::write(directory.path().join(cache::STATE), b"[]").expect("written");
    let closed = service(directory.path(), &published, &clock, &said);
    assert!(
        said.lines().starts_with(
            "<3>atomos-forecasts: the state kept could not be read, so for an hour no cell is \
             given and MET is asked nothing: "
        ),
        "{}",
        said.lines()
    );
    // Neither given nor fetched, to anyone; and so after a start within
    // the hour, since the hour is kept over what did not read.
    for request in [Request::Forecast(oslo()), Request::Held(oslo())] {
        assert_eq!(
            closed.answer(request, USER),
            Answer::Unavailable(Cause::State)
        );
    }
    clock.to(3_599);
    let started = service_again(&directory, &published, &clock, &said);
    assert_eq!(
        started.answer(Request::Forecast(oslo()), OTHER),
        Answer::Unavailable(Cause::State)
    );
    assert_eq!(published.heard().len(), 0);
    // An hour on, it gives and fetches again.
    clock.to(3_600);
    assert!(matches!(
        started.answer(Request::Forecast(oslo()), OTHER),
        Answer::Forecast(_)
    ));
    assert_eq!(published.heard().len(), 1);
}

#[test]
fn a_state_that_cannot_be_kept_refuses_every_request_until_it_can() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    // A directory where the state's temporary file is to be written.
    let blocking = directory.path().join(format!(".{}.partial", cache::STATE));
    std::fs::create_dir(&blocking).expect("a directory");
    assert_eq!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Unavailable(Cause::State)
    );
    assert_eq!(published.heard().len(), 0);
    assert!(
        said.lines()
            .contains("<3>atomos-forecasts: the state could not be kept: "),
        "{}",
        said.lines()
    );
    // Once it can be kept, what the refused call counted is kept with the
    // next, and MET is asked.
    std::fs::remove_dir(&blocking).expect("removed");
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
    assert_eq!(published.heard().len(), 1);
    let kept = cache::Cache::new(directory.path().to_owned())
        .state()
        .expect("the state");
    assert_eq!(kept.asked.len(), 1);
    assert_eq!(kept.fetched.len(), 1);
}

#[test]
fn a_forecast_that_cannot_be_kept_is_said_and_given() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    let blocking = directory
        .path()
        .join(format!(".{}.partial", oslo().file_name()));
    std::fs::create_dir(&blocking).expect("a directory");
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
    assert!(
        said.lines()
            .contains("<3>atomos-forecasts: the forecast could not be kept: "),
        "{}",
        said.lines()
    );
    // Nothing kept names the user, so Held tells nothing.
    assert_eq!(service.answer(Request::Held(oslo()), USER), Answer::NotHeld);
}
