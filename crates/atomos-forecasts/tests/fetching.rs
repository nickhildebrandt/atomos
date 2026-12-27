// SPDX-License-Identifier: Apache-2.0

//! When the service asks MET, and whom it tells what it holds, held to
//! MET's terms against a publisher on the loopback that stands for MET
//! (decision 0206, point 4): a precise position never reaches it; no
//! second request before the forecast held expires, and one after it asks
//! whether it changed; a cell whose request failed waits, longer with each
//! failure, across a start of the service; a 429 and a 403 are waited out
//! across a start; at most 60 cells an hour, each user's apart, and 40
//! for one user, across a start; each person's forecasts its own -- what
//! another person sees, and what its calls make the service do, the same
//! whether or not someone asked before, and a failure's wait the person's
//! alone; `Held` asks nothing, counts nothing and writes nothing; a
//! person's forecast taken away a day after it last asked, by the next
//! start; a clock set back stretches no wait, forecast or count; a file
//! held that does not read is fetched again; a state that cannot be read
//! or kept answers `Unavailable` and asks MET nothing; a failure answers
//! with what the caller had held.

mod common;

use std::sync::{Arc, Mutex, PoisonError};

use atomos_forecasts::cache::{self, HELD_FOR};
use atomos_forecasts::cell::Cell;
use atomos_forecasts::interface::Request;
use atomos_forecasts::service::{
    Answer, CELLS_A_USER_AN_HOUR, CELLS_AN_HOUR, LIFETIME, REFUSED_FOR, Service, THROTTLED_FOR,
};
use atomos_forecasts_interface::reply::Cause;
use atomos_journal::Priority;
use atomos_journal::message::forecasts::{
    FORECASTS_FETCH_REFUSED, FORECASTS_FETCHED, FORECASTS_FORECAST_NOT_WRITTEN,
    FORECASTS_FORECAST_UNREAD, FORECASTS_MET_PAUSED, FORECASTS_NOT_FETCHED,
    FORECASTS_STATE_NOT_KEPT, FORECASTS_STATE_UNREAD, FORECASTS_SWEPT,
};
use atomos_testkit::published::{Document, Published};

use common::{
    MODIFIED, Moved, NOW, PATH, Said, asked, cache_in, carries, fetcher, forecast_document, oslo,
    path_of, service, status, unchecked,
};

/// The user whose program calls, by its number.
const USER: u32 = 1_000;

/// Another user of the machine.
const OTHER: u32 = 2_000;

/// The forecast `answer` gives.
fn forecast(answer: &Answer) -> &atomos_forecasts_interface::forecast::Forecast {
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
        "de.ts13.atomos.Forecasts.Forecast",
        atomos_json::json!({ "latitude": 59.913_868_4, "longitude": 10.752_245_1 })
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
    assert!(
        !said.every_text().contains("59.913"),
        "{}",
        said.every_text()
    );
    // The control: a request that carries a precise position is seen.
    let url = published.url(&format!("{PATH}?lat=59.913868&lon=10.752245&at"));
    let precise = atomos_forecasts::fetch::Fetcher::new(
        atomos_https::Client::trusting_only(
            atomos_http_agent::policy::FORECASTS,
            published.pem(),
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .expect("a client")
        .reaching(&url),
        &url,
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
    // Each said with MET's status and the lifetime it gave.
    assert!(
        said.carried(&FORECASTS_FETCHED, Priority::Info, &["200", " 1800 s"]),
        "{:?}",
        said.recording()
    );
    assert!(
        said.carried(&FORECASTS_FETCHED, Priority::Info, &["304", " 1800 s"]),
        "{:?}",
        said.recording()
    );
    // The Last-Modified kept is MET's, in the user's own directory.
    let kept = std::fs::read(
        directory
            .path()
            .join("1000-person1000")
            .join(oslo().file_name()),
    )
    .expect("kept");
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
        // Said with its wait and its cause.
        assert!(
            said.carried(
                &FORECASTS_NOT_FETCHED,
                Priority::Warning,
                &[&format!(" {wait} s: "), "MET answered 500"]
            ),
            "{:?}",
            said.recording()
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
        said.last().is_some_and(|last| carries(
            &last,
            &FORECASTS_NOT_FETCHED,
            Priority::Warning,
            &[" 60 s: ", "MET answered 503"]
        )),
        "{:?}",
        said.recording()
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
        said.last().is_some_and(|last| carries(
            &last,
            &FORECASTS_NOT_FETCHED,
            Priority::Warning,
            &[
                " 1800 s: ",
                "MET's answer is no forecast: answer.properties is missing"
            ]
        )),
        "{:?}",
        said.recording()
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
        // Said with MET's status and the wait.
        assert!(
            said.carried(
                &FORECASTS_MET_PAUSED,
                Priority::Warning,
                &[&code.to_string(), &format!(" {waited} s")]
            ),
            "{:?}",
            said.recording()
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
        said.carried(
            &FORECASTS_MET_PAUSED,
            Priority::Warning,
            &["403", " 3600 s"]
        ),
        "{:?}",
        said.recording()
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

/// What the cache was asked, by whom: each call of a cell with the user it
/// names, and each of the state's.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Touched {
    /// A cell's file read for `Held`.
    Held(u32, Cell),
    /// A cell's file read for `Forecast`.
    Forecast(u32, Cell),
    /// A cell's file marked asked.
    Asked(u32, Cell),
    /// A cell's file written.
    Kept(u32, Cell),
    /// The state read.
    State,
    /// The state written.
    KeptState,
    /// The cache swept.
    Swept,
}

/// The cache, with what each call of it touched.
#[derive(Debug)]
struct Recorded {
    cache: cache::Cache,
    touched: Arc<Mutex<Vec<Touched>>>,
}

impl Recorded {
    /// `touched` recorded, and the cache.
    fn touching(&self, touched: Touched) -> &cache::Cache {
        self.touched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(touched);
        &self.cache
    }
}

impl cache::Store for Recorded {
    fn sweep(&self, now: i64) -> Result<cache::Swept, cache::Error> {
        self.touching(Touched::Swept).sweep(now)
    }

    fn holds(&self, uid: u32) -> bool {
        self.cache.holds(uid)
    }

    fn held(&self, uid: u32, cell: &Cell, now: i64) -> Result<Option<cache::Kept>, cache::Error> {
        self.touching(Touched::Held(uid, *cell))
            .held(uid, cell, now)
    }

    fn forecast(
        &self,
        uid: u32,
        cell: &Cell,
        now: i64,
    ) -> Result<Option<(cache::Kept, i64)>, cache::Error> {
        self.touching(Touched::Forecast(uid, *cell))
            .forecast(uid, cell, now)
    }

    fn asked(&self, uid: u32, cell: &Cell, now: i64) -> Result<(), cache::Error> {
        self.touching(Touched::Asked(uid, *cell))
            .asked(uid, cell, now)
    }

    fn keep(
        &self,
        uid: u32,
        cell: &Cell,
        kept: &cache::Kept,
        now: i64,
    ) -> Result<(), cache::Error> {
        self.touching(Touched::Kept(uid, *cell))
            .keep(uid, cell, kept, now)
    }

    fn state(&self) -> Result<atomos_forecasts::state::State, cache::Error> {
        self.touching(Touched::State).state()
    }

    fn keep_state(
        &self,
        state: &atomos_forecasts::state::State,
        now: i64,
    ) -> Result<(), cache::Error> {
        self.touching(Touched::KeptState).keep_state(state, now)
    }
}

/// A service on a recorded cache in `directory`, asking `published`: the
/// service, and what its calls touch.
fn recorded(
    directory: &std::path::Path,
    published: &Published,
    clock: &Moved,
    said: &Said,
) -> (Service, Arc<Mutex<Vec<Touched>>>) {
    let touched = Arc::new(Mutex::new(Vec::new()));
    let service = Service::new(
        Recorded {
            cache: cache_in(directory),
            touched: Arc::clone(&touched),
        },
        fetcher(published),
        clock.clock(),
        said.journal(),
    );
    (service, touched)
}

/// What was touched since the last time, taken.
fn taken(touched: &Mutex<Vec<Touched>>) -> Vec<Touched> {
    std::mem::take(&mut *touched.lock().unwrap_or_else(PoisonError::into_inner))
}

/// What one person sees of the service, and what the person's calls make
/// it do: each answer, each file the calls touch and how, each request
/// they make of MET with whether it asked if the forecast changed and
/// whether its connection resumed a session MET gave an earlier one, and
/// what the service says to the journal meanwhile.
#[derive(Debug, PartialEq)]
struct Seen {
    answers: Vec<Answer>,
    touched: Vec<Touched>,
    requests: Vec<(bool, bool)>,
    said: Vec<atomos_journal::Recorded>,
}

/// What `OTHER` sees calling `Held`, `Forecast` and `Held` for Oslo ten
/// minutes after the start of a service in `directory` -- and in between
/// `before`, run first, which the test makes another person's or nobody's.
fn seen_by_the_other(before: impl FnOnce(&Service)) -> (Seen, tempfile::TempDir) {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let (service, touched) = recorded(directory.path(), &published, &clock, &said);
    before(&service);
    clock.to(600);
    let heard = published.heard().len();
    let mark = said.mark();
    taken(&touched);
    let answers = vec![
        service.answer(Request::Held(oslo()), OTHER),
        service.answer(Request::Forecast(oslo()), OTHER),
        service.answer(Request::Held(oslo()), OTHER),
    ];
    let requests = published.heard()[heard..]
        .iter()
        .map(|request| (request.conditional, request.resumed))
        .collect();
    let seen = Seen {
        answers,
        touched: taken(&touched),
        requests,
        said: said.since(mark),
    };
    (seen, directory)
}

#[test]
fn a_person_s_fetch_after_another_s_is_a_miss_and_nothing_of_the_other_s_crosses() {
    // Differential: what OTHER sees after USER fetched Oslo ten minutes
    // before is what it sees where nobody asked -- the same answers, the
    // same files touched in the same order, the same requests to MET, the
    // same lines said -- so that neither an answer nor the work behind it
    // says that USER asked. (The time the work takes is the work's, on a
    // connection of its own -- its policy keeps none, which atomos-https's
    // every_policy_s_statements_are_its_agent_s_configuration holds its
    // agent to -- whose key is agreed anew: no session of USER's is
    // resumed.)
    let (after, directory) = seen_by_the_other(|service| {
        assert!(matches!(
            service.answer(Request::Forecast(oslo()), USER),
            Answer::Forecast(_)
        ));
    });
    let (alone, _) = seen_by_the_other(|_| {});
    assert_eq!(after, alone);
    // OTHER's Held found nothing, and its Forecast was a miss: a request of
    // its own, not asking whether USER's forecast changed, over a full
    // handshake rather than one resuming the session MET gave USER's, and
    // its forecast fetched then, not when USER's was.
    assert_eq!(after.answers[0], Answer::NotHeld);
    assert_eq!(after.requests, [(false, false)]);
    assert_eq!(forecast(&after.answers[1]).fetched, NOW + 600);
    assert_eq!(after.answers[2], after.answers[1]);
    // One entry: its own request's outcome, MET's status and the lifetime.
    let [said] = after.said.as_slice() else {
        panic!("one entry: {:?}", after.said);
    };
    assert!(
        carries(
            said,
            &FORECASTS_FETCHED,
            Priority::Info,
            &["200", " 1800 s"]
        ),
        "{said:?}"
    );
    // Every file OTHER's calls touched is OTHER's, or the state's.
    assert!(
        after.touched.iter().all(|touched| match touched {
            Touched::Held(uid, _)
            | Touched::Forecast(uid, _)
            | Touched::Asked(uid, _)
            | Touched::Kept(uid, _) => *uid == OTHER,
            Touched::State | Touched::KeptState | Touched::Swept => true,
        }),
        "{:?}",
        after.touched
    );
    // On the disk, each person's forecast in a directory of its own: USER's
    // as USER's request left it, untouched by OTHER's.
    let names = |path: &std::path::Path| {
        let mut names: Vec<String> = std::fs::read_dir(path)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    };
    assert_eq!(
        names(directory.path()),
        ["1000-person1000", "2000-person2000", cache::STATE]
    );
    let file = |uid: u32| {
        directory
            .path()
            .join(format!("{uid}-person{uid}"))
            .join(oslo().file_name())
    };
    let kept = |uid: u32| cache::read(&std::fs::read(file(uid)).expect("its file")).expect("read");
    assert_eq!(kept(USER).forecast.fetched, NOW);
    assert_eq!(kept(OTHER).forecast.fetched, NOW + 600);
    let asked = |uid: u32| {
        atomos_forecasts::time::since_1970(
            std::fs::metadata(file(uid))
                .and_then(|metadata| metadata.modified())
                .expect("its time"),
        )
    };
    assert_eq!((asked(USER), asked(OTHER)), (NOW, NOW + 600));
}

#[test]
fn a_person_s_failure_waits_for_that_person_alone() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    let fetched = service.answer(Request::Forecast(oslo()), USER);
    // MET fails: OTHER, who holds nothing, is told the failure from a
    // request of its own, and Held tells it nothing.
    published.publish(&path_of(&oslo()), status(500));
    clock.to(LIFETIME);
    let unavailable = Answer::Unavailable(Cause::Network);
    assert_eq!(
        service.answer(Request::Forecast(oslo()), OTHER),
        unavailable
    );
    assert_eq!(
        service.answer(Request::Held(oslo()), OTHER),
        Answer::NotHeld
    );
    assert_eq!(published.heard().len(), 2);
    // OTHER's wait is OTHER's: USER, in that minute, asks MET itself, and
    // is given its own held forecast on the failure.
    clock.to(LIFETIME + 30);
    assert_eq!(service.answer(Request::Forecast(oslo()), USER), fetched);
    assert_eq!(published.heard().len(), 3);
    assert!(published.heard()[2].conditional);
    // Each waits its own minute from its own failure: once MET answers
    // again, OTHER is asked for at the end of its minute, and USER, whose
    // minute is not over, is not.
    published.publish(&path_of(&oslo()), forecast_document());
    clock.to(LIFETIME + 60);
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), OTHER),
        Answer::Forecast(_)
    ));
    assert_eq!(service.answer(Request::Forecast(oslo()), USER), fetched);
    assert_eq!(published.heard().len(), 4);
    clock.to(LIFETIME + 90);
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
    assert_eq!(published.heard().len(), 5);
}

#[test]
fn a_person_s_forecast_is_kept_a_day_after_it_last_asked_and_taken_away_by_a_start() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let serving = service(directory.path(), &published, &clock, &said);
    let fetched = serving.answer(Request::Forecast(oslo()), USER);
    let person = directory.path().join("1000-person1000");
    let file = person.join(oslo().file_name());
    let asked = || {
        atomos_forecasts::time::since_1970(
            std::fs::metadata(&file)
                .and_then(|metadata| metadata.modified())
                .expect("its time"),
        ) - NOW
    };
    // Asked again while current, its day begins anew.
    clock.to(60);
    assert_eq!(serving.answer(Request::Forecast(oslo()), USER), fetched);
    assert_eq!(asked(), 60);
    // Answered from it because MET fails, and then because the failure
    // waits: its day does not begin anew, so that only a request -- which
    // the hour counts -- keeps a file longer.
    published.publish(&path_of(&oslo()), status(500));
    clock.to(LIFETIME);
    assert_eq!(serving.answer(Request::Forecast(oslo()), USER), fetched);
    clock.to(LIFETIME + 30);
    assert_eq!(serving.answer(Request::Forecast(oslo()), USER), fetched);
    assert_eq!(published.heard().len(), 2);
    assert_eq!(asked(), 60);
    // A day less a second after it was asked, Held tells it what it asked
    // -- which marks nothing -- and a start of the service keeps it.
    clock.to(60 + HELD_FOR - 1);
    assert_eq!(serving.answer(Request::Held(oslo()), USER), fetched);
    assert_eq!(asked(), 60);
    let started = service_again(&directory, &published, &clock, &said);
    assert!(file.exists());
    // A day on, Held tells it nothing, though the file is still there ...
    clock.to(60 + HELD_FOR);
    assert_eq!(started.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    assert!(file.exists());
    // ... until the next start, which takes it away with the person's
    // directory, and says so without naming either.
    let started = service_again(&directory, &published, &clock, &said);
    assert!(!person.exists());
    // Said with how many files went.
    assert!(
        said.last().is_some_and(|last| carries(
            &last,
            &FORECASTS_SWEPT,
            Priority::Info,
            &[": 1 files"]
        )),
        "{:?}",
        said.recording()
    );
    assert!(!said.every_text().contains(&USER.to_string()));
    assert_eq!(started.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    // Nothing more is asked of MET for any of it.
    assert_eq!(published.heard().len(), 2);
}

#[test]
fn a_user_is_asked_at_most_forty_cells_an_hour_and_held_counts_against_nothing() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), OTHER),
        Answer::Forecast(_)
    ));
    // A hundred cells asked with Held: none held, none counted.
    for index in 0..100 {
        assert_eq!(
            service.answer(Request::Held(cell(index)), USER),
            Answer::NotHeld
        );
    }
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
    // A forty-first is not fetched; Held is still answered.
    assert_eq!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::TooMany
    );
    assert_eq!(service.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    assert_eq!(
        service.answer(Request::Forecast(cell(CELLS_A_USER_AN_HOUR)), USER),
        Answer::TooMany
    );
    assert_eq!(published.heard().len(), 1 + CELLS_A_USER_AN_HOUR);
    // Said with the bound it met: the caller's.
    assert!(
        said.carried(
            &FORECASTS_FETCH_REFUSED,
            Priority::Notice,
            &[" 40 cells ", " its caller "]
        ),
        "{:?}",
        said.recording()
    );
    // Another user is not held to it.
    assert_eq!(
        service.answer(Request::Forecast(cell(CELLS_A_USER_AN_HOUR)), OTHER),
        Answer::Unavailable(Cause::Network)
    );
    assert_eq!(published.heard().len(), 2 + CELLS_A_USER_AN_HOUR);
    // An hour on, it is asked cells again: Oslo, for itself, as nothing of
    // OTHER's is the user's -- no question whether it changed.
    clock.to(3_600);
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
    assert!(!published.heard().last().expect("a request").conditional);
    assert!(matches!(
        service.answer(Request::Held(oslo()), USER),
        Answer::Forecast(_)
    ));
}

#[test]
fn held_reads_one_file_of_its_caller_s_and_writes_nothing() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let (service, touched) = recorded(directory.path(), &published, &clock, &said);
    assert_eq!(taken(&touched), [Touched::Swept, Touched::State]);
    let fetched = service.answer(Request::Forecast(oslo()), USER);
    assert!(matches!(fetched, Answer::Forecast(_)));
    assert_eq!(
        taken(&touched),
        [
            Touched::Forecast(USER, oslo()),
            Touched::KeptState,
            Touched::Kept(USER, oslo()),
        ]
    );
    let file = directory
        .path()
        .join("1000-person1000")
        .join(oslo().file_name());
    let state = directory.path().join(cache::STATE);
    let written = |path: &std::path::Path| {
        let metadata = std::fs::metadata(path).expect("its metadata");
        (
            std::fs::read(path).expect("its bytes"),
            metadata.modified().expect("its time"),
        )
    };
    let before = (written(&file), written(&state));
    // Another user's Held of the cell reads that user's file alone, and
    // the user's own reads its own; neither writes or marks anything.
    clock.to(60);
    assert_eq!(
        service.answer(Request::Held(oslo()), OTHER),
        Answer::NotHeld
    );
    assert_eq!(taken(&touched), [Touched::Held(OTHER, oslo())]);
    assert_eq!(service.answer(Request::Held(oslo()), USER), fetched);
    assert_eq!(taken(&touched), [Touched::Held(USER, oslo())]);
    assert_eq!((written(&file), written(&state)), before);
    // A Forecast answered from it while current reads it and marks it
    // asked, and nothing else: its bytes and the state's as they were.
    assert_eq!(service.answer(Request::Forecast(oslo()), USER), fetched);
    assert_eq!(
        taken(&touched),
        [
            Touched::Forecast(USER, oslo()),
            Touched::Asked(USER, oslo())
        ]
    );
    let ((file_bytes, file_time), state_before) = before;
    assert_eq!(written(&state), state_before);
    assert_eq!(written(&file).0, file_bytes);
    assert_ne!(written(&file).1, file_time);
    // A file gone since is nothing held.
    std::fs::remove_file(&file).expect("removed");
    assert_eq!(service.answer(Request::Held(oslo()), USER), Answer::NotHeld);
}

#[test]
fn a_change_of_the_state_that_could_not_be_kept_is_kept_at_the_run_s_end() {
    let published = Published::start();
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    // A directory the state cannot be written in: the cell counted stays
    // in memory, and the call is refused.
    let permitted = |mode| {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test's own temporary directory, closed to provoke"
        )]
        std::fs::set_permissions(
            directory.path(),
            std::os::unix::fs::PermissionsExt::from_mode(mode),
        )
        .expect("its mode");
    };
    permitted(0o500);
    let refused = service.answer(Request::Forecast(oslo()), USER);
    permitted(0o700);
    assert_eq!(refused, Answer::Unavailable(Cause::State));
    assert!(!directory.path().join(cache::STATE).exists());
    // The run's end keeps it, and the next start counts it.
    service.stopped();
    let kept = cache_in(directory.path()).state().expect("the state");
    assert_eq!(kept.fetched.len(), 1);
    assert_eq!(kept.fetched[0].uid, USER);
    assert_eq!(published.heard().len(), 0);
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
    for (message, priority, status) in [
        (&FORECASTS_FETCHED, Priority::Info, "200"),
        (&FORECASTS_FETCHED, Priority::Info, "304"),
        (&FORECASTS_NOT_FETCHED, Priority::Warning, "500"),
        (&FORECASTS_MET_PAUSED, Priority::Warning, "429"),
        (&FORECASTS_FETCH_REFUSED, Priority::Notice, ""),
    ] {
        assert!(
            said.carried(message, priority, &[status]),
            "{} {status}: {:?}",
            message.name,
            said.recording()
        );
    }
    let lines = said.every_text();
    for asked in [oslo(), cell(1), cell(2)] {
        assert!(!lines.contains(&asked.to_string()), "{asked}: {lines}");
    }
}

#[test]
fn a_caller_asking_again_writes_no_forecast_and_no_state() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    let file = directory
        .path()
        .join("1000-person1000")
        .join(oslo().file_name());
    let state = directory.path().join(cache::STATE);
    let _ = service.answer(Request::Forecast(oslo()), USER);
    let bytes = (
        std::fs::read(&file).expect("the cell's file"),
        std::fs::read(&state).expect("the state"),
    );
    let asked = || {
        std::fs::metadata(&file)
            .and_then(|metadata| metadata.modified())
            .map(atomos_forecasts::time::since_1970)
            .expect("its time")
    };
    let unwritten = || {
        assert_eq!(
            (
                std::fs::read(&file).expect("the cell's file"),
                std::fs::read(&state).expect("the state"),
            ),
            bytes
        );
    };
    // Asked again and again within a minute while current: answered from
    // what is held, and nothing written -- the file not even marked.
    for second in [1, 30, 59] {
        clock.to(second);
        let _ = service.answer(Request::Forecast(oslo()), USER);
        unwritten();
        assert_eq!(asked(), NOW, "{second}");
    }
    // A minute after it was last marked, it is marked once: its time
    // alone, and then again nothing for a minute.
    clock.to(60);
    let _ = service.answer(Request::Forecast(oslo()), USER);
    unwritten();
    assert_eq!(asked(), NOW + 60);
    clock.to(119);
    let _ = service.answer(Request::Forecast(oslo()), USER);
    assert_eq!(asked(), NOW + 60);
    // Marked ahead of the clock by a minute -- a clock since set back -- it
    // is marked anew; by less, not.
    clock.to(1);
    let _ = service.answer(Request::Forecast(oslo()), USER);
    assert_eq!(asked(), NOW + 60);
    clock.to(0);
    let _ = service.answer(Request::Forecast(oslo()), USER);
    assert_eq!(asked(), NOW);
    unwritten();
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
    let third = 2_500;
    assert_eq!(
        service.answer(Request::Forecast(last), third),
        Answer::TooMany
    );
    assert_eq!(published.heard().len(), CELLS_AN_HOUR);
    // Said with the bound it met: the machine's.
    assert!(
        said.carried(&FORECASTS_FETCH_REFUSED, Priority::Notice, &[" 60 cells "]),
        "{:?}",
        said.recording()
    );
    // A cell another user was asked for this hour is the other user's
    // count, not this one's: OTHER is not given USER's Oslo for free.
    assert_eq!(
        service.answer(Request::Forecast(cell(0)), OTHER),
        Answer::TooMany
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
    // A day after it was asked, nothing is held.
    clock.to(HELD_FOR);
    assert_eq!(service.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    assert_eq!(published.heard().len(), 1);
}

#[test]
fn a_held_file_that_does_not_read_is_said_not_held_and_fetched_again() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let person = directory.path().join("1000-person1000");
    std::fs::create_dir(&person).expect("made");
    let file = person.join(oslo().file_name());
    // One a start finds is left to the call that reads it: the sweep reads
    // no forecast. It was asked for at the test's moment.
    std::fs::write(&file, b"{\"forecast\":[]}").expect("written");
    std::fs::File::options()
        .write(true)
        .open(&file)
        .and_then(|written| written.set_modified(atomos_forecasts::time::at(NOW)))
        .expect("its time");
    let service = service(directory.path(), &published, &clock, &said);
    assert!(file.exists());
    assert_eq!(said.mark(), 0);
    // Held says it and leaves it; Forecast takes it away, says so, and
    // fetches anew, without asking whether it changed. Each said by the
    // file's role and the fault, never by the person or the cell.
    let unread = "a person's forecast holds nothing that reads: a value is no object";
    assert_eq!(service.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    assert_eq!(said.said(), [FORECASTS_FORECAST_UNREAD.name]);
    assert!(
        said.carried(&FORECASTS_FORECAST_UNREAD, Priority::Warning, &[unread]),
        "{:?}",
        said.recording()
    );
    assert!(file.exists());
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
    assert_eq!(published.heard().len(), 1);
    assert!(!published.heard()[0].conditional);
    assert_eq!(
        said.texts(&FORECASTS_FORECAST_UNREAD, Priority::Warning)
            .iter()
            .filter(|text| text.ends_with(unread))
            .count(),
        2,
        "{:?}",
        said.recording()
    );
    assert!(matches!(
        service.answer(Request::Held(oslo()), USER),
        Answer::Forecast(_)
    ));
}

#[test]
fn a_state_that_does_not_read_closes_the_way_to_met_for_an_hour_across_starts() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    // A forecast USER holds, current, and a state that does not read.
    let berlin = Cell::of(52.52, 13.405).expect("a cell");
    let held = {
        let holding = service(directory.path(), &published, &clock, &said);
        published.publish(&path_of(&berlin), forecast_document());
        holding.answer(Request::Forecast(berlin), USER)
    };
    std::fs::write(directory.path().join(cache::STATE), b"[]").expect("written");
    let said = Said::default();
    let closed = service(directory.path(), &published, &clock, &said);
    // Said first, with why.
    assert_eq!(said.said().first(), Some(&FORECASTS_STATE_UNREAD.name));
    assert!(
        said.carried(
            &FORECASTS_STATE_UNREAD,
            Priority::Error,
            &[": the state holds nothing that reads: a value is no object"]
        ),
        "{:?}",
        said.recording()
    );
    // Nothing is fetched, for anyone; and so after a start within the
    // hour, since the hour is kept over what did not read. What is held is
    // answered all the same.
    assert_eq!(
        closed.answer(Request::Forecast(oslo()), USER),
        Answer::Unavailable(Cause::State)
    );
    assert_eq!(closed.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    assert_eq!(closed.answer(Request::Forecast(berlin), USER), held);
    assert_eq!(closed.answer(Request::Held(berlin), USER), held);
    clock.to(3_599);
    let started = service_again(&directory, &published, &clock, &said);
    assert_eq!(
        started.answer(Request::Forecast(oslo()), OTHER),
        Answer::Unavailable(Cause::State)
    );
    assert_eq!(published.heard().len(), 1);
    // An hour on, it fetches again.
    clock.to(3_600);
    assert!(matches!(
        started.answer(Request::Forecast(oslo()), OTHER),
        Answer::Forecast(_)
    ));
    assert_eq!(published.heard().len(), 2);
}

#[test]
fn a_state_that_cannot_be_kept_refuses_every_request_until_it_can() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    // A directory the state cannot be written in.
    let permitted = |mode| {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test's own temporary directory, closed to provoke"
        )]
        std::fs::set_permissions(
            directory.path(),
            std::os::unix::fs::PermissionsExt::from_mode(mode),
        )
        .expect("its mode");
    };
    permitted(0o500);
    assert_eq!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Unavailable(Cause::State)
    );
    assert_eq!(published.heard().len(), 0);
    assert!(
        said.carried(
            &FORECASTS_STATE_NOT_KEPT,
            Priority::Error,
            &[": a file being written could not be read or written: permission denied"]
        ),
        "{:?}",
        said.recording()
    );
    // Once it can be kept, what the refused call counted is kept with the
    // next, and MET is asked.
    permitted(0o700);
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
    assert_eq!(published.heard().len(), 1);
    let kept = cache_in(directory.path()).state().expect("the state");
    assert_eq!(kept.fetched.len(), 1);
}

#[test]
fn a_forecast_that_cannot_be_kept_is_said_and_given() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    // The person's directory, which no file can be written in.
    let person = directory.path().join("1000-person1000");
    std::fs::create_dir(&person).expect("a directory");
    let permitted = |mode| {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the directory this test just made, closed to provoke"
        )]
        std::fs::set_permissions(&person, std::os::unix::fs::PermissionsExt::from_mode(mode))
            .expect("its mode");
    };
    permitted(0o500);
    let given = service.answer(Request::Forecast(oslo()), USER);
    permitted(0o700);
    assert!(matches!(given, Answer::Forecast(_)));
    // Not kept: an error.
    assert!(
        said.carried(
            &FORECASTS_FORECAST_NOT_WRITTEN,
            Priority::Error,
            &[": a file being written could not be read or written: permission denied"]
        ),
        "{:?}",
        said.recording()
    );
    // Nothing is kept for the user, so Held tells nothing.
    assert_eq!(service.answer(Request::Held(oslo()), USER), Answer::NotHeld);
    // Kept, but its file not to be marked: given all the same, and said.
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
    let file = directory
        .path()
        .join("1000-person1000")
        .join(oslo().file_name());
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: a file of the test's own temporary tree, read-only"
    )]
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o400))
        .expect("its mode");
    clock.to(60);
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
    // Not marked: a warning, said by the file's role and the fault's kind:
    // no user, no cell.
    assert!(
        said.last().is_some_and(|last| carries(
            &last,
            &FORECASTS_FORECAST_NOT_WRITTEN,
            Priority::Warning,
            &[": a person's forecast could not be read or written: permission denied"]
        )),
        "{:?}",
        said.recording()
    );
    assert_eq!(published.heard().len(), 2);
}

#[test]
fn a_caller_of_no_account_is_fetched_nothing_and_nothing_is_written() {
    // A user of the moment (`DynamicUser=yes`), whose number is the next
    // such service's within the same run: nothing it asked is held for it,
    // so nothing could keep its requests to MET's `Expires` -- its share of
    // them is none. Asking in a loop, it reaches MET never and writes no
    // file, not even the state.
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service = service(directory.path(), &published, &clock, &said);
    let momentary = 61_184;
    for second in 0..3 {
        clock.to(second);
        assert_eq!(
            service.answer(Request::Forecast(oslo()), momentary),
            Answer::TooMany
        );
        assert_eq!(
            service.answer(Request::Held(oslo()), momentary),
            Answer::NotHeld
        );
    }
    assert_eq!(published.heard().len(), 0);
    assert_eq!(
        std::fs::read_dir(directory.path()).expect("listed").count(),
        0
    );
    assert_eq!(said.said(), [FORECASTS_FETCH_REFUSED.name; 3]);
    assert_eq!(
        said.texts(&FORECASTS_FETCH_REFUSED, Priority::Notice).len(),
        3
    );
    // A person of the machine is served beside it.
    assert!(matches!(
        service.answer(Request::Forecast(oslo()), USER),
        Answer::Forecast(_)
    ));
}
