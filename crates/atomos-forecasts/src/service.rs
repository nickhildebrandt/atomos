// SPDX-License-Identifier: Apache-2.0

//! What the service answers, and when it asks MET Norway (decision 0206,
//! point 4) -- the policy between the calls, the cache and the fetcher.
//! Every call is answered for the user whose program made it, by the
//! number the kernel gives its socket's peer.
//!
//! - **Each person's forecasts are its own** (decision 0206, as amended on
//!   2026-12-22). A call reads and writes what is held for its caller's
//!   user and nothing else ([`crate::cache`]); a request in flight is
//!   shared only by the calls of one user for one cell, and a cell's wait
//!   after a failure is the user's who asked. So no answer, and no time an
//!   answer takes, depends on what another person asked for: a cell
//!   another person fetched a minute ago is fetched again for the caller,
//!   as if nobody had. What is shared is the network's: MET's request to
//!   wait, which names no cell, and the bound of the hour's requests.
//! - **`Held` gives the forecast held for the caller**, however old within
//!   the day after the caller last asked for it ([`crate::cache::HELD_FOR`]),
//!   and never fetches, counts or writes anything: it reads one file of
//!   the caller's, which a request replaces whole, and takes no lock a
//!   request or a write holds.
//! - **`Forecast` fetches only once the one held expired**: never before
//!   its lifetime is over -- `Expires` less MET's `Date` (RFC 9111,
//!   4.2.1), counted from when it came by the machine's clock, so that a
//!   clock set wrong does not stretch or shrink it; an `Expires` that does
//!   not read, or is past, is a lifetime of none (RFC 9111, 5.3) -- and
//!   with the `Last-Modified` held as `If-Modified-Since`; a 304 extends
//!   what is held. A lifetime is at least [`SHORTEST`] and at most
//!   [`LONGEST_LIFETIME`]; [`LIFETIME`] where MET gave no `Expires`.
//! - **A clock set back stretches nothing.** A moment kept further ahead
//!   than it can be -- a forecast expiring later than the longest lifetime
//!   from now, a wait or a pause of MET's ending later than the longest one
//!   begun now, a cell counted after now -- is taken as over.
//! - **A user's cell whose request failed is not asked again at once**:
//!   after a failure of the network or a status MET should not answer,
//!   [`SHORTEST`], doubled with each failure in a row up to [`LIFETIME`];
//!   after an answer that is no forecast, its own lifetime. Kept in the
//!   state, so that a start of the service does not lift it.
//! - **MET's requests to wait are kept**: a 429 stops every request for
//!   [`THROTTLED_FOR`], a 403 for [`REFUSED_FOR`], in the same state.
//! - **At most [`CELLS_AN_HOUR`] cells are asked of MET in a rolling
//!   hour**, each user's counted apart, and at most
//!   [`CELLS_A_USER_AN_HOUR`] distinct cells for one user: one more is
//!   `TooMany`, so that no program on the machine makes the service a
//!   scanner of MET's grid, nor one user exhausts the others' share. A
//!   cell is counted before the request is made.
//! - **The limits fail closed.** The state they are judged by is in
//!   memory, read at the start; the file keeps it for the next start. A
//!   change of it a call makes before it asks MET is kept before MET is
//!   asked, and where it cannot be kept the call is `Unavailable` with the
//!   cause `state`. A start that finds the state kept unreadable asks MET
//!   nothing for an hour -- the longest the hour's list and MET's longest
//!   pause remember -- and keeps that, so that no start until then lifts
//!   it; never a state of nothing. What is held is answered all the same.
//! - **Concurrent calls of one user for one cell make one request**: the
//!   first asks; the others wait for it to land and are then answered from
//!   what it left.
//! - A failure with a forecast held for the caller answers with it, whose
//!   `expires` in the past says it is not current; with none, it is
//!   `Unavailable` with its cause. A 203 -- MET's product deprecated -- is
//!   read and said to the journal once a day.
//!
//! Each fetch's outcome is said to the journal with its status, and with
//! no cell and no user, so that the journal is no history of the places
//! asked for. A file of the cache that cannot be read or written is said
//! by its role and the kind of the fault alone -- "a person's forecast
//! could not be read or written: permission denied" -- as the cache's
//! error carries nothing else ([`crate::cache::Error`]): no line can name
//! the file, and so neither the user nor the cell its name holds.

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use atomos_error::said;
use atomos_forecasts_interface::forecast::Forecast;
use atomos_forecasts_interface::reply::{self, Cause, Refusal};
use atomos_journal::Priority;
use atomos_journal::message::forecasts::{
    FORECASTS_CACHE_NOT_SWEPT, FORECASTS_FETCH_REFUSED, FORECASTS_FETCHED,
    FORECASTS_FORECAST_NOT_WRITTEN, FORECASTS_FORECAST_UNREAD, FORECASTS_MET_PAUSED,
    FORECASTS_NOT_FETCHED, FORECASTS_PRODUCT_DEPRECATED, FORECASTS_STATE_NOT_KEPT,
    FORECASTS_STATE_UNREAD, FORECASTS_SWEPT,
};
use atomos_varlink::message::Reply;

use crate::cache::{Kept, Store};
use crate::cell::Cell;
use crate::fetch::{Fetch, Fetched, Fetcher};
use crate::interface::Request;
use crate::state::{Asked, Backoff, ENTRIES, State, Wait};
use crate::time::{http_date, since_1970};

/// How long a forecast is current where MET gives no `Expires`, in
/// seconds: half an hour.
pub const LIFETIME: i64 = 1_800;

/// The shortest a forecast is current, however soon MET's `Expires` is:
/// a minute, so that an `Expires` already past makes no request a call.
/// The first wait after a failure, too.
pub const SHORTEST: i64 = 60;

/// The longest a forecast is current, however late MET's `Expires` is: six
/// hours, so that an `Expires` that is wrong neither keeps a forecast for
/// months nor names a moment a caller's timer cannot hold.
pub const LONGEST_LIFETIME: i64 = 6 * 3_600;

/// How long no request is made after a 429, in seconds.
pub const THROTTLED_FOR: i64 = 600;

/// How long no request is made after a 403, in seconds.
pub const REFUSED_FOR: i64 = 3_600;

/// The most cells asked of MET in a rolling hour, each user's counted
/// apart: two users asking for one cell are two.
pub const CELLS_AN_HOUR: usize = 60;

/// The most distinct cells asked of MET for one user in a rolling hour.
pub const CELLS_A_USER_AN_HOUR: usize = 40;

/// An hour, in seconds.
const HOUR: i64 = 3_600;

/// How often a deprecated product is said, in seconds: once a day.
const DEPRECATION_SAID_EVERY: i64 = 86_400;

/// Now, in seconds since 1970.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// The service's journal, shared by the program and the threads that
/// answer its connections: the process's ([`atomos_journal::Process`]) on a
/// machine, a test's elsewhere. Each entry is said by atomos-journal's one
/// `say` (§5d rule 27) of the journal [`Journal::lock`] hands, an instance
/// of a message of `atomos_journal::message::forecasts`, or handed as
/// atomos-journal's [`atomos_journal::Journal`] to a part of it that says
/// its own lines ([`atomos_serving::accepting::serve`]).
#[derive(Clone)]
pub struct Journal(Arc<Mutex<Box<dyn atomos_journal::Journal + Send>>>);

impl std::fmt::Debug for Journal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Journal")
    }
}

impl Journal {
    /// A journal that says its entries to `journal`.
    #[must_use]
    pub fn new(journal: impl atomos_journal::Journal + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(journal))))
    }

    /// The journal, locked for the entry its caller says.
    pub fn lock(&self) -> MutexGuard<'_, Box<dyn atomos_journal::Journal + Send>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The service's journal handed to a part of atomos's: each entry said as
/// one the service says, from the place the entry carries; the journal is
/// locked for that entry alone, so that the part's caller says its own
/// between them.
impl atomos_journal::Journal for Journal {
    fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
        self.lock().record(entry);
    }
}

/// The machine's clock.
#[must_use]
pub fn machine_clock() -> Clock {
    Arc::new(|| since_1970(std::time::SystemTime::now()))
}

/// How long a forecast MET gave with `expires` and `date` is current, from
/// when it came, `now`: `Expires` less `Date` -- `now` where MET gave no
/// date that reads -- none where `Expires` does not read or is past, and
/// [`LIFETIME`] where MET gave no `Expires`; at least [`SHORTEST`] and at
/// most [`LONGEST_LIFETIME`].
#[must_use]
pub fn lifetime(expires: Option<&str>, date: Option<&str>, now: i64) -> i64 {
    let Some(expires) = expires else {
        return LIFETIME;
    };
    let since = date.and_then(|date| http_date(date, now)).unwrap_or(now);
    http_date(expires, now)
        .map_or(0, |expires| expires.saturating_sub(since))
        .clamp(SHORTEST, LONGEST_LIFETIME)
}

/// What a call is answered with.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// A forecast.
    Forecast(Forecast),
    /// Nothing held for the caller of the cell.
    NotHeld,
    /// Nothing held, and nothing fetched, for a cause.
    Unavailable(Cause),
    /// No more cells fetched this hour, or for the caller.
    TooMany,
}

impl Answer {
    /// The reply it is.
    #[must_use]
    pub fn reply(&self) -> Reply {
        match self {
            Self::Forecast(forecast) => reply::forecast(forecast),
            Self::NotHeld => Refusal::NotHeld.reply(),
            Self::Unavailable(cause) => Refusal::Unavailable(*cause).reply(),
            Self::TooMany => Refusal::TooMany.reply(),
        }
    }
}

/// What a request in flight is for: a user, and a cell.
type Route = (u32, Cell);

/// One request for a user's cell in flight: those waiting for it hold it
/// too.
#[derive(Debug)]
struct Flight;

/// A user's cell boarded: the one call that may ask MET for it and write
/// its file, until this is dropped.
struct Boarded<'a> {
    service: &'a Service,
    route: Route,
}

impl Drop for Boarded<'_> {
    fn drop(&mut self) {
        self.service.flights().remove(&self.route);
        self.service.landed.notify_all();
    }
}

/// What the service holds in memory: under one lock, held for a moment at
/// a time and never while a file is read or written.
#[derive(Debug, Default)]
struct Memory {
    /// The state, which the limits are judged by: the file keeps it for
    /// the next start.
    state: State,
    /// Whether the state changed since it was last kept.
    unkept: bool,
}

/// The service.
pub struct Service {
    cache: Box<dyn Store>,
    fetcher: Fetcher,
    clock: Clock,
    journal: Journal,
    /// The requests in flight, by user and cell: held for a moment at a
    /// time, never while a file is written.
    flights: Mutex<BTreeMap<Route, Arc<Flight>>>,
    /// Told whenever a request landed.
    landed: Condvar,
    /// The state.
    memory: Mutex<Memory>,
    /// The lock the state is changed and written under: one write at a
    /// time, in the order of the changes.
    keeping: Mutex<()>,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Service")
            .field("cache", &self.cache)
            .field("fetcher", &self.fetcher)
            .finish_non_exhaustive()
    }
}

/// The cause a backoff's `status` names.
fn cause_of(status: u16) -> Cause {
    if status == 403 {
        Cause::Refused
    } else {
        Cause::Throttled
    }
}

/// Whether a forecast that `expires` is current at `now`: it has not
/// expired, and expires no later than the longest lifetime from now -- one
/// further ahead is of a clock since set back, and is asked again.
fn current(expires: i64, now: i64) -> bool {
    (1..=LONGEST_LIFETIME).contains(&expires.saturating_sub(now))
}

/// How long a cell is not asked after its `failures`-th failure in a row
/// on the network: [`SHORTEST`], doubled each time, at most [`LIFETIME`].
fn waited(failures: u32) -> i64 {
    // 60 s doubled five times is past half an hour.
    (SHORTEST << failures.saturating_sub(1).min(5)).min(LIFETIME)
}

impl Service {
    /// A service of `cache`, asking `fetcher`, by `clock`, saying what it
    /// does in `journal`, started: what is held cut to what is still
    /// needed at the clock's moment -- each person's forecasts asked a day
    /// ago or longer taken away ([`crate::cache::Cache::sweep`]) and the
    /// state's list of the hour past dropped -- and the state read into
    /// memory. So nothing of a person outlives its need by more than the
    /// time between two starts, which the hourly timer bounds.
    #[must_use]
    pub fn new(
        cache: impl Store + 'static,
        fetcher: Fetcher,
        clock: Clock,
        journal: Journal,
    ) -> Self {
        let service = Self {
            cache: Box::new(cache),
            fetcher,
            clock,
            journal,
            flights: Mutex::new(BTreeMap::new()),
            landed: Condvar::new(),
            memory: Mutex::new(Memory::default()),
            keeping: Mutex::new(()),
        };
        service.started();
        service
    }

    /// The start's sweep, and the state read into memory: a state that
    /// does not read closes the way to MET for an hour.
    fn started(&self) {
        let now = (self.clock)();
        match self.cache.sweep(now) {
            Ok(swept) => {
                if swept.taken > 0 {
                    self.journal.lock().say(
                        Priority::Info,
                        &FORECASTS_SWEPT,
                        format_args!(
                            "forecasts last asked a day ago or longer were taken away: {} files",
                            swept.taken
                        ),
                    );
                }
                if swept.gone > 0 {
                    self.journal.lock().say(
                        Priority::Info,
                        &FORECASTS_SWEPT,
                        format_args!(
                            "the forecasts of accounts the machine no longer has were taken away: \
                             {} directories",
                            swept.gone
                        ),
                    );
                }
                for error in swept.failed {
                    self.journal.lock().say(
                        Priority::Error,
                        &FORECASTS_CACHE_NOT_SWEPT,
                        format_args!("an entry of the cache could not be swept: {}", said(&error)),
                    );
                }
            }
            Err(error) => self.journal.lock().say(
                Priority::Error,
                &FORECASTS_CACHE_NOT_SWEPT,
                format_args!("the cache could not be swept: {}", said(&error)),
            ),
        }
        let (state, unkept) = match self.cache.state() {
            Ok(state) => (state, false),
            Err(error) => {
                self.journal.lock().say(
                    Priority::Error,
                    &FORECASTS_STATE_UNREAD,
                    format_args!(
                        "the state kept could not be read, so for an hour MET is asked nothing: {}",
                        said(&error)
                    ),
                );
                let closed = State {
                    closed_until: Some(now + HOUR),
                    ..State::default()
                };
                (closed, true)
            }
        };
        *self.memory() = Memory { state, unkept };
        let _ = self.changed(now, |state| Self::pruned(state, now));
    }

    /// The state kept where a change of it is not yet, as a write that
    /// failed leaves it: what the end of a run does, so that the change
    /// reaches the next start.
    pub fn stopped(&self) {
        let now = (self.clock)();
        let _ = self.changed(now, |_| ());
    }

    /// The lock of what is held in memory.
    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The lock of the requests in flight.
    fn flights(&self) -> MutexGuard<'_, BTreeMap<Route, Arc<Flight>>> {
        self.flights.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The answer to `request` for the user `uid`.
    pub fn answer(&self, request: Request, uid: u32) -> Answer {
        match request {
            Request::Held(cell) => self.held_for(&cell, uid),
            Request::Forecast(cell) => self.forecast(&cell, uid),
        }
    }

    /// The forecast held for `uid` of `cell`: read, and nothing else.
    fn held_for(&self, cell: &Cell, uid: u32) -> Answer {
        match self.cache.held(uid, cell, (self.clock)()) {
            Ok(Some(kept)) => Answer::Forecast(kept.forecast),
            Ok(None) => Answer::NotHeld,
            Err(error) => {
                self.journal.lock().say(
                    Priority::Warning,
                    &FORECASTS_FORECAST_UNREAD,
                    format_args!("the forecast held could not be read: {}", said(&error)),
                );
                Answer::NotHeld
            }
        }
    }

    /// `uid`'s `cell` boarded, once no other call of `uid`'s has it.
    fn boarded(&self, uid: u32, cell: &Cell) -> Boarded<'_> {
        let route = (uid, *cell);
        let mut flights = self.flights();
        while let Some(flight) = flights.get(&route).cloned() {
            while flights
                .get(&route)
                .is_some_and(|boarded| Arc::ptr_eq(boarded, &flight))
            {
                flights = self
                    .landed
                    .wait(flights)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }
        flights.insert(route, Arc::new(Flight));
        Boarded {
            service: self,
            route,
        }
    }

    /// The forecast held for `uid` of `cell` at `now`, as `Forecast` reads
    /// it, and when `uid` last asked for it: none where a file does not
    /// read, which is said.
    fn own(&self, uid: u32, cell: &Cell, now: i64) -> Option<(Kept, i64)> {
        self.cache.forecast(uid, cell, now).unwrap_or_else(|error| {
            self.journal.lock().say(
                Priority::Warning,
                &FORECASTS_FORECAST_UNREAD,
                format_args!(
                    "the forecast held could not be read, and is fetched again: {}",
                    said(&error)
                ),
            );
            None
        })
    }

    /// `change` made to the state at `now`, and the state kept where it is
    /// not: the change's result, and `Unavailable` with the cause `state`
    /// where the state could not be kept, which is said. The change stays
    /// in memory, which the limits are judged by, and is kept with the
    /// next write.
    fn changed<T>(
        &self,
        now: i64,
        change: impl FnOnce(&mut State) -> T,
    ) -> (T, Result<(), Answer>) {
        let _keeping = self.keeping.lock().unwrap_or_else(PoisonError::into_inner);
        let (result, unkept) = {
            let mut memory = self.memory();
            let before = memory.state.clone();
            let result = change(&mut memory.state);
            memory.unkept |= memory.state != before;
            (result, memory.unkept.then(|| memory.state.clone()))
        };
        let Some(state) = unkept else {
            return (result, Ok(()));
        };
        if let Err(error) = self.cache.keep_state(&state, now) {
            self.journal.lock().say(
                Priority::Error,
                &FORECASTS_STATE_NOT_KEPT,
                format_args!("the state could not be kept: {}", said(&error)),
            );
            return (result, Err(Answer::Unavailable(Cause::State)));
        }
        let mut memory = self.memory();
        memory.unkept = memory.state != state;
        (result, Ok(()))
    }

    /// The forecast of `cell` for `uid`: the one held for `uid` where it is
    /// current, its file marked asked, or a request's own. The one held is
    /// given without its file marked where MET cannot be asked, so that a
    /// file's day begins anew only with a request or within six hours of
    /// one, which bounds the files held by the requests the hour allows.
    /// Its file is marked only where it was last marked at least
    /// [`SHORTEST`] before -- or after, by a clock since set back -- so
    /// that a caller asking in a loop writes nothing: the day it is kept
    /// for ends less than a minute early. A caller of no account is
    /// `TooMany`, and nothing is written: nothing held could keep its
    /// requests to MET's `Expires`, so its share of them is none.
    fn forecast(&self, cell: &Cell, uid: u32) -> Answer {
        if !self.cache.holds(uid) {
            self.journal.lock().say(
                Priority::Notice,
                &FORECASTS_FETCH_REFUSED,
                "not fetched, as its caller has no account of the machine's",
            );
            return Answer::TooMany;
        }
        let _boarded = self.boarded(uid, cell);
        let now = (self.clock)();
        let (held, asked) = self.own(uid, cell, now).unzip();
        let own = held
            .as_ref()
            .map(|kept| Answer::Forecast(kept.forecast.clone()));
        if let Some(kept) = &held
            && current(kept.forecast.expires, now)
        {
            let marked_lately =
                asked.is_some_and(|asked| now.abs_diff(asked) < SHORTEST.unsigned_abs());
            if !marked_lately && let Err(error) = self.cache.asked(uid, cell, now) {
                self.journal.lock().say(
                    Priority::Warning,
                    &FORECASTS_FORECAST_NOT_WRITTEN,
                    format_args!(
                        "the forecast held could not be marked asked: {}",
                        said(&error)
                    ),
                );
            }
            return Answer::Forecast(kept.forecast.clone());
        }
        let (fetching, kept) = self.changed(now, |state| self.fetching(state, cell, uid, now));
        if let Err(refused) = kept.and(fetching) {
            return own.unwrap_or(refused);
        }
        let fetch = self.fetcher.fetch(
            cell,
            held.as_ref().and_then(|kept| kept.modified.as_deref()),
            now,
        );
        self.settled(cell, uid, held, fetch)
            .unwrap_or_else(|refused| own.unwrap_or(refused))
    }

    /// The hour's list and the waits an hour past at `now` dropped.
    ///
    /// A moment kept further ahead of `now` than it can be -- a cell asked
    /// after now, a wait or MET's pause ending later than the longest one
    /// begun now would -- is of a clock since set back, and is dropped, so
    /// that a step of the clock stretches nothing by its size.
    fn pruned(state: &mut State, now: i64) {
        let within_the_hour = |at: i64| (0..HOUR).contains(&now.saturating_sub(at));
        state.fetched.retain(|asked| within_the_hour(asked.at));
        state.waits.retain(|wait| {
            now.saturating_sub(wait.until) < HOUR
                && wait.until.saturating_sub(now) <= LONGEST_LIFETIME
        });
        if state
            .backoff
            .is_some_and(|backoff| backoff.until.saturating_sub(now) > REFUSED_FOR)
        {
            state.backoff = None;
        }
        if state
            .closed_until
            .is_some_and(|until| !(1..=HOUR).contains(&until.saturating_sub(now)))
        {
            state.closed_until = None;
        }
    }

    /// Whether `cell` may be asked of MET for `uid` at `now`, counted in
    /// `state` where it may: `Unavailable` in the hour after a start found
    /// no state that reads, while MET asks to wait, or while `uid`'s last
    /// failure of the cell does; `TooMany` where `uid` was asked
    /// [`CELLS_A_USER_AN_HOUR`] other cells this hour, or the machine
    /// [`CELLS_AN_HOUR`].
    fn fetching(&self, state: &mut State, cell: &Cell, uid: u32, now: i64) -> Result<(), Answer> {
        Self::pruned(state, now);
        if state.closed_until.is_some() {
            return Err(Answer::Unavailable(Cause::State));
        }
        if let Some(backoff) = state.backoff
            && now < backoff.until
        {
            return Err(Answer::Unavailable(cause_of(backoff.status)));
        }
        if let Some(wait) = state
            .waits
            .iter()
            .find(|wait| wait.cell == *cell && wait.uid == uid)
            && now < wait.until
        {
            return Err(Answer::Unavailable(wait.cause));
        }
        let listed = state
            .fetched
            .iter()
            .position(|asked| asked.cell == *cell && asked.uid == uid);
        if let Some(index) = listed {
            state.fetched.remove(index);
        } else if state
            .fetched
            .iter()
            .filter(|asked| asked.uid == uid)
            .count()
            >= CELLS_A_USER_AN_HOUR
        {
            self.journal.lock().say(
                Priority::Notice,
                &FORECASTS_FETCH_REFUSED,
                format_args!(
                    "not fetched, as {CELLS_A_USER_AN_HOUR} cells were for its caller this hour"
                ),
            );
            return Err(Answer::TooMany);
        } else if state.fetched.len() >= CELLS_AN_HOUR {
            self.journal.lock().say(
                Priority::Notice,
                &FORECASTS_FETCH_REFUSED,
                format_args!("not fetched, as {CELLS_AN_HOUR} cells were this hour"),
            );
            return Err(Answer::TooMany);
        }
        state.fetched.push(Asked {
            cell: *cell,
            uid,
            at: now,
        });
        Ok(())
    }

    /// What `fetch`, MET's answer for `cell` asked for `uid`, is answered
    /// with -- `held` what was held for `uid` before -- kept, and said: a
    /// failure is the answer to give where the caller has nothing held.
    fn settled(
        &self,
        cell: &Cell,
        uid: u32,
        held: Option<Kept>,
        fetch: Fetch,
    ) -> Result<Answer, Answer> {
        let now = (self.clock)();
        let lifetime = lifetime(fetch.expires.as_deref(), fetch.date.as_deref(), now);
        match fetch.outcome {
            Ok(Fetched::Forecast {
                answer,
                modified,
                deprecated,
            }) => {
                let status = if deprecated {
                    self.deprecated(now);
                    203
                } else {
                    200
                };
                self.journal.lock().say(
                    Priority::Info,
                    &FORECASTS_FETCHED,
                    format_args!("MET answered {status}, a forecast current for {lifetime} s"),
                );
                let kept = Kept {
                    forecast: answer.forecast(cell, now, now + lifetime),
                    modified,
                };
                Ok(self.renewed(uid, cell, kept, now))
            }
            Ok(Fetched::Unchanged) => {
                let Some(mut kept) = held else {
                    let wait = self.waiting(uid, cell, Cause::Malformed, lifetime, now);
                    self.journal.lock().say(
                        Priority::Warning,
                        &FORECASTS_NOT_FETCHED,
                        format_args!(
                            "MET answered 304, unchanged, and nothing was held; it is \
                             asked again in {wait} s"
                        ),
                    );
                    return Err(Answer::Unavailable(Cause::Malformed));
                };
                kept.forecast.expires = now + lifetime;
                kept.forecast.fetched = now;
                self.journal.lock().say(
                    Priority::Info,
                    &FORECASTS_FETCHED,
                    format_args!("MET answered 304, the forecast held current for {lifetime} s"),
                );
                Ok(self.renewed(uid, cell, kept, now))
            }
            Ok(Fetched::Throttled) => {
                self.backed_off(429, THROTTLED_FOR, now);
                Err(Answer::Unavailable(Cause::Throttled))
            }
            Ok(Fetched::Refused) => {
                self.backed_off(403, REFUSED_FOR, now);
                Err(Answer::Unavailable(Cause::Refused))
            }
            Err(error) => {
                let cause = error.cause();
                let wait = self.waiting(uid, cell, cause, lifetime, now);
                self.journal.lock().say(
                    Priority::Warning,
                    &FORECASTS_NOT_FETCHED,
                    format_args!(
                        "the forecast could not be fetched, and is asked again in {wait} \
                         s: {}",
                        said(&error)
                    ),
                );
                Err(Answer::Unavailable(cause))
            }
        }
    }

    /// `kept`, MET's forecast for `cell` as of `now`, held for `uid`, and
    /// `uid`'s wait of the cell after a failure lifted: the answer it is.
    fn renewed(&self, uid: u32, cell: &Cell, kept: Kept, now: i64) -> Answer {
        if let Err(error) = self.cache.keep(uid, cell, &kept, now) {
            self.journal.lock().say(
                Priority::Error,
                &FORECASTS_FORECAST_NOT_WRITTEN,
                format_args!("the forecast could not be kept: {}", said(&error)),
            );
        }
        let _ = self.changed(now, |state| {
            state
                .waits
                .retain(|wait| wait.cell != *cell || wait.uid != uid);
        });
        Answer::Forecast(kept.forecast)
    }

    /// `uid`'s `cell` not asked again for a while after a failure for
    /// `cause` at `now`, its answer current for `lifetime`: how long, in
    /// seconds.
    fn waiting(&self, uid: u32, cell: &Cell, cause: Cause, lifetime: i64, now: i64) -> i64 {
        let (seconds, _) = self.changed(now, |state| {
            let of = |wait: &Wait| wait.cell == *cell && wait.uid == uid;
            let failures = state
                .waits
                .iter()
                .find(|wait| of(wait))
                .map_or(0, |wait| wait.failures);
            state.waits.retain(|wait| !of(wait));
            let (failures, seconds) = if cause == Cause::Network {
                let failures = failures.saturating_add(1);
                (failures, waited(failures))
            } else {
                (failures, lifetime)
            };
            // Never full while the hour's bound holds -- a wait lives at
            // most seven hours after its request, and the hour allows 60
            // requests (`the_waits_of_seven_hours_of_requests_fit`) -- and
            // full, the wait that ends soonest of the others makes room, so
            // that the state stays one that reads.
            if state.waits.len() >= ENTRIES
                && let Some(soonest) =
                    (0..state.waits.len()).min_by_key(|index| (state.waits[*index].until, *index))
            {
                state.waits.remove(soonest);
            }
            state.waits.push(Wait {
                cell: *cell,
                uid,
                until: now + seconds,
                failures,
                cause,
            });
            seconds
        });
        seconds
    }

    /// No request for `seconds` after MET answered `status`, kept and said
    /// from the line that calls it.
    #[track_caller]
    fn backed_off(&self, status: u16, seconds: i64, now: i64) {
        let _ = self.changed(now, |state| {
            state.backoff = Some(Backoff {
                status,
                until: now + seconds,
            });
        });
        self.journal.lock().say(
            Priority::Warning,
            &FORECASTS_MET_PAUSED,
            format_args!("MET answered {status}, and is asked nothing for {seconds} s"),
        );
    }

    /// MET's product deprecated, said once a day.
    fn deprecated(&self, now: i64) {
        let (due, _) = self.changed(now, |state| {
            let due = state
                .deprecation_said
                .is_none_or(|said| now.saturating_sub(said) >= DEPRECATION_SAID_EVERY);
            if due {
                state.deprecation_said = Some(now);
            }
            due
        });
        if due {
            self.journal.lock().say(
                Priority::Warning,
                &FORECASTS_PRODUCT_DEPRECATED,
                "MET answered 203: locationforecast 2.0 is deprecated, and the service is to \
                 move to its successor",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::{Arc, mpsc};

    use atomos_forecasts_interface::forecast::Forecast;
    use atomos_forecasts_interface::reply::Cause;
    use atomos_journal::entry::Entry;
    use atomos_journal::message::Message;
    use atomos_journal::message::forecasts::{
        FORECASTS_CACHE_NOT_SWEPT, FORECASTS_FETCH_REFUSED, FORECASTS_NOT_FETCHED,
    };
    use atomos_journal::message::journal::ACCEPTING_AGAIN;
    use atomos_journal::{Priority, Recorded, Recording, Sending};
    use atomos_testkit::published::{Document, Published};
    use atomos_testkit::timeout::Timeout;

    use super::{
        Answer, CELLS_AN_HOUR, HOUR, Journal, LIFETIME, LONGEST_LIFETIME, REFUSED_FOR, SHORTEST,
        Service, lifetime, waited,
    };
    use crate::accounts::Accounts;
    use crate::cache::Cache;
    use crate::cell::Cell;
    use crate::fetch::{Fetch, Fetched, Fetcher};
    use crate::interface::Request;
    use crate::state::{Asked, Backoff, ENTRIES, State, Wait};

    /// A moment of the tests', in seconds since 1970.
    const NOW: i64 = 1_797_816_664;

    /// What a service's journal said, read back by the messages'
    /// identities: heard as it was said, on whichever thread, and kept, so
    /// that each read is everything said so far.
    struct Said {
        /// The end a service's journal sends its entries to.
        sender: mpsc::Sender<Recorded>,
        /// Where the test hears them.
        heard: mpsc::Receiver<Recorded>,
        /// What was heard so far.
        kept: RefCell<Recording>,
    }

    impl Default for Said {
        fn default() -> Self {
            let (sender, heard) = mpsc::channel();
            Self {
                sender,
                heard,
                kept: RefCell::default(),
            }
        }
    }

    impl Said {
        /// A journal that says here.
        fn sending(&self) -> Sending {
            Sending(self.sender.clone())
        }

        /// What was said so far.
        fn recording(&self) -> Recording {
            let mut kept = self.kept.borrow_mut();
            kept.entries.extend(self.heard.try_iter());
            kept.clone()
        }

        /// The texts of the entries of `message` said, each asserted said
        /// at `priority`.
        fn texts(&self, message: &Message, priority: Priority) -> Vec<String> {
            self.recording()
                .of(message)
                .into_iter()
                .map(|entry| {
                    assert_eq!(entry.priority, priority, "{entry:?}");
                    entry.text.clone()
                })
                .collect()
        }
    }

    /// The service's journal names itself, and nothing it holds.
    #[test]
    fn the_journal_is_debugged_by_its_name() {
        assert_eq!(
            format!("{:?}", Journal::new(Recording::default())),
            "Journal"
        );
    }

    /// The service's journal handed as atomos-journal's says an entry at
    /// its priority, from the line that made it.
    #[test]
    fn an_entry_handed_on_is_said_from_its_own_line() {
        let said = Said::default();
        let mut journal = Journal::new(said.sending());
        let entry = Entry::new(
            Priority::Warning,
            &ACCEPTING_AGAIN,
            "its socket: accepting again",
        );
        atomos_journal::Journal::record(&mut journal, &entry);
        let recording = said.recording();
        let heard: Vec<_> = recording
            .of(&ACCEPTING_AGAIN)
            .into_iter()
            .map(|heard| {
                (
                    heard.priority,
                    heard.text.as_str(),
                    heard.line,
                    heard.file.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            heard,
            [(
                Priority::Warning,
                "its socket: accepting again",
                entry.place.line(),
                entry.place.file(),
            )]
        );
    }

    /// A service of the cache in `directory`, asking `fetcher`, at
    /// [`NOW`].
    fn service(directory: &std::path::Path, fetcher: Fetcher, said: &Said) -> Service {
        Service::new(
            Cache::new(
                directory.to_owned(),
                Accounts::read("user:x:1000:1000::/:/bin/sh\nother:x:2000:2000::/:/bin/sh\n"),
            ),
            fetcher,
            Arc::new(|| NOW),
            Journal::new(said.sending()),
        )
    }

    /// A fetcher that reaches nothing: its address's host is none the
    /// forecasts' policy reaches.
    fn nowhere() -> Fetcher {
        Fetcher::new(
            atomos_https::Client::new(atomos_http_agent::policy::FORECASTS),
            "https://localhost:1",
        )
    }

    fn oslo() -> Cell {
        Cell::of(59.91, 10.75).expect("a cell")
    }

    /// The `index`-th of many cells.
    fn cell(index: usize) -> Cell {
        Cell::of(f64::from(u32::try_from(index).expect("a count")) * 0.1, 0.0).expect("a cell")
    }

    #[test]
    fn a_304_with_nothing_held_is_no_forecast_waits_its_lifetime_and_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let said = Said::default();
        let service = service(directory.path(), nowhere(), &said);
        assert!(format!("{service:?}").starts_with("Service { cache: Cache"));
        let unchanged = Fetch {
            expires: None,
            date: None,
            outcome: Ok(Fetched::Unchanged),
        };
        assert_eq!(
            service.settled(&oslo(), 1_000, None, unchanged),
            Err(Answer::Unavailable(Cause::Malformed))
        );
        assert_eq!(said.recording().said(), [FORECASTS_NOT_FETCHED.name]);
        // Its wait: the answer's lifetime, half an hour where MET gave none.
        let texts = said.texts(&FORECASTS_NOT_FETCHED, Priority::Warning);
        assert!(texts[0].ends_with(" 1800 s"), "{texts:?}");
        let state = Cache::new(
            directory.path().to_owned(),
            Accounts::read("user:x:1000:1000::/:/bin/sh\nother:x:2000:2000::/:/bin/sh\n"),
        )
        .state()
        .expect("the state");
        assert_eq!(
            state.waits,
            [Wait {
                cell: oslo(),
                uid: 1_000,
                until: NOW + LIFETIME,
                failures: 0,
                cause: Cause::Malformed,
            }]
        );
    }

    #[test]
    fn a_cache_that_cannot_be_swept_is_said_and_the_service_serves_on() {
        let directory = tempfile::tempdir().expect("a directory");
        let said = Said::default();
        let gone = directory.path().join("gone");
        let unswept = service(&gone, nowhere(), &said);
        assert_eq!(said.recording().said(), [FORECASTS_CACHE_NOT_SWEPT.name]);
        // Said with its cause: the directory, and the kind of the fault.
        let texts = said.texts(&FORECASTS_CACHE_NOT_SWEPT, Priority::Error);
        assert!(
            texts[0]
                .ends_with(": the cache directory could not be read or written: entity not found"),
            "{texts:?}"
        );
        assert_eq!(
            unswept.answer(Request::Held(oslo()), 1_000),
            Answer::NotHeld
        );
        // An entry it cannot sweep is said, and the rest is swept.
        let said = Said::default();
        std::fs::create_dir(directory.path().join(format!(
            "{}00000000000000a1",
            atomos_syscall_process::replacement::STAGING_PREFIX
        )))
        .expect("a directory");
        let _ = service(directory.path(), nowhere(), &said);
        assert_eq!(said.recording().said(), [FORECASTS_CACHE_NOT_SWEPT.name]);
        let texts = said.texts(&FORECASTS_CACHE_NOT_SWEPT, Priority::Error);
        assert!(
            texts[0]
                .ends_with(": a file being written could not be read or written: is a directory"),
            "{texts:?}"
        );
    }

    #[test]
    fn a_pause_of_met_s_further_ahead_than_any_is_of_a_clock_set_back_and_over() {
        let paused = |until: i64| {
            let mut state = State {
                backoff: Some(Backoff { status: 403, until }),
                ..State::default()
            };
            Service::pruned(&mut state, NOW);
            state.backoff.is_some()
        };
        assert!(paused(NOW + REFUSED_FOR));
        assert!(!paused(NOW + REFUSED_FOR + 1));
    }

    #[test]
    fn each_answer_is_its_reply() {
        for (answer, error) in [
            (Answer::Forecast(Forecast::default()), None),
            (Answer::NotHeld, Some("de.ts13.atomos.Forecasts.NotHeld")),
            (
                Answer::Unavailable(Cause::Throttled),
                Some("de.ts13.atomos.Forecasts.Unavailable"),
            ),
            (Answer::TooMany, Some("de.ts13.atomos.Forecasts.TooMany")),
        ] {
            assert_eq!(answer.reply().error.as_deref(), error, "{answer:?}");
        }
        assert_eq!(
            Answer::Unavailable(Cause::Throttled).reply().parameters["cause"],
            "throttled"
        );
    }

    #[test]
    fn a_lifetime_is_expires_less_date_whatever_the_machine_s_clock_says() {
        let date = "Mon, 21 Dec 2026 01:07:13 GMT";
        let expires = "Mon, 21 Dec 2026 01:37:13 GMT";
        // MET's Date, and a clock an hour fast, or two hours slow: half an
        // hour from now, each.
        for now in [1_797_815_233, 1_797_815_233 + 3_600, 1_797_815_233 - 7_200] {
            assert_eq!(lifetime(Some(expires), Some(date), now), 1_800, "{now}");
        }
        // No Date, or one that does not read: from now.
        assert_eq!(lifetime(Some(expires), None, 1_797_816_133), 900);
        assert_eq!(lifetime(Some(expires), Some("today"), 1_797_816_133), 900);
        // No Expires: the half hour of the service's own.
        assert_eq!(lifetime(None, Some(date), NOW), LIFETIME);
        // An Expires of 0, one that does not read, one before Date: none,
        // and the shortest.
        for expired in ["0", "soon", "Mon, 21 Dec 2026 01:07:12 GMT"] {
            assert_eq!(
                lifetime(Some(expired), Some(date), NOW),
                SHORTEST,
                "{expired}"
            );
        }
        // A year: six hours at most.
        assert_eq!(
            lifetime(Some("Tue, 21 Dec 2027 01:07:13 GMT"), Some(date), NOW),
            LONGEST_LIFETIME
        );
        assert_eq!(
            lifetime(
                Some("Fri, 31 Dec 9999 23:59:59 GMT"),
                Some("Thu, 01 Jan 1970 00:00:00 GMT"),
                NOW
            ),
            LONGEST_LIFETIME
        );
    }

    #[test]
    fn a_failure_waits_a_minute_doubled_each_time_up_to_half_an_hour() {
        let waits: Vec<i64> = (1..=8).map(waited).collect();
        assert_eq!(waits, [60, 120, 240, 480, 960, 1_800, 1_800, 1_800]);
        assert_eq!(waited(u32::MAX), LIFETIME);
        assert_eq!(waited(0), SHORTEST);
    }

    #[test]
    fn the_hour_s_list_of_cells_asked_is_bounded_and_past_it_too_many() {
        let directory = tempfile::tempdir().expect("a directory");
        let said = Said::default();
        let service = service(directory.path(), nowhere(), &said);
        // Two users, each asked for thirty cells: the hour's list full.
        let mut state = State {
            fetched: (0..CELLS_AN_HOUR)
                .map(|index| Asked {
                    cell: cell(index % 30),
                    uid: u32::try_from(index / 30).expect("a user"),
                    at: NOW,
                })
                .collect(),
            ..State::default()
        };
        assert_eq!(
            service.fetching(&mut state, &oslo(), 99, NOW),
            Err(Answer::TooMany)
        );
        assert_eq!(state.fetched.len(), CELLS_AN_HOUR);
        assert_eq!(said.recording().said(), [FORECASTS_FETCH_REFUSED.name]);
        // Said with the bound it met: the machine's, not the caller's.
        let texts = said.texts(&FORECASTS_FETCH_REFUSED, Priority::Notice);
        assert!(
            texts[0].contains(&format!(" {CELLS_AN_HOUR} cells ")),
            "{texts:?}"
        );
        // A user's cell asked before is asked again, its moment the
        // latest; another user's is not the user's.
        assert_eq!(service.fetching(&mut state, &cell(0), 0, NOW + 1), Ok(()));
        assert_eq!(state.fetched.len(), CELLS_AN_HOUR);
        assert_eq!(
            state.fetched.last(),
            Some(&Asked {
                cell: cell(0),
                uid: 0,
                at: NOW + 1
            })
        );
        assert_eq!(
            service.fetching(&mut state, &cell(0), 2, NOW + 1),
            Err(Answer::TooMany)
        );
    }

    #[test]
    fn the_waits_of_seven_hours_of_requests_fit() {
        // A wait ends at most the longest lifetime after its request, and
        // is kept an hour after it ends: seven hours of the hour's
        // requests, each its own user's cell, fit in the state's list, so
        // that no person's wait is ever taken for another's.
        let hours = usize::try_from((LONGEST_LIFETIME + HOUR) / HOUR).expect("hours");
        assert_eq!(hours, 7);
        assert!(CELLS_AN_HOUR * hours <= ENTRIES);
    }

    #[test]
    fn waits_past_the_bound_lose_the_soonest_over() {
        let directory = tempfile::tempdir().expect("a directory");
        let said = Said::default();
        let cache = Cache::new(
            directory.path().to_owned(),
            Accounts::read("user:x:1000:1000::/:/bin/sh\nother:x:2000:2000::/:/bin/sh\n"),
        );
        let full = State {
            waits: (0..ENTRIES)
                .map(|index| Wait {
                    cell: cell(index),
                    uid: 1_000,
                    until: NOW + 100 + i64::try_from(index).expect("a count"),
                    failures: 1,
                    cause: Cause::Network,
                })
                .collect(),
            ..State::default()
        };
        cache.keep_state(&full, NOW).expect("kept");
        let service = service(directory.path(), nowhere(), &said);
        assert_eq!(
            service.waiting(2_000, &oslo(), Cause::Network, LIFETIME, NOW),
            60
        );
        let waits = cache.state().expect("the state").waits;
        assert_eq!(waits.len(), ENTRIES);
        // The first, which ended soonest, is gone; the new one is last.
        assert!(waits.iter().all(|wait| wait.cell != cell(0)));
        assert_eq!(
            waits.last().map(|wait| (wait.uid, wait.cell)),
            Some((2_000, oslo()))
        );
        // A second failure of the same user's cell doubles its wait; the
        // same cell's first failure for another user does not.
        assert_eq!(
            service.waiting(2_000, &oslo(), Cause::Network, LIFETIME, NOW),
            120
        );
        assert_eq!(
            service.waiting(3_000, &oslo(), Cause::Network, LIFETIME, NOW),
            60
        );
    }

    #[test]
    fn calls_of_one_user_for_one_cell_at_once_make_one_request_and_another_user_s_its_own() {
        let published = Published::start();
        let path = "/weatherapi/locationforecast/2.0/complete";
        published.publish(
            &format!("{path}?{}", oslo().query()),
            Document {
                status: Some(500),
                ..Document::default()
            },
        );
        let directory = tempfile::tempdir().expect("a directory");
        let said = Said::default();
        let url = published.url(path);
        let fetcher = Fetcher::new(
            atomos_https::Client::trusting_only(
                atomos_http_agent::policy::FORECASTS,
                published.pem(),
            )
            .expect("a client")
            .reaching(&url),
            &url,
        );
        let service = Arc::new(service(directory.path(), fetcher, &said));
        // The publisher answers its connections one at a time: one that
        // never finishes its handshake holds the first request until it is
        // closed.
        let port = published
            .url("")
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .expect("a port");
        let holding = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connected");
        // Eight callers, four of each of two users.
        let users = [1_000, 2_000];
        let callers: Vec<_> = (0..8)
            .map(|index| {
                let service = Arc::clone(&service);
                let uid = users[index % 2];
                std::thread::spawn(move || service.answer(Request::Forecast(oslo()), uid))
            })
            .collect();
        // The map holds each user's flight once, and each caller waiting
        // for it once more.
        let waiting = |uid: u32| {
            service
                .flights()
                .get(&(uid, oslo()))
                .map_or(0, |flight| Arc::strong_count(flight) - 1)
        };
        let deadline = std::time::Instant::now() + Timeout::Answer.duration();
        while users.iter().any(|uid| waiting(*uid) < 3) {
            assert!(
                std::time::Instant::now() < deadline,
                "the callers never waited"
            );
            std::thread::yield_now();
        }
        drop(holding);
        for caller in callers {
            assert_eq!(
                caller.join().expect("answered"),
                Answer::Unavailable(Cause::Network)
            );
        }
        // One request a user: those that waited found their user's wait
        // after it, and no user's caller was answered from the other's.
        assert_eq!(published.heard().len(), 2);
        assert!(users.iter().all(|uid| waiting(*uid) == 0));
        assert!(service.flights().is_empty());
    }
}
