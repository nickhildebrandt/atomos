// SPDX-License-Identifier: Apache-2.0

//! What the service answers, and when it asks MET Norway (decision 0206,
//! point 4) -- the policy between the calls, the cache and the fetcher.
//! Every call is answered for the user whose program made it, by the
//! number the kernel gives its socket's peer.
//!
//! - **A forecast is told to the users who asked for it.** `Held` gives
//!   the forecast held for the cell -- however old within
//!   [`crate::cache::OLDEST`] -- only to a user whose program asked for it
//!   with `Forecast`; to any other it is `NotHeld`, so that no user learns
//!   which places, and when, another asked for. Who asked is known in
//!   memory -- read from the cells' files at the start and kept in step
//!   with every write of one -- so that `Held` for a user who did not ask
//!   opens no file and writes nothing: neither its answer, nor its time,
//!   nor any trace on the disk tells whether anyone else asked. `Held`
//!   never fetches, counts like `Forecast` against the caller's cells of
//!   the hour, and takes no lock a request or a write holds: it reads a
//!   file a request replaces whole.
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
//! - **A cell whose request failed is not asked again at once**: after a
//!   failure of the network or a status MET should not answer, [`SHORTEST`],
//!   doubled with each failure in a row up to [`LIFETIME`]; after an answer
//!   that is no forecast, its own lifetime. Kept in the state, so that a
//!   start of the service does not lift it.
//! - **MET's requests to wait are kept**: a 429 stops every request for
//!   [`THROTTLED_FOR`], a 403 for [`REFUSED_FOR`], in the same state.
//! - **At most [`CELLS_AN_HOUR`] distinct cells are asked of MET in a
//!   rolling hour**, and at most [`CELLS_A_USER_AN_HOUR`] distinct cells
//!   given to one user, from MET or from what is held: one more is
//!   `TooMany`, so that no program on the machine makes the service a
//!   scanner of MET's grid, or of what others asked. A cell is counted
//!   before the request is made.
//! - **The limits fail closed.** The state they are judged by is in
//!   memory, read at the start; the file keeps it for the next start. A
//!   change of it a call makes before it asks MET is kept before MET is
//!   asked, and where it cannot be kept the call is `Unavailable` with the
//!   cause `state`. A start that finds the state kept unreadable gives no
//!   cell and asks MET nothing for an hour -- the longest the hour's lists
//!   and MET's longest pause remember -- and keeps that, so that no start
//!   until then lifts it; never a state of nothing. `Held`'s counts are
//!   kept with the next write, at the latest at the end of the run.
//! - **Concurrent calls for one cell make one request**: the first asks;
//!   the others wait for it to land and are then answered from what it
//!   left.
//! - A failure with a forecast the caller asked for held answers with the
//!   held one, whose `expires` in the past says it is not current; with
//!   none, it is `Unavailable` with its cause. A 203 -- MET's product
//!   deprecated -- is read and said to the journal once a day.
//!
//! Each fetch's outcome is said to the journal with its status, and with
//! no cell and no user, so that the journal is no history of the places
//! asked for; a cell's file that cannot be read or written is said with
//! its path, which names the cell, as a failure of the disk an operator is
//! to find.

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use atomos_error::said;
use atomos_journal::Priority;
use atomos_varlink::message::Reply;

use crate::cache::{Asker, CELLS, Kept, Store};
use crate::cell::Cell;
use crate::fetch::{Fetch, Fetched, Fetcher};
use crate::forecast::Forecast;
use crate::interface::{self, Cause, Request};
use crate::journal::Journal;
use crate::state::{Asked, Backoff, State, Wait};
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

/// The most distinct cells asked of MET in a rolling hour.
pub const CELLS_AN_HOUR: usize = 60;

/// The most distinct cells given to one user in a rolling hour.
pub const CELLS_A_USER_AN_HOUR: usize = 40;

/// An hour, in seconds.
const HOUR: i64 = 3_600;

/// How often a deprecated product is said, in seconds: once a day.
const DEPRECATION_SAID_EVERY: i64 = 86_400;

/// Now, in seconds since 1970.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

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
    /// Nothing held for the cell that may be told to the caller.
    NotHeld,
    /// Nothing held, and nothing fetched, for a cause.
    Unavailable(Cause),
    /// No more cells fetched this hour, or given to the caller.
    TooMany,
}

impl Answer {
    /// The reply it is.
    #[must_use]
    pub fn reply(&self) -> Reply {
        match self {
            Self::Forecast(forecast) => interface::forecast(forecast),
            Self::NotHeld => interface::not_held(),
            Self::Unavailable(cause) => interface::unavailable(*cause),
            Self::TooMany => interface::too_many(),
        }
    }
}

/// One request for a cell in flight: those waiting for it hold it too.
#[derive(Debug)]
struct Flight;

/// A cell boarded: the one call that may ask MET for it and write its
/// file, until this is dropped.
struct Boarded<'a> {
    service: &'a Service,
    cell: Cell,
}

impl Drop for Boarded<'_> {
    fn drop(&mut self) {
        self.service.flights().remove(&self.cell);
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
    /// The users each cell's file names, as its last write left them.
    askers: BTreeMap<Cell, Vec<Asker>>,
}

/// The service.
pub struct Service {
    cache: Box<dyn Store>,
    fetcher: Fetcher,
    clock: Clock,
    journal: Journal,
    /// The requests in flight, by cell: held for a moment at a time,
    /// never while a file is written.
    flights: Mutex<BTreeMap<Cell, Arc<Flight>>>,
    /// Told whenever a request landed.
    landed: Condvar,
    /// The state and who asked for each cell.
    memory: Mutex<Memory>,
    /// The lock the state is changed and written under: one write at a
    /// time, in the order of the changes, never one a `Held` waits for.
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
    /// does in `journal`, started: what is kept of the users who asked cut
    /// to what is still needed at the clock's moment -- the cells' askers
    /// no longer named ([`crate::cache::ASKED_FOR`]) and the state's lists
    /// of the hour past dropped -- and the state and who asked for each
    /// cell read into memory. So nothing of a user outlives its need by
    /// more than the time between two starts, which the hourly timer
    /// bounds.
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

    /// The start's sweep, and the state and the askers read into memory: a
    /// state that does not read closes the service for an hour.
    fn started(&self) {
        let now = (self.clock)();
        let askers = match self.cache.forget(now) {
            Ok(swept) => {
                if swept.forgotten > 0 {
                    self.journal.say(
                        Priority::Info,
                        format!(
                            "users who last asked a day ago or longer were forgotten: {} files \
                             written again",
                            swept.forgotten
                        ),
                    );
                }
                for error in swept.failed {
                    self.journal.say(
                        Priority::Error,
                        format!("a file could not be swept: {}", said(&error)),
                    );
                }
                swept.askers
            }
            Err(error) => {
                self.journal.say(
                    Priority::Error,
                    format!(
                        "the users who asked could not be forgotten: {}",
                        said(&error)
                    ),
                );
                BTreeMap::new()
            }
        };
        let (state, unkept) = match self.cache.state() {
            Ok(state) => (state, false),
            Err(error) => {
                self.journal.say(
                    Priority::Error,
                    format!(
                        "the state kept could not be read, so for an hour no cell is given and \
                         MET is asked nothing: {}",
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
        *self.memory() = Memory {
            state,
            unkept,
            askers,
        };
        let _ = self.changed(now, |state| Self::pruned(state, now));
    }

    /// The state kept where a change of it is not yet: what the end of a
    /// run does, so that the counts of `Held`, which writes nothing of its
    /// own, reach the next start.
    pub fn stopped(&self) {
        let now = (self.clock)();
        let _ = self.changed(now, |_| ());
    }

    /// The lock of what is held in memory.
    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The lock of the requests in flight.
    fn flights(&self) -> MutexGuard<'_, BTreeMap<Cell, Arc<Flight>>> {
        self.flights.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The answer to `request` for the user `uid`.
    pub fn answer(&self, request: Request, uid: u32) -> Answer {
        match request {
            Request::Held(cell) => self.held_for(&cell, uid),
            Request::Forecast(cell) => self.forecast(&cell, uid),
        }
    }

    /// The forecast held for `cell`, where `uid` asked for it: counted
    /// against the cells `uid` is given in the hour, in memory, and asked
    /// of the memory of who asked first, so that for a caller who did not
    /// ask no file is opened and nothing is written.
    fn held_for(&self, cell: &Cell, uid: u32) -> Answer {
        let now = (self.clock)();
        {
            let mut memory = self.memory();
            if let Err(refused) = self.given(&mut memory.state, cell, uid, now) {
                return refused;
            }
            memory.unkept = true;
            let named = memory.askers.get(cell).is_some_and(|askers| {
                askers
                    .iter()
                    .any(|asker| asker.uid == uid && asker.named(now))
            });
            if !named {
                return Answer::NotHeld;
            }
        }
        match self.cache.peek(cell, now) {
            Ok(Some(kept)) if kept.asked_by(uid, now) => Answer::Forecast(kept.forecast),
            Ok(_) => Answer::NotHeld,
            Err(error) => {
                self.journal.say(
                    Priority::Warning,
                    format!("the forecast held could not be read: {}", said(&error)),
                );
                Answer::NotHeld
            }
        }
    }

    /// `cell` boarded, once no other call has it.
    fn boarded(&self, cell: &Cell) -> Boarded<'_> {
        let mut flights = self.flights();
        while let Some(flight) = flights.get(cell).cloned() {
            while flights
                .get(cell)
                .is_some_and(|boarded| Arc::ptr_eq(boarded, &flight))
            {
                flights = self
                    .landed
                    .wait(flights)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }
        flights.insert(*cell, Arc::new(Flight));
        Boarded {
            service: self,
            cell: *cell,
        }
    }

    /// The forecast held for `cell` at `now`: none where a file does not
    /// read, which is said. Where none is, nobody is known to have asked
    /// for it.
    fn held(&self, cell: &Cell, now: i64) -> Option<Kept> {
        let held = self.cache.held(cell, now).unwrap_or_else(|error| {
            self.journal.say(
                Priority::Warning,
                format!(
                    "the forecast held could not be read, and is fetched again: {}",
                    said(&error)
                ),
            );
            None
        });
        if held.is_none() {
            self.memory().askers.remove(cell);
        }
        held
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
            self.journal.say(
                Priority::Error,
                format!("the state could not be kept: {}", said(&error)),
            );
            return (result, Err(Answer::Unavailable(Cause::State)));
        }
        let mut memory = self.memory();
        memory.unkept = memory.state != state;
        (result, Ok(()))
    }

    /// The forecast of `cell` for `uid`: the one held where it is current,
    /// or a request's own.
    fn forecast(&self, cell: &Cell, uid: u32) -> Answer {
        let _boarded = self.boarded(cell);
        let now = (self.clock)();
        let held = self.held(cell, now);
        if let Some(mut kept) = held.clone()
            && current(kept.forecast.expires, now)
        {
            if !kept.asked_by(uid, now) {
                let (given, kept) = self.changed(now, |state| self.given(state, cell, uid, now));
                if let Err(refused) = kept.and(given) {
                    return refused;
                }
            }
            // Named anew, and written, only once its last ask is a minute
            // old, so that a caller asking in a loop writes nothing.
            if !kept.asked_within(uid, now, SHORTEST) {
                kept.ask(uid, now);
                self.kept(cell, &kept, now);
            }
            return Answer::Forecast(kept.forecast);
        }
        let theirs = held
            .as_ref()
            .filter(|kept| kept.asked_by(uid, now))
            .map(|kept| Answer::Forecast(kept.forecast.clone()));
        let (fetching, kept) = self.changed(now, |state| self.fetching(state, cell, uid, now));
        if let Err(refused) = kept.and(fetching) {
            return theirs.unwrap_or(refused);
        }
        let fetch = self.fetcher.fetch(
            cell,
            held.as_ref().and_then(|kept| kept.modified.as_deref()),
            now,
        );
        self.settled(cell, uid, held, fetch)
            .unwrap_or_else(|refused| theirs.unwrap_or(refused))
    }

    /// The hour's lists and the waits an hour past at `now` dropped.
    ///
    /// A moment kept further ahead of `now` than it can be -- a cell given
    /// after now, a wait or MET's pause ending later than the longest one
    /// begun now would -- is of a clock since set back, and is dropped, so
    /// that a step of the clock stretches nothing by its size.
    fn pruned(state: &mut State, now: i64) {
        let within_the_hour = |at: i64| (0..HOUR).contains(&now.saturating_sub(at));
        state.fetched.retain(|(_, at)| within_the_hour(*at));
        state.asked.retain(|asked| within_the_hour(asked.at));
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

    /// Whether `cell` may be given to `uid` at `now`, counted in `state`
    /// where it may: `TooMany` where `uid` was given its
    /// [`CELLS_A_USER_AN_HOUR`] other cells this hour, or the hour's list
    /// is full; `Unavailable` with the cause `state` in the hour after a
    /// start found no state that reads.
    fn given(&self, state: &mut State, cell: &Cell, uid: u32, now: i64) -> Result<(), Answer> {
        Self::pruned(state, now);
        if state.closed_until.is_some() {
            return Err(Answer::Unavailable(Cause::State));
        }
        let listed = state
            .asked
            .iter()
            .position(|asked| asked.cell == *cell && asked.uid == uid);
        if let Some(index) = listed {
            state.asked.remove(index);
        } else if state.asked.iter().filter(|asked| asked.uid == uid).count()
            >= CELLS_A_USER_AN_HOUR
        {
            self.journal.say(
                Priority::Notice,
                format!(
                    "not given, as its caller was given {CELLS_A_USER_AN_HOUR} cells \
                     this hour"
                ),
            );
            return Err(Answer::TooMany);
        } else if state.asked.len() >= CELLS {
            self.journal.say(
                Priority::Notice,
                format!("not given, as {CELLS} cells were given to callers this hour"),
            );
            return Err(Answer::TooMany);
        }
        state.asked.push(Asked {
            cell: *cell,
            uid,
            at: now,
        });
        Ok(())
    }

    /// Whether `cell` may be asked of MET for `uid` at `now`, counted in
    /// `state` where it may: `TooMany` past the caller's or the hour's
    /// bound, `Unavailable` while MET or the cell's last failure asks to
    /// wait. The cell is given to the caller -- counted against its
    /// [`CELLS_A_USER_AN_HOUR`] -- before its wait is told, so that a wait,
    /// which says that someone asked the cell, is told for no more cells
    /// than a user is given in an hour (decision 0206, point 4).
    fn fetching(&self, state: &mut State, cell: &Cell, uid: u32, now: i64) -> Result<(), Answer> {
        self.given(state, cell, uid, now)?;
        if let Some(backoff) = state.backoff
            && now < backoff.until
        {
            return Err(Answer::Unavailable(cause_of(backoff.status)));
        }
        if let Some(wait) = state.waits.iter().find(|wait| wait.cell == *cell)
            && now < wait.until
        {
            return Err(Answer::Unavailable(wait.cause));
        }
        let listed = state.fetched.iter().position(|(asked, _)| asked == cell);
        if listed.is_none() && state.fetched.len() >= CELLS_AN_HOUR {
            self.journal.say(
                Priority::Notice,
                format!("not fetched, as {CELLS_AN_HOUR} cells were this hour"),
            );
            return Err(Answer::TooMany);
        }
        if let Some(index) = listed {
            state.fetched.remove(index);
        }
        state.fetched.push((*cell, now));
        Ok(())
    }

    /// What `fetch`, MET's answer for `cell` asked by `uid`, is answered
    /// with -- `held` what was held before -- kept, and said: a failure is
    /// the answer to give where the caller has nothing of its own held.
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
                self.journal.say(
                    Priority::Info,
                    format!("MET answered {status}, a forecast current for {lifetime} s"),
                );
                let mut kept = Kept {
                    forecast: answer.forecast(cell, now, now + lifetime),
                    modified,
                    askers: held.map_or_default(|held| held.askers),
                };
                kept.ask(uid, now);
                Ok(self.renewed(cell, kept, now))
            }
            Ok(Fetched::Unchanged) => {
                let Some(mut kept) = held else {
                    let wait = self.waiting(cell, Cause::Malformed, lifetime, now);
                    self.journal.say(
                        Priority::Warning,
                        format!(
                            "MET answered 304, unchanged, and nothing was held; it is \
                             asked again in {wait} s"
                        ),
                    );
                    return Err(Answer::Unavailable(Cause::Malformed));
                };
                kept.forecast.expires = now + lifetime;
                kept.forecast.fetched = now;
                kept.ask(uid, now);
                self.journal.say(
                    Priority::Info,
                    format!("MET answered 304, the forecast held current for {lifetime} s"),
                );
                Ok(self.renewed(cell, kept, now))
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
                let wait = self.waiting(cell, cause, lifetime, now);
                self.journal.say(
                    Priority::Warning,
                    format!(
                        "the forecast could not be fetched, and is asked again in {wait} \
                         s: {}",
                        said(&error)
                    ),
                );
                Err(Answer::Unavailable(cause))
            }
        }
    }

    /// `kept`, MET's forecast for `cell` as of `now`, held, and the cell's
    /// wait after a failure lifted: the answer it is.
    fn renewed(&self, cell: &Cell, kept: Kept, now: i64) -> Answer {
        self.kept(cell, &kept, now);
        let _ = self.changed(now, |state| state.waits.retain(|wait| wait.cell != *cell));
        Answer::Forecast(kept.forecast)
    }

    /// `cell` not asked again for a while after a failure for `cause` at
    /// `now`, its answer current for `lifetime`: how long, in seconds.
    fn waiting(&self, cell: &Cell, cause: Cause, lifetime: i64, now: i64) -> i64 {
        let (seconds, _) = self.changed(now, |state| {
            let failures = state
                .waits
                .iter()
                .find(|wait| wait.cell == *cell)
                .map_or(0, |wait| wait.failures);
            state.waits.retain(|wait| wait.cell != *cell);
            let (failures, seconds) = if cause == Cause::Network {
                let failures = failures.saturating_add(1);
                (failures, waited(failures))
            } else {
                (failures, lifetime)
            };
            // Full, the wait that ends soonest of the others makes room.
            if state.waits.len() >= CELLS
                && let Some(soonest) =
                    (0..state.waits.len()).min_by_key(|index| (state.waits[*index].until, *index))
            {
                state.waits.remove(soonest);
            }
            state.waits.push(Wait {
                cell: *cell,
                until: now + seconds,
                failures,
                cause,
            });
            seconds
        });
        seconds
    }

    /// `kept` held for `cell`, and who asked for it known as its file now
    /// names them, or why not said.
    fn kept(&self, cell: &Cell, kept: &Kept, now: i64) {
        match self.cache.keep(cell, kept, now) {
            Ok(()) => {
                self.memory().askers.insert(*cell, kept.askers.clone());
            }
            Err(error) => self.journal.say(
                Priority::Error,
                format!("the forecast could not be kept: {}", said(&error)),
            ),
        }
    }

    /// No request for `seconds` after MET answered `status`, kept and said.
    fn backed_off(&self, status: u16, seconds: i64, now: i64) {
        let _ = self.changed(now, |state| {
            state.backoff = Some(Backoff {
                status,
                until: now + seconds,
            });
        });
        self.journal.say(
            Priority::Warning,
            format!("MET answered {status}, and is asked nothing for {seconds} s"),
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
            self.journal.say(
                Priority::Warning,
                "MET answered 203: locationforecast 2.0 is deprecated, and the service is to \
                 move to its successor",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex, PoisonError};

    use atomos_testkit::published::{Document, Published};
    use atomos_testkit::timeout::Timeout;

    use super::{
        Answer, CELLS_A_USER_AN_HOUR, LIFETIME, LONGEST_LIFETIME, REFUSED_FOR, SHORTEST, Service,
        lifetime, waited,
    };
    use crate::cache::{CELLS, Cache};
    use crate::cell::Cell;
    use crate::fetch::{Fetch, Fetched, Fetcher, configuration};
    use crate::forecast::Forecast;
    use crate::interface::{Cause, Request};
    use crate::journal::Journal;
    use crate::state::{Asked, Backoff, State, Wait};

    /// A moment of the tests', in seconds since 1970.
    const NOW: i64 = 1_797_816_664;

    /// A writer whose bytes a test reads back.
    #[derive(Clone, Default)]
    struct Said(Arc<Mutex<Vec<u8>>>);

    impl Write for Said {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Said {
        fn lines(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
                .into_owned()
        }
    }

    /// A service of the cache in `directory`, asking `fetcher`, at
    /// [`NOW`].
    fn service(directory: &std::path::Path, fetcher: Fetcher, said: &Said) -> Service {
        Service::new(
            Cache::new(directory.to_owned()),
            fetcher,
            Arc::new(|| NOW),
            Journal::new(said.clone()),
        )
    }

    /// A fetcher that reaches nothing.
    fn nowhere() -> Fetcher {
        Fetcher::new(atomos_https::agent(configuration()), "https://localhost:1")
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
        said.clone().flush().expect("flushed");
        assert_eq!(
            said.lines(),
            "<4>atomos-forecasts: MET answered 304, unchanged, and nothing was \
             held; it is asked again in 1800 s\n"
        );
        let state = Cache::new(directory.path().to_owned())
            .state()
            .expect("the state");
        assert_eq!(
            state.waits,
            [Wait {
                cell: oslo(),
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
        assert!(
            said.lines().starts_with(&format!(
                "<3>atomos-forecasts: the users who asked could not be forgotten: {} could not be \
                 read or written",
                gone.display()
            )),
            "{}",
            said.lines()
        );
        assert_eq!(
            unswept.answer(Request::Held(oslo()), 1_000),
            Answer::NotHeld
        );
        // A file it cannot sweep is said, and the rest is swept.
        let said = Said::default();
        std::fs::create_dir(directory.path().join("0.30,0.00.json")).expect("a directory");
        let _ = service(directory.path(), nowhere(), &said);
        assert!(
            said.lines()
                .starts_with("<3>atomos-forecasts: a file could not be swept: "),
            "{}",
            said.lines()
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
            (Answer::NotHeld, Some("org.atomos.Forecasts.NotHeld")),
            (
                Answer::Unavailable(Cause::Throttled),
                Some("org.atomos.Forecasts.Unavailable"),
            ),
            (Answer::TooMany, Some("org.atomos.Forecasts.TooMany")),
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
    fn the_hour_s_list_of_cells_given_is_bounded_and_past_it_too_many() {
        let directory = tempfile::tempdir().expect("a directory");
        let said = Said::default();
        let service = service(directory.path(), nowhere(), &said);
        // Seven users, each given cells below their own bound: the list
        // full.
        let mut state = State {
            asked: (0..CELLS)
                .map(|index| Asked {
                    cell: cell(index % CELLS_A_USER_AN_HOUR),
                    uid: u32::try_from(index / CELLS_A_USER_AN_HOUR).expect("a user"),
                    at: NOW,
                })
                .collect(),
            ..State::default()
        };
        assert_eq!(
            service.given(&mut state, &oslo(), 99, NOW),
            Err(Answer::TooMany)
        );
        assert_eq!(state.asked.len(), CELLS);
        assert_eq!(
            said.lines(),
            "<5>atomos-forecasts: not given, as 256 cells were given to callers \
             this hour\n"
        );
        // A cell given before is given again, its moment the latest.
        assert_eq!(service.given(&mut state, &cell(0), 0, NOW + 1), Ok(()));
        assert_eq!(state.asked.len(), CELLS);
        assert_eq!(
            state.asked.last(),
            Some(&Asked {
                cell: cell(0),
                uid: 0,
                at: NOW + 1
            })
        );
    }

    #[test]
    fn waits_past_the_bound_lose_the_soonest_over() {
        let directory = tempfile::tempdir().expect("a directory");
        let said = Said::default();
        let cache = Cache::new(directory.path().to_owned());
        let full = State {
            waits: (0..CELLS)
                .map(|index| Wait {
                    cell: cell(index),
                    until: NOW + 100 + i64::try_from(index).expect("a count"),
                    failures: 1,
                    cause: Cause::Network,
                })
                .collect(),
            ..State::default()
        };
        cache.keep_state(&full, NOW).expect("kept");
        let service = service(directory.path(), nowhere(), &said);
        assert_eq!(service.waiting(&oslo(), Cause::Network, LIFETIME, NOW), 60);
        let waits = cache.state().expect("the state").waits;
        assert_eq!(waits.len(), CELLS);
        // The first, which ended soonest, is gone; the new one is last.
        assert!(waits.iter().all(|wait| wait.cell != cell(0)));
        assert_eq!(waits.last().map(|wait| wait.cell), Some(oslo()));
        // A second failure of the same cell doubles its wait.
        assert_eq!(service.waiting(&oslo(), Cause::Network, LIFETIME, NOW), 120);
    }

    #[test]
    fn calls_for_one_cell_at_once_make_one_request_and_each_is_answered_from_it() {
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
        let fetcher = Fetcher::new(
            atomos_https::agent_trusting_only(configuration(), published.pem()).expect("an agent"),
            &published.url(path),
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
        let callers: Vec<_> = (0..8)
            .map(|_| {
                let service = Arc::clone(&service);
                std::thread::spawn(move || service.answer(Request::Forecast(oslo()), 1_000))
            })
            .collect();
        // The map holds the flight once, and each caller waiting once more.
        let waiting = || {
            service
                .flights()
                .get(&oslo())
                .map_or(0, |flight| Arc::strong_count(flight) - 1)
        };
        let deadline = std::time::Instant::now() + Timeout::Answer.duration();
        while waiting() < 7 {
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
        // One request: those that waited found the cell's wait after it.
        assert_eq!(published.heard().len(), 1);
        assert_eq!(waiting(), 0);
        assert!(service.flights().is_empty());
    }
}
