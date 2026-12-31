// SPDX-License-Identifier: Apache-2.0

//! Follows `calloop`: `src/list.rs`, `src/loop_logic.rs`; cut down to what
//! atomos's sources use, every failure returned rather than logged.
//!
//! The loop: the sources in it, and one dispatch of their events.

use std::cell::{Cell, RefCell};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_monotonic::Now;

use crate::poll::EVENTS_A_WAIT;
use crate::source::{Dispatch, Inserted};
use crate::token::{RegistrationToken, Token, TokenFactory};
use crate::{Error, EventSource, Poll, PostAction, Readiness};

/// A loop of sources, each with its callback, every callback handed the
/// `Data` the dispatch is.
///
/// It has two states. It runs until a dispatch fails, or is abandoned by a
/// panic that unwinds through it; then it has ended, and every dispatch,
/// insertion and removal after is refused with [`Error::Ended`], without a
/// wait: the timers that were due in the failed dispatch never fire, so a
/// loop that went on would lose them silently. Dropped, it drops every
/// source it holds -- and with them every handle a callback holds, which
/// would otherwise keep the loop alive for ever -- and its handles left
/// elsewhere answer [`Error::Ended`] too.
pub struct EventLoop<Data> {
    handle: LoopHandle<Data>,
    /// The loop's epoll instance, for a wait of another's on it.
    epoll: Rc<OwnedFd>,
    /// The tokens of the last wait and what each was ready for, kept for
    /// their room.
    ready: Vec<(Token, Readiness)>,
    /// The tokens of the sources that held events before the last wait,
    /// kept for their room.
    held: Vec<(Token, Readiness)>,
    /// Whether a stop of [`EventLoop::run`] was asked.
    stop: Stop,
}

/// What stops a loop's [`EventLoop::run`]: asked by a callback -- a signal's
/// source's, a connection's that was told to end the service -- or by the
/// run's own turn, it ends the run once the dispatch it was asked in has
/// handed every event of its wait (calloop's `LoopSignal`, on the loop's own
/// thread alone: the loop has no other).
#[derive(Debug, Clone, Default)]
pub struct Stop {
    asked: Rc<Cell<bool>>,
}

impl Stop {
    /// The run asked to end after the dispatch now under way, or before the
    /// next one.
    pub fn stop(&self) {
        self.asked.set(true);
    }

    /// Whether a stop was asked since the run began.
    #[must_use]
    pub fn asked(&self) -> bool {
        self.asked.get()
    }
}

/// What sources are inserted into a loop with and taken out of it by; a
/// callback may hold one, and insert sources while the loop dispatches.
pub struct LoopHandle<Data> {
    inner: Rc<Inner<Data>>,
}

/// What a loop and its handles share.
struct Inner<Data> {
    poll: RefCell<Poll>,
    slots: RefCell<Vec<Slot<Data>>>,
    /// The places no source holds, the last emptied taken first: a new
    /// source's place is found without a search, however many are held.
    vacant: RefCell<Vec<u32>>,
    /// The sources asked before each wait whether they hold events
    /// ([`EventSource::ASKED_BEFORE_SLEEP`]), in the order they came.
    asked: RefCell<Vec<RegistrationToken>>,
    /// Whether the loop has ended: a dispatch failed or was abandoned, or
    /// the loop was dropped.
    ended: Cell<bool>,
}

/// A place for a source.
///
/// Each source the place holds takes the next generation, so that a token
/// of an earlier one is not this one's. A place whose source of the last
/// generation has left is retired, never given again: a generation that
/// wrapped would let a token kept from 65,536 sources before name the
/// source in it now. Retired, it costs the loop its 24 bytes; a loop grows
/// by one place for each 65,536 sources inserted into one.
struct Slot<Data> {
    /// How many sources held it before the one it holds or held last.
    generation: u16,
    /// The source, while it is in the loop.
    source: Option<Rc<dyn Dispatch<Data>>>,
    /// Whether the source is out of the polling ([`LoopHandle::disable`]):
    /// handed no event, asked nothing before a wait, and registered again
    /// only as it is enabled.
    disabled: bool,
}

/// Ends the loop as it is dropped, unless the dispatch it guards completed:
/// a dispatch that fails, or that a panic unwinds through, ends it.
struct Ending<'a> {
    ended: &'a Cell<bool>,
    completed: bool,
}

impl Drop for Ending<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.ended.set(true);
        }
    }
}

impl<Data> std::fmt::Debug for EventLoop<Data> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EventLoop")
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

impl<Data> std::fmt::Debug for LoopHandle<Data> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sources = self
            .inner
            .slots
            .borrow()
            .iter()
            .filter(|slot| slot.source.is_some())
            .count();
        formatter
            .debug_struct("LoopHandle")
            .field("sources", &sources)
            .finish_non_exhaustive()
    }
}

impl<Data> Clone for LoopHandle<Data> {
    fn clone(&self) -> Self {
        Self {
            inner: Rc::clone(&self.inner),
        }
    }
}

impl<Data> EventLoop<Data> {
    /// A loop with no source, on an epoll instance of its own and the
    /// machine's clock.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] where its epoll instance or timer descriptor
    /// cannot be made.
    pub fn new() -> Result<Self, Error> {
        Poll::new().map(Self::of)
    }

    /// A loop with no source, on an epoll instance of its own, whose timers
    /// and waits read now on `clock` alone: a test's clock, which the test
    /// moves past a timer's deadline to fire it at the next dispatch (§5d
    /// rule 28). A wait still lasts real time -- the timer descriptor is
    /// armed for what `clock` says is left --, so a test moves the clock and
    /// then dispatches with no wait (`Some(Duration::ZERO)`): its timers
    /// fire with no time passing.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] where its epoll instance or timer descriptor
    /// cannot be made.
    pub fn on(clock: impl Now + 'static) -> Result<Self, Error> {
        Poll::on(Box::new(clock)).map(Self::of)
    }

    /// A loop with no source, waiting on `poll`.
    fn of(poll: Poll) -> Self {
        let epoll = Rc::clone(poll.epoll());
        Self {
            epoll,
            handle: LoopHandle {
                inner: Rc::new(Inner {
                    poll: RefCell::new(poll),
                    slots: RefCell::new(Vec::new()),
                    vacant: RefCell::new(Vec::new()),
                    asked: RefCell::new(Vec::new()),
                    ended: Cell::new(false),
                }),
            },
            ready: Vec::new(),
            held: Vec::new(),
            stop: Stop::default(),
        }
    }

    /// A handle of the loop.
    #[must_use]
    pub fn handle(&self) -> LoopHandle<Data> {
        self.handle.clone()
    }

    /// What stops the loop's [`run`](Self::run), for a callback to hold.
    #[must_use]
    pub fn stop(&self) -> Stop {
        self.stop.clone()
    }

    /// When the loop's first timer of the monotonic clock is due, where one
    /// is: what a wait of another's on the loop's descriptor ([`AsFd`]) is
    /// bounded by, as the loop's own timers make that descriptor ready only
    /// in its own dispatch. A timer of the boot clock or its alarm makes it
    /// ready once a dispatch armed that clock's timer descriptor for it, at
    /// its deadline as that clock counts it, a suspend included.
    ///
    /// ```
    /// use std::os::fd::AsFd as _;
    /// use std::time::{Duration, Instant};
    ///
    /// use atomos_event_loop::{EventLoop, TimeoutAction, Timer};
    ///
    /// let event_loop = EventLoop::<()>::new()?;
    /// // No timer: nothing bounds the other's wait.
    /// assert_eq!(event_loop.next_deadline(), None);
    /// let before = Instant::now();
    /// event_loop.handle().insert_source(
    ///     Timer::from_duration(Duration::from_secs(60)),
    ///     |_, _: &mut ()| TimeoutAction::Drop,
    /// )?;
    /// // The other loop waits on the descriptor for at most what is left.
    /// let _waited_on = event_loop.as_fd();
    /// assert!(
    ///     event_loop
    ///         .next_deadline()
    ///         .is_some_and(|due| due >= before + Duration::from_secs(60))
    /// );
    /// # Ok::<(), atomos_event_loop::Error>(())
    /// ```
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.handle
            .inner
            .poll
            .borrow()
            .timers()
            .deadlines()
            .borrow()
            .next_deadline()
    }

    /// Whether the last dispatch's wait took in as many ready descriptors
    /// as one wait takes (32): more may have been ready, which the next
    /// wait tells -- a level-triggered descriptor left over is told again,
    /// and the kernel tells those left over before those it told. A holder
    /// that handles what one moment made ready as one dispatches again
    /// without a wait while this holds (the bus's broker, whose hang-ups
    /// go before what others sent after them).
    #[must_use]
    pub fn filled(&self) -> bool {
        self.handle.inner.poll.borrow().filled()
    }

    /// Dispatches until a stop is asked ([`Stop`]): before each dispatch,
    /// `turn` is handed `data` -- for the work a service does between two
    /// waits -- and answers how long that dispatch may wait, `None` until a
    /// source has events. The one way a program runs its loop to its end.
    /// A stop asked before the run began is forgotten as it begins; one
    /// asked by `turn` ends the run before the dispatch, one asked by a
    /// callback after the dispatch it was asked in.
    ///
    /// # Errors
    ///
    /// The first dispatch that fails ([`dispatch`](Self::dispatch)), which
    /// ends the run and the loop.
    pub fn run<F>(&mut self, data: &mut Data, mut turn: F) -> Result<(), Error>
    where
        F: FnMut(&mut Data) -> Option<Duration>,
    {
        self.stop.asked.set(false);
        loop {
            let wait = turn(data);
            if self.stop.asked() {
                return Ok(());
            }
            self.dispatch(wait, data)?;
            if self.stop.asked() {
                return Ok(());
            }
        }
    }

    /// Waits until a source has events, or `timeout` has passed -- never,
    /// for `None` -- and hands each source's events to its callback with
    /// `data`, in the order they came: the descriptors' first, in the order
    /// the kernel readied them (epoll's ready list), then the timers due,
    /// in the order they came due: by their deadlines on one clock, and
    /// across the clocks the one due longest first. A wait takes in at most
    /// 32 ready descriptors, the rest told at the next ones in turn
    /// ([`dispatches_to_hand`]). A source's [`PostAction`] is carried out
    /// as its events are processed, and a source an earlier callback of the
    /// same dispatch removed or disabled is not told of the events it had.
    /// A signal does not end the wait early (`atomos_syscall::event`'s
    /// words). A timer fires only where it was due by the end of `timeout`:
    /// where the process was stopped past it, what came due meanwhile is
    /// told at the next dispatch.
    ///
    /// Before it waits, every source that asks to be is asked whether it
    /// holds events already ([`EventSource::before_sleep`]): where one
    /// does, the wait takes no time -- it only looks, so that what the
    /// other sources have is told in the same dispatch --, and each such
    /// source is handed its events first, once, with what the wait found
    /// besides.
    ///
    /// # Errors
    ///
    /// The first failure, which ends the dispatch and the loop:
    /// [`Error::Source`] of a source's processing, [`Error::Kernel`] of
    /// the wait or of a source's registration, or what asking a source
    /// before the wait failed with. The events after it are not
    /// processed, and the timers that were due in it never fire: every
    /// dispatch after it returns [`Error::Ended`] at once, as does one
    /// after a dispatch a panic unwound through.
    pub fn dispatch(&mut self, timeout: Option<Duration>, data: &mut Data) -> Result<(), Error> {
        self.dispatched(End::After(timeout), data, |_, _| ())
    }

    /// [`dispatch`](Self::dispatch), its wait ending at the moment `until`
    /// of the loop's clock -- never, for `None` -- rather than after a
    /// timeout: a holder whose next deadline is a moment hands it as it
    /// is, so that the timer descriptor is armed again only where that
    /// deadline moves. A timeout reckoned from the holder's now is
    /// reckoned again from the loop's, and the end of each wait moves by
    /// the time between the two readings, the descriptor armed anew at
    /// each dispatch (decision 0149 §4 as amended 2026-12-31, measurement
    /// 0568). A source that holds events makes the wait only look, as it
    /// makes `dispatch`'s, and the timers due by now fire with them.
    ///
    /// # Errors
    ///
    /// As [`dispatch`](Self::dispatch)'s.
    pub fn dispatch_until(&mut self, until: Option<Instant>, data: &mut Data) -> Result<(), Error> {
        self.dispatched(End::At(until), data, |_, _| ())
    }

    /// As [`dispatch`](Self::dispatch), with `woken` handed `data` and
    /// whether a source has events, once the wait has ended and before any
    /// callback runs: a loop's first act on waking, before its work --
    /// telling systemd it is watched again (`atomos_journal::notify`'s
    /// `Watch`). It is not handed anything where the wait failed.
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use atomos_event_loop::{EventLoop, TimeoutAction, Timer};
    ///
    /// let mut event_loop = EventLoop::<Vec<&str>>::new()?;
    /// event_loop.handle().insert_source(
    ///     Timer::from_duration(Duration::ZERO),
    ///     |_, said: &mut Vec<&str>| {
    ///         said.push("the timer");
    ///         TimeoutAction::Drop
    ///     },
    /// )?;
    /// let mut said = Vec::new();
    /// event_loop.dispatch_woken(Some(Duration::ZERO), &mut said, |said, ready| {
    ///     said.push(if ready { "woken" } else { "nothing" });
    /// })?;
    /// assert_eq!(said, ["woken", "the timer"]);
    /// # Ok::<(), atomos_event_loop::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// As [`dispatch`](Self::dispatch).
    pub fn dispatch_woken(
        &mut self,
        timeout: Option<Duration>,
        data: &mut Data,
        woken: impl FnOnce(&mut Data, bool),
    ) -> Result<(), Error> {
        self.dispatched(End::After(timeout), data, woken)
    }

    /// A dispatch whose wait ends at `end`, `woken` handed `data` and
    /// whether a source has events once the wait has ended.
    fn dispatched(
        &mut self,
        end: End,
        data: &mut Data,
        woken: impl FnOnce(&mut Data, bool),
    ) -> Result<(), Error> {
        if self.handle.inner.ended.get() {
            return Err(Error::Ended);
        }
        let mut ending = Ending {
            ended: &self.handle.inner.ended,
            completed: false,
        };
        let mut ready = std::mem::take(&mut self.ready);
        let mut held = std::mem::take(&mut self.held);
        held.clear();
        let dispatched = self
            .handle
            .held(&mut held)
            .and_then(|()| {
                // A signal does not end the wait: the wait goes on with
                // what is left of its timeout (decision 0125's amendment,
                // M4.138).
                let mut poll = self.handle.inner.poll.borrow_mut();
                match end {
                    // A held source's events make the wait only look.
                    _ if !held.is_empty() => poll.wait(Some(Duration::ZERO), &mut ready),
                    End::After(timeout) => poll.wait(timeout, &mut ready),
                    End::At(until) => poll.wait_until(until, &mut ready),
                }
            })
            .and_then(|()| {
                // A held source's part the wait readied too is told once.
                ready.retain(|&(token, readiness)| {
                    let Some((_, told)) = held.iter_mut().find(|(first, _)| *first == token) else {
                        return true;
                    };
                    told.writable |= readiness.writable;
                    told.hung_up |= readiness.hung_up;
                    false
                });
                woken(data, !held.is_empty() || !ready.is_empty());
                held.iter()
                    .chain(&ready)
                    .try_for_each(|&(token, readiness)| self.handle.process(token, readiness, data))
            });
        self.ready = ready;
        self.held = held;
        ending.completed = dispatched.is_ok();
        dispatched
    }
}

/// Where a dispatch's wait ends: after a timeout, or at a moment of the
/// loop's clock; `None` never.
#[derive(Debug, Clone, Copy)]
enum End {
    After(Option<Duration>),
    At(Option<Instant>),
}

/// The loop's epoll instance, readable while a descriptor of its sources
/// has events: what a loop of another's waits on -- in its own `poll(2)` --
/// for this one's sources, and then dispatches it without a wait
/// (calloop's nesting of one loop in another). Its timers make it ready
/// only in its own dispatch: the other's wait is bounded by
/// [`EventLoop::next_deadline`].
impl<Data> AsFd for EventLoop<Data> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.epoll.as_fd()
    }
}

impl<Data> Drop for EventLoop<Data> {
    /// Every source dropped, and the loop ended for the handles left.
    fn drop(&mut self) {
        self.handle.inner.ended.set(true);
        // Taken out first, so that a source's own drop finds the places
        // free to borrow.
        let sources = std::mem::take(&mut *self.handle.inner.slots.borrow_mut());
        drop(sources);
    }
}

impl<Data> LoopHandle<Data> {
    /// `source` inserted into the loop, its events handed to `callback`
    /// with the data of each dispatch.
    ///
    /// # Errors
    ///
    /// [`Error::Ended`] where the loop has ended, or what the source's
    /// registration failed with; the source is dropped.
    pub fn insert_source<S, F>(
        &self,
        mut source: S,
        callback: F,
    ) -> Result<RegistrationToken, Error>
    where
        S: EventSource + 'static,
        F: FnMut(S::Event, &mut Data) -> S::Ret + 'static,
    {
        self.running()?;
        let mut slots = self.inner.slots.borrow_mut();
        let registration = vacant(&mut slots, &mut self.inner.vacant.borrow_mut())?;
        let registered = source.register(
            &mut self.inner.poll.borrow_mut(),
            &mut TokenFactory::new(registration),
        );
        if let Err(error) = registered {
            left(&slots, &mut self.inner.vacant.borrow_mut(), registration);
            return Err(error);
        }
        slots[index(registration)].source =
            Some(Rc::new(RefCell::new(Inserted { source, callback })));
        if S::ASKED_BEFORE_SLEEP {
            self.inner.asked.borrow_mut().push(registration);
        }
        Ok(registration)
    }

    /// The source of `token` taken out of the polling, but kept in the loop
    /// until it is enabled again: from here on it is handed no event -- not
    /// one the dispatch under way found for it --, it is not asked before a
    /// wait ([`EventSource::before_sleep`]), and [`update`](Self::update)
    /// leaves it out of the polling. A source disabled already is left as
    /// it is. It rests a source whose holder cannot take what it brings for
    /// a while: a listening socket while the connections it took wait for
    /// their verdict. `tests/disabled.rs` and atomos-dbus's test of a
    /// disabled connection call it.
    ///
    /// # Errors
    ///
    /// [`Error::Ended`] where the loop has ended, [`Error::Stale`] for a
    /// source no longer in the loop, [`Error::Busy`] from the source's own
    /// callback, or what its unregistration failed with; it is then not
    /// taken for disabled.
    pub fn disable(&self, token: RegistrationToken) -> Result<(), Error> {
        self.running()?;
        let source = self.source(token)?;
        if self.disabled(token) {
            return Ok(());
        }
        source.unregister(&mut self.inner.poll.borrow_mut())?;
        self.mark(token, true);
        Ok(())
    }

    /// The source of `token`, disabled, registered again, as what it waits
    /// for is now -- whatever [`update`](Self::update) was asked while it
    /// was disabled --, and handed its events from the next wait on. A
    /// source not disabled is left as it is, whatever its kind; a disabled
    /// one's callback never runs, so no source enables itself.
    /// `tests/disabled.rs` and atomos-dbus's test of a disabled connection
    /// call it.
    ///
    /// # Errors
    ///
    /// [`Error::Ended`] where the loop has ended, [`Error::Stale`] for a
    /// source no longer in the loop, or what its registration failed with;
    /// it is then still disabled, the parts it registered before the
    /// refusal taken out again -- a part left in the polling would make
    /// every wait end for events no callback is handed -- or, where that
    /// fails too, what their unregistration failed with.
    pub fn enable(&self, token: RegistrationToken) -> Result<(), Error> {
        self.running()?;
        let source = self.source(token)?;
        if !self.disabled(token) {
            return Ok(());
        }
        let mut poll = self.inner.poll.borrow_mut();
        if let Err(refused) = source.register(&mut poll, &mut TokenFactory::new(token)) {
            source.unregister(&mut poll)?;
            return Err(refused);
        }
        self.mark(token, false);
        Ok(())
    }

    /// The source of `token` taken out of the loop and dropped, with
    /// everything it holds -- a listening socket's file, for one -- as
    /// calloop's `LoopHandle::remove` does. Its token is stale from here
    /// on.
    ///
    /// # Errors
    ///
    /// [`Error::Ended`] where the loop has ended, [`Error::Stale`] for a
    /// source no longer in the loop, [`Error::Busy`] from the source's own
    /// callback -- which takes its source out by what it returns -- or
    /// what its unregistration failed with; the source is then left in the
    /// loop as it was. A disabled source is out of the polling already, and
    /// only dropped.
    pub fn remove(&self, token: RegistrationToken) -> Result<(), Error> {
        self.running()?;
        let source = self.source(token)?;
        if !self.disabled(token) {
            source.unregister(&mut self.inner.poll.borrow_mut())?;
        }
        self.vacate(token);
        Ok(())
    }

    /// The source of `token` registered again, as what it waits for changed
    /// outside its own callback -- a connection another's callback queued
    /// something to send to, which now waits for room to write (calloop's
    /// `LoopHandle::update`). A source changed by its own callback asks so
    /// by [`PostAction::Reregister`] instead. A disabled source stays out of
    /// the polling, and is told nothing: what it waits for then is taken up
    /// as it is enabled ([`enable`](Self::enable)).
    ///
    /// # Errors
    ///
    /// [`Error::Ended`] where the loop has ended, [`Error::Stale`] for a
    /// source no longer in the loop, [`Error::Busy`] from the source's own
    /// callback, or what its registration failed with.
    pub fn update(&self, token: RegistrationToken) -> Result<(), Error> {
        self.running()?;
        let source = self.source(token)?;
        if self.disabled(token) {
            return Ok(());
        }
        source.reregister(
            &mut self.inner.poll.borrow_mut(),
            &mut TokenFactory::new(token),
        )
    }

    /// Nothing, where the loop has not ended.
    fn running(&self) -> Result<(), Error> {
        if self.inner.ended.get() {
            return Err(Error::Ended);
        }
        Ok(())
    }

    /// The source of `token`, where it is still in the loop.
    fn source(&self, token: RegistrationToken) -> Result<Rc<dyn Dispatch<Data>>, Error> {
        self.inner
            .slots
            .borrow()
            .get(index(token))
            .filter(|slot| slot.generation == token.generation())
            .and_then(|slot| slot.source.clone())
            .ok_or(Error::Stale)
    }

    /// The source of `registration`, where it is in the loop and polled:
    /// none for one that left, or is disabled.
    fn polled(&self, registration: RegistrationToken) -> Option<Rc<dyn Dispatch<Data>>> {
        self.source(registration)
            .ok()
            .filter(|_| !self.disabled(registration))
    }

    /// Whether the source of `registration`, which is in the loop, is
    /// disabled.
    fn disabled(&self, registration: RegistrationToken) -> bool {
        self.inner.slots.borrow()[index(registration)].disabled
    }

    /// The source of `registration`, which is in the loop, marked disabled
    /// or not.
    fn mark(&self, registration: RegistrationToken, disabled: bool) {
        self.inner.slots.borrow_mut()[index(registration)].disabled = disabled;
    }

    /// Each source asked before a wait that holds events already
    /// ([`EventSource::before_sleep`]), added to `held` by its first part's
    /// token, readable; a disabled one is not asked, as its events would be
    /// handed to no part. The list of those asked is not held while one is:
    /// what a source does then touches nothing of the loop's.
    fn held(&self, held: &mut Vec<(Token, Readiness)>) -> Result<(), Error> {
        let mut at = 0;
        loop {
            let Some(registration) = self.inner.asked.borrow().get(at).copied() else {
                return Ok(());
            };
            at += 1;
            let Some(source) = self.polled(registration) else {
                continue;
            };
            if source.before_sleep()? {
                let first = Token::first(registration.slot(), registration.generation());
                held.push((first, HELD));
            }
        }
    }

    /// The events of `token` handed to its source, and what the source asks
    /// carried out. A token of a source no longer polled -- one removed or
    /// disabled earlier in the same dispatch -- is passed over.
    fn process(&self, token: Token, readiness: Readiness, data: &mut Data) -> Result<(), Error> {
        let registration = token.registration();
        let Some(source) = self.polled(registration) else {
            return Ok(());
        };
        match source.process_events(readiness, token, data)? {
            PostAction::Continue => Ok(()),
            PostAction::Reregister => source.reregister(
                &mut self.inner.poll.borrow_mut(),
                &mut TokenFactory::new(registration),
            ),
            PostAction::Remove => {
                self.vacate(registration);
                source.unregister(&mut self.inner.poll.borrow_mut())
            }
        }
    }

    /// The place of `registration` left by its source, for the next source
    /// to take, or retired where its generations are spent.
    fn vacate(&self, registration: RegistrationToken) {
        let mut slots = self.inner.slots.borrow_mut();
        slots[index(registration)].source = None;
        left(&slots, &mut self.inner.vacant.borrow_mut(), registration);
        self.inner
            .asked
            .borrow_mut()
            .retain(|asked| *asked != registration);
    }
}

/// The most dispatches it takes to hand a descriptor its event, where the
/// loop's sources hold `descriptors` -- with the timer descriptor of each
/// clock but the monotonic one that a timer counts on (`TimerClock`) --:
/// a wait takes in at most 32 of the ready descriptors, the loop's own
/// timer descriptor of the monotonic clock among them, and the
/// kernel hands the ready ones round-robin -- one left over is ahead of
/// those told before it, which are queued again behind the rest
/// (`epoll_wait(2)`, its notes) --, so a descriptor ready now is told
/// within as many dispatches as it takes to hand all of them, however many
/// become ready meanwhile. A run ([`EventLoop::run`]) whose stop a
/// descriptor's callback asks ends within as many turns. The fuzz target
/// `drive_event_loop` judges its runs by it, and `tests/dispatch.rs` a run
/// behind 64 ready descriptors.
///
/// ```
/// use atomos_event_loop::dispatches_to_hand;
///
/// // 31 sources' descriptors and the timer descriptor fill one wait.
/// assert_eq!(dispatches_to_hand(31), 1);
/// assert_eq!(dispatches_to_hand(32), 2);
/// ```
#[must_use]
pub const fn dispatches_to_hand(descriptors: usize) -> usize {
    descriptors.saturating_add(1).div_ceil(EVENTS_A_WAIT)
}

/// What a source that holds events before a wait is told it is ready for:
/// to be read, as what it holds is read without a wait.
const HELD: Readiness = Readiness {
    readable: true,
    writable: false,
    hung_up: false,
};

/// The place of a registration, as an index of the loop's places.
const fn index(registration: RegistrationToken) -> usize {
    // A `u32` fits a `usize` on every target atomos builds for (x86-64).
    registration.slot() as usize
}

/// The registration a new source takes: the place a source left last --
/// never a retired one, which is not left for another -- one generation on,
/// or a new place. The place keeps its new generation whether the source's
/// registration succeeds or not, so that nothing a refused source left
/// behind is taken for the next one's.
fn vacant<Data>(
    slots: &mut Vec<Slot<Data>>,
    vacant: &mut Vec<u32>,
) -> Result<RegistrationToken, Error> {
    let slot = if let Some(slot) = vacant.pop() {
        let slot = slot as usize;
        slots[slot].generation += 1;
        // Polled: the source it left disabled is gone.
        slots[slot].disabled = false;
        slot
    } else {
        slots.push(Slot {
            generation: 0,
            source: None,
            disabled: false,
        });
        slots.len() - 1
    };
    // The last place is never given: its token of the last generation and
    // part would be the number of the poll's timer descriptor.
    let number = u32::try_from(slot)
        .ok()
        .filter(|&number| number < u32::MAX)
        .ok_or(Error::Exhausted { what: "source" })?;
    Ok(Token::first(number, slots[slot].generation).registration())
}

/// The place of `registration`, which no source holds now, left for the
/// next source to take -- unless its last generation is spent: then it is
/// retired, never given again (see [`Slot`]).
fn left<Data>(slots: &[Slot<Data>], vacant: &mut Vec<u32>, registration: RegistrationToken) {
    if slots[index(registration)].generation < u16::MAX {
        vacant.push(registration.slot());
    }
}

#[cfg(test)]
mod tests {
    use super::dispatches_to_hand;

    /// Verifies: REQ-SERVING-8 (a run's turns, as a run behind ready
    /// descriptors takes them). Technique: boundary -- no source, a wait's
    /// share with the timer descriptor and one more, two shares, and the
    /// largest count. Oracle: specification, `epoll_wait(2)`'s round-robin
    /// over 32 events a wait.
    #[test]
    fn the_dispatches_to_hand_every_descriptor_are_its_waits_of_32() {
        assert_eq!(dispatches_to_hand(0), 1);
        assert_eq!(dispatches_to_hand(31), 1);
        assert_eq!(dispatches_to_hand(32), 2);
        assert_eq!(dispatches_to_hand(63), 2);
        assert_eq!(dispatches_to_hand(64), 3);
        assert_eq!(dispatches_to_hand(usize::MAX), usize::MAX / 32 + 1);
    }
}
