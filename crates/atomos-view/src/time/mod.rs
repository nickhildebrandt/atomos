// SPDX-License-Identifier: Apache-2.0

//! Time (frameworks §7 rules 4, 5, 11, 12 and 16; the library's design
//! §2.4): the one clock, the window's main loop and its turn, the
//! executor, timers, workers, the frame clock and the loop's watchdog.
//!
//! **One clock.** A window's loop reads the time through one seam, the
//! reading of now of [`atomos_monotonic`] ([`Now`]) -- the machine's
//! clocks in a program, a clock only the test moves in the test world --
//! and never pauses on it: a timer, a task's wait, a frame's moment and
//! the watchdog's age of a wait are all reckoned on it, so the test world's
//! advance moves every one of them. Nothing of the library reads
//! [`std::time::Instant::now`].
//!
//! **The loop.** [`MainLoop`] waits on [`atomos_event_loop`] (decision
//! 0149): every descriptor of the window -- the display's, the buses',
//! the workers' wakeup -- and every timer, kept in the loop's one store of
//! deadlines, in one epoll. A turn ([`MainLoop::turn`]) waits once, then
//! takes its steps in one order ([`Step`]): the input -- the platform's
//! input, the declared timers that fired, the workers' values handed back,
//! the tasks woken and the changes they asked --, then the flush, and, at
//! a frame, its layout, paint and commit. A handler never runs inside the
//! wait: what fired there is queued in the loop's [`Inbox`] and run in the
//! turn's input, so a handler may drop any handle, its own among them.
//!
//! **Handles.** A timer ([`Timer`]), a work ([`Work`]) and a task
//! ([`Task`]) are handles a handler keeps in the state it serves, and
//! dropping one cancels it (R12.3 by construction): a window's close drops
//! its state, and with it all its work. A timer is declared with its period,
//! never below a second ([`Period`]); motion is the frame clock's. A wait
//! under a second -- a timer's or a task's -- answers a person's input, a
//! long press or a pause in typing: asked anywhere but in an input handler,
//! or in a task one spawned before its first wait, the loop refuses it
//! ([`Error::Hurried`]), so that nothing re-arms itself into a wakeup many
//! times a second at rest.
//!
//! **Workers.** [`WriteContext::compute`](crate::WriteContext::compute)
//! hands an owned closure that can be sent to a worker, and its value back
//! to a handler on the loop (R12.1, R12.2); the state, which cannot be
//! sent, stays on the loop's thread (R12.5 by construction). A worker's
//! panic is never caught to be shown: a release build aborts, the one crash
//! path; a build that unwinds panics the loop's thread with it.
//!
//! **Frames.** A frame is drawn only after a change, and its commit asks
//! for a frame callback: at once after rest, the last callback answered,
//! else at the platform's answer to one ([`Surface`]); nothing is drawn
//! while a callback is outstanding, so a window the compositor does not
//! show commits nothing more. An untouched window asks for none,
//! fires no timer it did not declare and wakes no worker, over any number
//! of turns and of virtual time, which its counts say ([`Turned`],
//! [`Tally`]; frameworks §7 rule 16, R46).
//!
//! **Watchdog.** [`MainLoop::watch`] gives the loop a watchdog
//! ([`Watchdog`], of `atomos-watchdog`, the one the desktop kit marks
//! through GTK's hooks too): each step of a turn marked by its
//! [`Handler`], the turn's end told as the loop returning, its ages read on
//! the loop's clock (R16.5).
//!
//! **Not yet here:** animations, a pure function of the frame's predicted
//! presentation time on `atomos-motion`'s one transition; the crossfade of
//! a change of mode (R43); a dialog's content built before it is presented
//! or after its motion (R42); and a spinner, whose period exists only
//! through a running work's handle. Each waits for that transition, which
//! the brief 05-transitionown writes anew in `atomos-motion`.
//!
//! A clock's tick, once a minute, on the test world's clock:
//!
//! ```
//! use std::sync::Arc;
//! use std::time::Duration;
//!
//! use atomos_monotonic::Moved;
//! use atomos_view::Runtime;
//! use atomos_view::time::{MainLoop, Period, Timer};
//!
//! struct Clock {
//!     minutes: u32,
//!     tick: Option<Timer>,
//! }
//!
//! let clock = Arc::new(Moved::new());
//! let runtime = Runtime::new(|_| Clock { minutes: 0, tick: None });
//! let mut main_loop = MainLoop::new(runtime, clock.clone())?;
//! main_loop.handle(|state| {
//!     state.tick = Some(state.every(Period::MINUTE, |state| state.minutes += 1));
//! })?;
//! // Half a minute: nothing fires, nothing wakes.
//! clock.advance(Duration::from_secs(30));
//! assert!(!main_loop.turn(Some(Duration::ZERO))?.woken);
//! clock.advance(Duration::from_secs(30));
//! let turned = main_loop.turn(Some(Duration::ZERO))?;
//! assert_eq!((turned.declared_fired, main_loop.runtime().state().minutes), (1, 1));
//! // Dropped, the tick is cancelled.
//! main_loop.handle(|state| state.tick = None)?;
//! clock.advance(Duration::from_secs(600));
//! assert_eq!(main_loop.turn(Some(Duration::ZERO))?.timers_fired, 0);
//! # Ok::<(), atomos_view::time::Error>(())
//! ```

mod counts;
mod executor;
mod frames;
mod schedule;
mod workers;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::task::Waker;
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, LoopHandle, Ping, TimeoutAction, make_ping};
use atomos_journal::Journal;
use atomos_monotonic::Now;
use atomos_syscall_process::Errno;
use atomos_watchdog::{Handler, Pacing, Watchdog};

use crate::change::Change;
use crate::record::Flushed;
use crate::runtime::Runtime;
use crate::scope::Output;
use crate::state::StateContext;
use crate::write::WriteContext;
use executor::{Computing, Executor, Update};
use frames::{FrameClock, Next};
use schedule::{Done, Due, Fired, Life, Request, Run, SECOND};
use workers::{Spawn, Workers};

pub use counts::{Step, Tally, Turned};
pub use executor::{After, Computed, Order, Tasked, Updater};
pub use frames::{Feedback, Frame, SIXTY_HERTZ_US, Surface};
pub(crate) use schedule::Schedule;
pub use schedule::{Cancelled, Period, Task, Timer, Work};

/// What a window's loop fails with.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The window's runtime refused a flush (a fault of the program, which
    /// it keeps).
    #[error("the window's runtime refused")]
    Runtime(#[from] crate::Error),
    /// The loop failed, or ended.
    #[error("the window's loop failed")]
    Loop(#[from] atomos_event_loop::Error),
    /// A thread of the loop's -- a worker that work waited for, or the
    /// watchdog's -- could not be started, or the loop's own not named.
    #[error("a thread of the window's loop could not be started")]
    Thread(#[source] io::Error),
    /// The monotonic clock could not be read.
    #[error("the monotonic clock could not be read")]
    Clock(#[source] Errno),
    /// The window was shown on a surface already: a window has one, for
    /// as long as its loop runs.
    #[error("the window is shown on a surface already")]
    Shown,
    /// A wait under a second -- a timer's ([`WriteContext::after`]) or a
    /// task's ([`Tasked::after`]) -- was asked outside an input handler: by
    /// a timer's handler, a worker's value, a task past its first wait or
    /// the program's own start. A wait that short answers a person's input
    /// -- a long press, a double click, a pause in typing --; asked again
    /// from its own end it wakes the window at rest many times a second,
    /// and a value that changes faster than once a second is motion, which
    /// the frame clock draws (the desktop's rulebook R22.5, U28).
    ///
    /// The refused wait alone is not taken in: what the handlers asked
    /// besides is, every handler of the turn's input runs, and the turn
    /// ends with the first refusal once its input is done. A timer whose
    /// handle is dropped before the loop takes it in is not judged.
    #[error(
        "a wait of {after:?} was asked outside an input handler: a wait under a second answers a person's input, never a timer's handler, a worker's value, a task past its first wait or the program's start; a value that changes faster than once a second is motion, which the frame clock draws (the desktop's rulebook, R22.5)"
    )]
    Hurried {
        /// How long the wait was.
        after: Duration,
    },
}

/// Input the platform hands the window: run on its runtime in the turn's
/// input, as a person's act reaching it.
type Input<S> = Box<dyn FnOnce(&mut Runtime<S>) -> Result<(), crate::Error>>;

/// What the loop's sources tell a turn, while it waits: the platform's
/// input and frames, the timers that fired, the workers' and tasks'
/// wakeup. The loop's data, which every source's callback is handed.
pub struct Inbox<S: 'static> {
    input: VecDeque<(Handler, Input<S>)>,
    /// The declared timers that fired, by number, in the order they fired.
    fired: Vec<u64>,
    /// The loop's timers that fired.
    timers_fired: u32,
    /// Whether the workers' or the tasks' ping came.
    pinged: bool,
    /// Whether a source woke the loop's wait.
    woken: bool,
    /// Whether the loop waits on its sources: what they tell then woke it.
    dispatching: bool,
    /// When the platform answered a frame callback.
    answered_us: Option<i64>,
    /// The feedback of frames presented or discarded, by frame.
    feedback: Vec<(u64, Feedback)>,
}

impl<S: 'static> fmt::Debug for Inbox<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Inbox")
            .field("input", &self.input.len())
            .field("fired", &self.fired)
            .field("answered_us", &self.answered_us)
            .finish_non_exhaustive()
    }
}

impl<S: 'static> Inbox<S> {
    /// Nothing yet.
    fn new() -> Self {
        Self {
            input: VecDeque::new(),
            fired: Vec::new(),
            timers_fired: 0,
            pinged: false,
            woken: false,
            dispatching: false,
            answered_us: None,
            feedback: Vec::new(),
        }
    }

    /// `input`, the work of `handler` -- a key, a button, a scroll, a touch
    /// --, run on the window's runtime in the turn's input, in the order
    /// given. Told by a source, it woke the loop; told outside the wait,
    /// by the program itself, it did not.
    pub fn input(
        &mut self,
        handler: Handler,
        input: impl FnOnce(&mut Runtime<S>) -> Result<(), crate::Error> + 'static,
    ) {
        self.woken |= self.dispatching;
        self.input.push_back((handler, Box::new(input)));
    }

    /// The platform answered the frame callback asked for: the compositor
    /// would show a frame committed now at its next blank; `at_us`, in
    /// microseconds of the monotonic clock, is when it answered.
    pub fn frame(&mut self, at_us: i64) {
        self.woken |= self.dispatching;
        self.answered_us = Some(at_us);
    }

    /// The feedback of frame `number`, committed paced.
    pub fn presented(&mut self, number: u64, feedback: Feedback) {
        self.woken |= self.dispatching;
        self.feedback.push((number, feedback));
    }

    /// The declared timer `number` fired.
    fn timer(&mut self, number: u64) {
        self.timers_fired += 1;
        self.woken = true;
        self.fired.push(number);
    }
}

/// A declared timer's handler, as the loop keeps it.
struct Declared<S: 'static> {
    fired: Fired<S>,
    life: Weak<Life>,
    once: bool,
}

/// What awaits a work's value.
pub(crate) enum Awaited<S: 'static> {
    /// A handler, with the work's handle's state.
    Handler {
        done: Done<S>,
        running: Rc<Cell<bool>>,
        life: Weak<Life>,
    },
    /// A task's future.
    Future(Rc<Computing>),
}

/// What the loop, its handles' removals and its tasks share.
pub(crate) struct Core<S: 'static> {
    /// The loop, for the timers taken in.
    pub(crate) handle: LoopHandle<Inbox<S>>,
    /// The changes the tasks asked for, run as handlers in their order.
    pub(crate) updates: RefCell<VecDeque<Update<S>>>,
    /// The works whose values are awaited, by number.
    pub(crate) awaited: RefCell<BTreeMap<u64, Awaited<S>>>,
    /// The declared timers' handlers, by number.
    timers: RefCell<BTreeMap<u64, Declared<S>>>,
    workers: Workers,
    /// The last number given to a timer, a work or a task.
    numbered: Cell<u64>,
    /// Works handed to the workers since the last turn ended.
    started: Cell<u32>,
    /// Why a worker that work needed could not be started.
    refused: RefCell<Option<io::Error>>,
    /// Whether what runs now answers a person's input -- an input
    /// handler, or a task an input handler spawned, until its first wait
    /// --: the one place a wait under a second is asked.
    pub(crate) prompted: Cell<bool>,
    /// The first wait under a second asked unprompted -- a timer's or a
    /// task's --, which ends the turn once its input is done.
    pub(crate) hurried: Cell<Option<Duration>>,
    /// What wakes the loop's wait: an updater's change asked while the
    /// loop does not turn.
    pub(crate) ping: Ping,
    /// Whether the loop turns now: a change asked in the turn -- by one of
    /// its sources' callbacks, or a handler -- runs in it, and wakes no
    /// later wait.
    pub(crate) turning: Cell<bool>,
}

impl<S: 'static> Core<S> {
    /// A wait of `after` refused: kept, where it is the first since the
    /// loop last said one.
    pub(crate) fn hurry(&self, after: Duration) {
        self.hurried.set(self.hurried.get().or(Some(after)));
    }

    /// A number no timer, work or task of the loop had.
    fn number(&self) -> u64 {
        self.numbered.set(self.numbered.get() + 1);
        self.numbered.get()
    }

    /// The number of a work whose value `computing` awaits.
    pub(crate) fn awaiting(&self, computing: Rc<Computing>) -> u64 {
        let number = self.number();
        self.awaited
            .borrow_mut()
            .insert(number, Awaited::Future(computing));
        number
    }

    /// `run`, work `number`, handed to the workers, told `cancelled`.
    pub(crate) fn start(&self, number: u64, run: Run, cancelled: Cancelled) {
        self.started.set(self.started.get() + 1);
        if let Err(refused) = self.workers.start(number, run, cancelled) {
            *self.refused.borrow_mut() = Some(refused);
        }
    }
}

/// The crash path of a work that panicked on a worker, in a build that
/// unwinds: the loop's thread panics with it, as a release build aborts at
/// the worker's panic.
pub(crate) fn panicked() -> ! {
    panic!(
        "a work handed to a worker panicked there, so its value never came: a worker's panic takes the process's one crash path, as a release build aborts at it (the desktop's rulebook, R16)"
    )
}

/// The first deadline of a timer of `period`, last due at `deadline`, after
/// `now`: on the grid of its first, so that a late wakeup neither drifts
/// it nor fires it again for each period it missed.
fn next_after(deadline: Instant, now: Instant, period: Duration) -> Instant {
    let late = now.saturating_duration_since(deadline).as_nanos();
    let missed = late / period.as_nanos().max(1);
    let periods = u32::try_from(missed.saturating_add(1)).unwrap_or(u32::MAX);
    deadline + period.saturating_mul(periods)
}

/// `reading` in microseconds, standing at the end of an `i64`.
fn microseconds(reading: Duration) -> i64 {
    i64::try_from(reading.as_micros()).unwrap_or(i64::MAX)
}

/// A window's main loop: its runtime, the loop it waits on, its executor,
/// workers and frame clock, on one clock.
pub struct MainLoop<S: 'static> {
    event_loop: EventLoop<Inbox<S>>,
    inbox: Inbox<S>,
    runtime: Runtime<S>,
    core: Rc<Core<S>>,
    executor: Executor,
    frames: FrameClock,
    surface: Option<Box<dyn Surface>>,
    /// The changes flushed before a surface showed the window, handed to
    /// it as it does.
    unshown: Vec<Change>,
    clock: Arc<dyn Now + Send + Sync>,
    /// The numbers of the works ended, which the workers send, and whether
    /// each ran to its end.
    ended: Receiver<(u64, bool)>,
    watchdog: Option<Arc<Watchdog>>,
    tally: Tally,
}

impl<S: 'static> fmt::Debug for MainLoop<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MainLoop")
            .field("runtime", &self.runtime)
            .field("executor", &self.executor)
            .field("frames", &self.frames)
            .field("tally", &self.tally)
            .finish_non_exhaustive()
    }
}

impl<S: 'static> MainLoop<S> {
    /// The loop of the window `runtime` shows, on `clock`: the machine's
    /// ([`atomos_monotonic::Monotonic`]) in a program, the test world's in
    /// a test.
    ///
    /// # Errors
    ///
    /// [`Error::Loop`] where the loop's epoll instance, timer descriptor or
    /// ping cannot be made.
    pub fn new(runtime: Runtime<S>, clock: Arc<dyn Now + Send + Sync>) -> Result<Self, Error> {
        Self::spawning(runtime, clock, workers::on_thread)
    }

    /// The loop of [`Self::new`], its workers started by `spawn`.
    pub(crate) fn spawning(
        runtime: Runtime<S>,
        clock: Arc<dyn Now + Send + Sync>,
        spawn: Spawn,
    ) -> Result<Self, Error> {
        let event_loop = EventLoop::on(Arc::clone(&clock))?;
        let (ping, source) = make_ping()?;
        event_loop
            .handle()
            .insert_source(source, |(), inbox: &mut Inbox<S>| {
                inbox.pinged = true;
                inbox.woken = true;
            })?;
        let (ended, told) = mpsc::channel();
        let core = Rc::new(Core {
            handle: event_loop.handle(),
            updates: RefCell::default(),
            awaited: RefCell::default(),
            timers: RefCell::default(),
            workers: Workers::new(Workers::processors(), ended, ping.clone(), spawn),
            numbered: Cell::new(0),
            started: Cell::new(0),
            refused: RefCell::new(None),
            prompted: Cell::new(false),
            hurried: Cell::new(None),
            ping: ping.clone(),
            turning: Cell::new(false),
        });
        Ok(Self {
            event_loop,
            inbox: Inbox::new(),
            runtime,
            core,
            executor: Executor::new(ping),
            frames: FrameClock::new(),
            surface: None,
            unshown: Vec::new(),
            clock,
            ended: told,
            watchdog: None,
            tally: Tally::default(),
        })
    }

    /// The window's runtime.
    #[must_use]
    pub fn runtime(&self) -> &Runtime<S> {
        &self.runtime
    }

    /// The loop's handle, which the platform inserts its sources with: each
    /// callback is handed the [`Inbox`].
    #[must_use]
    pub fn loop_handle(&self) -> LoopHandle<Inbox<S>> {
        self.event_loop.handle()
    }

    /// What a callback of another of the loop's sources -- a bus's
    /// answer or signal, a watched file -- changes the state through,
    /// run as a task's change is ([`Updater`]).
    #[must_use]
    pub fn updater(&self) -> Updater<S> {
        Updater::new(&self.core)
    }

    /// What the loop's sources tell the next turn: where input given
    /// outside a source -- the program's own, at its start -- is queued.
    pub fn inbox(&mut self) -> &mut Inbox<S> {
        &mut self.inbox
    }

    /// Polls the tasks woken in `order` from here on.
    pub fn order(&mut self, order: Order) {
        self.executor.order(order);
    }

    /// `surface` the window's, for as long as the loop runs: handed the
    /// changes flushed before, and frames drawn on it from the next turn;
    /// none before.
    ///
    /// # Errors
    ///
    /// [`Error::Shown`] where the window has a surface already: the frame
    /// callback it asked for and the changes it was handed are that
    /// surface's, which another would never answer nor hold.
    pub fn show(&mut self, surface: impl Surface + 'static) -> Result<(), Error> {
        if self.surface.is_some() {
            return Err(Error::Shown);
        }
        let mut surface: Box<dyn Surface> = Box::new(surface);
        let unshown = std::mem::take(&mut self.unshown);
        if !unshown.is_empty() {
            surface.changed(&unshown);
            self.frames.change();
        }
        self.surface = Some(surface);
        Ok(())
    }

    /// A watchdog of the loop, from here on, of the application `app_id`
    /// on the current thread -- the loop's --, saying its entries in
    /// `journal` and reading its ages on the loop's clock, its thread paced
    /// by `pacing`: each step of a turn marked, and its end told as the
    /// loop returning (R16.5). The test world keeps it, to tell it the
    /// clock moved ([`Watchdog::moved`]).
    ///
    /// # Errors
    ///
    /// [`Error::Thread`] where the current thread's ID cannot be read or
    /// the watchdog's thread cannot be started.
    pub fn watch(
        &mut self,
        app_id: &str,
        journal: impl Journal + Send + 'static,
        pacing: Pacing,
    ) -> Result<Arc<Watchdog>, Error> {
        let main = atomos_syscall::thread::gettid()
            .map_err(io::Error::from)
            .map_err(Error::Thread)?;
        let watchdog = Watchdog::start(app_id, main, journal, Arc::clone(&self.clock), pacing)
            .map_err(Error::Thread)?;
        let watchdog = Arc::new(watchdog);
        self.watchdog = Some(Arc::clone(&watchdog));
        Ok(watchdog)
    }

    /// Runs `handler` on the state now, outside a turn -- the program's
    /// own start --, and takes in what it asked; the flush is the next
    /// turn's.
    ///
    /// # Errors
    ///
    /// The runtime's refusal, or what taking a timer in failed with;
    /// a worker its work needed that could not be started
    /// ([`Error::Thread`]), said first; or a wait under a second it asked
    /// ([`Error::Hurried`]).
    pub fn handle<R>(
        &mut self,
        handler: impl FnOnce(&mut WriteContext<'_, S>) -> R,
    ) -> Result<R, Error> {
        let answer = self
            .runtime
            .handle(handler)
            .map_err(Error::from)
            .and_then(|answer| self.take_in().map(|()| answer));
        self.said(answer)
    }

    /// Shows `view`, a view of the window's state, run with `props`, as the
    /// window's root, as [`Runtime::mount`](crate::Runtime::mount); its
    /// changes are drawn at the next frame.
    ///
    /// # Errors
    ///
    /// The runtime's refusal, or what taking in what it asked failed with;
    /// a worker its work needed that could not be started
    /// ([`Error::Thread`]), said first; or a wait under a second it asked
    /// ([`Error::Hurried`]).
    pub fn mount<P, F, R>(&mut self, props: P, view: F) -> Result<Flushed, Error>
    where
        P: PartialEq + 'static,
        F: Fn(&mut StateContext<'_, S, P>) -> R + 'static,
        R: Output + 'static,
    {
        let flushed = self.runtime.mount(props, view).map_err(Error::from);
        let flushed = flushed.and_then(|flushed| {
            self.changed(&flushed.changes);
            self.take_in().map(|()| flushed)
        });
        self.said(flushed)
    }

    /// How many workers the window's work started: none for a window that
    /// handed no work off its thread.
    #[must_use]
    pub fn workers(&self) -> usize {
        self.core.workers.started()
    }

    /// What every turn did, summed.
    #[must_use]
    pub fn tally(&self) -> Tally {
        self.tally
    }

    /// When the loop's next timer is due, where one is: how far the test
    /// world's clock moves to reach it.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.event_loop.next_deadline()
    }

    /// Whether the window is at rest at the clock's now: no input, change,
    /// task or frame waits, no work is unfinished and no timer is due --
    /// what the test world's settle reaches. A declared timer not yet due
    /// is rest, and so is a frame callback outstanding with no change
    /// waiting for it.
    #[must_use]
    pub fn is_settled(&self) -> bool {
        !self.is_ready()
            && self.core.awaited.borrow().is_empty()
            && self.executor.running() == 0
            && !(self.frames.is_changed() && self.surface.is_some())
            && self
                .next_deadline()
                .is_none_or(|due| due > self.clock.now())
    }

    /// Whether the next turn has its work without waiting: input, a timer
    /// fired, a frame answered, a task woken or its change, a flush, or a
    /// frame to draw or ask for.
    fn is_ready(&self) -> bool {
        !self.inbox.input.is_empty()
            || !self.inbox.fired.is_empty()
            || self.inbox.answered_us.is_some()
            || self.executor.is_ready()
            || !self.core.updates.borrow().is_empty()
            || self.runtime.is_pending()
            || (self.frames.is_due() && self.surface.is_some())
    }

    /// One turn: waits until a source has events or `wait` has passed --
    /// for none where something waits already --, then takes the turn's
    /// steps in their order, and says what it did.
    ///
    /// # Errors
    ///
    /// The loop's failure, the runtime's refusal, a worker that could not
    /// be started, the clock unread, or the first wait under a second
    /// asked outside an input handler ([`Error::Hurried`], once the input
    /// is done); each ends the turn there, and what the turn did until
    /// then is counted in the tally ([`Self::tally`]).
    ///
    /// # Panics
    ///
    /// Where a work's value never came as its worker panicked, in a build
    /// that unwinds: the crash path of a worker's panic.
    pub fn turn(&mut self, wait: Option<Duration>) -> Result<Turned, Error> {
        let mut turned = Turned::default();
        self.core.turning.set(true);
        let stepped = self.steps(wait, &mut turned);
        self.core.turning.set(false);
        turned.works_started = self.core.started.take();
        // What the turn kept to say and did not -- it ended on another
        // error first --, a worker that could not be started or a wait
        // refused, goes with the turn: the next says only its own.
        self.core.refused.borrow_mut().take();
        self.core.hurried.take();
        // The loop returns on every way out of the turn, its error's too.
        if let Some(watchdog) = &self.watchdog {
            watchdog.returned();
        }
        // What the turn did counts however it ended: a turn its refusal
        // ended was woken, fired its timers and ran its handlers all the
        // same.
        self.tally.add(&turned);
        stepped.map(|()| turned)
    }

    /// The turn's wait and steps, in their order, counted into `turned`.
    fn steps(&mut self, wait: Option<Duration>, turned: &mut Turned) -> Result<(), Error> {
        let wait = if self.is_ready() {
            Some(Duration::ZERO)
        } else {
            wait
        };
        self.inbox.dispatching = true;
        let dispatched = self.event_loop.dispatch(wait, &mut self.inbox);
        self.inbox.dispatching = false;
        dispatched?;
        turned.woken = std::mem::take(&mut self.inbox.woken);
        turned.timers_fired = std::mem::take(&mut self.inbox.timers_fired);
        self.input(turned)?;
        if self.runtime.is_pending() {
            self.mark(Handler::Flush);
            let flushed = self.runtime.flush()?;
            self.changed(&flushed.changes);
            turned.flushed = Some(flushed);
            turned.steps.push(Step::Flush);
        }
        self.frame(turned)
    }

    /// `changes`, a flush's, handed to the window's surface, which draws
    /// them at its next frame; kept until one shows it.
    fn changed(&mut self, changes: &[Change]) {
        if changes.is_empty() {
            return;
        }
        if let Some(surface) = &mut self.surface {
            surface.changed(changes);
            self.frames.change();
        } else {
            self.unshown.extend_from_slice(changes);
        }
    }

    /// The turn's input: the platform's, the declared timers', the
    /// workers' values and the tasks', each a handler, in that order.
    fn input(&mut self, turned: &mut Turned) -> Result<(), Error> {
        let before = turned.handlers;
        while let Some((handler, input)) = self.inbox.input.pop_front() {
            self.mark(handler);
            self.core.prompted.set(true);
            let answered = input(&mut self.runtime)
                .map_err(Error::from)
                .and_then(|()| self.take_in());
            self.core.prompted.set(false);
            answered?;
            turned.handlers += 1;
        }
        for number in std::mem::take(&mut self.inbox.fired) {
            self.mark(Handler::Timer);
            if self.fire(number)? {
                turned.declared_fired += 1;
                turned.handlers += 1;
            }
        }
        if std::mem::take(&mut self.inbox.pinged) {
            let ended: Vec<(u64, bool)> = self.ended.try_iter().collect();
            for (number, finished) in ended {
                self.mark(Handler::WorkerReport);
                turned.works_ended += u32::from(self.hand_back(number, finished)?);
            }
        }
        if self.executor.is_ready() {
            self.mark(Handler::Task);
            turned.tasks_polled = self.executor.poll_ready(&self.core.prompted);
        }
        loop {
            let update = self.core.updates.borrow_mut().pop_front();
            let Some(update) = update else {
                break;
            };
            self.mark(Handler::Task);
            self.runtime.handle(update)?;
            turned.handlers += 1;
            self.take_in()?;
        }
        if turned.handlers > before || turned.tasks_polled > 0 || turned.works_ended > 0 {
            turned.steps.push(Step::Input);
        }
        // Every handler of the input ran, and what each asked besides was
        // taken in: what the loop kept to say ends the turn now.
        self.kept()
    }

    /// `outcome`, said with what the loop kept to say: a worker that could
    /// not be started before it, the first wait under a second refused
    /// where `outcome` is none of its own error; either said, or gone with
    /// the error, never kept for a later call.
    fn said<T>(&self, outcome: Result<T, Error>) -> Result<T, Error> {
        match self.kept() {
            Err(refused @ Error::Thread(_)) => Err(refused),
            kept => outcome.and_then(|value| kept.map(|()| value)),
        }
    }

    /// What the loop kept to say since it last said it, taken: a worker
    /// that could not be started, the graver, before the first wait under
    /// a second refused.
    fn kept(&self) -> Result<(), Error> {
        let refused = self.core.refused.borrow_mut().take();
        let hurried = self.core.hurried.take();
        match (refused, hurried) {
            (Some(refused), _) => Err(Error::Thread(refused)),
            (None, Some(after)) => Err(Error::Hurried { after }),
            (None, None) => Ok(()),
        }
    }

    /// Runs the handler of the declared timer `number`, where it is still
    /// declared -- its handle not dropped earlier in the turn --; whether
    /// it ran.
    fn fire(&mut self, number: u64) -> Result<bool, Error> {
        let taken = self.core.timers.borrow_mut().remove(&number);
        let Some(mut declared) = taken else {
            return Ok(false);
        };
        if declared.once
            && let Some(life) = declared.life.upgrade()
        {
            life.left();
        }
        self.runtime.handle(|context| (declared.fired)(context))?;
        self.take_in()?;
        if !declared.once && declared.life.strong_count() > 0 {
            self.core.timers.borrow_mut().insert(number, declared);
        }
        Ok(true)
    }

    /// Hands work `number`'s value back -- to its handler, or to the task
    /// that awaits it --, where it is still awaited; whether it was. A
    /// work that did not run to its end, `finished` not, panicked: the
    /// crash path, awaited or cancelled.
    fn hand_back(&mut self, number: u64, finished: bool) -> Result<bool, Error> {
        if !finished {
            panicked();
        }
        let awaited = self.core.awaited.borrow_mut().remove(&number);
        match awaited {
            None => Ok(false),
            Some(Awaited::Handler {
                done,
                running,
                life,
            }) => {
                running.set(false);
                // Awaited still, its handle lives: the work left the loop.
                life.upgrade().into_iter().for_each(|life| life.left());
                self.runtime.handle(done)?;
                self.take_in()?;
                Ok(true)
            }
            Some(Awaited::Future(computing)) => {
                // Its first poll left its waker.
                let waker = computing.waker.borrow_mut().take();
                waker.into_iter().for_each(Waker::wake);
                Ok(true)
            }
        }
    }

    /// The turn's frame, where the window is shown: a frame drawn after a
    /// change -- at once after rest, else at a frame callback's answer --,
    /// or the callback asked for.
    fn frame(&mut self, turned: &mut Turned) -> Result<(), Error> {
        for (number, feedback) in self.inbox.feedback.drain(..) {
            self.frames.feedback(number, feedback);
        }
        let answered = self.inbox.answered_us.take();
        let Some(surface) = &mut self.surface else {
            return Ok(());
        };
        let now_us = microseconds(self.clock.monotonic().map_err(Error::Clock)?);
        match self.frames.next(now_us, answered) {
            Next::Nothing => {}
            Next::Request => {
                surface.request_frame();
                turned.frames_requested += 1;
            }
            Next::Draw(frame) => {
                if let Some(watchdog) = &self.watchdog {
                    watchdog.dispatching(Handler::Frame);
                }
                surface.layout();
                surface.paint(&frame);
                surface.commit(&frame);
                turned
                    .steps
                    .extend([Step::Layout, Step::Paint, Step::Commit]);
                turned.frames_drawn += 1;
                // The commit asked for a frame callback.
                turned.frames_requested += 1;
                if let Some(watchdog) = &self.watchdog {
                    watchdog.drawn();
                }
                // After the commit, from the loop's state: nothing waits to
                // run -- no input, task woken, change or frame due --, no
                // work's value is awaited and no task runs, either of which
                // would change what is shown.
                turned.rested = !self.is_ready()
                    && self.core.awaited.borrow().is_empty()
                    && self.executor.running() == 0;
            }
        }
        Ok(())
    }

    /// Marks `handler`'s work on the watchdog, where one watches.
    fn mark(&self, handler: Handler) {
        if let Some(watchdog) = &self.watchdog {
            watchdog.dispatching(handler);
        }
    }

    /// Takes in what the handlers asked since it last did: each timer into
    /// the loop's deadlines, each work to the workers, each task into the
    /// executor; a request whose handle was dropped already is dropped,
    /// unjudged. A wait under a second asked outside an input handler is
    /// refused alone -- kept as the core's `hurried`, what the handler
    /// asked besides taken in --, and said as the input ends.
    fn take_in(&mut self) -> Result<(), Error> {
        for request in self.runtime.schedule().take() {
            match request {
                Request::Timer { due, fired, life } => {
                    if let Some(life) = life.upgrade() {
                        if let Due::Once(after) = due
                            && after < SECOND
                            && !self.core.prompted.get()
                        {
                            // Refused, the rest taken in all the same: the
                            // turn says the refusal once its input is done.
                            self.core.hurry(after);
                            continue;
                        }
                        self.declare(due, fired, &life)?;
                    }
                }
                Request::Work {
                    run,
                    done,
                    cancelled,
                    running,
                    life,
                } => {
                    if let Some(life) = life.upgrade() {
                        self.hand_off(run, done, cancelled, running, &life);
                    }
                }
                Request::Task {
                    start,
                    finished,
                    life,
                } => {
                    if let Some(life) = life.upgrade() {
                        let number = self.core.number();
                        let future = start(Tasked::new(Rc::clone(&self.core)));
                        let prompted = self.core.prompted.get();
                        self.executor
                            .spawn(number, future, finished, &life, prompted);
                    }
                }
            }
        }
        Ok(())
    }

    /// A timer of `due` running `fired`, in the loop's deadlines, taken out
    /// as `life` ends.
    fn declare(&self, due: Due, fired: Fired<S>, life: &Rc<Life>) -> Result<(), Error> {
        let number = self.core.number();
        let (first, again) = match due {
            Due::Once(after) => (after, None),
            Due::Every(period) => (period.duration(), Some(period.duration())),
        };
        let clock = Arc::clone(&self.clock);
        let inserted = self.core.handle.insert_source(
            atomos_event_loop::Timer::from_duration(first),
            move |deadline, inbox: &mut Inbox<S>| {
                inbox.timer(number);
                again.map_or(TimeoutAction::Drop, |period| {
                    TimeoutAction::ToInstant(next_after(deadline, clock.now(), period))
                })
            },
        );
        let token = inserted?;
        self.core.timers.borrow_mut().insert(
            number,
            Declared {
                fired,
                life: Rc::downgrade(life),
                once: again.is_none(),
            },
        );
        let core = Rc::downgrade(&self.core);
        life.taken_in(move || {
            if let Some(core) = core.upgrade() {
                // Out of the loop either way: a loop that ended dropped it.
                let _ = core.handle.remove(token);
                core.timers.borrow_mut().remove(&number);
            }
        });
        Ok(())
    }

    /// `run` handed to the workers, its value to `done`, and its handle's
    /// end told to it by `cancelled`.
    fn hand_off(
        &self,
        run: Run,
        done: Done<S>,
        cancelled: Cancelled,
        running: Rc<Cell<bool>>,
        life: &Rc<Life>,
    ) {
        let number = self.core.number();
        self.core.awaited.borrow_mut().insert(
            number,
            Awaited::Handler {
                done,
                running,
                life: Rc::downgrade(life),
            },
        );
        self.core.start(number, run, cancelled.clone());
        let core = Rc::downgrade(&self.core);
        life.taken_in(move || {
            cancelled.cancel();
            if let Some(core) = core.upgrade() {
                core.awaited.borrow_mut().remove(&number);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::Arc;
    use std::time::Duration;

    use atomos_monotonic::{Moved, Now as _};
    use atomos_watchdog::Handler;

    use super::{Error, MainLoop, Period, SECOND, Timer, Work, next_after};
    use crate::runtime::Runtime;

    /// Verifies: R22.5. Technique: fault-injection. Oracle: specification.
    ///
    /// A wait refused, and a worker that could not be started, in a turn
    /// that another error ends first go with that turn: the turn says its
    /// error, and the next, a person's key, is no refusal of what it never
    /// asked.
    #[test]
    fn a_refusal_not_said_goes_with_its_turn() {
        let mut main_loop =
            MainLoop::new(Runtime::new(|_| ()), Arc::new(Moved::new())).expect("a loop");
        // A handler of the turn asked a wait under a second, refused, and
        // work whose worker could not be started, both kept to be said as
        // the input ends; an input then fails.
        main_loop.core.hurry(SECOND / 4);
        *main_loop.core.refused.borrow_mut() = Some(io::Error::other("no thread left"));
        main_loop.inbox().input(Handler::Key, |_| {
            Err(crate::Error::Unequal {
                view: "keys::typed",
            })
        });
        let failed = main_loop.turn(Some(Duration::ZERO));
        assert!(
            matches!(failed, Err(Error::Runtime(crate::Error::Unequal { .. }))),
            "{failed:?}"
        );
        main_loop
            .inbox()
            .input(Handler::Key, |runtime| runtime.handle(|_| ()));
        let typed = main_loop.turn(Some(Duration::ZERO)).expect("its own turn");
        assert_eq!(typed.handlers, 1);
        // Both turns are counted, the failed one too.
        assert_eq!(main_loop.tally().turns, 2);
    }

    /// Verifies: R12.1. Technique: fault-injection. Oracle: specification.
    ///
    /// A worker that cannot be started is said by the call that asked the
    /// work, as the loop's thread refused, and not again: the next turn is
    /// its own.
    #[test]
    fn a_worker_that_cannot_be_started_is_said_by_the_call_that_asked_it() {
        let runtime = Runtime::new(|_| None::<Work>);
        let mut main_loop = MainLoop::spawning(runtime, Arc::new(Moved::new()), |_| {
            Err(io::Error::other("no thread left"))
        })
        .expect("a loop");
        let refused = main_loop.handle(|work| {
            let computed = work.compute(|_| Ok::<_, ()>(()), |_, _| ());
            **work = Some(computed);
        });
        assert!(
            matches!(&refused, Err(Error::Thread(refused)) if refused.to_string() == "no thread left"),
            "{refused:?}"
        );
        main_loop.turn(Some(Duration::ZERO)).expect("its own turn");
    }

    /// What a test's window keeps of what its handlers asked.
    #[derive(Default)]
    struct Asked {
        works: Vec<Work>,
        timers: Vec<Timer>,
    }

    /// Verifies: R12.1, R22.5. Technique: fault-injection. Oracle: specification.
    ///
    /// A timer's handler whose work cannot be started and which asks a
    /// wait under a second: the turn says the worker, the graver, and the
    /// next turn neither -- each goes with the turn that kept it.
    #[test]
    fn a_worker_that_cannot_be_started_is_said_before_a_refused_wait() {
        let clock = Arc::new(Moved::new());
        let runtime = Runtime::new(|_| Asked::default());
        let mut main_loop = MainLoop::spawning(runtime, clock.clone(), |_| {
            Err(io::Error::other("no thread left"))
        })
        .expect("a loop");
        main_loop
            .handle(|asked| {
                let timer = asked.after(SECOND, |asked| {
                    let work = asked.compute(|_| Ok::<_, ()>(()), |_, _| ());
                    asked.works.push(work);
                    let blink = asked.after(SECOND / 4, |_| ());
                    asked.timers.push(blink);
                });
                asked.timers.push(timer);
            })
            .expect("declared");
        clock.advance(SECOND);
        let refused = main_loop.turn(Some(Duration::ZERO));
        assert!(
            matches!(&refused, Err(Error::Thread(refused)) if refused.to_string() == "no thread left"),
            "{refused:?}"
        );
        main_loop.turn(Some(Duration::ZERO)).expect("its own turn");
    }

    /// A kind of node for a root the runtime refuses.
    struct Label;

    impl crate::Kind for Label {
        const WORD: &'static str = "label";
    }

    /// A root that keys two children alike, which the runtime refuses.
    fn twice(_: &mut crate::StateContext<'_, ()>) -> crate::NodeElement {
        crate::NodeElement::new(Label).keyed([
            ("notes.txt", crate::NodeElement::new(Label)),
            ("notes.txt", crate::NodeElement::new(Label)),
        ])
    }

    /// Verifies: R22.5, R4.3. Technique: fault-injection. Oracle: specification.
    ///
    /// A refusal kept goes with a call of the program's that fails on its
    /// own -- a mount the runtime refuses, a handler of a refused runtime
    /// --: it says its own error, and nothing is left for a later call.
    #[test]
    fn a_refusal_kept_goes_with_a_call_that_fails() {
        let mut main_loop =
            MainLoop::new(Runtime::new(|_| ()), Arc::new(Moved::new())).expect("a loop");
        main_loop.core.hurry(SECOND / 4);
        let mounted = main_loop.mount((), twice);
        assert!(
            matches!(
                mounted,
                Err(Error::Runtime(crate::Error::Duplicated { .. }))
            ),
            "{mounted:?}"
        );
        assert_eq!(main_loop.core.hurried.get(), None);
        // Refused, the runtime stays so: a handler's call fails with it.
        main_loop.core.hurry(SECOND / 4);
        let handled = main_loop.handle(|_| ());
        assert!(
            matches!(
                handled,
                Err(Error::Runtime(crate::Error::Duplicated { .. }))
            ),
            "{handled:?}"
        );
        assert_eq!(main_loop.core.hurried.get(), None);
    }

    /// Verifies: R12.1, R4.3. Technique: fault-injection. Oracle: specification.
    ///
    /// A worker that could not be started, kept, is said before the
    /// call's own error -- a mount the runtime refuses, a handler of a
    /// refused runtime --, as the calls' errors promise, and is gone with
    /// it.
    #[test]
    fn a_worker_kept_is_said_before_a_call_s_own_error() {
        let mut main_loop =
            MainLoop::new(Runtime::new(|_| ()), Arc::new(Moved::new())).expect("a loop");
        *main_loop.core.refused.borrow_mut() = Some(io::Error::other("no thread left"));
        let mounted = main_loop.mount((), twice);
        assert!(
            matches!(&mounted, Err(Error::Thread(refused)) if refused.to_string() == "no thread left"),
            "{mounted:?}"
        );
        assert!(main_loop.core.refused.borrow().is_none());
        // Refused, the runtime stays so: the kept worker still goes first.
        *main_loop.core.refused.borrow_mut() = Some(io::Error::other("no thread left"));
        let handled = main_loop.handle(|_| ());
        assert!(
            matches!(&handled, Err(Error::Thread(refused)) if refused.to_string() == "no thread left"),
            "{handled:?}"
        );
        assert!(main_loop.core.refused.borrow().is_none());
    }

    /// Verifies: R22.5. Technique: boundary. Oracle: specification.
    ///
    /// A repeating timer's next deadline is on the grid of its first: a
    /// period after the last where it fired on time, and the first after
    /// now, the periods missed skipped, where it fired late.
    #[test]
    fn a_repeating_timer_s_next_deadline_is_on_its_grid() {
        let deadline = Moved::new().now();
        let period = Period::MINUTE.duration();
        assert_eq!(next_after(deadline, deadline, period), deadline + period);
        let late = deadline + period / 4;
        assert_eq!(next_after(deadline, late, period), deadline + period);
        let missed = deadline + period * 5 / 2;
        assert_eq!(next_after(deadline, missed, period), deadline + period * 3);
        let exact = deadline + period * 2;
        assert_eq!(next_after(deadline, exact, period), deadline + period * 3);
    }
}
