// SPDX-License-Identifier: Apache-2.0

//! What a handler asks of time, and the handles it keeps for it (frameworks
//! §7 rule 5, the desktop's rulebook R12.3): a timer, a piece of work for
//! the workers, a task of the executor. A handler asks through its context
//! ([`WriteContext::after`], [`WriteContext::every`],
//! [`WriteContext::compute`], [`WriteContext::spawn`]); the request waits in
//! the runtime until the window's main loop takes it in after the handler,
//! and the handle the handler keeps in its state is the request's life:
//! dropped, it cancels what it asked -- taken out of the loop at once, or
//! never taken in --, so that a new input replacing the handle, a Clear
//! dropping it and a window's close dropping its state cancel the work by
//! construction.

use std::cell::{Cell, RefCell};
use std::fmt;
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use super::executor::Tasked;
use crate::write::WriteContext;

/// A handler of a timer: run each time it fires, as any handler is.
pub(crate) type Fired<S> = Box<dyn FnMut(&mut WriteContext<'_, S>)>;

/// The work a worker runs: the closure the handler gave, its value written
/// into the slot the handler's side reads.
pub(crate) type Run = Box<dyn FnOnce(&Cancelled) + Send>;

/// What hands a work's value back: its handler run with the value, which
/// a work that ran to its end wrote.
pub(crate) type Done<S> = Box<dyn FnOnce(&mut WriteContext<'_, S>)>;

/// A task's start: its future, made from its context.
pub(crate) type Start<S> = Box<dyn FnOnce(Tasked<S>) -> Pin<Box<dyn Future<Output = ()>>>>;

/// The life a handle and its request share. Held by the handle alone, so
/// that the handle dropped ends it: what the loop took in is taken out by
/// the removal it was given, at once.
pub(crate) struct Life {
    /// How the loop takes the request's work out, once it took it in; none
    /// before, and none once the work left the loop by itself.
    remove: RefCell<Option<Box<dyn FnOnce()>>>,
}

impl Life {
    /// A life of a request not yet taken in.
    pub(crate) fn new() -> Rc<Self> {
        Rc::new(Self {
            remove: RefCell::new(None),
        })
    }

    /// The loop took the work in, and takes it out by `remove`.
    pub(crate) fn taken_in(&self, remove: impl FnOnce() + 'static) {
        *self.remove.borrow_mut() = Some(Box::new(remove));
    }

    /// The work left the loop by itself -- a timer that fired once, a task
    /// that ended, a work handed back --: nothing is left to take out.
    pub(crate) fn left(&self) {
        drop(self.remove.borrow_mut().take());
    }
}

impl Drop for Life {
    fn drop(&mut self) {
        if let Some(remove) = self.remove.get_mut().take() {
            remove();
        }
    }
}

impl fmt::Debug for Life {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Life")
            .field("taken_in", &self.remove.borrow().is_some())
            .finish()
    }
}

/// The period of a repeating timer: whole seconds, one at the least. A
/// value that changes faster than once a second is visible motion, which
/// the frame clock draws on the predicted presentation time, never a timer
/// (the desktop's rulebook R20.4, R22.5): no period below a second can be
/// written.
///
/// ```
/// use std::num::NonZeroU32;
/// use std::time::Duration;
///
/// use atomos_view::time::Period;
///
/// assert_eq!(Period::MINUTE.duration(), Duration::from_secs(60));
/// assert_eq!(Period::seconds(NonZeroU32::MIN).duration(), Duration::from_secs(1));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Period {
    /// How many seconds.
    seconds: NonZeroU32,
}

impl Period {
    /// A minute: a clock's tick, the one timer an app at rest may keep
    /// (R22.5).
    pub const MINUTE: Self = Self {
        seconds: NonZeroU32::MIN.saturating_add(59),
    };

    /// A period of `seconds`.
    #[must_use]
    pub const fn seconds(seconds: NonZeroU32) -> Self {
        Self { seconds }
    }

    /// Its length.
    #[must_use]
    pub fn duration(self) -> Duration {
        Duration::from_secs(u64::from(self.seconds.get()))
    }
}

/// A second: the shortest wait asked outside an input handler, and the
/// shortest period of a repeating timer ([`Period`]).
pub(crate) const SECOND: Duration = Duration::from_secs(1);

/// When a timer fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Due {
    /// Once, this long after it is taken in.
    Once(Duration),
    /// Each period, the first a period after it is taken in.
    Every(Period),
}

/// A timer a handler declared ([`WriteContext::after`],
/// [`WriteContext::every`]), kept in the state it serves: dropped, it is
/// cancelled, and fires no more -- taken out of the loop's deadlines at
/// once, so that it wakes nothing.
#[must_use = "a timer dropped is cancelled at once: keep it in the state it serves"]
#[derive(Debug)]
pub struct Timer {
    /// Its life, which its request shares: held, so that its drop cancels.
    #[expect(dead_code, reason = "held for its drop alone, which cancels the timer")]
    life: Rc<Life>,
    /// Its period, where it repeats.
    period: Option<Period>,
}

impl Timer {
    /// Its period, as it was declared; none for a timer that fires once.
    #[must_use]
    pub fn period(&self) -> Option<Period> {
        self.period
    }
}

/// What a worker's work is told of its handle: whether it was dropped, so
/// that work the model computes in steps stops between two (R12.3, the
/// model's cancel flag).
#[derive(Debug, Clone, Default)]
pub struct Cancelled {
    /// Set as the handle is dropped.
    flag: Arc<AtomicBool>,
}

impl Cancelled {
    /// Whether the handle was dropped: its value is no longer awaited.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        // Ordering: Relaxed -- a lone flag the work looks at between its
        // steps: nothing else is read by it, and a late sight costs a step.
        self.flag.load(Ordering::Relaxed)
    }

    /// The handle is dropped.
    pub(crate) fn cancel(&self) {
        // Ordering: Relaxed -- the flag alone is told: the work reads nothing
        // else by it, and its value is never handed back either way.
        self.flag.store(true, Ordering::Relaxed);
    }
}

/// A piece of work handed to the workers ([`WriteContext::compute`]), kept
/// in the state it serves: dropped, its value is never handed back and its
/// work is told so ([`Cancelled`]).
#[must_use = "work dropped is cancelled at once: keep it in the state it serves"]
#[derive(Debug)]
pub struct Work {
    /// Its life, which its request shares: held, so that its drop cancels.
    #[expect(dead_code, reason = "held for its drop alone, which cancels the work")]
    life: Rc<Life>,
    /// Whether its value is still to come.
    running: Rc<Cell<bool>>,
}

impl Work {
    /// Whether its value is still to come: what a spinner or a progress bar
    /// shows while it is so (R22.11).
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.running.get()
    }
}

/// A task of the window's executor ([`WriteContext::spawn`]), kept in the
/// state it serves: dropped, its future is dropped with every timer and
/// work it waits for.
#[must_use = "a task dropped is cancelled at once: keep it in the state it serves"]
#[derive(Debug)]
pub struct Task {
    /// Its life, which its request shares: held, so that its drop cancels.
    #[expect(dead_code, reason = "held for its drop alone, which cancels the task")]
    life: Rc<Life>,
    /// Whether its future has ended.
    finished: Rc<Cell<bool>>,
}

impl Task {
    /// Whether its future has ended.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.finished.get()
    }
}

/// One request of a handler's, as the loop takes it in.
pub(crate) enum Request<S: 'static> {
    /// A timer.
    Timer {
        due: Due,
        fired: Fired<S>,
        life: Weak<Life>,
    },
    /// A piece of work for the workers.
    Work {
        run: Run,
        done: Done<S>,
        cancelled: Cancelled,
        running: Rc<Cell<bool>>,
        life: Weak<Life>,
    },
    /// A task for the executor.
    Task {
        start: Start<S>,
        finished: Rc<Cell<bool>>,
        life: Weak<Life>,
    },
}

/// The requests of the handlers of one turn, in the order they were made.
pub(crate) struct Schedule<S: 'static> {
    requests: Vec<Request<S>>,
}

impl<S: 'static> Default for Schedule<S> {
    fn default() -> Self {
        Self {
            requests: Vec::new(),
        }
    }
}

impl<S: 'static> Schedule<S> {
    /// The requests made since the loop last took them, in their order.
    pub(crate) fn take(&mut self) -> Vec<Request<S>> {
        std::mem::take(&mut self.requests)
    }
}

impl<S: 'static> fmt::Debug for Schedule<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Schedule")
            .field("requests", &self.requests.len())
            .finish()
    }
}

/// The value a work leaves for its handler, written by the worker and read
/// on the loop's thread.
pub(crate) type Slot<T> = Arc<Mutex<Option<T>>>;

/// What `slot` holds, taken: a worker that panicked holding its lock wrote
/// nothing half, as it writes the value whole.
pub(crate) fn taken<T>(slot: &Slot<T>) -> Option<T> {
    slot.lock().unwrap_or_else(PoisonError::into_inner).take()
}

/// `value` written into `slot`.
pub(crate) fn fill<T>(slot: &Slot<T>, value: T) {
    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(value);
}

impl<S: 'static> WriteContext<'_, S> {
    /// A timer that runs `fired` once, `after` from when the loop takes it
    /// in, on the window's clock, as a handler of the state; the handle
    /// cancels it as it is dropped. A wait under a second answers a
    /// person's input, and is asked only in an input handler: asked in any
    /// other -- a timer's, a worker's value's, a task's change, the
    /// program's start -- the loop refuses it as it takes it in
    /// ([`Error::Hurried`](crate::time::Error::Hurried)), and takes in
    /// what the handler asked besides. A request whose handle is already
    /// dropped as the loop takes it in is not judged.
    ///
    /// ```
    /// use std::rc::Rc;
    /// use std::sync::Arc;
    /// use std::time::Duration;
    ///
    /// use atomos_monotonic::Moved;
    /// use atomos_view::Runtime;
    /// use atomos_view::time::{MainLoop, Timer};
    ///
    /// struct Toast {
    ///     shown: bool,
    ///     hide: Option<Timer>,
    /// }
    ///
    /// let clock = Arc::new(Moved::new());
    /// let runtime = Runtime::new(|_| Toast { shown: true, hide: None });
    /// let mut main_loop = MainLoop::new(runtime, clock.clone())?;
    /// main_loop.handle(|toast| {
    ///     toast.hide = Some(toast.after(Duration::from_secs(5), |toast| toast.shown = false));
    /// })?;
    /// clock.advance(Duration::from_secs(5));
    /// main_loop.turn(Some(Duration::ZERO))?;
    /// assert!(!main_loop.runtime().state().shown);
    /// # Ok::<(), atomos_view::time::Error>(())
    /// ```
    pub fn after(
        &mut self,
        after: Duration,
        fired: impl FnOnce(&mut WriteContext<'_, S>) + 'static,
    ) -> Timer {
        let mut fired = Some(fired);
        self.timer(
            Due::Once(after),
            Box::new(move |context| {
                // Taken out of the loop as it fires, it fires no more.
                let Some(fired) = fired.take() else { return };
                fired(context);
            }),
        )
    }

    /// A timer that runs `fired` each `period`, the first a period from when
    /// the loop takes it in, until its handle is dropped: declared with its
    /// period, which is a second at the least (R22.5).
    ///
    /// ```
    /// use std::sync::Arc;
    /// use std::time::Duration;
    ///
    /// use atomos_monotonic::Moved;
    /// use atomos_view::Runtime;
    /// use atomos_view::time::{MainLoop, Period, Timer};
    ///
    /// struct Clock {
    ///     minutes: u32,
    ///     tick: Option<Timer>,
    /// }
    ///
    /// let clock = Arc::new(Moved::new());
    /// let runtime = Runtime::new(|_| Clock { minutes: 0, tick: None });
    /// let mut main_loop = MainLoop::new(runtime, clock.clone())?;
    /// main_loop.handle(|state| {
    ///     state.tick = Some(state.every(Period::MINUTE, |state| state.minutes += 1));
    /// })?;
    /// for _ in 0..3 {
    ///     clock.advance(Duration::from_secs(60));
    ///     main_loop.turn(Some(Duration::ZERO))?;
    /// }
    /// assert_eq!(main_loop.runtime().state().minutes, 3);
    /// # Ok::<(), atomos_view::time::Error>(())
    /// ```
    pub fn every(
        &mut self,
        period: Period,
        fired: impl FnMut(&mut WriteContext<'_, S>) + 'static,
    ) -> Timer {
        self.timer(Due::Every(period), Box::new(fired))
    }

    /// A timer of `due`, which runs `fired`.
    fn timer(&mut self, due: Due, fired: Fired<S>) -> Timer {
        let life = Life::new();
        self.schedule().requests.push(Request::Timer {
            due,
            fired,
            life: Rc::downgrade(&life),
        });
        Timer {
            life,
            period: match due {
                Due::Once(_) => None,
                Due::Every(period) => Some(period),
            },
        }
    }

    /// `work` run off the loop's thread by a worker, and its value -- its
    /// result, an error a value too, never lost -- handed back on the loop
    /// to `on_done`, a handler of the state (R12.1, R12.2); the handle
    /// cancels it as it is dropped: `on_done` never runs, and the work is
    /// told so by the [`Cancelled`] it is given. The work is an owned closure
    /// that can be sent, so it holds no state of the window's, which is
    /// not ([`crate::Signal`]; R12.5 by construction). A work that panics
    /// takes the process's one crash path: a release build aborts, and a
    /// build that unwinds ends the loop's thread with the panic at the turn
    /// its value was due ([`MainLoop::turn`](super::MainLoop::turn)).
    ///
    /// ```
    /// use std::sync::Arc;
    /// use std::time::Duration;
    ///
    /// use atomos_monotonic::Monotonic;
    /// use atomos_view::Runtime;
    /// use atomos_view::time::{MainLoop, Work};
    ///
    /// struct Sum {
    ///     total: Option<Result<u64, String>>,
    ///     adding: Option<Work>,
    /// }
    ///
    /// let runtime = Runtime::new(|_| Sum { total: None, adding: None });
    /// let mut main_loop = MainLoop::new(runtime, Arc::new(Monotonic))?;
    /// main_loop.handle(|sum| {
    ///     sum.adding = Some(sum.compute(
    ///         |_| Ok::<_, String>((1..=100).sum()),
    ///         |sum, total| sum.total = Some(total),
    ///     ));
    /// })?;
    /// while main_loop.runtime().state().total.is_none() {
    ///     main_loop.turn(Some(Duration::from_secs(10)))?;
    /// }
    /// assert_eq!(main_loop.runtime().state().total, Some(Ok(5050)));
    /// # Ok::<(), atomos_view::time::Error>(())
    /// ```
    pub fn compute<T: Send + 'static, E: Send + 'static>(
        &mut self,
        work: impl FnOnce(&Cancelled) -> Result<T, E> + Send + 'static,
        on_done: impl FnOnce(&mut WriteContext<'_, S>, Result<T, E>) + 'static,
    ) -> Work {
        let life = Life::new();
        let slot: Slot<Result<T, E>> = Arc::default();
        let filled = Arc::clone(&slot);
        let running = Rc::new(Cell::new(true));
        self.schedule().requests.push(Request::Work {
            run: Box::new(move |cancelled| fill(&filled, work(cancelled))),
            done: Box::new(move |context| {
                // A work that ran to its end wrote its value.
                let Some(value) = taken(&slot) else { return };
                on_done(context, value);
            }),
            cancelled: Cancelled::default(),
            running: Rc::clone(&running),
            life: Rc::downgrade(&life),
        });
        Work { life, running }
    }

    /// A task of the window's executor: the future `task` makes of its
    /// context ([`Tasked`]), which waits on the loop -- for a time, for a
    /// worker's value -- and changes the state through it; run on the
    /// loop's thread, so it may hold what cannot be sent. The handle
    /// cancels it as it is dropped.
    ///
    /// ```
    /// use std::sync::Arc;
    /// use std::time::Duration;
    ///
    /// use atomos_monotonic::Moved;
    /// use atomos_view::Runtime;
    /// use atomos_view::time::{MainLoop, Task};
    /// use atomos_watchdog::Handler;
    ///
    /// struct Search {
    ///     found: Vec<String>,
    ///     running: Option<Task>,
    /// }
    ///
    /// let clock = Arc::new(Moved::new());
    /// let runtime = Runtime::new(|_| Search { found: Vec::new(), running: None });
    /// let mut main_loop = MainLoop::new(runtime, clock.clone())?;
    /// // A key typed: a pause in typing, before the search starts, is a
    /// // wait the input asks.
    /// main_loop.inbox().input(Handler::Key, |runtime| {
    ///     runtime.handle(|search| {
    ///         search.running = Some(search.spawn(|task| async move {
    ///             task.after(Duration::from_millis(300)).await;
    ///             task.update(|search| search.found.push(String::from("notes.txt")));
    ///         }));
    ///     });
    ///     Ok(())
    /// });
    /// main_loop.turn(Some(Duration::ZERO))?;
    /// clock.advance(Duration::from_millis(300));
    /// main_loop.turn(Some(Duration::ZERO))?;
    /// assert_eq!(main_loop.runtime().state().found, ["notes.txt"]);
    /// # Ok::<(), atomos_view::time::Error>(())
    /// ```
    pub fn spawn<F>(&mut self, task: impl FnOnce(Tasked<S>) -> F + 'static) -> Task
    where
        F: Future<Output = ()> + 'static,
    {
        let life = Life::new();
        let finished = Rc::new(Cell::new(false));
        self.schedule().requests.push(Request::Task {
            start: Box::new(move |tasked| Box::pin(task(tasked))),
            finished: Rc::clone(&finished),
            life: Rc::downgrade(&life),
        });
        Task { life, finished }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::num::NonZeroU32;
    use std::rc::Rc;

    use super::{Cancelled, Life, Period};

    /// Verifies: R12.3. Technique: state-transition. Oracle: specification.
    ///
    /// A life taken in is taken out as it is dropped, once; one whose work
    /// left by itself, or never taken in, takes nothing out.
    #[test]
    fn a_life_takes_its_work_out_as_it_is_dropped_unless_it_left() {
        let removed = Rc::new(Cell::new(0));
        let life = Life::new();
        let counting = Rc::clone(&removed);
        life.taken_in(move || counting.set(counting.get() + 1));
        assert!(format!("{life:?}").contains("taken_in: true"));
        drop(life);
        assert_eq!(removed.get(), 1);
        let left = Life::new();
        let counting = Rc::clone(&removed);
        left.taken_in(move || counting.set(counting.get() + 1));
        left.left();
        drop(left);
        drop(Life::new());
        assert_eq!(removed.get(), 1);
    }

    /// Verifies: R12.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_cancel_flag_is_shared_by_its_clones() {
        let cancelled = Cancelled::default();
        let told = cancelled.clone();
        assert!(!told.is_cancelled());
        cancelled.cancel();
        assert!(told.is_cancelled());
    }

    /// Verifies: R22.5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_period_is_whole_seconds_one_at_the_least() {
        let second = Period::seconds(NonZeroU32::MIN).duration();
        assert_eq!((second.as_secs(), second.subsec_nanos()), (1, 0));
        let minute = Period::MINUTE.duration();
        assert_eq!((minute.as_secs(), minute.subsec_nanos()), (60, 0));
        assert!(Period::seconds(NonZeroU32::MIN) < Period::MINUTE);
    }
}
