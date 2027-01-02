// SPDX-License-Identifier: Apache-2.0

//! The window's executor: tasks that wait on the loop, run on its thread
//! (the desktop's rulebook R12.1; decision 0149's loop has none of its
//! own).
//!
//! A task is a future a handler spawned ([`WriteContext::spawn`]); it may
//! hold what cannot be sent, as it never leaves the loop's thread. It waits
//! for a time ([`Tasked::after`], a timer of the loop's own store of
//! deadlines) or a worker's value ([`Tasked::compute`]), and changes the
//! state through [`Tasked::update`], a handler run in the turn's input,
//! before the flush. Its waker queues it to be polled at the turn and,
//! woken from another thread, wakes the loop by a ping; woken on the loop's
//! thread, it costs no wakeup. Each task woken is polled once a turn, in
//! the [`Order`] the loop is told: as woken, or drawn from a seed -- the
//! test world's way to try other interleavings, each replayed by its seed.
//!
//! [`WriteContext::spawn`]: crate::WriteContext::spawn

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, ThreadId};
use std::time::Duration;

use atomos_event_loop::{Ping, RegistrationToken, TimeoutAction};
use atomos_syscall_process::random::Seeded;

use super::Core;
use super::schedule::{Cancelled, Life, SECOND, Slot, fill, taken};
use crate::write::WriteContext;

/// The order the tasks woken for a turn are polled in.
///
/// ```
/// use atomos_view::time::Order;
///
/// assert_eq!(Order::default(), Order::Woken);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Order {
    /// As they were woken: what a program runs.
    #[default]
    Woken,
    /// Drawn from this seed, the same order for the same seed and wakes:
    /// a test's interleaving, replayed by its seed.
    Seeded(u64),
}

/// The tasks woken and not yet polled, by number, each once.
type Ready = Arc<Mutex<VecDeque<u64>>>;

/// What wakes a task: its number queued, and the loop pinged where the
/// wake comes from another thread.
struct Waking {
    number: u64,
    ready: Ready,
    ping: Ping,
    loop_thread: ThreadId,
}

impl Wake for Waking {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let mut ready = self.ready.lock().unwrap_or_else(PoisonError::into_inner);
        if !ready.contains(&self.number) {
            ready.push_back(self.number);
        }
        drop(ready);
        if thread::current().id() != self.loop_thread {
            self.ping.ping();
        }
    }
}

/// A task as the executor keeps it.
struct Entry {
    future: Pin<Box<dyn Future<Output = ()>>>,
    waker: Waker,
    finished: Rc<Cell<bool>>,
    life: Weak<Life>,
    /// Whether an input handler spawned it and it has not been polled
    /// yet: its run to its first wait answers that input.
    prompted: bool,
}

/// The tasks of a window, and those woken.
pub(crate) struct Executor {
    /// Each task, by number, while it runs: taken out while it is polled.
    tasks: Rc<RefCell<BTreeMap<u64, Entry>>>,
    ready: Ready,
    ping: Ping,
    loop_thread: ThreadId,
    order: Order,
    /// The stream a seeded order is drawn from.
    drawn: Seeded,
}

impl fmt::Debug for Executor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Executor")
            .field("tasks", &self.tasks.borrow().len())
            .field("order", &self.order)
            .finish_non_exhaustive()
    }
}

impl Executor {
    /// No task, on the current thread, which is the loop's; a wake from
    /// another pings `ping`.
    pub(crate) fn new(ping: Ping) -> Self {
        Self {
            tasks: Rc::default(),
            ready: Arc::default(),
            ping,
            loop_thread: thread::current().id(),
            order: Order::Woken,
            drawn: Seeded::new(0),
        }
    }

    /// Polls the tasks woken in `order` from here on.
    pub(crate) fn order(&mut self, order: Order) {
        self.order = order;
        if let Order::Seeded(seed) = order {
            self.drawn = Seeded::new(seed);
        }
    }

    /// `future`, task `number`, taken in: polled first at the next turn;
    /// `life` its handle's, which takes it out as it is dropped;
    /// `prompted` where an input handler spawned it.
    pub(crate) fn spawn(
        &self,
        number: u64,
        future: Pin<Box<dyn Future<Output = ()>>>,
        finished: Rc<Cell<bool>>,
        life: &Rc<Life>,
        prompted: bool,
    ) {
        let waker = Waker::from(Arc::new(Waking {
            number,
            ready: Arc::clone(&self.ready),
            ping: self.ping.clone(),
            loop_thread: self.loop_thread,
        }));
        waker.wake_by_ref();
        self.tasks.borrow_mut().insert(
            number,
            Entry {
                future,
                waker,
                finished,
                life: Rc::downgrade(life),
                prompted,
            },
        );
        let tasks = Rc::downgrade(&self.tasks);
        life.taken_in(move || {
            let removed = tasks
                .upgrade()
                .and_then(|tasks| tasks.borrow_mut().remove(&number));
            // Dropped outside the borrow: its future may drop what takes
            // other tasks out.
            drop(removed);
        });
    }

    /// Whether a task is woken and waits to be polled.
    pub(crate) fn is_ready(&self) -> bool {
        !self
            .ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// How many tasks run, woken or waiting.
    pub(crate) fn running(&self) -> usize {
        self.tasks.borrow().len()
    }

    /// Polls each task woken before the call, once, in the order told; a
    /// task woken meanwhile waits for the next turn. How many were polled.
    /// `prompted` says, while each is polled, whether it answers an input:
    /// at its first poll, where an input handler spawned it.
    pub(crate) fn poll_ready(&mut self, prompted: &Cell<bool>) -> u32 {
        let mut woken: Vec<u64> = self
            .ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect();
        if let Order::Seeded(_) = self.order {
            self.drawn.shuffle(&mut woken);
        }
        let mut polled = 0;
        for number in woken {
            let taken = self.tasks.borrow_mut().remove(&number);
            let Some(mut entry) = taken else {
                continue;
            };
            polled += 1;
            let waker = entry.waker.clone();
            prompted.set(std::mem::take(&mut entry.prompted));
            let polled_now = entry.future.as_mut().poll(&mut Context::from_waker(&waker));
            prompted.set(false);
            match polled_now {
                Poll::Ready(()) => {
                    entry.finished.set(true);
                    if let Some(life) = entry.life.upgrade() {
                        life.left();
                    }
                }
                // Its handle dropped while it was polled, it goes.
                Poll::Pending if entry.life.strong_count() == 0 => {}
                Poll::Pending => {
                    self.tasks.borrow_mut().insert(number, entry);
                }
            }
        }
        polled
    }
}

/// A change of the state a task asks for, run as a handler.
pub(crate) type Update<S> = Box<dyn FnOnce(&mut WriteContext<'_, S>)>;

/// What a task waits and changes the state through: given to the future
/// [`WriteContext::spawn`](crate::WriteContext::spawn) makes. It holds the
/// window's loop, so it is neither sent nor kept past the task.
pub struct Tasked<S: 'static> {
    core: Rc<Core<S>>,
}

impl<S: 'static> fmt::Debug for Tasked<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Tasked").finish_non_exhaustive()
    }
}

impl<S: 'static> Tasked<S> {
    /// The context of a task of the loop that `core` is.
    pub(crate) fn new(core: Rc<Core<S>>) -> Self {
        Self { core }
    }

    /// Runs `change` as a handler of the state, in this turn's input if the
    /// task runs in it, before the flush.
    pub fn update(&self, change: impl FnOnce(&mut WriteContext<'_, S>) + 'static) {
        self.core.updates.borrow_mut().push_back(Box::new(change));
    }

    /// A future that ends `after` from its first poll, on the window's
    /// clock: a timer of the loop's, taken out as the future is dropped. A
    /// wait under a second answers a person's input: first polled anywhere
    /// but in the run of a task an input handler spawned, up to its first
    /// wait, it is refused, and ends the turn
    /// ([`Error::Hurried`](super::Error::Hurried)); it never ends.
    pub fn after(&self, after: Duration) -> After<S> {
        After {
            core: Rc::clone(&self.core),
            duration: after,
            sleeping: None,
        }
    }

    /// A future of `work`'s value, handed to a worker now, and told
    /// [`Cancelled`] as the future is dropped before it ends.
    pub fn compute<T: Send + 'static, E: Send + 'static>(
        &self,
        work: impl FnOnce(&Cancelled) -> Result<T, E> + Send + 'static,
    ) -> Computed<S, T, E> {
        let slot: Slot<Result<T, E>> = Arc::default();
        let filled = Arc::clone(&slot);
        let cancelled = Cancelled::default();
        let computing = Rc::new(Computing::default());
        let number = self.core.awaiting(Rc::clone(&computing));
        self.core.start(
            number,
            Box::new(move |cancelled| fill(&filled, work(cancelled))),
            cancelled.clone(),
        );
        Computed {
            core: Rc::clone(&self.core),
            slot,
            cancelled,
            number,
            computing,
        }
    }
}

/// What a callback of another of the loop's sources -- a bus's answer or
/// signal, a watched file, another window's loop -- changes the window's
/// state through: each change run as a handler in the turn's input, in the
/// order asked, as a task's change is ([`Tasked::update`]); asked while the
/// loop does not turn, the loop's wait woken for it. Made by
/// [`MainLoop::updater`](super::MainLoop::updater), it holds the loop
/// weakly: a change asked once the window's loop is gone runs nothing, and
/// says so.
///
/// ```
/// use std::sync::Arc;
/// use std::time::Duration;
///
/// use atomos_monotonic::Moved;
/// use atomos_view::Runtime;
/// use atomos_view::time::MainLoop;
///
/// let runtime = Runtime::new(|_| String::new());
/// let mut main_loop = MainLoop::new(runtime, Arc::new(Moved::new()))?;
/// let updater = main_loop.updater();
/// // A bus's signal heard on the loop's thread.
/// assert!(updater.update(|said| said.push_str("dark")));
/// main_loop.turn(Some(Duration::ZERO))?;
/// assert_eq!(main_loop.runtime().state(), "dark");
/// # Ok::<(), atomos_view::time::Error>(())
/// ```
pub struct Updater<S: 'static> {
    core: Weak<Core<S>>,
}

impl<S: 'static> Updater<S> {
    /// The updater of the loop that `core` is.
    pub(crate) fn new(core: &Rc<Core<S>>) -> Self {
        Self {
            core: Rc::downgrade(core),
        }
    }

    /// Runs `change` as a handler of the state in the loop's next turn's
    /// input -- this turn's, where a source's callback asks it while the
    /// loop waits --; asked while the loop does not turn, the loop's next
    /// wait woken for it. Says whether the loop is still there to run it.
    pub fn update(&self, change: impl FnOnce(&mut WriteContext<'_, S>) + 'static) -> bool {
        self.core.upgrade().is_some_and(|core| {
            core.updates.borrow_mut().push_back(Box::new(change));
            if !core.turning.get() {
                core.ping.ping();
            }
            true
        })
    }
}

impl<S: 'static> Clone for Updater<S> {
    fn clone(&self) -> Self {
        Self {
            core: Weak::clone(&self.core),
        }
    }
}

impl<S: 'static> fmt::Debug for Updater<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Updater")
            .field("loop", &(self.core.strong_count() > 0))
            .finish()
    }
}

/// A sleep's state, which its timer's callback sets.
#[derive(Debug, Default)]
struct Sleeping {
    fired: Cell<bool>,
    waker: RefCell<Option<Waker>>,
}

/// A future that ends a time after its first poll ([`Tasked::after`]).
#[must_use = "a future does nothing unless awaited"]
pub struct After<S: 'static> {
    core: Rc<Core<S>>,
    /// How long after its first poll it ends.
    duration: Duration,
    /// Its timer in the loop, once polled.
    sleeping: Option<(RegistrationToken, Rc<Sleeping>)>,
}

impl<S: 'static> fmt::Debug for After<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("After")
            .field("duration", &self.duration)
            .finish_non_exhaustive()
    }
}

impl<S: 'static> Future for After<S> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        if let Some((_, sleeping)) = &self.sleeping {
            if sleeping.fired.get() {
                return Poll::Ready(());
            }
            *sleeping.waker.borrow_mut() = Some(context.waker().clone());
            return Poll::Pending;
        }
        if self.duration < SECOND && !self.core.prompted.get() {
            self.core.hurry(self.duration);
            return Poll::Pending;
        }
        let sleeping = Rc::new(Sleeping::default());
        *sleeping.waker.borrow_mut() = Some(context.waker().clone());
        let firing = Rc::clone(&sleeping);
        let inserted = self.core.handle.insert_source(
            atomos_event_loop::Timer::from_duration(self.duration),
            move |_, inbox: &mut super::Inbox<S>| {
                inbox.timers_fired += 1;
                inbox.woken = true;
                firing.fired.set(true);
                // Its poll left its waker.
                let waker = firing.waker.borrow_mut().take();
                waker.into_iter().for_each(Waker::wake);
                TimeoutAction::Drop
            },
        );
        // A loop that has ended polls no task again: the future waits for
        // ever, and goes with the loop.
        self.sleeping = inserted.ok().map(|token| (token, sleeping));
        Poll::Pending
    }
}

impl<S: 'static> Drop for After<S> {
    /// Its timer out of the loop, where it has not fired.
    fn drop(&mut self) {
        if let Some((token, sleeping)) = self.sleeping.take()
            && !sleeping.fired.get()
        {
            // Out of the loop either way: a loop that ended dropped it.
            let _ = self.core.handle.remove(token);
        }
    }
}

/// Where a computed value is awaited: the task to wake as the loop is told
/// the work's end.
#[derive(Debug, Default)]
pub(crate) struct Computing {
    pub(crate) waker: RefCell<Option<Waker>>,
}

/// A future of a worker's value ([`Tasked::compute`]).
#[must_use = "a future does nothing unless awaited"]
pub struct Computed<S: 'static, T, E> {
    core: Rc<Core<S>>,
    slot: Slot<Result<T, E>>,
    cancelled: Cancelled,
    /// Its work's number.
    number: u64,
    computing: Rc<Computing>,
}

impl<S: 'static, T, E> fmt::Debug for Computed<S, T, E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Computed")
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

impl<S: 'static, T, E> Future for Computed<S, T, E> {
    type Output = Result<T, E>;

    /// The work's value, once written; a work that panicked takes the
    /// crash path as the loop is told it ended.
    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Result<T, E>> {
        if let Some(value) = taken(&self.slot) {
            return Poll::Ready(value);
        }
        *self.computing.waker.borrow_mut() = Some(context.waker().clone());
        Poll::Pending
    }
}

impl<S: 'static, T, E> Drop for Computed<S, T, E> {
    /// Its work told it is cancelled, and no longer awaited: a work that
    /// ended already is told so in vain.
    fn drop(&mut self) {
        self.cancelled.cancel();
        self.core.awaited.borrow_mut().remove(&self.number);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::future::Future;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use atomos_event_loop::{EventLoop, make_ping};
    use atomos_monotonic::Moved;
    use proptest::prelude::*;

    use super::{Executor, Life, Order};

    /// A future that waits until it is polled `times` times, recording each
    /// poll by its name, and is woken anew at each poll.
    struct Polls {
        name: u64,
        times: u32,
        record: Rc<RefCell<Vec<u64>>>,
    }

    impl Future for Polls {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
            self.record.borrow_mut().push(self.name);
            self.times = self.times.saturating_sub(1);
            if self.times == 0 {
                return Poll::Ready(());
            }
            // Woken twice, it is polled once.
            context.waker().wake_by_ref();
            context.waker().wake_by_ref();
            Poll::Pending
        }
    }

    /// An executor of `count` tasks, each polled `times` before it ends,
    /// polled in `order` until none is ready: the names in the order
    /// polled.
    fn polled(order: Order, count: u64, times: u32) -> Vec<u64> {
        let (ping, _source) = make_ping().expect("a ping");
        let mut executor = Executor::new(ping);
        executor.order(order);
        let record = Rc::new(RefCell::new(Vec::new()));
        let mut lives = Vec::new();
        for name in 0..count {
            let life = Life::new();
            executor.spawn(
                name,
                Box::pin(Polls {
                    name,
                    times,
                    record: Rc::clone(&record),
                }),
                Rc::new(Cell::new(false)),
                &life,
                false,
            );
            lives.push(life);
        }
        while executor.is_ready() {
            executor.poll_ready(&Cell::new(false));
        }
        assert_eq!(executor.running(), 0);
        record.take()
    }

    /// Verifies: R12.1. Technique: state-transition. Oracle: specification.
    ///
    /// Woken in order, tasks are polled in the order woken, each once a
    /// turn, until each ends.
    #[test]
    fn tasks_are_polled_once_a_turn_in_the_order_woken() {
        assert_eq!(polled(Order::Woken, 3, 2), [0, 1, 2, 0, 1, 2]);
    }

    /// Verifies: R12.3. Technique: state-transition. Oracle: specification.
    ///
    /// A task's handle dropped before its poll takes it out: it is never
    /// polled; one dropped while it runs is taken out and not polled again.
    #[test]
    fn a_task_whose_handle_is_dropped_is_polled_no_more() {
        let (ping, _source) = make_ping().expect("a ping");
        let mut executor = Executor::new(ping);
        let record = Rc::new(RefCell::new(Vec::new()));
        let life = Life::new();
        let finished = Rc::new(Cell::new(false));
        executor.spawn(
            1,
            Box::pin(Polls {
                name: 1,
                times: 5,
                record: Rc::clone(&record),
            }),
            Rc::clone(&finished),
            &life,
            false,
        );
        assert_eq!(executor.poll_ready(&Cell::new(false)), 1);
        drop(life);
        assert_eq!(executor.running(), 0);
        // Woken still, it is no longer there to poll.
        assert!(executor.is_ready());
        assert_eq!(executor.poll_ready(&Cell::new(false)), 0);
        assert_eq!(*record.borrow(), [1]);
        assert!(!finished.get());
        assert!(format!("{executor:?}").contains("tasks: 0"));
    }

    /// A future that hands its waker to another thread, which wakes it.
    struct Elsewhere;

    impl Future for Elsewhere {
        type Output = ();

        fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
            let waker = context.waker().clone();
            std::thread::spawn(move || waker.wake())
                .join()
                .expect("the waking thread ends");
            Poll::Pending
        }
    }

    /// Verifies: R12.1. Technique: state-transition. Oracle: specification.
    ///
    /// A task woken on the loop's thread is queued alone; one woken from
    /// another thread wakes the loop by its ping, and is polled again.
    #[test]
    fn a_task_woken_from_another_thread_pings_the_loop() {
        let (ping, source) = make_ping().expect("a ping");
        let mut event_loop: EventLoop<bool> = EventLoop::on(Moved::new()).expect("a loop");
        event_loop
            .handle()
            .insert_source(source, |(), pinged: &mut bool| *pinged = true)
            .expect("inserted");
        let mut executor = Executor::new(ping);
        let life = Life::new();
        executor.spawn(
            4,
            Box::pin(Elsewhere),
            Rc::new(Cell::new(false)),
            &life,
            false,
        );
        let mut pinged = false;
        event_loop
            .dispatch(Some(Duration::ZERO), &mut pinged)
            .expect("dispatched");
        assert!(!pinged);
        assert_eq!(executor.poll_ready(&Cell::new(false)), 1);
        event_loop
            .dispatch(Some(Duration::ZERO), &mut pinged)
            .expect("dispatched");
        assert!(pinged);
        assert!(executor.is_ready());
    }

    /// A future that drops the handle of its own task as it is polled,
    /// and ends there or not.
    struct Dropping {
        life: Option<Rc<Life>>,
        ends: bool,
    }

    impl Future for Dropping {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<()> {
            drop(self.life.take());
            if self.ends {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    /// Verifies: R12.3. Technique: state-transition. Oracle: specification.
    ///
    /// A task whose handle is dropped while it is polled -- by what its
    /// poll ran -- goes once the poll returns, whether it ended there or
    /// not.
    #[test]
    fn a_task_whose_handle_is_dropped_in_its_poll_goes_after_it() {
        for ends in [false, true] {
            let (ping, _source) = make_ping().expect("a ping");
            let mut executor = Executor::new(ping);
            let life = Life::new();
            let dropping = Dropping {
                life: Some(Rc::clone(&life)),
                ends,
            };
            let finished = Rc::new(Cell::new(false));
            executor.spawn(3, Box::pin(dropping), Rc::clone(&finished), &life, false);
            drop(life);
            assert_eq!(executor.running(), 1);
            assert_eq!(executor.poll_ready(&Cell::new(false)), 1);
            assert_eq!(executor.running(), 0);
            assert_eq!(finished.get(), ends);
        }
    }

    /// A future that records, at each poll, whether its poll is told it
    /// answers an input, and waits on its own wake.
    struct Asking {
        prompted: Rc<Cell<bool>>,
        told: Rc<RefCell<Vec<bool>>>,
    }

    impl Future for Asking {
        type Output = ();

        fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
            self.told.borrow_mut().push(self.prompted.get());
            context.waker().wake_by_ref();
            Poll::Pending
        }
    }

    /// Verifies: R22.5. Technique: state-transition. Oracle: specification.
    ///
    /// A task an input handler spawned answers that input at its first
    /// poll alone; a task spawned otherwise never does; after each poll the
    /// loop answers no input.
    #[test]
    fn a_task_answers_its_input_at_its_first_poll_alone() {
        for spawned_by_input in [true, false] {
            let (ping, _source) = make_ping().expect("a ping");
            let mut executor = Executor::new(ping);
            let prompted = Rc::new(Cell::new(false));
            let told = Rc::new(RefCell::new(Vec::new()));
            let life = Life::new();
            let asking = Asking {
                prompted: Rc::clone(&prompted),
                told: Rc::clone(&told),
            };
            executor.spawn(
                5,
                Box::pin(asking),
                Rc::new(Cell::new(false)),
                &life,
                spawned_by_input,
            );
            for _ in 0..3 {
                assert_eq!(executor.poll_ready(&prompted), 1);
                assert!(!prompted.get());
            }
            assert_eq!(*told.borrow(), [spawned_by_input, false, false]);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R12.1. Technique: property. Oracle: specification.
        ///
        /// A seeded order polls every task woken exactly as often as the
        /// order woken does, and the same seed polls them in the same order.
        #[test]
        fn a_seeded_order_polls_the_same_tasks_and_replays_by_its_seed(
            seed in any::<u64>(),
            count in 1_u64..8,
            times in 1_u32..4,
        ) {
            let seeded = polled(Order::Seeded(seed), count, times);
            let mut sorted = seeded.clone();
            sorted.sort_unstable();
            let mut woken = polled(Order::Woken, count, times);
            woken.sort_unstable();
            prop_assert_eq!(sorted, woken);
            prop_assert_eq!(seeded, polled(Order::Seeded(seed), count, times));
        }
    }
}
