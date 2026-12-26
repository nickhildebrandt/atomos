// SPDX-License-Identifier: Apache-2.0

//! The main loop a window test turns while it waits: the default
//! `GMainContext`, run until what the test waits for holds ([`until`],
//! [`until_within`], [`until_telling`], [`until_unsettled`], [`waited`]), until nothing is
//! pending ([`settled`]),
//! or for a window in which something is not to happen ([`ran_for`], and
//! [`ran_on`] a context of the test's own); a context of the test's own
//! is waited on alike ([`waited_on`]).
//! The picture's frames and an activation's window are waited for by a
//! deadline ([`ran_until`]) and what is pending dispatched until one
//! ([`drained`]).
//!
//! A wait blocks in the context's own `poll(2)` on its sources --
//! `g_main_context_iteration` with `may_block` -- and is woken by the
//! dispatch that changes what it waits for: a signal's handler, an idle, a
//! reply on the bus, a file monitor's event, a future's wake. It never
//! pauses (§5d rule 44). Its bound, a [`Timeout`] category (§5d rule 35), is
//! a timeout source attached to the same context, of a higher priority than
//! the work it bounds: when the time is out it wakes the wait and marks it
//! failed, and it is destroyed when the wait ends, so that no later wait is
//! woken by it. A window is bounded alike, its end the test's subject.
//!
//! What a wait cannot see is a state changed by something that dispatches
//! nothing on the context -- a flag another thread sets, a file another
//! process writes, a name another process takes on the bus: nothing wakes
//! the wait but the bound's source, and what it waits for is found holding
//! only at the bound's end. Such a wait fails, saying so ([`Missed::Late`]),
//! rather than pass late: the test waits on the event that tells of the
//! state instead -- a thread that changed it wakes the context's poll
//! (`MainContext::wakeup`), never asks for an idle by `MainContext::invoke`,
//! which runs its function at once on the calling thread where no thread
//! owns the context -- the waiting thread between two of its looks --
//! attaches nothing and so wakes nothing (the Camera's stopped pipeline
//! found late at its bound, 2026-12-25); a file monitor, a subscription to
//! the bus's signal -- or on the thread or the process itself.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use atomos_testkit::timeout::Timeout;
use gtk::glib;

/// What a wait missed: why what it waited for was not seen to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Missed {
    /// The bound passed, and what the wait waited for did not hold.
    #[error("did not happen within {duration:?}, {0:?}'s bound", duration = .0.duration())]
    Out(Timeout),
    /// What the wait waited for was found holding only when the bound woke
    /// it: nothing dispatched on the main context told of it, and a test
    /// that passed so would pass a bound late.
    #[error(
        "was found only when the wait's bound woke it, after {duration:?}, {0:?}'s bound: \
         nothing dispatched on the main context told of it, so the test waits on the event \
         that does (atomos_desktop_testkit::main_loop)",
        duration = .0.duration()
    )]
    Late(Timeout),
}

/// Runs the default main context until nothing is pending: what is ready
/// is dispatched, and what that makes ready after it, without waiting for
/// anything.
pub fn settled() {
    settled_on(&glib::MainContext::default());
}

/// Runs the default main context until `done` holds, an answer's bound at
/// most ([`Timeout::Answer`]), and then until nothing is pending
/// ([`settled`]).
///
/// # Panics
///
/// Where `done` is not seen to hold ([`Missed`]), saying `what` and how it
/// was missed: the test fails where it waited.
#[track_caller]
pub fn until(what: &str, done: impl Fn() -> bool) {
    until_within(what, Timeout::Answer, done);
}

/// Runs the default main context until `done` holds, within `bound`, and
/// then until nothing is pending ([`settled`]): a category other than an
/// answer's for what is bounded otherwise -- a start's, for what a program
/// the test started does once it is up (§5d rule 35): an answer's half a
/// minute ran out before a Text Editor a test launched showed its window,
/// six test binaries at once on four processors (the flake hunt,
/// 2026-12-21).
///
/// # Panics
///
/// Where `done` is not seen to hold ([`Missed`]), saying `what` and how it
/// was missed: the test fails where it waited.
#[track_caller]
pub fn until_within(what: &str, bound: Timeout, done: impl Fn() -> bool) {
    until_unsettled_within(what, bound, done);
    settled();
}

/// [`until`], and where `done` is not seen to hold, the failure says what
/// `state` says of the moment the wait ended as well -- what the window
/// shows, what its work is doing -- so that a wait that missed names its
/// cause in its first capture (2026-12-23: an extraction's wait that ran
/// out, twice, with nothing to tell a work that never ended from a toast
/// that was missed).
///
/// # Panics
///
/// As [`until`], saying `state` besides.
#[track_caller]
pub fn until_telling(what: &str, done: impl Fn() -> bool, state: impl Fn() -> String) {
    told(what, waited(Timeout::Answer, done), state);
    settled();
}

/// Runs the default main context until `done` holds, an answer's bound at
/// most, and dispatches nothing after: what the test reads next is the
/// state the wait ended on, before what else was ready by then -- a reply
/// that would change it -- is run.
///
/// # Panics
///
/// As [`until`].
#[track_caller]
pub fn until_unsettled(what: &str, done: impl Fn() -> bool) {
    until_unsettled_within(what, Timeout::Answer, done);
}

/// Runs the default main context until `done` holds, within `bound`, and
/// dispatches nothing after.
#[track_caller]
fn until_unsettled_within(what: &str, bound: Timeout, done: impl Fn() -> bool) {
    required(what, waited(bound, done));
}

/// Runs `context` until `done` holds, an answer's bound at most, and
/// dispatches nothing after: [`until_unsettled`] for a thread that runs a
/// main context of its own -- an app served on it, whose sources the
/// default context never dispatches. A thread's own context is woken by
/// its own sources and the bound's, as the default one is.
///
/// # Panics
///
/// As [`until`].
#[track_caller]
pub fn until_undrained_on(context: &glib::MainContext, what: &str, done: impl Fn() -> bool) {
    required(what, waited_on(context, Timeout::Answer, done));
}

/// Nothing, where the wait held; else the test failing where it waited,
/// saying `what` it waited for and how the wait missed it.
#[track_caller]
fn required(what: &str, waited: Result<(), Missed>) {
    if let Err(missed) = waited {
        panic!("{what} {}", atomos_error::said(&missed));
    }
}

/// Nothing, where the wait held; else the test failing where it waited,
/// saying `what` it waited for, how the wait missed it, and what `state`
/// says of the moment it ended.
#[track_caller]
fn told(what: &str, waited: Result<(), Missed>, state: impl Fn() -> String) {
    if let Err(missed) = waited {
        panic!("{what} {}; then {}", atomos_error::said(&missed), state());
    }
}

/// Runs the default main context until `done` holds, within `bound`, and
/// no further: for a test that says more than [`until`] where the wait
/// fails -- the state it found -- or that dispatches nothing after.
///
/// # Errors
///
/// [`Missed`], where `done` is not seen to hold.
pub fn waited(bound: Timeout, done: impl Fn() -> bool) -> Result<(), Missed> {
    waited_on(&glib::MainContext::default(), bound, done)
}

/// Runs `context` until `done` holds, within `bound`, and no further, as
/// [`waited`] the default main context: for a test that runs a context of
/// its own -- a worker's steps put on a context the test holds, a thread's
/// default it made -- which a wait on the default context is not woken by.
/// The bound is a timeout source on `context`, destroyed on every way out
/// of the wait, a panic of `done` too.
///
/// # Errors
///
/// [`Missed`], where `done` is not seen to hold.
pub fn waited_on(
    context: &glib::MainContext,
    bound: Timeout,
    done: impl Fn() -> bool,
) -> Result<(), Missed> {
    bounded(context, bound, bound.duration(), done)
}

/// Runs `context` until `done` holds, within `duration`, said as a miss of
/// the category `bound`. The bound's source goes with `limit`, which is
/// dropped as the wait ends or unwinds.
fn bounded(
    context: &glib::MainContext,
    bound: Timeout,
    duration: Duration,
    done: impl Fn() -> bool,
) -> Result<(), Missed> {
    let limit = Bound::on(context, duration);
    held(context, &limit, done).within(bound)
}

/// Runs the default main context for `window`, dispatching what comes in
/// it, blocked in its poll between: a window whose end is the test's
/// subject -- something is not to happen within it, or a recording runs
/// for it -- never a pause in place of an event.
pub fn ran_for(window: Duration) {
    ran_on(&glib::MainContext::default(), window);
}

/// Runs `context` for `window`, as [`ran_for`] the default main context:
/// for a test that runs a context of its own, its thread's default.
pub fn ran_on(context: &glib::MainContext, window: Duration) {
    let end = Bound::window(context, window);
    while !end.is_out() {
        context.iteration(true);
    }
}

/// How often a wait for a condition by a deadline looks again: the tick
/// that wakes an iteration which would otherwise wait for an event.
const TICK: Duration = Duration::from_millis(10);

/// Runs the main loop until `done`, or `within` has passed.
pub fn ran_until(within: Timeout, done: impl Fn() -> bool) {
    ran_until_by(Instant::now() + within.duration(), done);
}

/// [`ran_until`] by a deadline: the kit's own waits, which spend one bound
/// over several.
pub(crate) fn ran_until_by(deadline: Instant, done: impl Fn() -> bool) {
    let tick = glib::timeout_add_local(TICK, || glib::ControlFlow::Continue);
    let context = glib::MainContext::default();
    while !done() && Instant::now() < deadline {
        context.iteration(true);
    }
    tick.remove();
}

/// Dispatches what the main loop has pending until nothing is, or
/// `deadline` has passed: a loop that never idles -- an animation, a
/// source that runs on -- is not waited on past it.
pub fn drained(deadline: Instant) {
    let context = glib::MainContext::default();
    while Instant::now() < deadline && context.iteration(false) {}
}

/// Runs `context` until nothing is pending.
fn settled_on(context: &glib::MainContext) {
    while context.iteration(false) {}
}

/// How a wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waited {
    /// What it waited for held, woken by a dispatch before the bound's.
    Held,
    /// What it waited for was found holding only when the bound woke it:
    /// nothing dispatched on the context told of it.
    Late,
    /// The bound passed, and what it waited for did not hold.
    Out,
}

impl Waited {
    /// How a wait bounded by `bound` ended, as [`waited`] says it.
    fn within(self, bound: Timeout) -> Result<(), Missed> {
        match self {
            Self::Held => Ok(()),
            Self::Late => Err(Missed::Late(bound)),
            Self::Out => Err(Missed::Out(bound)),
        }
    }
}

/// Runs `context` until `done` holds or `bound` is out. Between its checks
/// it blocks in the context's poll, woken by a dispatch -- the one that
/// changes what `done` reads, or the bound's.
fn held(context: &glib::MainContext, bound: &Bound, done: impl Fn() -> bool) -> Waited {
    loop {
        let holds = done();
        match (holds, bound.is_out()) {
            (true, false) => return Waited::Held,
            (true, true) => return Waited::Late,
            (false, true) => return Waited::Out,
            (false, false) => {
                context.iteration(true);
            }
        }
    }
}

/// A wait's bound: a timeout source on the context the wait runs, which
/// marks the time out and, being dispatched, wakes the wait's poll. It is
/// destroyed when the bound is dropped -- `g_source_destroy`, which is
/// harmless on a source that fired and was destroyed already.
#[derive(Debug)]
struct Bound {
    source: glib::Source,
    out: Arc<AtomicBool>,
}

impl Bound {
    /// A wait's bound of `duration` on `context`, from now. Its priority is
    /// above the default, so that work always ready at the default priority
    /// does not keep it from being dispatched.
    fn on(context: &glib::MainContext, duration: Duration) -> Self {
        Self::at(context, duration, glib::Priority::HIGH)
    }

    /// A window's end, `duration` on `context` from now. Its priority is the
    /// default, so that what is ready when it ends is dispatched with it.
    fn window(context: &glib::MainContext, duration: Duration) -> Self {
        Self::at(context, duration, glib::Priority::DEFAULT)
    }

    /// A timeout source of `duration` and `priority` on `context`, which
    /// marks the time out.
    fn at(context: &glib::MainContext, duration: Duration, priority: glib::Priority) -> Self {
        let out = Arc::new(AtomicBool::new(false));
        let marked = Arc::clone(&out);
        let source = glib::timeout_source_new(
            duration,
            Some("atomos-desktop-testkit: a wait's bound"),
            priority,
            move || {
                marked.store(true, Ordering::SeqCst);
                glib::ControlFlow::Break
            },
        );
        source.attach(Some(context));
        Self { source, out }
    }

    /// Whether the time is out.
    fn is_out(&self) -> bool {
        self.out.load(Ordering::SeqCst)
    }
}

impl Drop for Bound {
    fn drop(&mut self) {
        self.source.destroy();
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;
    use gtk::glib;

    use super::{
        Bound, Missed, Waited, bounded, held, ran_on, required, settled_on, told,
        until_undrained_on, waited_on,
    };

    /// An idle on `context` that sets the flag it returns when it is
    /// dispatched.
    fn flag_set_by_an_idle(context: &glib::MainContext) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(false));
        let setting = Arc::clone(&flag);
        glib::idle_source_new(None, glib::Priority::DEFAULT, move || {
            setting.store(true, Ordering::SeqCst);
            glib::ControlFlow::Break
        })
        .attach(Some(context));
        flag
    }

    /// State transition of a wait, oracle GLib's contract of
    /// `g_main_context_iteration` with `may_block`: blocked in the poll, the
    /// wait ends with the one dispatch that makes it hold, never the bound's.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_wait_ends_with_the_dispatch_that_makes_it_hold() {
        let context = glib::MainContext::new();
        let bound = Bound::on(&context, Timeout::Answer.duration());
        let flag = flag_set_by_an_idle(&context);
        let looked = Cell::new(0);
        let waited = held(&context, &bound, || {
            looked.set(looked.get() + 1);
            flag.load(Ordering::SeqCst)
        });
        assert_eq!(waited, Waited::Held);
        assert!(!bound.is_out(), "the bound woke the wait");
        // Once before the poll, once after the idle's dispatch: one
        // iteration, the idle's, ended the wait.
        assert_eq!(looked.get(), 2);
    }

    /// State transition on a context a thread runs of its own, oracle
    /// GLib's contract of `g_main_context_iteration` on a context that is
    /// not the default: what that context dispatches makes the wait hold,
    /// and the default context, which nothing here runs, is not asked.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_wait_on_a_thread_s_own_context_ends_with_its_own_dispatch() {
        let held_on_its_thread = std::thread::spawn(|| {
            let context = glib::MainContext::new();
            context
                .with_thread_default(|| {
                    let flag = flag_set_by_an_idle(&context);
                    until_undrained_on(&context, "the idle", || flag.load(Ordering::SeqCst));
                    flag.load(Ordering::SeqCst)
                })
                .expect("the thread's context is its own")
        });
        assert!(held_on_its_thread.join().expect("the thread ended"));
    }

    /// State transition across threads, oracle GLib's contract of
    /// `g_source_attach` (it wakes the context's poll): a source another
    /// thread attaches ends the wait, never the bound.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_wait_is_woken_by_what_another_thread_attaches_to_its_context() {
        let context = glib::MainContext::new();
        let bound = Bound::on(&context, Timeout::Answer.duration());
        let flag = Arc::new(AtomicBool::new(false));
        let teller = {
            let context = context.clone();
            let setting = Arc::clone(&flag);
            std::thread::spawn(move || {
                glib::idle_source_new(None, glib::Priority::DEFAULT, move || {
                    setting.store(true, Ordering::SeqCst);
                    glib::ControlFlow::Break
                })
                .attach(Some(&context));
            })
        };
        assert_eq!(
            held(&context, &bound, || flag.load(Ordering::SeqCst)),
            Waited::Held
        );
        assert!(!bound.is_out(), "the bound woke the wait");
        teller.join().expect("the thread ended");
    }

    /// Boundary value of the bound, nought, oracle the timeout
    /// source's dispatch: a wait whose state never holds is out after one
    /// look before the poll and one after the bound's dispatch.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_wait_whose_bound_passes_first_fails() {
        let context = glib::MainContext::new();
        let bound = Bound::on(&context, Duration::ZERO);
        let looked = Cell::new(0);
        let waited = held(&context, &bound, || {
            looked.set(looked.get() + 1);
            false
        });
        assert_eq!(waited, Waited::Out);
        // Once before the poll, once after the bound's dispatch.
        assert_eq!(looked.get(), 2);
        // The bound's source fired and is gone; dropping the bound
        // destroys it again, which is harmless.
        assert!(bound.source.is_destroyed());
        drop(bound);
    }

    /// Error guessing, oracle the bound's mark: a state that changes
    /// with nothing dispatched on the context is found only at the bound,
    /// and the wait fails as late rather than passing.
    /// Verifies: STD-TEST-12
    #[test]
    fn what_holds_unannounced_is_found_late_not_held() {
        // What changes with no dispatch on the context: here, the looking
        // itself. Only the bound's dispatch wakes the wait.
        let context = glib::MainContext::new();
        let bound = Bound::on(&context, Duration::ZERO);
        let looked = Cell::new(0);
        let waited = held(&context, &bound, || {
            looked.set(looked.get() + 1);
            looked.get() > 1
        });
        assert_eq!(waited, Waited::Late);
    }

    /// State transition of a bound's source, oracle
    /// `g_source_is_destroyed`: destroyed when its wait ends, and a dropped
    /// bound wakes no later wait.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_bound_s_source_is_gone_when_its_wait_ends() {
        let context = glib::MainContext::new();
        let bound = Bound::on(&context, Timeout::Answer.duration());
        let flag = flag_set_by_an_idle(&context);
        assert_eq!(
            held(&context, &bound, || flag.load(Ordering::SeqCst)),
            Waited::Held
        );
        let source = bound.source.clone();
        drop(bound);
        assert!(source.is_destroyed());
        // A bound already out when it is dropped, its source not yet
        // dispatched: a later wait is not woken by it.
        let earlier = Bound::on(&context, Duration::ZERO);
        let marked = Arc::clone(&earlier.out);
        drop(earlier);
        let later = Bound::on(&context, Timeout::Answer.duration());
        let flag = flag_set_by_an_idle(&context);
        let looked = Cell::new(0);
        let waited = held(&context, &later, || {
            looked.set(looked.get() + 1);
            flag.load(Ordering::SeqCst)
        });
        assert_eq!(waited, Waited::Held);
        assert_eq!(looked.get(), 2, "only the idle's dispatch woke the wait");
        assert!(!marked.load(Ordering::SeqCst), "the dropped bound fired");
    }

    /// State transition of a wait on a context of the test's own, oracle
    /// GLib's contract of `g_main_context_iteration` on that context: the
    /// event arriving there ends the wait, and no bound is left behind.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_wait_on_a_context_of_the_test_s_own_ends_with_its_event() {
        let context = glib::MainContext::new();
        let flag = flag_set_by_an_idle(&context);
        assert_eq!(
            waited_on(&context, Timeout::Answer, || flag.load(Ordering::SeqCst)),
            Ok(())
        );
        assert!(!context.pending(), "the bound is left behind");
    }

    /// Boundary value of the bound, nought, oracle the timeout source's
    /// dispatch and `g_main_context_pending`: a wait whose event is missing
    /// is missed at its bound, said as its category; and a wait that ends
    /// by a panic leaves no bound behind to wake a later one.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_wait_on_a_context_of_the_test_s_own_is_missed_at_its_bound_and_leaves_none() {
        let context = glib::MainContext::new();
        assert_eq!(
            bounded(&context, Timeout::Answer, Duration::ZERO, || false),
            Err(Missed::Out(Timeout::Answer))
        );
        assert!(!context.pending(), "the bound is left behind");
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            bounded(&context, Timeout::Answer, Duration::ZERO, || {
                panic!("a look that fails")
            })
        }));
        assert!(unwound.is_err());
        assert!(
            !context.iteration(false),
            "the bound of a wait that panicked is left behind"
        );
    }

    /// Boundary value of a window, nought, oracle
    /// `g_main_context_pending`: what was ready is dispatched, and the
    /// window's own source is not left behind.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_window_dispatches_what_comes_in_it_and_ends_at_its_end() {
        let context = glib::MainContext::new();
        let flag = flag_set_by_an_idle(&context);
        ran_on(&context, Duration::ZERO);
        assert!(flag.load(Ordering::SeqCst));
        assert!(!context.pending(), "the window's end is left behind");
    }

    /// Equivalence partitioning of the misses, oracle the words
    /// [`Missed`] documents: each says its bound's category and length.
    /// Verifies: STD-TEST-12
    #[test]
    fn what_a_wait_missed_says_its_bound() {
        assert_eq!(
            Missed::Out(Timeout::Answer).to_string(),
            "did not happen within 30s, Answer's bound"
        );
        assert!(
            Missed::Late(Timeout::Start).to_string().starts_with(
                "was found only when the wait's bound woke it, after 60s, Start's bound"
            )
        );
    }

    /// State transition to settled, oracle
    /// `g_main_context_pending`: every ready source dispatched, nothing left.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_settled_context_has_nothing_pending() {
        let context = glib::MainContext::new();
        let first = flag_set_by_an_idle(&context);
        let second = flag_set_by_an_idle(&context);
        settled_on(&context);
        assert!(first.load(Ordering::SeqCst));
        assert!(second.load(Ordering::SeqCst));
        assert!(!context.pending());
    }

    /// Equivalence partitioning of the ends of a wait, oracle [`Missed`]'s
    /// variants: held is no miss; late and out are each said with the bound
    /// the wait had.
    /// Verifies: STD-TEST-12
    #[test]
    fn each_end_of_a_wait_is_said_with_its_bound() {
        assert_eq!(Waited::Held.within(Timeout::Start), Ok(()));
        assert_eq!(
            Waited::Late.within(Timeout::Start),
            Err(Missed::Late(Timeout::Start))
        );
        assert_eq!(
            Waited::Out.within(Timeout::Boot),
            Err(Missed::Out(Timeout::Boot))
        );
        required("a state that held", Ok(()));
        told("a state that held", Ok(()), String::new);
    }

    /// Error guessing, oracle the panic's words: a wait that missed fails
    /// the test where it waited, saying what it waited for and how it
    /// missed it.
    /// Verifies: STD-TEST-12
    #[test]
    #[should_panic(expected = "the window shown did not happen within 30s, Answer's bound")]
    fn a_missed_wait_fails_saying_what_it_waited_for() {
        required("the window shown", Err(Missed::Out(Timeout::Answer)));
    }

    /// Error guessing, oracle the panic's words: a wait that missed and
    /// tells fails the test where it waited, saying what it waited for, how
    /// it missed it, and the state it ended on.
    /// Verifies: STD-TEST-12
    #[test]
    #[should_panic(
        expected = "the toast shown did not happen within 30s, Answer's bound; then the work \
                    still running"
    )]
    fn a_missed_wait_that_tells_fails_saying_the_state_it_ended_on() {
        told("the toast shown", Err(Missed::Out(Timeout::Answer)), || {
            "the work still running".to_owned()
        });
    }
}
