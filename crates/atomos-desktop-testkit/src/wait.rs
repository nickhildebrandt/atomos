// SPDX-License-Identifier: Apache-2.0

//! The one wait of every window test: the default `GMainContext`, turned
//! until what the test waits for has happened. A test waits for an event
//! (§5d rule 44): a state to hold ([`until`], [`until_within`],
//! [`until_telling`], [`until_undrained`], [`waited`], and [`until_undrained_on`] a context of
//! the test's own), a future to complete ([`completed`], and
//! [`completed_on`] a context of the test's own), a signal to be emitted
//! ([`for_signal`]), a property to change ([`for_notify`]), a frame to be
//! painted ([`next_frame`]). What a test did that takes effect at once --
//! a handler run, an idle queued -- is dispatched until nothing is pending
//! ([`drained`], and [`drained_on`] a context of the test's own), and a
//! window in which something is not to happen is run for its length
//! ([`ran_for`], and [`ran_on`] a context of the test's own); a burst
//! that says no end is over once such a window brings nothing new
//! ([`until_quiet`]). What a peer on the bus sent before now is waited for
//! until it is taken in ([`answered_through`]): the event a judgement of
//! an answer waits on where the answer is to change nothing a test could
//! wait on itself; and a name on the bus until the bus says it is gone
//! ([`followed`]). Each wait
//! ending in `_on` is its namesake on a context of the test's own: it
//! drains after it where its namesake does.
//!
//! A wait blocks in the context's own `poll(2)` on its sources --
//! `g_main_context_iteration` with `may_block` -- and is woken by the
//! dispatch that changes what it waits for: a signal's handler, an idle, a
//! reply on the bus, a file monitor's event, a future's wake. It never
//! pauses, and it looks at nothing on a clock of its own.
//!
//! Its bound is a liveness bound only (§5d rule 45, the first kind): it
//! ends a wait that would otherwise hang, and says so, and never decides a
//! test by how fast something happened. It is [`LIVENESS`], a [`Timeout`]
//! category (§5d rule 35), unless a test names another for what is bounded
//! otherwise ([`until_within`]). The bound is a timeout source attached to
//! the same context, of a higher priority than the work it bounds: when the
//! time is out it wakes the wait and marks it failed, and it is destroyed
//! when the wait ends, so that no later wait is woken by it.
//!
//! [`drained`] is held to [`LIVENESS`] as well, by the clock, so that a
//! source that never stops being ready fails the test rather than hang it.
//! A drain cut short says what GLib tells of the work still ready and the
//! frames each window drew meanwhile. A wait for memory counts as the test's own (§5d rule 35): the
//! Text Editor's drain of its text's validation and idles, short of memory,
//! took 33 to 52 seconds by the clock and was cut at 30, its work all done
//! within 20 dispatches after (2026-12-29) -- a machine short of memory,
//! which this bound says and does not wait out.
//!
//! What a wait cannot see is a state changed by something that dispatches
//! nothing on the context -- a flag another thread sets, a file another
//! process writes, a name another process takes on the bus: nothing wakes
//! the wait but the bound's source, and what it waits for is found holding
//! only at the bound's end. Such a wait fails, saying so ([`Missed::Late`]),
//! rather than pass late: the test waits on the event that tells of the
//! state instead -- a thread that changed it announces it ([`announce`]),
//! or attaches an idle to the context (`glib::idle_add`), never asks for
//! one by `MainContext::invoke`, which runs its function at once on the
//! calling thread where no thread owns the context -- the waiting thread
//! between two of its looks -- attaches nothing and so wakes nothing (the
//! Camera's stopped pipeline found late at its bound, 2026-12-25); a file
//! monitor, a subscription to the bus's signal, a name watched on the bus
//! -- or on the thread or the process itself.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use atomos_testkit::timeout::Timeout;
use gtk::prelude::*;
use gtk::{gio, glib};

/// The liveness bound of every wait that names no other: an answer's
/// (§5d rule 35). It ends a wait that would hang; it never judges speed.
pub const LIVENESS: Timeout = Timeout::Answer;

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
         that does (atomos_desktop_testkit::wait)",
        duration = .0.duration()
    )]
    Late(Timeout),
}

/// Dispatches what the default main context has ready, and what that makes
/// ready after it, until nothing is pending: what a test did that takes
/// effect at once, never what takes effect later -- a reply, a thread's
/// result, a timer's end -- which the test waits for by its event.
///
/// # Panics
///
/// Where something is still ready once the liveness bound ([`LIVENESS`])
/// has passed: a source that never stops being ready, which no drain ends.
#[track_caller]
pub fn drained() {
    drained_on(&glib::MainContext::default());
}

/// [`drained`] on a context of the test's own: its thread's default, which
/// a test running on a thread of its own turns.
///
/// # Panics
///
/// As [`drained`].
#[track_caller]
pub fn drained_on(context: &glib::MainContext) {
    drained_within(context, LIVENESS.duration());
}

/// Dispatches what `context` has ready until nothing is, within `bound`.
/// Where the bound ends it, the failure says what GLib tells of the work
/// still ready without a handle to its source ([`Undrained`]).
#[track_caller]
fn drained_within(context: &glib::MainContext, bound: Duration) {
    let before = Frames::drawn();
    if !ran_out(context, &Bound::on(context, bound)) {
        let undrained = Undrained::of(context, &before);
        panic!(
            "the main context still had work ready at its drain's bound of {bound:?}: a source \
             that never stops being ready is never drained; {undrained}"
        );
    }
}

/// The frames each window has drawn: its address, which tells one window
/// from another while both live, its type's name and its frame clock's
/// count, for each toplevel that has a frame clock. None before GTK is
/// started on this thread: a drain of a context of GLib's alone.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Frames(Vec<(usize, String, i64)>);

impl Frames {
    /// The frames each toplevel has drawn until now.
    fn drawn() -> Self {
        if !gtk::is_initialized_main_thread() {
            return Self(Vec::new());
        }
        Self(
            gtk::Window::list_toplevels()
                .into_iter()
                .filter_map(|toplevel| {
                    let counted = toplevel.frame_clock()?.frame_counter();
                    let name = toplevel.type_().name().to_owned();
                    Some((toplevel.as_ptr() as usize, name, counted))
                })
                .collect(),
        )
    }

    /// The frames each window of `now` drew since `self`: a window not
    /// in `self` counted from its first frame.
    fn since(&self, now: &Self) -> Vec<(String, i64)> {
        now.0
            .iter()
            .map(|(window, name, counted)| {
                let before = self
                    .0
                    .iter()
                    .find(|(earlier, _, _)| earlier == window)
                    .map_or(0, |(_, _, earlier)| *earlier);
                (name.clone(), counted - before)
            })
            .collect()
    }
}

/// What a drain cut short by its bound found still ready, as far as GLib
/// tells it: GLib names a source to the one who holds it alone, and finds
/// a context's sources only by their IDs, which safe Rust cannot make from
/// a number -- so
/// the highest priority among the sources ready before the context polls,
/// which says the kind of work ([`priority_named`]), and the frames each
/// window drew while the drain ran, which say a window animating: its
/// frame clock's paint is ready again by the time the last is drawn.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Undrained {
    /// The highest priority of the work ready, where any is before a poll.
    priority: Option<i32>,
    /// Each window's type and the frames it drew while the drain ran.
    frames: Vec<(String, i64)>,
}

impl Undrained {
    /// What `context` has ready now, and the frames drawn since `before`.
    fn of(context: &glib::MainContext, before: &Frames) -> Self {
        // A context is prepared by its owner: this thread, which turned it
        // last; another that holds it leaves the priority unsaid.
        let priority = context.acquire().ok().and_then(|_owned| {
            let (ready, priority) = context.prepare();
            ready.then_some(priority)
        });
        Self {
            priority,
            frames: before.since(&Frames::drawn()),
        }
    }
}

impl std::fmt::Display for Undrained {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ready = self.priority.map_or_else(
            || "nothing ready before a poll, where only a descriptor's event is seen".to_owned(),
            |priority| {
                format!(
                    "ready before a poll: work of priority {priority}, {}",
                    priority_named(priority)
                )
            },
        );
        formatter.write_str(&ready)?;
        if self.frames.is_empty() {
            return formatter.write_str("; no window has a frame clock");
        }
        formatter.write_str("; frames drawn while it drained:")?;
        for (index, (name, frames)) in self.frames.iter().enumerate() {
            let separator = if index == 0 { " " } else { ", " };
            write!(formatter, "{separator}{name} {frames}")?;
        }
        Ok(())
    }
}

/// The kind of work a source of `priority` does, as GLib and GTK give
/// their priorities: GDK's redraw is the frame clock's paint, GTK's resize
/// its layout, a default idle an idle callback.
fn priority_named(priority: i32) -> &'static str {
    match priority {
        p if p < glib::ffi::G_PRIORITY_DEFAULT => {
            "above the default: a wait's bound or an urgent source"
        }
        glib::ffi::G_PRIORITY_DEFAULT => {
            "the default: a timer, a future's wake or a descriptor's event"
        }
        p if p < GTK_PRIORITY_RESIZE => "between the default and GTK's resize",
        GTK_PRIORITY_RESIZE => "GTK's resize: a size allocated",
        GDK_PRIORITY_REDRAW => "GDK's redraw: a frame clock's paint",
        p if p < glib::ffi::G_PRIORITY_DEFAULT_IDLE => "between GDK's redraw and an idle",
        glib::ffi::G_PRIORITY_DEFAULT_IDLE => "a default idle",
        _ => "below a default idle",
    }
}

/// GTK's priority of a size's allocation, `GTK_PRIORITY_RESIZE`: GLib's
/// high idle and ten.
const GTK_PRIORITY_RESIZE: i32 = glib::ffi::G_PRIORITY_HIGH_IDLE + 10;

/// GDK's priority of a frame's paint, `GDK_PRIORITY_REDRAW`: GLib's high
/// idle and twenty.
const GDK_PRIORITY_REDRAW: i32 = glib::ffi::G_PRIORITY_HIGH_IDLE + 20;

/// Runs the default main context until `done` holds, the liveness bound at
/// most ([`LIVENESS`]), and then until nothing is pending ([`drained`]).
///
/// # Panics
///
/// Where `done` is not seen to hold ([`Missed`]), saying `what` and how it
/// was missed: the test fails where it waited.
#[track_caller]
pub fn until(what: &str, done: impl FnMut() -> bool) {
    until_within(what, LIVENESS, done);
}

/// Runs the default main context until `done` holds, within `bound`, and
/// then until nothing is pending ([`drained`]): a category other than the
/// liveness bound's for what is bounded otherwise -- a start's, for what a
/// program the test started does once it is up (§5d rule 35): an answer's
/// half a minute ran out before a Text Editor a test launched showed its
/// window, six test binaries at once on four processors (the flake hunt,
/// 2026-12-21).
///
/// # Panics
///
/// Where `done` is not seen to hold ([`Missed`]), saying `what` and how it
/// was missed: the test fails where it waited.
#[track_caller]
pub fn until_within(what: &str, bound: Timeout, done: impl FnMut() -> bool) {
    let context = glib::MainContext::default();
    required_on(
        &context,
        what,
        bound,
        Bound::on(&context, bound.duration()),
        done,
    );
    drained_on(&context);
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
pub fn until_telling(what: &str, done: impl FnMut() -> bool, state: impl Fn() -> String) {
    let context = glib::MainContext::default();
    told(
        what,
        ended_by(
            &context,
            LIVENESS,
            Bound::on(&context, LIVENESS.duration()),
            done,
        ),
        state,
    );
    drained_on(&context);
}

/// Runs the default main context until `done` holds, the liveness bound at
/// most, and dispatches nothing after: what the test reads next is the
/// state the wait ended on, before what else was ready by then -- a reply
/// that would change it -- is run.
///
/// # Panics
///
/// As [`until`].
#[track_caller]
pub fn until_undrained(what: &str, done: impl FnMut() -> bool) {
    until_undrained_on(&glib::MainContext::default(), what, done);
}

/// Runs the default main context until `done` holds, within `bound`, and
/// no further: for a test that says more than [`until`] where the wait
/// fails -- the state it found -- or that dispatches nothing after.
///
/// # Errors
///
/// [`Missed`], where `done` is not seen to hold.
pub fn waited(bound: Timeout, done: impl FnMut() -> bool) -> Result<(), Missed> {
    let context = glib::MainContext::default();
    ended_by(&context, bound, Bound::on(&context, bound.duration()), done)
}

/// Runs `context` until `done` holds, the liveness bound at most, and
/// dispatches nothing after: [`until_undrained`] on a context of the
/// test's own -- its thread's default, which GIO's asynchronous calls
/// answer on -- as [`ran_on`] runs one for a window.
///
/// # Panics
///
/// As [`until`].
#[track_caller]
pub fn until_undrained_on(context: &glib::MainContext, what: &str, done: impl FnMut() -> bool) {
    required_on(
        context,
        what,
        LIVENESS,
        Bound::on(context, LIVENESS.duration()),
        done,
    );
}

/// The wait of every state's wait that fails the test: `context` run until
/// `done` holds or `limit`, of the category `bound`, is out; nothing where
/// it held, else the test failing where it waited, saying `what`.
#[track_caller]
fn required_on(
    context: &glib::MainContext,
    what: &str,
    bound: Timeout,
    limit: Bound,
    done: impl FnMut() -> bool,
) {
    required(what, ended_by(context, bound, limit, done));
}

/// Runs `context` until `done` holds or `limit`, of the category `bound`,
/// is out, and no further: how the wait ended, said with `bound`.
fn ended_by(
    context: &glib::MainContext,
    bound: Timeout,
    limit: Bound,
    done: impl FnMut() -> bool,
) -> Result<(), Missed> {
    let ended = held(context, &limit, done);
    drop(limit);
    ended.within(bound)
}

/// Runs the default main context until `future`, spawned on it, has
/// completed, the liveness bound at most ([`LIVENESS`]), and then until
/// nothing is pending ([`drained`]): its output -- an asynchronous call a
/// test makes as the app's code does, awaited where the test reads it.
///
/// # Panics
///
/// Where the future does not complete ([`Missed`]), saying `what` it was
/// and how it was missed.
#[track_caller]
pub fn completed<T: 'static>(what: &str, future: impl Future<Output = T> + 'static) -> T {
    completed_on(&glib::MainContext::default(), what, future)
}

/// [`completed`] on a context of the test's own, which its thread owns --
/// its thread's default, which GIO answers the future on.
///
/// # Panics
///
/// As [`completed`].
#[track_caller]
pub fn completed_on<T: 'static>(
    context: &glib::MainContext,
    what: &str,
    future: impl Future<Output = T> + 'static,
) -> T {
    let output = completed_by(
        context,
        what,
        Bound::on(context, LIVENESS.duration()),
        future,
    );
    drained_on(context);
    output
}

/// Runs `context`, which the thread owns, until `future`, spawned on it,
/// has completed, or `limit`, the liveness bound, is out: its output; else
/// the test failing where it waited, saying `what`.
#[track_caller]
fn completed_by<T: 'static>(
    context: &glib::MainContext,
    what: &str,
    limit: Bound,
    future: impl Future<Output = T> + 'static,
) -> T {
    let (ended, output) = output_within(context, &limit, future);
    drop(limit);
    required(what, ended.within(LIVENESS));
    output.unwrap_or_else(|| unreachable!("{what} held with no output"))
}

/// Runs `context` until `future`, spawned on it, has completed, or `bound`
/// is out: how the wait ended, and the output where it completed.
fn output_within<T: 'static>(
    context: &glib::MainContext,
    bound: &Bound,
    future: impl Future<Output = T> + 'static,
) -> (Waited, Option<T>) {
    let output = Rc::new(RefCell::new(None));
    context.spawn_local({
        let output = Rc::clone(&output);
        async move {
            let completed = future.await;
            output.replace(Some(completed));
        }
    });
    let ended = held(context, bound, || output.borrow().is_some());
    (ended, output.take())
}

/// An event a test armed itself for before it acts, and then waits for
/// ([`Awaited::arrived`]): a signal's emission, a property's change, a
/// frame painted. Armed first, so that an event the act brings at once --
/// a handler that emits as it runs -- is heard as well as one a later
/// dispatch brings. An arrival takes every emission heard until it returns,
/// so that the next waits for one that comes after it -- after the next
/// act -- never for one the first wait's drain heard. The handler it
/// connected is disconnected when it is dropped, where the object has not
/// let go of it first: a disposed object -- the frame clock of a window
/// destroyed before its wait was dropped -- has destroyed every handler
/// of its own, and GLib refuses a disconnection of one with a critical.
#[derive(Debug)]
#[must_use = "an armed event is waited for by `arrived`"]
pub struct Awaited {
    object: glib::Object,
    handler: Option<glib::SignalHandlerId>,
    heard: Rc<Cell<usize>>,
    taken: usize,
    /// Whether the handler is still connected: cleared as GLib frees its
    /// closure ([`Hearing`]).
    connected: Rc<Cell<bool>>,
}

/// The handler's own part, which its closure holds: it counts the
/// emissions heard, and says, as it is dropped, that the handler is gone
/// -- GLib frees a closure as its handler goes, disconnected or destroyed
/// with its object.
#[derive(Debug)]
struct Hearing {
    heard: Rc<Cell<usize>>,
    connected: Rc<Cell<bool>>,
}

impl Hearing {
    /// Counts an emission.
    fn heard(&self) {
        self.heard.set(self.heard.get() + 1);
    }
}

impl Drop for Hearing {
    fn drop(&mut self) {
        self.connected.set(false);
    }
}

impl Awaited {
    /// Armed for `signal` of `object`, its detail named or not
    /// (`notify::title`).
    pub(crate) fn armed(object: &glib::Object, signal: &str) -> Self {
        let heard = Rc::new(Cell::new(0_usize));
        let connected = Rc::new(Cell::new(true));
        let hearing = Hearing {
            heard: Rc::clone(&heard),
            connected: Rc::clone(&connected),
        };
        let handler = object.connect_local(signal, false, move |_| {
            hearing.heard();
            None
        });
        Self {
            object: object.clone(),
            handler: Some(handler),
            heard,
            taken: 0,
            connected,
        }
    }

    /// Runs the default main context until the event has come since it was
    /// armed, or since the last arrival returned, the liveness bound at
    /// most ([`LIVENESS`]), and then until nothing is pending ([`drained`]);
    /// what the drain brings is taken with it.
    ///
    /// # Panics
    ///
    /// Where the event does not come ([`Missed`]), saying `what` it was and
    /// how it was missed: the test fails where it waited.
    #[track_caller]
    pub fn arrived(&mut self, what: &str) {
        let context = glib::MainContext::default();
        let limit = Bound::on(&context, LIVENESS.duration());
        self.arrived_by(&context, what, limit);
    }

    /// [`Awaited::arrived`] on `context`, until `limit`, the liveness
    /// bound, is out.
    #[track_caller]
    fn arrived_by(&mut self, context: &glib::MainContext, what: &str, limit: Bound) {
        let ended = self.heard_on(context, &limit);
        drop(limit);
        required(what, ended.within(LIVENESS));
        drained_on(context);
        self.taken = self.heard.get();
    }

    /// How many emissions the event has had since it was armed.
    #[must_use]
    pub fn heard(&self) -> usize {
        self.heard.get()
    }

    /// Runs `context` until the event has come since what was taken, or
    /// `bound` is out; takes every emission heard where it came.
    pub(crate) fn heard_on(&mut self, context: &glib::MainContext, bound: &Bound) -> Waited {
        let taken = self.taken;
        let ended = held(context, bound, || self.heard.get() > taken);
        if ended == Waited::Held {
            self.taken = self.heard.get();
        }
        ended
    }
}

impl Drop for Awaited {
    fn drop(&mut self) {
        if let Some(handler) = self.handler.take()
            && self.connected.get()
        {
            self.object.disconnect(handler);
        }
    }
}

/// `signal` of `object` armed for, by its name without a detail: the test
/// acts, then waits for it to be emitted ([`Awaited::arrived`]).
///
/// # Panics
///
/// Where `object` has no such signal, or the signal returns a value: a
/// handler that answers a signal changes what the emission does, and a wait
/// must not.
#[track_caller]
pub fn for_signal(object: &impl IsA<glib::Object>, signal: &str) -> Awaited {
    let object = object.upcast_ref::<glib::Object>();
    let Some(id) = glib::subclass::signal::SignalId::lookup(signal, object.type_()) else {
        panic!("{} has no signal {signal:?}", object.type_());
    };
    let answers = id.query().return_type().type_();
    assert!(
        answers == glib::Type::UNIT,
        "{}'s signal {signal:?} returns a {answers}, which a wait would have to answer",
        object.type_()
    );
    Awaited::armed(object, signal)
}

/// `property` of `object` armed for: the test acts, then waits for the
/// property to be notified changed ([`Awaited::arrived`]).
///
/// # Panics
///
/// Where `object` has no such property.
#[track_caller]
pub fn for_notify(object: &impl IsA<glib::Object>, property: &str) -> Awaited {
    let object = object.upcast_ref::<glib::Object>();
    let Some(found) = object.find_property(property) else {
        panic!("{} has no property {property:?}", object.type_());
    };
    // By the name GObject notifies it under, its canonical one: a property
    // found by `foo_bar` is notified as `foo-bar`, and a detail of the name
    // as written would never be emitted.
    Awaited::armed(object, &format!("notify::{}", found.name()))
}

/// The next frame `widget` is drawn in armed for: a draw of it queued, and
/// its frame clock's `after-paint` awaited ([`Awaited::arrived`]), so that
/// what the test reads next is what that frame drew.
///
/// # Panics
///
/// Where `widget` has no frame clock: it is not realised, and no frame
/// draws it.
#[track_caller]
pub fn next_frame(widget: &impl IsA<gtk::Widget>) -> Awaited {
    let widget = widget.as_ref();
    let Some(clock) = widget.frame_clock() else {
        panic!(
            "{} has no frame clock: it is not realised, and no frame draws it",
            widget.type_()
        );
    };
    let awaited = Awaited::armed(clock.upcast_ref(), "after-paint");
    widget.queue_draw();
    awaited
}

/// Tells the waits on the default main context that a state they may read
/// has changed off it -- on a fake service's thread, which records what it
/// was asked: wakes the context's poll (`g_main_context_wakeup`), so that a
/// wait looks again, and a wait not yet blocked does not block on its next
/// turn. Called from any thread, after the change; the state's own event,
/// for a wait to hear.
pub fn announce() {
    announced_on(&glib::MainContext::default());
}

/// Wakes `context`'s poll, as [`announce`] the default main context's.
fn announced_on(context: &glib::MainContext) {
    context.wakeup();
}

/// The bus's own name: the peer that answers in place of a peer that is
/// not there, a call to a name nobody owns refused by it.
pub const BUS: &str = "org.freedesktop.DBus";

/// Runs the default main context until what `peer` sent `connection` before
/// now has been taken in -- an answer to a call `connection` made, a
/// refusal, a signal -- and then until nothing is pending ([`drained`]).
///
/// A test judges an answer by the event that brings it. Where the answer
/// is to change nothing -- a refusal said to the journal alone, an answer
/// that does not read and is passed over -- there is no such event to wait
/// for, and a judgement made at once is made before the answer has come
/// and holds whatever it brings. This is the event then: what is ready runs
/// first, so that a call a future has yet to send is sent; then `peer` is
/// pinged from `connection` (`org.freedesktop.DBus.Peer`), and a ping's
/// answer comes after whatever `peer` sent `connection` before it -- a bus
/// hands on one connection's messages in the order they were sent -- and
/// is dispatched after them, as GIO dispatches one connection's messages
/// in the order they came.
///
/// `peer` is pinged twice, one ping after the other: a peer of the test's
/// own serving on this main context answers a call from its handler,
/// which GIO runs here, while it answers a ping on a thread of its own
/// without one. The first ping's answer is dispatched once every handler
/// of what `peer` was asked before it has run -- this context dispatches
/// what came in the order it came -- and the second's once those
/// handlers' answers have been taken in. A peer elsewhere costs one round
/// trip more.
///
/// What is ordered is one exchange: a call the code under test makes in
/// answer to what it took in is sent after the pings, and a test that
/// judges what that call brings waits again.
///
/// `peer` is a connection's unique name or a name it owns -- the bus hands
/// the ping to the same connection -- or [`BUS`] for a refusal the bus
/// made of a call to a name nobody owns.
///
/// # Panics
///
/// Where a ping is not answered within the liveness bound ([`LIVENESS`]),
/// or `peer` refuses it, saying so: the test fails where it waited.
#[track_caller]
pub fn answered_through(connection: &gio::DBusConnection, peer: &str) {
    for _ in 0..2 {
        drained();
        pinged(connection, peer);
    }
    drained();
}

/// Pings `peer` from `connection`, and runs the default main context until
/// the answer has come, and no further.
///
/// # Panics
///
/// As [`answered_through`].
#[track_caller]
fn pinged(connection: &gio::DBusConnection, peer: &str) {
    let pinged: Rc<RefCell<Option<Result<(), glib::Error>>>> = Rc::default();
    let answer = Rc::clone(&pinged);
    connection.call(
        Some(peer),
        "/",
        "org.freedesktop.DBus.Peer",
        "Ping",
        None,
        None,
        gio::DBusCallFlags::NONE,
        // No bound of GIO's own, whose default is shorter than the
        // liveness bound that bounds the wait.
        i32::MAX,
        gio::Cancellable::NONE,
        move |answered| {
            answer.replace(Some(answered.map(drop)));
        },
    );
    until_undrained(&format!("{peer}'s ping answered"), || {
        pinged.borrow().is_some()
    });
    if let Some(Err(error)) = pinged.take() {
        panic!("{peer} refused its ping: {}", atomos_error::said(&error));
    }
}

/// A name on the bus followed from before its owner is let go: the bus's
/// word that it has none ([`followed`], [`Followed::until_gone`]).
#[derive(Debug)]
pub struct Followed {
    /// The name.
    name: String,
    /// Whether the bus said last that the name has no owner.
    gone: Rc<Cell<bool>>,
    /// The subscription to the bus's `NameOwnerChanged` of the name, ended
    /// as this is dropped.
    _subscription: gio::SignalSubscription,
}

/// `name` followed on the bus of `connection` from now on, before the test
/// lets its owner go: a peer let go has closed its connection, and the bus
/// sees it go only when it reads the connection's end -- a call to the
/// name before then still reaches the peer, and is answered in its place
/// only once the bus has seen it go, which it says (`NameOwnerChanged`).
/// The bus has taken the subscription when this returns: what it is asked
/// next, it answers after the subscription ([`answered_through`] the bus),
/// so the owner's leaving is never said before it.
///
/// # Panics
///
/// As [`answered_through`], where the bus does not answer.
#[must_use = "a name is followed only while the answer is held"]
#[track_caller]
pub fn followed(connection: &gio::DBusConnection, name: &str) -> Followed {
    let gone = Rc::new(Cell::new(false));
    let said = Rc::clone(&gone);
    let subscription = connection.subscribe_to_signal(
        Some(BUS),
        Some(BUS),
        Some("NameOwnerChanged"),
        Some("/org/freedesktop/DBus"),
        Some(name),
        gio::DBusSignalFlags::NONE,
        move |signal| {
            // The name, its former owner and its owner now: none, gone.
            let owner = signal.parameters.get::<(String, String, String)>();
            said.set(owner.is_some_and(|(_, _, now)| now.is_empty()));
        },
    );
    answered_through(connection, BUS);
    Followed {
        name: name.to_owned(),
        gone,
        _subscription: subscription,
    }
}

impl Followed {
    /// Runs the default main context until the bus has said that the name
    /// has no owner, and then until nothing is pending ([`drained`]).
    ///
    /// # Panics
    ///
    /// As [`until`], where the name keeps its owner.
    #[track_caller]
    pub fn until_gone(&self) {
        until(&format!("{} gone from the bus", self.name), || {
            self.gone.get()
        });
    }
}

/// Runs the default main context for `window`, dispatching what comes in
/// it, blocked in its poll between, and then until nothing is pending
/// ([`drained`]), as every wait but an undrained one ends: a window whose
/// end is the test's subject -- something is not to happen within it, or a
/// recording runs for it -- never a pause in place of an event. What came
/// in the window and is still ready at its end is run before the test
/// looks, so that a thing that was not to happen is seen if it did.
///
/// # Panics
///
/// As [`drained`].
#[track_caller]
pub fn ran_for(window: Duration) {
    ran_on(&glib::MainContext::default(), window);
}

/// Runs `context` for `window`, as [`ran_for`] the default main context:
/// for a test that runs a context of its own, its thread's default.
///
/// # Panics
///
/// As [`drained`].
#[track_caller]
pub fn ran_on(context: &glib::MainContext, window: Duration) {
    let end = Bound::window(context, window);
    while !end.is_out() {
        context.iteration(true);
    }
    drop(end);
    drained_on(context);
}

/// Runs the default main context in windows of `window`, each drained at
/// its end, until one passes in which `count` -- how many of something the
/// test counts, which comes with nothing to say that it ended -- did not
/// change, the liveness bound at most ([`LIVENESS`]): the end of a burst
/// no event tells, held by a window with nothing new rather than by a
/// pause, and never decided by how fast the burst came.
///
/// # Panics
///
/// Where every window to the bound had something new ([`Missed`]), saying
/// `what` it waited for: a burst that never ends.
#[track_caller]
pub fn until_quiet(what: &str, window: Duration, count: impl FnMut() -> usize) {
    let context = glib::MainContext::default();
    let limit = Bound::on(&context, LIVENESS.duration());
    quiet_by(&context, what, window, &limit, count);
}

/// [`until_quiet`] on `context`, until `limit`, the liveness bound, is
/// out.
#[track_caller]
fn quiet_by(
    context: &glib::MainContext,
    what: &str,
    window: Duration,
    limit: &Bound,
    mut count: impl FnMut() -> usize,
) {
    let mut before = count();
    loop {
        ran_on(context, window);
        let now = count();
        if now == before {
            return;
        }
        assert!(
            !limit.is_out(),
            "{what} {}",
            atomos_error::said(&Missed::Out(LIVENESS))
        );
        before = now;
    }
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

/// Dispatches what `context` has ready until nothing is, or `bound` is
/// out; whether it ran out of work before the bound.
pub(crate) fn ran_out(context: &glib::MainContext, bound: &Bound) -> bool {
    while context.iteration(false) {
        if bound.is_out() {
            return false;
        }
    }
    true
}

/// How a wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Waited {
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
pub(crate) fn held(
    context: &glib::MainContext,
    bound: &Bound,
    mut done: impl FnMut() -> bool,
) -> Waited {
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
pub(crate) struct Bound {
    source: glib::Source,
    out: Arc<AtomicBool>,
}

impl Bound {
    /// A wait's bound of `duration` on `context`, from now. Its priority is
    /// above the default, so that work always ready at the default priority
    /// does not keep it from being dispatched.
    pub(crate) fn on(context: &glib::MainContext, duration: Duration) -> Self {
        Self::at(context, duration, glib::Priority::HIGH)
    }

    /// A window's end, `duration` on `context` from now. Its priority is the
    /// default, so that what is ready when it ends is dispatched with it.
    pub(crate) fn window(context: &glib::MainContext, duration: Duration) -> Self {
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
    pub(crate) fn is_out(&self) -> bool {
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
    use std::cell::{Cell, RefCell};
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use atomos_testkit::timeout::Timeout;
    use gtk::prelude::*;
    use gtk::{gio, glib};
    use proptest::prelude::*;

    use super::{
        Awaited, Bound, Frames, GDK_PRIORITY_REDRAW, GTK_PRIORITY_RESIZE, LIVENESS, Missed,
        Undrained, Waited, announced_on, completed_by, drained_within, for_notify, for_signal,
        held, output_within, priority_named, quiet_by, ran_on, ran_out, required, required_on,
        told,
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

    /// An action whose `activate` signal and `enabled` property a test
    /// arms for: a GObject with a signal of no answer and a notified
    /// property, which needs no display.
    fn action() -> gio::SimpleAction {
        gio::SimpleAction::new("kept", None)
    }

    /// One source of a main context, as a property test plans it: what
    /// kind of event it is, and its priority among the others.
    #[derive(Debug, Clone, Copy)]
    enum Planned {
        /// An idle, ready at once.
        Idle(glib::Priority),
        /// A timer of so many milliseconds.
        Timer(u64, glib::Priority),
        /// A socket another thread writes a byte to: I/O, which wakes the
        /// context's poll from outside it.
        Input(glib::Priority),
    }

    /// A priority among the three a context's sources take most.
    fn priority() -> impl Strategy<Value = glib::Priority> {
        prop_oneof![
            Just(glib::Priority::HIGH),
            Just(glib::Priority::DEFAULT),
            Just(glib::Priority::DEFAULT_IDLE),
        ]
    }

    /// Any source of the three kinds.
    fn planned() -> impl Strategy<Value = Planned> {
        prop_oneof![
            priority().prop_map(Planned::Idle),
            (0_u64..4, priority())
                .prop_map(|(milliseconds, priority)| Planned::Timer(milliseconds, priority)),
            priority().prop_map(Planned::Input),
        ]
    }

    /// The sources of `plan` attached to `context`, each writing its index
    /// into the log it returns when it is dispatched; the threads that write
    /// the input sources' bytes, to be joined.
    fn attached(
        context: &glib::MainContext,
        plan: &[Planned],
    ) -> (Arc<Mutex<Vec<usize>>>, Vec<std::thread::JoinHandle<()>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut writers = Vec::new();
        for (index, planned) in plan.iter().enumerate() {
            let logging = Arc::clone(&log);
            let logged = move || {
                logging.lock().expect("the log").push(index);
                glib::ControlFlow::Break
            };
            let source = match *planned {
                Planned::Idle(priority) => glib::idle_source_new(None, priority, logged),
                Planned::Timer(milliseconds, priority) => glib::timeout_source_new(
                    Duration::from_millis(milliseconds),
                    None,
                    priority,
                    logged,
                ),
                Planned::Input(priority) => {
                    let (socket, mut written) = readable(priority, move |_| logged());
                    writers.push(std::thread::spawn(move || {
                        written.write_all(b"!").expect("a byte written");
                    }));
                    socket
                }
            };
            source.attach(Some(context));
        }
        (log, writers)
    }

    /// A source of `priority` that runs `then` when a byte comes on a
    /// socket, the byte read; and the socket's other end, to write it.
    fn readable(
        priority: glib::Priority,
        mut then: impl FnMut(&gio::Socket) -> glib::ControlFlow + 'static,
    ) -> (glib::Source, UnixStream) {
        let (read, written) = UnixStream::pair().expect("a socket pair");
        let socket = gio::Socket::from_fd(read.into()).expect("a GIO socket");
        let source = gio::prelude::SocketExtManual::create_source(
            &socket,
            glib::IOCondition::IN,
            gio::Cancellable::NONE,
            None,
            priority,
            move |socket, _| {
                let mut byte = [0_u8; 1];
                socket
                    .receive(&mut byte, gio::Cancellable::NONE)
                    .expect("the byte written");
                then(socket)
            },
        );
        (source, written)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property over arbitrary interleavings of idle, timer and I/O
        /// sources, oracle the wait's specification: it returns at the
        /// first look that finds the effect visible -- every look before it
        /// found it not, so never before it is visible and never a look
        /// later -- and the bound, never reached, ends nothing.
        ///
        /// Verifies: STD-TEST-12
        #[test]
        fn a_wait_returns_exactly_when_its_effect_is_visible(
            plan in proptest::collection::vec(planned(), 1..7),
            chosen in any::<prop::sample::Index>(),
        ) {
            let context = glib::MainContext::new();
            let target = chosen.index(plan.len());
            let bound = Bound::on(&context, LIVENESS.duration());
            let (log, writers) = attached(&context, &plan);
            let looks = RefCell::new(Vec::new());
            let waited = held(&context, &bound, || {
                let visible = log.lock().expect("the log").contains(&target);
                looks.borrow_mut().push(visible);
                visible
            });
            for writer in writers {
                writer.join().expect("the writer ended");
            }
            prop_assert_eq!(waited, Waited::Held);
            prop_assert!(!bound.is_out(), "the bound ended a wait that did not hang");
            let looks = looks.into_inner();
            prop_assert_eq!(looks.last(), Some(&true));
            prop_assert!(
                looks[..looks.len() - 1].iter().all(|seen| !seen),
                "the wait looked on after the effect was visible: {:?}", looks
            );
        }

        /// Property over the same interleavings without the effect,
        /// oracle the bound's specification: a wait whose effect never
        /// comes is ended by its bound alone, out, every look having found
        /// the effect not visible.
        ///
        /// Verifies: STD-TEST-12
        #[test]
        fn only_the_bound_ends_a_wait_whose_effect_never_comes(
            plan in proptest::collection::vec(planned(), 0..5),
        ) {
            let context = glib::MainContext::new();
            let bound = Bound::on(&context, Duration::from_millis(20));
            let (log, writers) = attached(&context, &plan);
            let waited = held(&context, &bound, || log.lock().expect("the log").contains(&usize::MAX));
            for writer in writers {
                writer.join().expect("the writer ended");
            }
            prop_assert_eq!(waited, Waited::Out);
            prop_assert!(bound.is_out());
        }
    }

    /// State transition of a wait, oracle GLib's contract of
    /// `g_main_context_iteration` with `may_block`: blocked in the poll, the
    /// wait ends with the one dispatch that makes it hold, never the bound's.
    ///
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

    /// State transition across threads, oracle GLib's contract of
    /// `g_source_attach` (it wakes the context's poll): a source another
    /// thread attaches ends the wait, never the bound.
    ///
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

    /// State transition across threads, oracle GLib's contract of
    /// `g_main_context_wakeup` (a blocked poll returns, an unblocked one does
    /// not block next): a state another thread changes and announces ends
    /// the wait as held, never late, whether the wait was blocked by then or
    /// not yet.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_change_announced_from_another_thread_is_held_not_late() {
        let context = glib::MainContext::new();
        let bound = Bound::on(&context, LIVENESS.duration());
        let flag = Arc::new(AtomicBool::new(false));
        let teller = {
            let context = context.clone();
            let setting = Arc::clone(&flag);
            std::thread::spawn(move || {
                setting.store(true, Ordering::SeqCst);
                announced_on(&context);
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
    ///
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
    ///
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
    ///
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

    /// Boundary value of a window, nought, oracle
    /// `g_main_context_pending`: what was ready is dispatched, and the
    /// window's own source is not left behind.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_window_dispatches_what_comes_in_it_and_ends_at_its_end() {
        let context = glib::MainContext::new();
        let flag = flag_set_by_an_idle(&context);
        ran_on(&context, Duration::ZERO);
        assert!(flag.load(Ordering::SeqCst));
        assert!(!context.pending(), "the window's end is left behind");
    }

    /// Lower bound of a window (§5d rule 45, the second kind, which load
    /// only lengthens), oracle the monotonic clock and the timers' order: a
    /// window lasts its length at the least, a timer due within it is
    /// dispatched, and one due after it is not.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_window_lasts_its_length_and_runs_only_what_is_due_in_it() {
        let context = glib::MainContext::new();
        let window = Duration::from_millis(20);
        let within = Arc::new(AtomicBool::new(false));
        let after = Arc::new(AtomicBool::new(false));
        for (due, fired) in [
            (Duration::from_millis(5), Arc::clone(&within)),
            (LIVENESS.duration(), Arc::clone(&after)),
        ] {
            glib::timeout_source_new(due, None, glib::Priority::DEFAULT, move || {
                fired.store(true, Ordering::SeqCst);
                glib::ControlFlow::Break
            })
            .attach(Some(&context));
        }
        let began = Instant::now();
        ran_on(&context, window);
        assert!(began.elapsed() >= window, "{:?}", began.elapsed());
        assert!(within.load(Ordering::SeqCst), "a timer due in the window");
        assert!(!after.load(Ordering::SeqCst), "a timer due after it");
    }

    /// Breaker of a drain, oracle the panic's words: a drain whose bound
    /// is out while a source is still ready fails the test, saying what is
    /// still ready.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    #[should_panic(
        expected = "the main context still had work ready at its drain's bound of 0ns: a source \
                    that never stops being ready is never drained; ready before a poll: work of \
                    priority 0"
    )]
    fn a_drain_whose_bound_ends_it_fails_saying_so() {
        let context = glib::MainContext::new();
        // Work that stays ready for ever.
        let ready_for_ever = || glib::ControlFlow::Continue;
        glib::idle_source_new(None, glib::Priority::DEFAULT, ready_for_ever).attach(Some(&context));
        drained_within(&context, Duration::ZERO);
    }

    /// Equivalence partitioning of the priorities, oracle GLib's and GTK's
    /// headers (gmain.h, gtkenums.h's `GTK_PRIORITY_RESIZE`, gdkevents.h's
    /// `GDK_PRIORITY_REDRAW`): each named priority, and one of each range
    /// between them, says its kind of work.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn each_priority_says_its_kind_of_work() {
        assert_eq!((GTK_PRIORITY_RESIZE, GDK_PRIORITY_REDRAW), (110, 120));
        let named: Vec<&str> = [-100, 0, 50, 110, 120, 150, 200, 300]
            .into_iter()
            .map(priority_named)
            .collect();
        assert_eq!(
            named,
            [
                "above the default: a wait's bound or an urgent source",
                "the default: a timer, a future's wake or a descriptor's event",
                "between the default and GTK's resize",
                "GTK's resize: a size allocated",
                "GDK's redraw: a frame clock's paint",
                "between GDK's redraw and an idle",
                "a default idle",
                "below a default idle",
            ]
        );
    }

    /// State transition of the windows' frames, oracle the counts given: a
    /// window drawn before and since is said by the frames between, one
    /// first drawn since by all of its own, one gone since not at all.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn the_frames_drawn_since_are_each_window_s_own() {
        let before = Frames(vec![
            (1, String::from("Kept"), 4),
            (2, String::from("Gone"), 9),
        ]);
        let now = Frames(vec![
            (3, String::from("New"), 2),
            (1, String::from("Kept"), 10),
        ]);
        assert_eq!(
            before.since(&now),
            [(String::from("New"), 2), (String::from("Kept"), 6)]
        );
    }

    /// Equivalence partitioning of what an undrained context says, oracle
    /// the words: work ready with windows drawing, and nothing ready before
    /// a poll with no window.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn an_undrained_context_says_its_work_and_its_windows_frames() {
        let drawing = Undrained {
            priority: Some(GDK_PRIORITY_REDRAW),
            frames: vec![
                (String::from("AtomosTextEditorWindow"), 41),
                (String::from("AdwAlertDialog"), 0),
            ],
        };
        assert_eq!(
            drawing.to_string(),
            "ready before a poll: work of priority 120, GDK's redraw: a frame clock's paint; \
             frames drawn while it drained: AtomosTextEditorWindow 41, AdwAlertDialog 0"
        );
        let polled = Undrained {
            priority: None,
            frames: Vec::new(),
        };
        assert_eq!(
            polled.to_string(),
            "nothing ready before a poll, where only a descriptor's event is seen; no window \
             has a frame clock"
        );
    }

    /// Breaker of a future's wait, oracle the bound's mark: a future that
    /// never completes is ended by the bound, out, with no output.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_future_that_never_completes_is_ended_by_the_bound() {
        let context = glib::MainContext::new();
        let (ended, output) = context
            .with_thread_default(|| {
                output_within(
                    &context,
                    &Bound::on(&context, Duration::ZERO),
                    std::future::pending::<u8>(),
                )
            })
            .expect("the context taken as the thread's default");
        assert_eq!(ended, Waited::Out);
        assert_eq!(output, None);
    }

    /// Equivalence partitioning of the misses, oracle the words
    /// [`Missed`] documents: each says its bound's category and length.
    ///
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

    /// State transition to drained, oracle `g_main_context_pending`:
    /// every ready source dispatched, what it made ready after it too,
    /// nothing left, within the bound.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_drained_context_has_nothing_pending() {
        let context = glib::MainContext::new();
        let first = flag_set_by_an_idle(&context);
        let second = Arc::new(AtomicBool::new(false));
        let chained = {
            let context = context.clone();
            let second = Arc::clone(&second);
            move || {
                let second = Arc::clone(&second);
                glib::idle_source_new(None, glib::Priority::DEFAULT, move || {
                    second.store(true, Ordering::SeqCst);
                    glib::ControlFlow::Break
                })
                .attach(Some(&context));
                glib::ControlFlow::Break
            }
        };
        glib::idle_source_new(None, glib::Priority::DEFAULT, chained).attach(Some(&context));
        let bound = Bound::on(&context, LIVENESS.duration());
        assert!(ran_out(&context, &bound));
        assert!(first.load(Ordering::SeqCst));
        assert!(second.load(Ordering::SeqCst), "what the first made ready");
        assert!(!bound.is_out());
        drop(bound);
        assert!(!context.pending());
    }

    /// Breaker of the drain's liveness bound, oracle the bound's mark: a
    /// source that never stops being ready -- an idle that runs on -- is
    /// drained until the bound, which ends the drain, and no further.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_source_that_never_stops_being_ready_is_ended_by_the_bound() {
        let context = glib::MainContext::new();
        let running = glib::idle_source_new(None, glib::Priority::DEFAULT, || {
            glib::ControlFlow::Continue
        });
        running.attach(Some(&context));
        let bound = Bound::on(&context, Duration::ZERO);
        assert!(!ran_out(&context, &bound));
        assert!(bound.is_out());
        running.destroy();
    }

    /// Equivalence partitioning of the ends of a wait, oracle [`Missed`]'s
    /// variants: held is no miss; late and out are each said with the bound
    /// the wait had.
    ///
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
    ///
    /// Verifies: STD-TEST-12
    #[test]
    #[should_panic(expected = "the window shown did not happen within 30s, Answer's bound")]
    fn a_missed_wait_fails_saying_what_it_waited_for() {
        required("the window shown", Err(Missed::Out(Timeout::Answer)));
    }

    /// Error guessing, oracle the panic's words: a wait that missed and
    /// tells fails the test where it waited, saying what it waited for, how
    /// it missed it, and the state it ended on.
    ///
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

    /// State transition of an armed signal, oracle GObject's emission
    /// contract (handlers run in the emission): an emission the act brings
    /// at once, before the wait, is heard, and the wait ends at its first
    /// look.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_signal_the_act_emits_at_once_is_heard() {
        let context = glib::MainContext::new();
        let action = action();
        let mut activated = for_signal(&action, "activate");
        action.activate(None);
        let bound = Bound::on(&context, Duration::ZERO);
        assert_eq!(activated.heard_on(&context, &bound), Waited::Held);
        assert_eq!(activated.heard(), 1);
    }

    /// State transition across a dispatch, oracle the wait's
    /// specification: an emission a later dispatch brings ends the wait,
    /// never the bound.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_signal_a_later_dispatch_emits_ends_the_wait() {
        let context = glib::MainContext::new();
        let action = action();
        let mut activated = for_signal(&action, "activate");
        let emitting = action.clone();
        let (emission, mut written) = readable(glib::Priority::DEFAULT, move |_| {
            emitting.activate(None);
            glib::ControlFlow::Break
        });
        emission.attach(Some(&context));
        written.write_all(b"!").expect("a byte written");
        let bound = Bound::on(&context, LIVENESS.duration());
        assert_eq!(activated.heard_on(&context, &bound), Waited::Held);
        assert!(!bound.is_out(), "the bound woke the wait");
    }

    /// State transition across acts, oracle the specification of an
    /// arrival: it takes every emission heard until it ends, so a wait after
    /// two emissions of one act ends once, the next waits for an emission
    /// of a later act -- its breaker: none comes, and its bound ends it --
    /// and one comes after the next act.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn an_arrival_waits_for_an_emission_after_the_last_one_ended() {
        let context = glib::MainContext::new();
        let action = action();
        let mut activated = for_signal(&action, "activate");
        action.activate(None);
        action.activate(None);
        let unbounded = Bound::on(&context, LIVENESS.duration());
        assert_eq!(activated.heard_on(&context, &unbounded), Waited::Held);
        let bound = Bound::on(&context, Duration::ZERO);
        assert_eq!(activated.heard_on(&context, &bound), Waited::Out);
        action.activate(None);
        assert_eq!(activated.heard_on(&context, &unbounded), Waited::Held);
        assert_eq!(activated.heard(), 3);
    }

    /// Breaker of a property's wait, oracle `GAction`'s `enabled`, notified
    /// only where it changes: a property set to the value it has is not
    /// notified, and the wait for its change is ended by its bound.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_property_set_unchanged_is_not_heard_and_its_bound_ends_the_wait() {
        let context = glib::MainContext::new();
        let action = action();
        let mut enabled = for_notify(&action, "enabled");
        action.set_enabled(true);
        let bound = Bound::on(&context, Duration::ZERO);
        assert_eq!(enabled.heard_on(&context, &bound), Waited::Out);
        assert_eq!(enabled.heard(), 0);
    }

    /// State transition of a property, oracle GObject's `notify`
    /// contract: a property set to another value is notified, and the wait
    /// for it hears it.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_changed_property_is_heard() {
        let context = glib::MainContext::new();
        let action = action();
        let mut enabled = for_notify(&action, "enabled");
        action.set_enabled(false);
        let bound = Bound::on(&context, Duration::ZERO);
        assert_eq!(enabled.heard_on(&context, &bound), Waited::Held);
    }

    /// State transition of a dropped wait, oracle
    /// `g_signal_handler_is_connected`: the handler an armed event connected
    /// is disconnected with it, and hears nothing after.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_dropped_wait_hears_nothing_more() {
        let action = action();
        let activated: Awaited = for_signal(&action, "activate");
        let heard = Rc::clone(&activated.heard);
        drop(activated);
        action.activate(None);
        assert_eq!(heard.get(), 0);
    }

    /// State transition of a spawned future, oracle the future's own
    /// output: an asynchronous call that completes on a later dispatch is
    /// awaited to its end, and its output handed back.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_future_is_awaited_to_its_output() {
        let context = glib::MainContext::new();
        let output = context
            .with_thread_default(|| {
                completed_by(
                    &context,
                    "the timer's future",
                    Bound::on(&context, LIVENESS.duration()),
                    async {
                        glib::timeout_future(Duration::from_millis(1)).await;
                        7_u8
                    },
                )
            })
            .expect("the context taken as the thread's default");
        assert_eq!(output, 7);
    }

    /// Breaker of a state's wait -- [`until`](super::until) and every
    /// other that fails the test, which all wait by this one -- oracle the
    /// panic's words: a state that never holds fails the test by the bound,
    /// saying what it waited for and the bound's category.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    #[should_panic(expected = "the state did not happen within 30s, Answer's bound")]
    fn a_state_s_wait_that_misses_fails_saying_what_it_waited_for() {
        let context = glib::MainContext::new();
        required_on(
            &context,
            "the state",
            LIVENESS,
            Bound::on(&context, Duration::ZERO),
            || false,
        );
    }

    /// Breaker of an arrival ([`Awaited::arrived`]), oracle the panic's
    /// words: an event armed for that never comes fails the test by the
    /// bound, saying what it waited for.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    #[should_panic(expected = "the activation did not happen within 30s, Answer's bound")]
    fn an_arrival_that_misses_fails_saying_what_it_waited_for() {
        let context = glib::MainContext::new();
        let action = action();
        let mut activated = for_signal(&action, "activate");
        activated.arrived_by(
            &context,
            "the activation",
            Bound::on(&context, Duration::ZERO),
        );
    }

    /// State transition of an arrival, oracle the specification of
    /// [`Awaited::arrived`]: the emission heard ends it, what the drain
    /// after it brings -- a byte's source, ready by then -- is taken with it, and a later arrival waits for an
    /// emission after both.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn an_arrival_takes_what_its_drain_brings() {
        let context = glib::MainContext::new();
        let action = action();
        let mut activated = for_signal(&action, "activate");
        action.activate(None);
        let again = action.clone();
        let (emission, mut written) = readable(glib::Priority::DEFAULT, move |_| {
            again.activate(None);
            glib::ControlFlow::Break
        });
        emission.attach(Some(&context));
        written.write_all(b"!").expect("a byte written");
        activated.arrived_by(
            &context,
            "the activation",
            Bound::on(&context, LIVENESS.duration()),
        );
        assert_eq!(activated.heard(), 2, "the drain ran the idle's emission");
        let bound = Bound::on(&context, Duration::ZERO);
        assert_eq!(activated.heard_on(&context, &bound), Waited::Out);
    }

    /// Breaker of a future's wait ([`completed`](super::completed)), oracle
    /// the panic's words: a future that never completes fails the test by
    /// the bound, saying what it waited for.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    #[should_panic(expected = "the reply did not happen within 30s, Answer's bound")]
    fn a_future_s_wait_that_misses_fails_saying_what_it_waited_for() {
        let context = glib::MainContext::new();
        let _never = context.with_thread_default(|| {
            completed_by(
                &context,
                "the reply",
                Bound::on(&context, Duration::ZERO),
                std::future::pending::<u8>(),
            )
        });
    }

    /// State transition of a quiet wait, oracle its specification: what
    /// does not change in the first window ends the wait with that window,
    /// counted once before it and once after it.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_quiet_wait_ends_with_the_first_window_that_brings_nothing() {
        let context = glib::MainContext::new();
        let limit = Bound::on(&context, LIVENESS.duration());
        let counted = Cell::new(0);
        quiet_by(
            &context,
            "the burst's end",
            Duration::from_millis(5),
            &limit,
            || {
                counted.set(counted.get() + 1);
                7
            },
        );
        assert_eq!(counted.get(), 2);
        assert!(!limit.is_out());
    }

    /// State transition across windows, oracle the timers' order: a burst
    /// that brings something in the first window is waited out by a second,
    /// which brings nothing, and the wait ends with it.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_quiet_wait_runs_windows_until_one_brings_nothing_new() {
        let context = glib::MainContext::new();
        let came = Arc::new(AtomicUsize::new(0));
        let coming = Arc::clone(&came);
        glib::timeout_source_new(
            Duration::from_millis(1),
            None,
            glib::Priority::DEFAULT,
            move || {
                coming.fetch_add(1, Ordering::SeqCst);
                glib::ControlFlow::Break
            },
        )
        .attach(Some(&context));
        let limit = Bound::on(&context, LIVENESS.duration());
        let looked = Cell::new(0);
        quiet_by(
            &context,
            "the burst's end",
            Duration::from_millis(5),
            &limit,
            || {
                looked.set(looked.get() + 1);
                came.load(Ordering::SeqCst)
            },
        );
        assert_eq!(came.load(Ordering::SeqCst), 1);
        assert_eq!(looked.get(), 3, "a window with news, then one without");
    }

    /// Breaker of a quiet wait, oracle the panic's words: a burst that
    /// never ends -- a timer that comes again in every window -- fails the
    /// test by the bound, saying what it waited for.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    #[should_panic(expected = "the burst's end did not happen within 30s, Answer's bound")]
    fn a_burst_that_never_ends_fails_its_quiet_wait_by_the_bound() {
        let context = glib::MainContext::new();
        let came = Arc::new(AtomicUsize::new(0));
        let coming = Arc::clone(&came);
        glib::timeout_source_new(
            Duration::from_millis(1),
            None,
            glib::Priority::DEFAULT,
            move || {
                coming.fetch_add(1, Ordering::SeqCst);
                glib::ControlFlow::Continue
            },
        )
        .attach(Some(&context));
        let limit = Bound::on(&context, Duration::ZERO);
        quiet_by(
            &context,
            "the burst's end",
            Duration::from_millis(5),
            &limit,
            || came.load(Ordering::SeqCst),
        );
    }

    /// Error guessing, oracle GObject's canonical property names (a
    /// property is notified under its name with dashes): a property armed
    /// for by its name with underscores, which GObject finds, is heard when
    /// it changes.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_property_named_with_underscores_is_heard_by_its_canonical_name() {
        let context = glib::MainContext::new();
        let application = gio::Application::new(None, gio::ApplicationFlags::empty());
        let mut named = for_notify(&application, "application_id");
        application.set_application_id(Some("org.atomos.Kept"));
        let bound = Bound::on(&context, Duration::ZERO);
        assert_eq!(named.heard_on(&context, &bound), Waited::Held);
        assert_eq!(named.heard(), 1);
    }

    /// Error guessing, oracle the panic's words: a signal the object does
    /// not have is refused, naming it.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    #[should_panic(expected = "GSimpleAction has no signal \"activated\"")]
    fn a_signal_the_object_lacks_is_refused() {
        let _never = for_signal(&action(), "activated");
    }

    /// Error guessing, oracle the panic's words: a signal that returns a
    /// value is refused, since the wait would have to answer it.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    #[should_panic(expected = "GApplication's signal \"handle-local-options\" returns a gint")]
    fn a_signal_that_returns_a_value_is_refused() {
        let application = gio::Application::new(None, gio::ApplicationFlags::empty());
        let _never = for_signal(&application, "handle-local-options");
    }

    /// Error guessing, oracle the panic's words: a property the object does
    /// not have is refused, naming it.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    #[should_panic(expected = "GSimpleAction has no property \"enable\"")]
    fn a_property_the_object_lacks_is_refused() {
        let _never = for_notify(&action(), "enable");
    }
}
