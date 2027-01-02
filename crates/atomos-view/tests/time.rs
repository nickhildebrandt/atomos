// SPDX-License-Identifier: Apache-2.0

//! A window's time (frameworks §7 rules 4, 5, 12 and 16): its main loop on
//! the test's clock -- timers that fire never early and in their order,
//! handles that cancel as they are dropped, workers whose values and errors
//! reach their handlers, tasks in any seeded order, frames drawn only
//! after a change -- at once after rest, else at the answer --, the turn's
//! one order, the watchdog's marks -- and an untouched window that does
//! nothing at all.

mod common;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future as _;
use std::io::{self, Read as _, Write as _};
use std::num::NonZeroU32;
use std::rc::Rc;
use std::sync::mpsc;
use std::sync::{Arc, Barrier};
use std::task::Poll;
use std::thread;
use std::time::Duration;

use atomos_event_loop::TimeoutAction;
use atomos_journal::Journal;
use atomos_journal::entry::Entry;
use atomos_journal::message::desktop::UNANSWERED;
use atomos_monotonic::{Deadline, Monotonic, Moved, Now as _};
use atomos_testkit::timeout::Timeout;
use atomos_view::time::{
    Error, Feedback, Frame, Inbox, MainLoop, Order, Period, SIXTY_HERTZ_US, Step, Surface, Task,
    Timer, Work,
};
use atomos_view::{Change, NodeElement, Runtime, StateContext, WriteContext};
use atomos_watchdog::{Handler, Pacing, Waiting};
use proptest::prelude::*;

use common::kinds::{Label, Text};

/// What a test's window holds: what its handlers did, and the handles it
/// keeps.
#[derive(Default)]
struct Timed {
    /// What the handlers recorded, in order.
    record: Vec<String>,
    /// A count a view shows.
    count: u32,
    timers: Vec<Timer>,
    works: Vec<Work>,
    tasks: Vec<Task>,
}

/// A loop over a fresh window, on a clock the test moves.
fn on_a_moved_clock() -> (MainLoop<Timed>, Arc<Moved>) {
    let clock = Arc::new(Moved::new());
    let main_loop =
        MainLoop::new(Runtime::new(|_| Timed::default()), clock.clone()).expect("a loop");
    (main_loop, clock)
}

/// One turn that waits for nothing.
fn look(main_loop: &mut MainLoop<Timed>) -> atomos_view::time::Turned {
    main_loop.turn(Some(Duration::ZERO)).expect("a turn")
}

/// Turns, each waiting for the answer's bound at most, until `done` holds
/// of the window: for what a worker hands back on its own time.
fn until(main_loop: &mut MainLoop<Timed>, done: impl Fn(&Timed) -> bool) {
    let bound = Deadline::after(&Monotonic, Timeout::Answer.duration());
    while !done(main_loop.runtime().state()) {
        assert!(!bound.passed(), "not within the answer's bound");
        main_loop.turn(Some(bound.left())).expect("a turn");
    }
}

/// A label showing the window's count.
fn count_label(view: &mut StateContext<'_, Timed>) -> NodeElement {
    let count = view.select(|timed: &Timed| timed.count);
    NodeElement::new(Label).set(Text, format!("{count}"))
}

/// A surface that records what the loop asked of it, step by step.
#[derive(Clone, Default)]
struct Recording {
    asked: Rc<RefCell<Vec<String>>>,
}

impl Surface for Recording {
    fn changed(&mut self, changes: &[Change]) {
        self.asked
            .borrow_mut()
            .push(format!("changed {}", changes.len()));
    }

    fn request_frame(&mut self) {
        self.asked.borrow_mut().push("request".to_owned());
    }

    fn layout(&mut self) {
        self.asked.borrow_mut().push("layout".to_owned());
    }

    fn paint(&mut self, frame: &Frame) {
        self.asked
            .borrow_mut()
            .push(format!("paint {} at {}", frame.number, frame.predicted_us));
    }

    fn commit(&mut self, frame: &Frame) {
        let paced = if frame.paced { " paced" } else { "" };
        self.asked
            .borrow_mut()
            .push(format!("commit {}{paced}", frame.number));
    }
}

impl Recording {
    /// What was asked since the last look, taken.
    fn taken(&self) -> Vec<String> {
        self.asked.take()
    }
}

/// A second, the shortest period a timer is declared with.
fn second() -> Duration {
    Period::seconds(NonZeroU32::MIN).duration()
}

/// The monotonic clock of `clock` now, in microseconds.
fn now_us(clock: &Moved) -> i64 {
    i64::try_from(clock.monotonic().expect("a moved clock").as_micros()).expect("in range")
}

/// Verifies: R22.5, R22.11, M22.502. Technique: boundary. Oracle: specification.
///
/// An untouched window, shown, with its clock's one declared tick: over a
/// hundred turns and a virtual minute it is woken once, by the tick, runs
/// its one handler, asks for no frame -- the tick changed nothing shown;
/// the one callback asked is its first commit's -- and starts no worker;
/// before the minute's end, nothing at all.
#[test]
fn an_untouched_window_does_nothing_but_its_declared_tick() {
    let (mut main_loop, clock) = on_a_moved_clock();
    main_loop.mount((), count_label).expect("shown");
    let surface = Recording::default();
    main_loop.show(surface.clone()).expect("shown");
    let first = look(&mut main_loop);
    assert_eq!(first.steps, [Step::Layout, Step::Paint, Step::Commit]);
    assert!(first.rested);
    assert_eq!(first.frames_requested, 1, "its commit's callback");
    main_loop
        .handle(|timed| {
            let tick = timed.every(Period::MINUTE, |timed| {
                timed.record.push("tick".to_owned());
            });
            assert_eq!(tick.period(), Some(Period::MINUTE));
            timed.timers.push(tick);
        })
        .expect("declared");
    // Keeping the handle wrote the state: the next turn flushes it,
    // changing nothing shown.
    assert_eq!(look(&mut main_loop).steps, [Step::Flush]);
    let before = main_loop.tally();
    surface.taken();
    for _ in 0..100 {
        // A hundred steps of 0.59 s: 59 s, a second short of the minute.
        clock.advance(second() * 59 / 100);
        assert_eq!(look(&mut main_loop), atomos_view::time::Turned::default());
    }
    clock.advance(second());
    let ticked = look(&mut main_loop);
    assert!(ticked.woken);
    assert_eq!((ticked.timers_fired, ticked.declared_fired), (1, 1));
    // The tick wrote the state, which no view reads.
    assert_eq!(ticked.steps, [Step::Input, Step::Flush]);
    let tally = main_loop.tally();
    assert_eq!(tally.turns - before.turns, 101);
    assert_eq!(tally.wakeups - before.wakeups, 1);
    assert_eq!(tally.timers_fired - before.timers_fired, 1);
    assert_eq!(tally.frames_requested, 1);
    assert_eq!(tally.frames_drawn, 1);
    assert_eq!(main_loop.workers(), 0);
    assert_eq!(surface.taken(), Vec::<String>::new());
    assert!(main_loop.is_settled());
    assert_eq!(main_loop.runtime().state().record, ["tick"]);
}

/// Verifies: R22.11, U28, R47. Technique: state-transition. Oracle: specification.
///
/// A turn takes its steps in one order: input, flush, then at a frame
/// layout, paint and commit. A window without a surface keeps its changes
/// and asks for nothing; shown, it is handed them and draws at once, its
/// commit asking for a frame callback. Changes while that callback is
/// outstanding wait for its answer, however many, and the answer -- a source
/// of the platform's, waking the loop -- draws them all, paced, on the last
/// presentation's grid; the commit after which no change waits is the
/// window's last until a change; an answer with nothing changed draws
/// nothing. A change within a refresh of the last frame, the callback
/// answered, asks for one; a change after rest is drawn in its own turn.
#[test]
fn a_change_is_drawn_at_once_after_rest_and_at_the_answer_otherwise() {
    let (mut main_loop, clock) = on_a_moved_clock();
    let shown = main_loop.mount((), count_label).expect("shown");
    // No surface yet: the change waits, unasked.
    assert_eq!(look(&mut main_loop).frames_requested, 0);
    assert!(main_loop.is_settled());
    let surface = Recording::default();
    main_loop.show(surface.clone()).expect("shown");
    assert!(!main_loop.is_settled());
    let first = look(&mut main_loop);
    assert_eq!(first.steps, [Step::Layout, Step::Paint, Step::Commit]);
    assert!(first.rested);
    // Its callback outstanding, nothing waits for it: rest.
    assert!(main_loop.is_settled());
    let shown_at = now_us(&clock) + SIXTY_HERTZ_US;
    assert_eq!(
        surface.taken(),
        [
            format!("changed {}", shown.changes.len()),
            "layout".to_owned(),
            format!("paint 1 at {shown_at}"),
            "commit 1".to_owned()
        ]
    );
    for _ in 0..3 {
        type_a_key(&mut main_loop);
        let typed = look(&mut main_loop);
        assert_eq!(typed.steps, [Step::Input, Step::Flush]);
        assert!(!typed.woken, "given outside the wait");
    }
    assert_eq!(surface.taken(), ["changed 1", "changed 1", "changed 1"]);
    // The one callback asked is the first commit's.
    assert_eq!(main_loop.tally().frames_requested, 1);
    assert!(!main_loop.is_settled());
    // The platform's answer, by a source of its own.
    main_loop
        .loop_handle()
        .insert_source(
            atomos_event_loop::Timer::from_duration(Duration::ZERO),
            |_, inbox: &mut Inbox<Timed>| {
                inbox.frame(50_000);
                inbox.presented(
                    1,
                    Feedback::Presented {
                        at_us: 40_000,
                        refresh_us: 8_000,
                    },
                );
                TimeoutAction::Drop
            },
        )
        .expect("the platform's source");
    let drawn = look(&mut main_loop);
    assert_eq!(drawn.steps, [Step::Layout, Step::Paint, Step::Commit]);
    assert!(drawn.rested && drawn.woken);
    assert_eq!(drawn.frames_requested, 1, "its commit's callback");
    assert_eq!(
        surface.taken(),
        ["layout", "paint 2 at 56000", "commit 2 paced"]
    );
    // An answer with nothing changed: nothing drawn, nothing asked.
    main_loop.inbox().frame(60_000);
    main_loop.inbox().presented(2, Feedback::Discarded);
    let idle = look(&mut main_loop);
    assert_eq!((idle.frames_drawn, idle.frames_requested), (0, 0));
    assert_eq!(surface.taken(), Vec::<String>::new());
    assert!(main_loop.is_settled());
    // Within a refresh of the last frame, the callback answered: one is
    // asked for, and the frame drawn at its answer.
    type_a_key(&mut main_loop);
    assert_eq!(look(&mut main_loop).frames_requested, 1);
    assert_eq!(surface.taken(), ["changed 1", "request"]);
    main_loop.inbox().frame(70_000);
    assert_eq!(look(&mut main_loop).frames_drawn, 1);
    assert_eq!(surface.taken()[2], "commit 3 paced");
    main_loop.inbox().frame(80_000);
    look(&mut main_loop);
    // After rest, a change is drawn in its own turn.
    clock.advance(second());
    type_a_key(&mut main_loop);
    let rested = look(&mut main_loop);
    assert_eq!(
        rested.steps,
        [
            Step::Input,
            Step::Flush,
            Step::Layout,
            Step::Paint,
            Step::Commit
        ]
    );
    // Drawn at once, its commit asks the one callback.
    assert_eq!(rested.frames_requested, 1);
    assert_eq!(surface.taken()[3], "commit 4");
    assert!(format!("{main_loop:?}").starts_with("MainLoop"));
    assert!(format!("{:?}", main_loop.inbox()).starts_with("Inbox"));
}

/// A key typed that counts up what the window shows.
fn type_a_key(main_loop: &mut MainLoop<Timed>) {
    main_loop.inbox().input(Handler::Key, |runtime| {
        runtime.handle(|timed| timed.count += 1)
    });
}

/// Verifies: R47, R12.1. Technique: state-transition. Oracle: specification.
///
/// A frame committed while a work is in flight -- whose value will change
/// what is shown -- is no rest; the frame that shows its value, nothing
/// awaited and nothing waiting, is.
#[test]
fn a_frame_committed_while_a_work_is_in_flight_is_no_rest() {
    let (mut main_loop, clock) = on_a_moved_clock();
    let (release, released) = mpsc::channel::<()>();
    main_loop.mount((), count_label).expect("shown");
    main_loop
        .handle(|timed| {
            let work = timed.compute(
                move |_| -> Result<u32, ()> {
                    released.recv().expect("released");
                    Ok(7)
                },
                |timed, value| timed.count = value.unwrap_or_default(),
            );
            timed.works.push(work);
        })
        .expect("asked");
    let surface = Recording::default();
    main_loop.show(surface.clone()).expect("shown");
    let first = look(&mut main_loop);
    assert_eq!(first.frames_drawn, 1);
    assert!(!first.rested, "a work in flight");
    release.send(()).expect("released");
    until(&mut main_loop, |timed| timed.count == 7);
    // Its value changed what is shown: drawn at the first commit's answer.
    main_loop.inbox().frame(now_us(&clock));
    let shown = look(&mut main_loop);
    assert_eq!(shown.frames_drawn, 1);
    assert!(shown.rested, "nothing awaited, nothing waiting");
}

/// Verifies: R47, R12.1. Technique: state-transition. Oracle: specification.
///
/// A key that starts a task -- a pause in typing before a search -- and
/// changes what is shown: the frame drawn while the task waits is no rest,
/// as its change will be drawn; the frame that draws it, the task ended,
/// is.
#[test]
fn a_frame_committed_while_a_task_runs_is_no_rest() {
    let (mut main_loop, clock) = on_a_moved_clock();
    main_loop.mount((), count_label).expect("shown");
    let surface = Recording::default();
    main_loop.show(surface.clone()).expect("shown");
    assert!(look(&mut main_loop).rested);
    // The first commit's callback answered, nothing changed: rest.
    main_loop.inbox().frame(now_us(&clock));
    assert_eq!(look(&mut main_loop).frames_drawn, 0);
    clock.advance(second());
    main_loop.inbox().input(Handler::Key, |runtime| {
        runtime.handle(|timed| {
            timed.count += 1;
            let task = timed.spawn(|task| async move {
                task.after(second() * 3 / 10).await;
                task.update(|timed| timed.count += 1);
            });
            timed.tasks.push(task);
        })
    });
    let typed = look(&mut main_loop);
    assert_eq!(typed.frames_drawn, 1);
    assert!(!typed.rested, "a task runs");
    clock.advance(second() * 3 / 10);
    look(&mut main_loop);
    assert_eq!(main_loop.runtime().state().count, 2);
    main_loop.inbox().frame(now_us(&clock));
    let shown = look(&mut main_loop);
    assert_eq!(shown.frames_drawn, 1);
    assert!(shown.rested, "the task ended");
}

/// Verifies: R22.11. Technique: state-transition. Oracle: specification.
///
/// A window whose frame callback the compositor withholds -- minimised,
/// covered -- commits nothing more: its clock's minute changes what it
/// shows each minute for an hour, and no frame is drawn, none laid out;
/// the callback answered, one frame draws them all.
#[test]
fn a_window_whose_callback_is_withheld_commits_nothing() {
    let (mut main_loop, clock) = on_a_moved_clock();
    let surface = Recording::default();
    main_loop.show(surface.clone()).expect("shown");
    main_loop.mount((), count_label).expect("shown");
    main_loop
        .handle(|timed| {
            let tick = timed.every(Period::MINUTE, |timed| timed.count += 1);
            timed.timers.push(tick);
        })
        .expect("declared");
    assert_eq!(look(&mut main_loop).frames_drawn, 1);
    let before = main_loop.tally();
    for _ in 0..60 {
        clock.advance(Period::MINUTE.duration());
        let ticked = look(&mut main_loop);
        assert_eq!(ticked.steps, [Step::Input, Step::Flush]);
    }
    let tally = main_loop.tally();
    assert_eq!(tally.frames_drawn - before.frames_drawn, 0);
    assert_eq!(tally.frames_requested - before.frames_requested, 0);
    assert!(
        !surface
            .taken()
            .iter()
            .any(|asked| asked.starts_with("commit 2"))
    );
    let shown_again = now_us(&clock);
    main_loop.inbox().frame(shown_again);
    let answered = look(&mut main_loop);
    assert_eq!(answered.frames_drawn, 1);
    assert_eq!(
        surface.taken(),
        [
            "layout",
            format!("paint 2 at {}", shown_again + SIXTY_HERTZ_US).as_str(),
            "commit 2 paced"
        ]
    );
}

/// Verifies: R22.11. Technique: state-transition. Oracle: specification.
///
/// A window has one surface: a second is refused, and the first keeps
/// drawing.
#[test]
fn a_second_surface_is_refused() {
    let (mut main_loop, _clock) = on_a_moved_clock();
    let first = Recording::default();
    main_loop.show(first.clone()).expect("shown");
    let second = Recording::default();
    let refused = main_loop.show(second.clone());
    assert!(
        matches!(refused, Err(atomos_view::time::Error::Shown)),
        "{refused:?}"
    );
    assert_eq!(
        refused.map_err(|refused| refused.to_string()),
        Err("the window is shown on a surface already".to_owned())
    );
    main_loop.mount((), count_label).expect("shown");
    assert_eq!(look(&mut main_loop).frames_drawn, 1);
    assert_eq!(first.taken().last().map(String::as_str), Some("commit 1"));
    assert_eq!(second.taken(), Vec::<String>::new());
}

/// The record of a test's handlers: `what` appended.
fn push(timed: &mut WriteContext<'_, Timed>, what: impl Into<String>) {
    timed.record.push(what.into());
}

/// Verifies: R12.3. Technique: state-transition. Oracle: specification.
///
/// A timer, a work and a task whose handles are dropped are cancelled: the
/// timer leaves the loop's deadlines at once and fires no more, the work's
/// value never reaches its handler and the work is told, the task's wait
/// leaves the loop with it; a handle dropped before the loop took its
/// request in is never taken in; a timer dropped by a handler of the same
/// turn as it fired runs no more.
#[test]
fn a_handle_dropped_cancels_what_it_asked() {
    let (mut main_loop, clock) = on_a_moved_clock();
    let (release, released) = mpsc::channel::<()>();
    let (told, cancelled) = mpsc::channel();
    main_loop
        .handle(|timed| {
            let once = timed.after(second() * 5, |timed| push(timed, "once"));
            assert_eq!(once.period(), None);
            timed.timers.push(once);
            let work = timed.compute(
                move |cancel| {
                    released.recv().expect("released");
                    told.send(cancel.is_cancelled()).expect("the test reads");
                    Ok::<_, ()>(())
                },
                |timed, _| push(timed, "work"),
            );
            timed.works.push(work);
            let task = timed.spawn(|task| async move {
                task.after(second() * 5).await;
                task.update(|timed| push(timed, "task"));
            });
            timed.tasks.push(task);
            // Dropped at once: never taken in.
            drop(timed.after(Duration::ZERO, |timed| push(timed, "never")));
            drop(timed.compute(|_| Ok::<_, ()>(()), |timed, _| push(timed, "never")));
            drop(timed.spawn(|task| async move {
                task.update(|timed| push(timed, "never"));
            }));
        })
        .expect("asked");
    // The task waits on its timer.
    look(&mut main_loop);
    assert!(main_loop.next_deadline().is_some());
    assert!(main_loop.runtime().state().works[0].is_running());
    assert!(!main_loop.runtime().state().tasks[0].is_finished());
    main_loop
        .handle(|timed| {
            timed.timers.clear();
            timed.works.clear();
            timed.tasks.clear();
        })
        .expect("dropped");
    assert_eq!(main_loop.next_deadline(), None);
    release.send(()).expect("released");
    assert_eq!(cancelled.recv_timeout(Timeout::Answer.duration()), Ok(true));
    clock.advance(Period::MINUTE.duration());
    let bound = Deadline::after(&Monotonic, Timeout::Answer.duration());
    // The work's end comes, its ping the one wakeup, and is handed to
    // nothing.
    while main_loop.tally().wakeups == 0 {
        assert!(!bound.passed(), "the work's end never came");
        main_loop.turn(Some(bound.left())).expect("a turn");
    }
    assert_eq!(main_loop.runtime().state().record, Vec::<String>::new());
    assert_eq!(main_loop.tally().works_ended, 0);
    // A repeating timer whose handle a handler of the same turn drops,
    // before it fires there.
    main_loop
        .handle(|timed| {
            let tick = timed.every(Period::seconds(NonZeroU32::MIN), |timed| {
                push(timed, "tick");
            });
            timed.timers.push(tick);
        })
        .expect("declared");
    clock.advance(second());
    main_loop.inbox().input(Handler::Button, |runtime| {
        runtime.handle(|timed| timed.timers.clear())
    });
    let turned = look(&mut main_loop);
    assert_eq!((turned.timers_fired, turned.declared_fired), (1, 0));
    assert_eq!(main_loop.runtime().state().record, Vec::<String>::new());
    assert_eq!(main_loop.next_deadline(), None);
}

/// Verifies: R12.3. Technique: state-transition. Oracle: specification.
///
/// A timer's and a work's handle kept past their loop are dropped quietly:
/// the loop that would take them out is gone, and the work is told it is
/// cancelled.
#[test]
fn a_handle_kept_past_its_loop_is_dropped_quietly() {
    let (mut main_loop, _clock) = on_a_moved_clock();
    let (release, released) = mpsc::channel::<()>();
    let (told, cancelled) = mpsc::channel();
    let (timer, work) = main_loop
        .handle(|timed| {
            let timer = timed.every(Period::MINUTE, |timed| push(timed, "never"));
            let work = timed.compute(
                move |cancel| {
                    released.recv().expect("released");
                    told.send(cancel.is_cancelled()).expect("the test reads");
                    Ok::<_, ()>(())
                },
                |timed, _| push(timed, "never"),
            );
            (timer, work)
        })
        .expect("asked");
    drop(main_loop);
    drop((timer, work));
    release.send(()).expect("released");
    assert_eq!(cancelled.recv_timeout(Timeout::Answer.duration()), Ok(true));
}

/// Verifies: R12.2, R16, R12.5. Technique: partition. Oracle: specification.
///
/// A worker's value reaches its handler on the loop, an error value as
/// much as a result, never lost, each counted as handed back; the work ran
/// on another thread; a handler may hand off more work, whose value comes
/// too.
#[test]
fn a_worker_s_value_and_error_reach_their_handlers() {
    let (mut main_loop, _clock) = on_a_moved_clock();
    let loop_thread = thread::current().id();
    main_loop
        .handle(|timed| {
            let work = timed.compute(
                move |_| {
                    assert_ne!(thread::current().id(), loop_thread);
                    Err::<u32, _>(String::from("the disk is full"))
                },
                |timed, failed| {
                    push(timed, format!("{failed:?}"));
                    let work = timed.compute(
                        |_| Ok::<_, String>(7_u32),
                        |timed, seven| push(timed, format!("{seven:?}")),
                    );
                    timed.works.push(work);
                },
            );
            timed.works.push(work);
        })
        .expect("asked");
    until(&mut main_loop, |timed| timed.record.len() == 2);
    assert_eq!(
        main_loop.runtime().state().record,
        [r#"Err("the disk is full")"#, "Ok(7)"]
    );
    let tally = main_loop.tally();
    assert_eq!((tally.works_started, tally.works_ended), (2, 2));
    assert!(main_loop.workers() >= 1);
    assert!(!main_loop.runtime().state().works[0].is_running());
}

/// Verifies: R16. Technique: fault-injection. Oracle: specification.
///
/// A work that panics on its worker takes the crash path: in this build,
/// which unwinds, the loop's thread panics at the turn its value was due.
#[test]
#[should_panic(expected = "a work handed to a worker panicked there")]
fn a_worker_s_panic_takes_the_crash_path() {
    let (mut main_loop, _clock) = on_a_moved_clock();
    main_loop
        .handle(|timed| {
            let work = timed.compute(
                |_| -> Result<u32, ()> { panic!("the work's own fault") },
                |timed, _| push(timed, "never"),
            );
            timed.works.push(work);
        })
        .expect("asked");
    until(&mut main_loop, |_| false);
}

/// Verifies: R16. Technique: fault-injection. Oracle: specification.
///
/// A task awaiting a work that panics takes the same path.
#[test]
#[should_panic(expected = "a work handed to a worker panicked there")]
fn a_task_s_work_that_panics_takes_the_crash_path() {
    let (mut main_loop, _clock) = on_a_moved_clock();
    main_loop
        .handle(|timed| {
            let task = timed.spawn(|task| async move {
                let _never: Result<u32, ()> =
                    task.compute(|_| panic!("the work's own fault")).await;
            });
            timed.tasks.push(task);
        })
        .expect("asked");
    until(&mut main_loop, |_| false);
}

/// Verifies: R16, R12.3. Technique: fault-injection. Oracle: specification.
///
/// A work that panics after its handle was dropped takes the crash path
/// all the same: a cancelled work is no work whose panic may be lost.
#[test]
#[should_panic(expected = "a work handed to a worker panicked there")]
fn a_cancelled_work_s_panic_takes_the_crash_path_all_the_same() {
    let (mut main_loop, _clock) = on_a_moved_clock();
    let (release, released) = mpsc::channel::<()>();
    main_loop
        .handle(|timed| {
            let work = timed.compute(
                move |_| -> Result<u32, ()> {
                    released.recv().expect("released");
                    panic!("the work's own fault")
                },
                |timed, _| push(timed, "never"),
            );
            timed.works.push(work);
        })
        .expect("asked");
    main_loop
        .handle(|timed| timed.works.clear())
        .expect("dropped");
    release.send(()).expect("released");
    until(&mut main_loop, |_| false);
}

/// Verifies: R12.1. Technique: state-transition. Oracle: specification.
///
/// A task that waits on two times at once is woken at each, and ends at
/// the later.
#[test]
fn a_task_waits_on_two_times_at_once() {
    let (mut main_loop, clock) = on_a_moved_clock();
    main_loop
        .handle(|timed| {
            let task = timed.spawn(|task| async move {
                assert!(format!("{task:?}").starts_with("Tasked"));
                let mut short = std::pin::pin!(task.after(second()));
                let mut long = std::pin::pin!(task.after(second() * 2));
                let mut ended = (false, false);
                std::future::poll_fn(|context| {
                    if !ended.0 {
                        ended.0 = short.as_mut().poll(context).is_ready();
                    }
                    if !ended.1 {
                        ended.1 = long.as_mut().poll(context).is_ready();
                    }
                    if ended == (true, true) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                task.update(|timed| push(timed, "both"));
            });
            timed.tasks.push(task);
        })
        .expect("spawned");
    look(&mut main_loop);
    clock.advance(second());
    assert_eq!(look(&mut main_loop).tasks_polled, 1);
    assert_eq!(main_loop.runtime().state().record, Vec::<String>::new());
    clock.advance(second());
    look(&mut main_loop);
    assert_eq!(main_loop.runtime().state().record, ["both"]);
    assert!(main_loop.runtime().state().tasks[0].is_finished());
}

/// Whether `turned` is the loop's refusal of a wait of `after` asked
/// outside an input handler.
fn hurried<T>(turned: &Result<T, Error>, after: Duration) -> bool {
    matches!(turned, Err(Error::Hurried { after: asked }) if *asked == after)
}

/// Turns, each waiting for the answer's bound at most, until one fails:
/// its error, for what a worker hands back on its own time.
fn until_refused(main_loop: &mut MainLoop<Timed>) -> Result<(), Error> {
    let bound = Deadline::after(&Monotonic, Timeout::Answer.duration());
    loop {
        assert!(!bound.passed(), "not refused within the answer's bound");
        main_loop.turn(Some(bound.left()))?;
    }
}

/// Verifies: R22.5. Technique: partition. Oracle: specification.
///
/// A timer under a second asked at the program's own start, answering no
/// person's input, is refused as the loop takes it in.
#[test]
fn a_short_timer_asked_at_the_program_s_start_is_refused() {
    let (mut main_loop, _clock) = on_a_moved_clock();
    let refused = main_loop.handle(|timed| {
        let timer = timed.after(second() / 2, |timed| push(timed, "never"));
        timed.timers.push(timer);
    });
    assert!(hurried(&refused, second() / 2));
    assert_eq!(main_loop.next_deadline(), None);
}

/// Verifies: R22.5. Technique: partition. Oracle: specification.
///
/// A timer under a second asked in an input handler -- a long press's --
/// fires; asked again from its own handler, as a caret's blink would, it
/// is refused: the window would wake at rest twice a second.
#[test]
fn a_short_timer_asked_by_a_timer_s_handler_is_refused() {
    let (mut main_loop, clock) = on_a_moved_clock();
    main_loop.inbox().input(Handler::Button, |runtime| {
        runtime.handle(|timed| {
            let held = timed.after(second() / 2, |timed| {
                push(timed, "held");
                let again = timed.after(second() / 2, |timed| push(timed, "never"));
                timed.timers.push(again);
            });
            timed.timers.push(held);
        })
    });
    assert_eq!(look(&mut main_loop).steps, [Step::Input, Step::Flush]);
    clock.advance(second() / 2);
    assert!(hurried(&main_loop.turn(Some(Duration::ZERO)), second() / 2));
    assert_eq!(main_loop.runtime().state().record, ["held"]);
}

/// Verifies: R22.5. Technique: partition. Oracle: specification.
///
/// A timer under a second asked by a worker's value's handler is refused.
#[test]
fn a_short_timer_asked_by_a_worker_s_value_is_refused() {
    let (mut main_loop, _clock) = on_a_moved_clock();
    main_loop
        .handle(|timed| {
            let work = timed.compute(
                |_| Ok::<_, ()>(()),
                |timed, _| {
                    let timer = timed.after(second() / 4, |timed| push(timed, "never"));
                    timed.timers.push(timer);
                },
            );
            timed.works.push(work);
        })
        .expect("asked");
    assert!(hurried(&until_refused(&mut main_loop), second() / 4));
}

/// Verifies: R22.5. Technique: partition. Oracle: specification.
///
/// A timer under a second asked by a task's change is refused.
#[test]
fn a_short_timer_asked_by_a_task_s_change_is_refused() {
    let (mut main_loop, _clock) = on_a_moved_clock();
    main_loop
        .handle(|timed| {
            let task = timed.spawn(|task| async move {
                task.update(|timed| {
                    let timer = timed.after(second() / 4, |timed| push(timed, "never"));
                    timed.timers.push(timer);
                });
            });
            timed.tasks.push(task);
        })
        .expect("spawned");
    assert!(hurried(&main_loop.turn(Some(Duration::ZERO)), second() / 4));
}

/// Verifies: R22.5. Technique: partition. Oracle: specification.
///
/// A task the program's start spawned, answering no person's input, is
/// refused a wait under a second; its wait of a second is not.
#[test]
fn a_task_s_short_wait_is_refused_where_no_input_spawned_it() {
    let (mut main_loop, clock) = on_a_moved_clock();
    main_loop
        .handle(|timed| {
            let task = timed.spawn(|task| async move {
                task.after(second()).await;
                task.update(|timed| push(timed, "a second"));
                task.after(second() / 10).await;
                task.update(|timed| push(timed, "never"));
            });
            timed.tasks.push(task);
        })
        .expect("spawned");
    look(&mut main_loop);
    clock.advance(second());
    assert!(hurried(
        &main_loop.turn(Some(Duration::ZERO)),
        second() / 10
    ));
}

/// Verifies: R22.5. Technique: state-transition. Oracle: specification.
///
/// A task an input handler spawned answers that input up to its first
/// wait, which may be under a second -- a pause in typing --; a wait under
/// a second after it, looping as an animation would, is refused.
#[test]
fn a_task_s_short_wait_past_its_first_is_refused() {
    let (mut main_loop, clock) = on_a_moved_clock();
    main_loop.inbox().input(Handler::Key, |runtime| {
        runtime.handle(|timed| {
            let task = timed.spawn(|task| async move {
                task.after(second() / 4).await;
                task.update(|timed| push(timed, "paused"));
                task.after(second() / 4).await;
                task.update(|timed| push(timed, "never"));
            });
            timed.tasks.push(task);
        })
    });
    let typed = look(&mut main_loop);
    assert_eq!(typed.tasks_polled, 1);
    assert!(main_loop.next_deadline().is_some(), "its first wait");
    clock.advance(second() / 4);
    assert!(hurried(&main_loop.turn(Some(Duration::ZERO)), second() / 4));
    // The change it asked before the refused wait ran all the same.
    assert_eq!(main_loop.runtime().state().record, ["paused"]);
}

/// Verifies: R22.5, R12.1. Technique: fault-injection. Oracle: specification.
///
/// A worker's value's handler that asks a wait under a second and then
/// more work: the wait alone is refused, and the work it asked besides is
/// taken in, runs, and its value reaches its handler.
#[test]
fn a_refused_wait_leaves_the_work_asked_beside_it() {
    let (mut main_loop, _clock) = on_a_moved_clock();
    main_loop
        .handle(|timed| {
            let work = timed.compute(
                |_| Ok::<_, ()>(()),
                |timed, _| {
                    let timer = timed.after(second() / 4, |timed| push(timed, "never"));
                    timed.timers.push(timer);
                    let work = timed.compute(|_| Ok::<_, ()>(()), |timed, _| push(timed, "second"));
                    timed.works.push(work);
                },
            );
            timed.works.push(work);
        })
        .expect("asked");
    assert!(hurried(&until_refused(&mut main_loop), second() / 4));
    until(&mut main_loop, |timed| timed.record == ["second"]);
    assert!(!main_loop.runtime().state().works[1].is_running());
}

/// Verifies: R22.5, R12.3. Technique: fault-injection. Oracle: specification.
///
/// Timers that fire in one turn, one of whose handlers asks two waits
/// under a second: every one of them runs, the turn says the first wait
/// refused, and the repeating one, its handle kept, fires again a period
/// later, refused again.
#[test]
fn a_refused_wait_leaves_the_turn_s_other_timers_to_fire() {
    let (mut main_loop, clock) = on_a_moved_clock();
    main_loop
        .handle(|timed| {
            let tick = timed.every(Period::seconds(NonZeroU32::MIN), |timed| {
                push(timed, "tick");
                // Two refused: the first is the one said.
                let blink = timed.after(second() / 4, |timed| push(timed, "never"));
                timed.timers.push(blink);
                let again = timed.after(second() / 5, |timed| push(timed, "never"));
                timed.timers.push(again);
            });
            timed.timers.push(tick);
            let once = timed.after(second(), |timed| push(timed, "once"));
            timed.timers.push(once);
        })
        .expect("declared");
    clock.advance(second());
    assert!(hurried(&main_loop.turn(Some(Duration::ZERO)), second() / 4));
    let mut fired = main_loop.runtime().state().record.clone();
    fired.sort_unstable();
    assert_eq!(fired, ["once", "tick"]);
    clock.advance(second());
    assert!(hurried(&main_loop.turn(Some(Duration::ZERO)), second() / 4));
    let ticks = main_loop
        .runtime()
        .state()
        .record
        .iter()
        .filter(|fired| *fired == "tick")
        .count();
    assert_eq!(ticks, 2);
    // Both refused turns are counted: woken, their timers fired and their
    // handlers run.
    let tally = main_loop.tally();
    assert_eq!((tally.turns, tally.wakeups), (2, 2));
    assert_eq!((tally.timers_fired, tally.declared_fired), (3, 3));
}

/// Verifies: R12.1, R12.3. Technique: scenario. Oracle: specification.
///
/// A task awaits a worker's value and changes the state with it; a task
/// dropped while its work runs tells the work so.
#[test]
fn a_task_awaits_a_worker_s_value_or_cancels_it() {
    let (mut main_loop, _clock) = on_a_moved_clock();
    main_loop
        .handle(|timed| {
            let task = timed.spawn(|task| async move {
                let computed = task.compute(|_| Ok::<_, ()>(6 * 7));
                assert!(format!("{computed:?}").starts_with("Computed"));
                let value = computed.await;
                task.update(move |timed| push(timed, format!("{value:?}")));
            });
            timed.tasks.push(task);
        })
        .expect("asked");
    until(&mut main_loop, |timed| !timed.record.is_empty());
    assert_eq!(main_loop.runtime().state().record, ["Ok(42)"]);
    assert!(main_loop.runtime().state().tasks[0].is_finished());
    let start = Arc::new(Barrier::new(2));
    let (release, released) = mpsc::channel::<()>();
    let (told, cancelled) = mpsc::channel();
    let started = Arc::clone(&start);
    main_loop
        .handle(move |timed| {
            timed.tasks.clear();
            let task = timed.spawn(move |task| async move {
                let _value = task
                    .compute(move |cancel| {
                        started.wait();
                        released.recv().expect("released");
                        told.send(cancel.is_cancelled()).expect("the test reads");
                        Ok::<_, ()>(())
                    })
                    .await;
            });
            timed.tasks.push(task);
        })
        .expect("asked");
    look(&mut main_loop);
    start.wait();
    main_loop
        .handle(|timed| timed.tasks.clear())
        .expect("dropped");
    release.send(()).expect("released");
    assert_eq!(cancelled.recv_timeout(Timeout::Answer.duration()), Ok(true));
}

/// A journal that hands each entry's handler and answer to the test.
struct Handlers(mpsc::Sender<(String, String)>);

impl Journal for Handlers {
    fn record(&mut self, entry: &Entry<'_>) {
        let field = |name: &str| {
            entry
                .fields
                .iter()
                .find(|field| field.name().word() == name)
                .map_or_else(String::new, |field| field.value().to_owned())
        };
        let _ = self
            .0
            .send((field("ATOMOS_HANDLER"), field("ATOMOS_ANSWERED")));
    }
}

/// Verifies: R16.5. Technique: scenario. Oracle: observation.
///
/// The loop marks each step of its turn for its watchdog: a key's handler
/// that blocks reading a pipe is said as the key, a declared timer's as the
/// timer; the start, before the first frame, is no hang; each is answered
/// as the turn ends.
#[test]
fn the_loop_marks_each_step_for_its_watchdog() {
    let (mut main_loop, clock) = on_a_moved_clock();
    let (said, heard) = mpsc::channel();
    let main = atomos_syscall::thread::gettid().expect("its ID");
    let watchdog = main_loop
        .watch("org.example.Marks", Handlers(said), Pacing::Told)
        .expect("watched");
    // Shown before its root is mounted, it is handed the mount's changes.
    let surface = Recording::default();
    main_loop.show(surface.clone()).expect("shown");
    let mounted = main_loop.mount((), count_label).expect("shown");
    assert_eq!(
        surface.taken(),
        [format!("changed {}", mounted.changes.len())]
    );
    assert_eq!(look(&mut main_loop).frames_drawn, 1);
    let (mut reader, mut writer) = io::pipe().expect("a pipe");
    // A helper thread plays the hang's other side: once the loop's thread
    // reads, the clock moves a quarter second, and after the entry the
    // byte comes.
    let moving = Arc::clone(&watchdog);
    let moved = clock.clone();
    let helper = thread::spawn(move || {
        let bound = Deadline::after(&Monotonic, Timeout::Answer.duration());
        while !Waiting::of(main).is_ok_and(|waiting| waiting.system_call == "read") {
            assert!(!bound.passed(), "the loop's thread never read");
            thread::yield_now();
        }
        moved.advance(UNANSWERED);
        moving.moved();
        let hanging = heard
            .recv_timeout(Timeout::Answer.duration())
            .expect("said");
        writer.write_all(&[1]).expect("the byte");
        (hanging, heard)
    });
    main_loop.inbox().input(Handler::Key, move |runtime| {
        let mut byte = [0];
        reader.read_exact(&mut byte).expect("the helper's byte");
        runtime.handle(|timed| timed.count += 1)
    });
    look(&mut main_loop);
    let (hanging, heard) = helper.join().expect("the helper");
    assert_eq!(hanging, ("key".to_owned(), "no".to_owned()));
    let answered = heard
        .recv_timeout(Timeout::Answer.duration())
        .expect("said");
    assert_eq!(answered, ("key".to_owned(), "yes".to_owned()));
}

/// The deadlines of a model of declared timers, in virtual seconds: each
/// timer's next, none once a timer that fires once has fired.
struct Model {
    next: Vec<Option<u64>>,
    periods: Vec<Option<u64>>,
}

/// Verifies: R12.3. Technique: state-transition. Oracle: specification.
///
/// A change asked of the loop by what is not one of its sources -- another
/// window's loop, told a word of the program's one watch -- wakes the
/// loop's wait: the turn is woken by it and runs the change. One its own
/// source's callback asks in the turn runs in that turn and wakes no later
/// wait: the next turn is not woken.
#[test]
fn a_change_asked_from_outside_the_loop_wakes_its_wait() {
    let (mut main_loop, _clock) = on_a_moved_clock();
    main_loop.mount((), count_label).expect("mounted");
    let updater = main_loop.updater();
    assert!(updater.update(|timed| timed.count += 1));
    let turned = look(&mut main_loop);
    assert!(turned.woken);
    assert_eq!(turned.handlers, 1);
    assert_eq!(main_loop.runtime().state().count, 1);
    main_loop
        .loop_handle()
        .insert_source(
            atomos_event_loop::Timer::from_duration(Duration::ZERO),
            move |_, _: &mut Inbox<Timed>| {
                assert!(updater.update(|timed| timed.count += 1));
                TimeoutAction::Drop
            },
        )
        .expect("a source of its own");
    main_loop
        .turn(Some(Timeout::Answer.duration()))
        .expect("a turn");
    assert_eq!(main_loop.runtime().state().count, 2);
    let after = look(&mut main_loop);
    assert!(
        !after.woken,
        "a change asked in the turn wakes no later wait"
    );
    assert_eq!(after.handlers, 0);
}

/// Verifies: R12.3. Technique: state-transition. Oracle: specification.
///
/// A change asked through the loop's updater by another source's
/// callback -- heard while the loop waits -- runs as a handler in that
/// turn's input, in the order asked, and the flush shows it; asked outside
/// the wait, it runs at the next turn without a wait; once the loop is
/// gone, the updater says so and nothing runs.
#[test]
fn a_change_another_source_asks_runs_in_the_turn_s_input() {
    let (mut main_loop, _clock) = on_a_moved_clock();
    main_loop.mount((), count_label).expect("mounted");
    let updater = main_loop.updater();
    let heard = updater.clone();
    main_loop
        .loop_handle()
        .insert_source(
            atomos_event_loop::Timer::from_duration(Duration::ZERO),
            move |_, _: &mut Inbox<Timed>| {
                assert!(heard.update(|timed| push(timed, "signal")));
                assert!(heard.update(|timed| timed.count += 1));
                TimeoutAction::Drop
            },
        )
        .expect("a source of its own");
    let heard = main_loop
        .turn(Some(Timeout::Answer.duration()))
        .expect("a turn");
    assert_eq!(heard.steps, [Step::Input, Step::Flush]);
    assert_eq!(heard.handlers, 2);
    assert_eq!(main_loop.runtime().state().record, ["signal"]);
    assert_eq!(main_loop.runtime().state().count, 1);
    assert!(main_loop.is_settled());
    assert!(updater.update(|timed| push(timed, "at start")));
    assert!(!main_loop.is_settled());
    assert_eq!(look(&mut main_loop).handlers, 1);
    assert_eq!(main_loop.runtime().state().record, ["signal", "at start"]);
    assert_eq!(format!("{updater:?}"), "Updater { loop: true }");
    drop(main_loop);
    assert!(!updater.update(|timed| push(timed, "never")));
    assert_eq!(format!("{updater:?}"), "Updater { loop: false }");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R22.5, M22.502. Technique: property. Oracle: model.
    ///
    /// Any set of declared timers, once or each period, and any steps of
    /// the clock: at each turn the timers fired are exactly those a model
    /// says are due -- none early, none lost --, in the order of their
    /// deadlines, and a repeating one's next is on the grid of its first,
    /// however late it fired: it never drifts.
    #[test]
    fn no_timer_fires_early_or_late_and_each_turn_fires_in_deadline_order(
        timers in proptest::collection::vec((any::<bool>(), 1_u64..120), 1..8),
        steps in proptest::collection::vec(1_u64..90, 1..12),
    ) {
        let (mut main_loop, clock) = on_a_moved_clock();
        let fired = Rc::new(RefCell::new(Vec::new()));
        let declared = timers.clone();
        let firing = Rc::clone(&fired);
        main_loop.handle(move |timed| {
            for (index, (once, seconds)) in declared.into_iter().enumerate() {
                let firing = Rc::clone(&firing);
                let timer = if once {
                    timed.after(Duration::from_secs(seconds), move |_| firing.borrow_mut().push(index))
                } else {
                    let period = Period::seconds(
                        NonZeroU32::new(u32::try_from(seconds).expect("small")).expect("one at least"),
                    );
                    timed.every(period, move |_| firing.borrow_mut().push(index))
                };
                timed.timers.push(timer);
            }
        }).expect("declared");
        let mut model = Model {
            next: timers.iter().map(|(_, seconds)| Some(*seconds)).collect(),
            periods: timers.iter().map(|(once, seconds)| (!once).then_some(*seconds)).collect(),
        };
        let mut now = 0;
        for step in steps {
            now += step;
            clock.advance(Duration::from_secs(step));
            look(&mut main_loop);
            let turn: Vec<usize> = fired.borrow_mut().drain(..).collect();
            let mut due: Vec<usize> = (0..model.next.len())
                .filter(|index| model.next[*index].is_some_and(|next| next <= now))
                .collect();
            let mut got = turn.clone();
            got.sort_unstable();
            due.sort_unstable();
            prop_assert_eq!(&got, &due, "at {}", now);
            let deadlines: Vec<u64> = turn.iter().filter_map(|index| model.next[*index]).collect();
            prop_assert!(deadlines.windows(2).all(|pair| pair[0] <= pair[1]), "{:?}", deadlines);
            // A repeating timer's next is on the grid of its first, the
            // periods it missed skipped.
            for index in turn {
                model.next[index] = model.periods[index]
                    .zip(model.next[index])
                    .map(|(period, deadline)| deadline + period * ((now - deadline) / period + 1));
            }
        }
    }

    /// Verifies: R12.1, M22.502. Technique: property. Oracle: model.
    ///
    /// Tasks that each wait their own time, polled in any seeded order:
    /// with the clock stepped to each next deadline, each task's change
    /// comes at its own deadline -- never before -- so their order is that
    /// of their deadlines, whatever the seed.
    #[test]
    fn tasks_wake_in_deadline_order_under_any_seeded_order(
        waits in proptest::collection::vec(1_u64..50, 1..8),
        seed in any::<u64>(),
    ) {
        let (mut main_loop, clock) = on_a_moved_clock();
        main_loop.order(Order::Seeded(seed));
        let woke = Rc::new(RefCell::new(BTreeMap::new()));
        let spawned = waits.clone();
        let started = clock.clone();
        let waking = Rc::clone(&woke);
        main_loop.handle(move |timed| {
            for (index, seconds) in spawned.into_iter().enumerate() {
                let waking = Rc::clone(&waking);
                let clock = started.clone();
                let task = timed.spawn(move |task| async move {
                    let after = task.after(Duration::from_secs(seconds));
                    assert!(format!("{after:?}").starts_with("After"));
                    after.await;
                    waking.borrow_mut().insert(index, clock.passed());
                });
                timed.tasks.push(task);
            }
        }).expect("spawned");
        look(&mut main_loop);
        while let Some(due) = main_loop.next_deadline() {
            clock.advance(due.saturating_duration_since(clock.now()));
            look(&mut main_loop);
        }
        look(&mut main_loop);
        let woke = woke.borrow();
        prop_assert_eq!(woke.len(), waits.len());
        for (index, seconds) in waits.iter().enumerate() {
            prop_assert_eq!(woke[&index], Duration::from_secs(*seconds));
        }
        prop_assert!(main_loop.is_settled());
    }
}
