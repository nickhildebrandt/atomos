// SPDX-License-Identifier: Apache-2.0

//! Work on a worker thread that tells the main thread as it goes: the one
//! way a desktop crate sends what a worker finds to the main thread as
//! messages (the desktop's rulebook, R12.5). State shared as `Send` data
//! that the main thread reads when it chooses -- a cancel flag, a progress
//! counter a timer polls -- holds no object and stays as it is.
//!
//! A worker never holds a GObject, strong or weak. Every object an app
//! makes of its own is the main thread's: its `dispose` disconnects
//! handlers that GLib's thread guard holds to the thread that connected
//! them, so the last reference dropped on a worker aborts the program
//! ("Value dropped on a different thread than where it was created").
//! A `glib::SendWeakRef` carried into a worker is such a reference: its
//! clone upgrades it for a moment, and when the object's last other
//! reference goes meanwhile, the worker drops the last one (Files, 2026-12-22:
//! a search whose window closed). So what a worker finds travels as data,
//! through a channel ([`Sender`]), and the main thread alone holds the
//! object:
//!
//! - [`run`] runs the work on GIO's worker pool (`gio::spawn_blocking`)
//!   and hands each message it sends to `receive` on the main thread, in
//!   the order sent, every one before the work's result;
//! - [`run_for`] does so for an object held only weakly, upgraded on the
//!   main thread for each message: as the object goes, the work is
//!   cancelled and nothing more is received, as everything a task serves
//!   cancels it when it goes (R12.3).
//!
//! Receiving that stops sets the work's cancel flag; what the work sends
//! after that is dropped where it is sent, so the cancel flag is the one way
//! the work hears that nobody reads it any more. A panic of the work is
//! said to the journal here, once, with its message, and answered as the
//! work's result (R12.2).
//!
//! Works whose order matters -- changes to one file, asked one after
//! another -- run through a [`Serial`] (R12.6): GIO's pool runs the works
//! it is given on several threads at once, so two works handed to it one
//! after the other end in either order.

use std::any::Any;
use std::cell::RefCell;
use std::future::Future;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_journal::Priority;
use futures_channel::{mpsc, oneshot};
use glib::prelude::*;

use crate::journal;

/// A worker's panic, as GIO's pool hands it back (`gio::JoinHandle`): R12.2
/// makes it an error where the result is matched.
pub type Panic = Box<dyn Any + Send + 'static>;

/// The worker's end of the way to the main thread.
#[derive(Debug)]
pub struct Sender<T> {
    /// The channel's sending half, closed when the work ends.
    channel: mpsc::UnboundedSender<T>,
}

impl<T> Sender<T> {
    /// Sends `message` to the main thread, which receives it after every
    /// message sent before it. Once the main thread receives no more, it is
    /// dropped here: the work hears of that through its cancel flag, which
    /// [`run`] sets as receiving stops.
    pub fn send(&self, message: T) {
        // A message nobody receives any more is no failure of the work.
        let _ = self.channel.unbounded_send(message);
    }
}

/// Runs `work` on a worker thread, started at once, and answers its result,
/// or its panic ([`Panic`]), once every message it sent has reached
/// `receive`.
///
/// It is called on the main thread, and the future polled there, spawned
/// by `glib::spawn_future_local`: GIO answers the worker's end on the
/// context that is the thread's default as `run` is called. `receive` is
/// called with each message in the order sent. Where it answers
/// [`ControlFlow::Break`], `cancel` is set and nothing more is received;
/// the work, which reads `cancel`, ends as it sees it. A future dropped
/// before its end receives nothing more and cancels nothing: work that
/// writes runs to its end (R12.3).
///
/// # Errors
///
/// The future answers the work's [`Panic`] where it panicked, said to the
/// journal first.
pub fn run<T, R, W, F>(
    cancel: Arc<AtomicBool>,
    work: W,
    mut receive: F,
) -> impl Future<Output = Result<R, Panic>>
where
    T: Send + 'static,
    R: Send + 'static,
    W: FnOnce(&Sender<T>) -> R + Send + 'static,
    F: FnMut(T) -> ControlFlow<()>,
{
    let (channel, mut receiver) = mpsc::unbounded();
    // The sender is the work's alone, and dropped as it ends: the
    // receiving below then ends after the last message.
    let ended = gio::spawn_blocking(move || work(&Sender { channel }));
    async move {
        while let Ok(message) = receiver.recv().await {
            if receive(message).is_break() {
                // Closed first: what the work sends once it sees its
                // cancel is dropped where it is sent.
                receiver.close();
                cancel.store(true, Ordering::Relaxed);
                break;
            }
        }
        let ended = ended.await;
        if let Err(panic) = &ended {
            journal::say(
                Priority::Error,
                &format!("work on a worker thread panicked: {}", panic_text(panic)),
            );
        }
        ended
    }
}

/// What a worker's `panic` says: its message, which `panic!` makes a
/// `&str` or a `String`, or that it says nothing (`panic_any` of another
/// type).
fn panic_text(panic: &Panic) -> &str {
    panic
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("a panic without a message")
}

/// Runs `work` as [`run`] does, for `owner`, which it holds only weakly:
/// each message reaches `receive` with `owner`, upgraded on the main thread
/// for it. As `owner` goes, `cancel` is set, and nothing more is received.
/// The future answers `owner` with the work's result where `owner` is still
/// there as the work ends, and nothing where it is gone.
///
/// # Errors
///
/// The result the future answers with `owner` is the work's [`Panic`]
/// where it panicked.
pub fn run_for<O, T, R, W, F>(
    owner: &O,
    cancel: Arc<AtomicBool>,
    work: W,
    mut receive: F,
) -> impl Future<Output = Option<(O, Result<R, Panic>)>> + use<O, T, R, W, F>
where
    O: ObjectType,
    T: Send + 'static,
    R: Send + 'static,
    W: FnOnce(&Sender<T>) -> R + Send + 'static,
    F: FnMut(&O, T),
{
    let told = Arc::clone(&cancel);
    // The owner's going cancels the work at once, on the main thread
    // where it goes, not only at the work's next message.
    let going = owner.add_weak_ref_notify(move || told.store(true, Ordering::Relaxed));
    let weak = owner.downgrade();
    let kept = weak.clone();
    let ran = run(cancel, work, move |message| match weak.upgrade() {
        Some(owner) => {
            receive(&owner, message);
            ControlFlow::Continue(())
        }
        None => ControlFlow::Break(()),
    });
    async move {
        let result = ran.await;
        // An owner that outlives its work keeps no notice of it; one gone
        // has had it already.
        going.disconnect();
        kept.upgrade().map(|owner| (owner, result))
    }
}

/// Works that run on GIO's worker pool one at a time, in the order they
/// were asked for: each begins once the one asked before it has ended, its
/// panic included (R12.6). It is the main thread's, as the tasks that
/// wait for their turn are.
#[derive(Debug, Default)]
pub struct Serial {
    /// The end of the work asked last, which the next work waits for: its
    /// sender is dropped on the worker as that work ends.
    last: RefCell<Option<oneshot::Receiver<()>>>,
}

impl Serial {
    /// No work asked yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last: RefCell::new(None),
        }
    }

    /// Runs `work` on a worker thread once every work asked of this
    /// `Serial` before it has ended, and answers its result, or its
    /// [`Panic`]. It is called on the main thread, as [`run`] is, and its
    /// turn is taken as it is called: the work runs to its end whether or
    /// not its answer is awaited, as work that writes does (R12.3).
    ///
    /// # Errors
    ///
    /// The future answers the work's [`Panic`] where it panicked, said to
    /// the journal first; and, as a panic whose message is [`UNRUN`], a
    /// work whose main context ended before its turn came, which never
    /// ran.
    pub fn run<T, W>(&self, work: W) -> impl Future<Output = Result<T, Panic>> + use<T, W>
    where
        T: Send + 'static,
        W: FnOnce() -> T + Send + 'static,
    {
        let (ended, end) = oneshot::channel::<()>();
        let before = self.last.replace(Some(end));
        let (answer, answered) = oneshot::channel();
        // A task of the main context's own, which nothing but the context
        // drops: the turn is kept whether or not the answer is awaited.
        glib::spawn_future_local(async move {
            if let Some(before) = before {
                // The work before ends by dropping its sender: the answer
                // is always that it is cancelled, and that is its end.
                let _ = before.await;
            }
            let result = gio::spawn_blocking(move || {
                // Held by the work, dropped as it ends or unwinds.
                let _ended = ended;
                work()
            })
            .await;
            if let Err(panic) = &result {
                journal::say(
                    Priority::Error,
                    &format!("work on a worker thread panicked: {}", panic_text(panic)),
                );
            }
            // An answer nobody awaits any more is no failure of the work.
            let _ = answer.send(result);
        });
        async move {
            answered
                .await
                .unwrap_or_else(|_unrun| Err(Box::new(UNRUN) as Panic))
        }
    }
}

/// What a [`Serial`] work whose main context ended before its turn came
/// answers, as its panic's message: it never ran.
pub const UNRUN: &str = "the work never ran: its main context ended before its turn";

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::future::Future;
    use std::ops::ControlFlow;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc as std_mpsc;
    use std::thread::ThreadId;
    use std::time::Instant;

    use atomos_desktop_testkit::wait::{completed_on, drained_on, until_undrained_on};
    use atomos_testkit::timeout::Timeout;
    use glib::prelude::ObjectExt;
    use proptest::prelude::*;

    use super::{Panic, Sender, Serial, UNRUN, panic_text, run, run_for};

    /// The output of the future `made` makes, run to its end on a context
    /// of the test's own, which is the thread's default as the future is
    /// made: GIO answers the worker on the context that was so as it began.
    fn awaited<F: Future + 'static>(made: impl FnOnce() -> F) -> F::Output
    where
        F::Output: 'static,
    {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| completed_on(&context, "the work", made()))
            .expect("the context is this thread's")
    }

    /// Each message received, with the thread it was received on.
    type Received = Vec<(u32, ThreadId)>;

    /// How many messages the work sent, and the thread it ran on.
    type Sent = Result<(usize, ThreadId), Panic>;

    /// Runs `work` sending `messages`, and what reached the receiver, on
    /// which thread, and the work's result with the thread it ran on.
    fn ran(messages: Vec<u32>) -> (Received, Sent) {
        let received = Rc::new(RefCell::new(Vec::new()));
        let kept = Rc::clone(&received);
        let count = messages.len();
        let result = awaited(|| {
            run(
                Arc::new(AtomicBool::new(false)),
                move |sender| {
                    for message in messages {
                        sender.send(message);
                    }
                    (count, std::thread::current().id())
                },
                move |message| {
                    kept.borrow_mut()
                        .push((message, std::thread::current().id()));
                    ControlFlow::Continue(())
                },
            )
        });
        (received.take(), result)
    }

    #[test]
    fn every_message_reaches_the_main_thread_in_order_before_the_result() {
        let main = std::thread::current().id();
        let (received, result) = ran((0..100).collect());
        let (count, worker) = result.expect("the work's result");
        assert_eq!(count, 100);
        assert_ne!(worker, main, "the work ran on a worker thread");
        assert_eq!(
            received
                .iter()
                .map(|(message, _)| *message)
                .collect::<Vec<_>>(),
            (0..100).collect::<Vec<_>>()
        );
        assert!(received.iter().all(|(_, thread)| *thread == main));
    }

    #[test]
    fn a_panic_of_the_work_is_its_result_after_what_it_sent() {
        let received = Rc::new(RefCell::new(Vec::new()));
        let kept = Rc::clone(&received);
        let result = awaited(|| {
            run(
                Arc::new(AtomicBool::new(false)),
                |sender: &Sender<u32>| {
                    sender.send(7);
                    panic!("the work broke");
                },
                move |message| {
                    kept.borrow_mut().push(message);
                    ControlFlow::Continue(())
                },
            )
        });
        let panic: Result<(), Panic> = result;
        let payload = panic.expect_err("the panic");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"the work broke"));
        assert_eq!(*received.borrow(), [7]);
    }

    #[test]
    fn a_receiver_that_stops_cancels_the_work_and_receives_no_more() {
        let cancel = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&cancel);
        let received = Rc::new(RefCell::new(Vec::new()));
        let kept = Rc::clone(&received);
        let result = awaited(|| {
            run(
                Arc::clone(&cancel),
                move |sender| {
                    sender.send(1);
                    let begun = Instant::now();
                    while !seen.load(Ordering::Relaxed)
                        && begun.elapsed() < Timeout::Answer.duration()
                    {
                        std::thread::yield_now();
                    }
                    // Sent after the receiving stopped: dropped here.
                    sender.send(2);
                    seen.load(Ordering::Relaxed)
                },
                move |message| {
                    kept.borrow_mut().push(message);
                    ControlFlow::Break(())
                },
            )
        });
        assert_eq!(result.ok(), Some(true), "the work saw its cancel");
        assert!(cancel.load(Ordering::Relaxed));
        assert_eq!(*received.borrow(), [1]);
    }

    #[test]
    fn work_whose_future_is_dropped_runs_to_its_end() {
        let (told, ended) = std_mpsc::channel();
        let (open, gate) = std_mpsc::channel::<()>();
        let ran = run(
            Arc::new(AtomicBool::new(false)),
            move |sender| {
                gate.recv().expect("the gate opened");
                let mut sent = 0;
                for message in 0..10_u32 {
                    sender.send(message);
                    sent += 1;
                }
                told.send(sent).expect("the test waits");
            },
            |_: u32| ControlFlow::Continue(()),
        );
        drop(ran);
        open.send(()).expect("the work waits");
        assert_eq!(
            ended.recv_timeout(Timeout::Answer.duration()).ok(),
            Some(10),
            "every message sent, none received, the work at its end"
        );
    }

    #[test]
    fn work_for_an_owner_reaches_it_and_answers_it_with_the_result() {
        let owner = glib::Object::new::<glib::Object>();
        let cancel = Arc::new(AtomicBool::new(false));
        let received = Rc::new(RefCell::new(Vec::new()));
        let kept = Rc::clone(&received);
        let answered = awaited(|| {
            run_for(
                &owner,
                Arc::clone(&cancel),
                |sender| {
                    sender.send(1_u32);
                    sender.send(2);
                    3_u32
                },
                move |reached: &glib::Object, message| {
                    kept.borrow_mut().push((reached.clone(), message));
                },
            )
        });
        let (answered_owner, result) = answered.expect("the owner is still there");
        assert_eq!(answered_owner, owner);
        assert_eq!(result.ok(), Some(3));
        assert_eq!(*received.borrow(), [(owner.clone(), 1), (owner.clone(), 2)]);
        // The owner, which outlived its work, holds nothing of it: its
        // notice of the owner's going is taken off, and the cancel flag is
        // the test's alone again.
        assert_eq!(Arc::strong_count(&cancel), 1);
    }

    /// The finding of 2026-12-22, by construction: the owner goes while
    /// its work waits at a gate. It is let go at once, on the main thread,
    /// as nothing else holds it, and its going cancels the work; the work,
    /// let on, sees its cancel, and nothing it sends after reaches anyone.
    #[test]
    fn an_owner_gone_while_its_work_runs_is_let_go_here_and_cancels_the_work() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let main = std::thread::current().id();
                let owner = glib::Object::new::<glib::Object>();
                let (going, let_go) = std_mpsc::channel();
                let _notify = owner.add_weak_ref_notify(move || {
                    going
                        .send(std::thread::current().id())
                        .expect("the test waits");
                });
                let (open, gate) = std_mpsc::channel::<()>();
                let (told, stopped) = std_mpsc::channel();
                let cancel = Arc::new(AtomicBool::new(false));
                let seen = Arc::clone(&cancel);
                let received = Rc::new(RefCell::new(Vec::new()));
                let kept = Rc::clone(&received);
                let ran = run_for(
                    &owner,
                    Arc::clone(&cancel),
                    move |sender| {
                        sender.send(1_u32);
                        gate.recv().expect("the gate opened");
                        let begun = Instant::now();
                        let mut message = 1;
                        while !seen.load(Ordering::Relaxed)
                            && begun.elapsed() < Timeout::Answer.duration()
                        {
                            message += 1;
                            sender.send(message);
                            std::thread::yield_now();
                        }
                        told.send(seen.load(Ordering::Relaxed))
                            .expect("the test waits");
                    },
                    move |_, message| kept.borrow_mut().push(message),
                );
                let answer = Rc::new(RefCell::new(None));
                let answered = Rc::clone(&answer);
                context.spawn_local(async move {
                    answered.replace(Some(ran.await.is_none()));
                });
                until_undrained_on(&context, "the first message came", || {
                    received.borrow().len() == 1
                });
                drop(owner);
                assert_eq!(let_go.try_recv().ok(), Some(main), "let go at once, here");
                assert!(
                    cancel.load(Ordering::Relaxed),
                    "the work cancelled as its owner went"
                );
                open.send(()).expect("the work waits");
                until_undrained_on(&context, "the run ended", || answer.borrow().is_some());
                assert_eq!(*answer.borrow(), Some(true), "no owner to answer");
                assert_eq!(
                    stopped.recv_timeout(Timeout::Answer.duration()).ok(),
                    Some(true),
                    "the work saw its cancel"
                );
                assert_eq!(*received.borrow(), [1]);
            })
            .expect("the context is this thread's");
    }

    /// The order of works asked of one [`Serial`], by construction: the
    /// first is held at a gate until every other has been asked and the
    /// main context has nothing left to do; each later work appends its
    /// number where the one before it has appended its own. GIO's pool, of
    /// several threads, ran works handed to it in any order.
    #[test]
    fn serial_works_begin_each_once_the_one_before_it_ended() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let serial = Serial::new();
                let order = Arc::new(std::sync::Mutex::new(Vec::new()));
                let (open, gate) = std_mpsc::channel::<()>();
                let (told, began) = std_mpsc::channel();
                let first = Arc::clone(&order);
                drop(serial.run(move || {
                    told.send(()).expect("the test waits");
                    gate.recv().expect("the gate opened");
                    first
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(0_u32);
                }));
                let mut answers = Vec::new();
                for number in 1..=32_u32 {
                    let each = Arc::clone(&order);
                    answers.push(serial.run(move || {
                        let mut order = each
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let after = order.last() == Some(&(number - 1));
                        order.push(number);
                        after
                    }));
                }
                // The first is handed to the pool as the main context runs
                // its turn; the others then wait for theirs.
                drained_on(&context);
                began
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("the first work began");
                drained_on(&context);
                open.send(()).expect("the first work waits");
                let after: Vec<bool> = answers
                    .into_iter()
                    .map(|answer| {
                        completed_on(&context, "a later work", answer).expect("its result")
                    })
                    .collect();
                assert_eq!(after, [true; 32], "each after the one asked before it");
                assert_eq!(
                    *order
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                    (0..=32).collect::<Vec<_>>()
                );
            })
            .expect("the context is this thread's");
    }

    /// A work that panics is answered with its panic, and the next begins
    /// all the same, after it.
    #[test]
    fn a_serial_work_that_panics_is_answered_so_and_the_next_still_runs() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let serial = Serial::new();
                let broke = serial.run(|| -> u32 { panic!("the first work broke") });
                let next = serial.run(|| 2_u32);
                let panic = completed_on(&context, "the first work", broke)
                    .expect_err("the first work's panic");
                assert_eq!(panic_text(&panic), "the first work broke");
                assert_eq!(completed_on(&context, "the next work", next).ok(), Some(2));
            })
            .expect("the context is this thread's");
    }

    /// A work whose answer nobody awaits runs all the same, and the work
    /// asked after it waits for its end.
    #[test]
    fn a_serial_work_whose_answer_is_dropped_runs_and_holds_the_next() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let serial = Serial::new();
                let (open, gate) = std_mpsc::channel::<()>();
                let ended = Arc::new(AtomicBool::new(false));
                let set = Arc::clone(&ended);
                drop(serial.run(move || {
                    gate.recv().expect("the gate opened");
                    set.store(true, Ordering::Relaxed);
                }));
                let seen = Arc::clone(&ended);
                let next = serial.run(move || seen.load(Ordering::Relaxed));
                drained_on(&context);
                open.send(()).expect("the first work waits");
                assert_eq!(
                    completed_on(&context, "the next work", next).ok(),
                    Some(true),
                    "the dropped work ran to its end first"
                );
            })
            .expect("the context is this thread's");
    }

    /// A work whose main context ended before its turn came never runs,
    /// and its answer says so.
    #[test]
    fn a_serial_work_whose_context_ended_before_its_turn_answers_that_it_never_ran() {
        let serial = Serial::new();
        let ran = Arc::new(AtomicBool::new(false));
        let set = Arc::clone(&ran);
        let ended = glib::MainContext::new();
        let answer = ended
            .with_thread_default(|| serial.run(move || set.store(true, Ordering::Relaxed)))
            .expect("the context is this thread's");
        drop(ended);
        let panic = awaited(|| answer).expect_err("no answer of the work");
        assert_eq!(panic_text(&panic), UNRUN);
        assert!(!ran.load(Ordering::Relaxed), "the work never ran");
    }

    #[test]
    fn a_panic_says_its_message_whichever_type_holds_it() {
        let literal: Panic = Box::new("the work broke");
        assert_eq!(panic_text(&literal), "the work broke");
        let formatted: Panic = Box::new(format!("the work broke at {}", 7));
        assert_eq!(panic_text(&formatted), "the work broke at 7");
        let other: Panic = Box::new(7_u32);
        assert_eq!(panic_text(&other), "a panic without a message");
    }

    /// A message the work sent before its owner went, and one it sends
    /// after, and the thread each was dropped on.
    struct Noted {
        /// Which message.
        number: u32,
        /// Where each message dropped was dropped.
        dropped: Arc<std::sync::Mutex<Vec<(u32, ThreadId)>>>,
    }

    impl Drop for Noted {
        fn drop(&mut self) {
            self.dropped
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((self.number, std::thread::current().id()));
        }
    }

    /// A message queued before its owner went reaches nobody, and ends the
    /// receiving: the channel is closed, so what the work sends after it is
    /// dropped on the worker, not carried to the main thread.
    #[test]
    fn a_message_queued_before_its_owner_went_ends_the_receiving() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let main = std::thread::current().id();
                let owner = glib::Object::new::<glib::Object>();
                let cancel = Arc::new(AtomicBool::new(false));
                let dropped = Arc::new(std::sync::Mutex::new(Vec::new()));
                let noted = Arc::clone(&dropped);
                let (queued, sent) = std_mpsc::channel();
                let (open, gate) = std_mpsc::channel::<()>();
                let received = Rc::new(RefCell::new(Vec::new()));
                let kept = Rc::clone(&received);
                let ran = run_for(
                    &owner,
                    Arc::clone(&cancel),
                    move |sender| {
                        sender.send(Noted {
                            number: 1,
                            dropped: Arc::clone(&noted),
                        });
                        queued
                            .send(std::thread::current().id())
                            .expect("the test waits");
                        gate.recv().expect("the gate opened");
                        sender.send(Noted {
                            number: 2,
                            dropped: noted,
                        });
                    },
                    move |_, message: Noted| kept.borrow_mut().push(message.number),
                );
                let worker = sent
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("the first message queued");
                drop(owner);
                assert!(cancel.load(Ordering::Relaxed), "cancelled as it went");
                let answer = Rc::new(RefCell::new(None));
                let answered = Rc::clone(&answer);
                context.spawn_local(async move {
                    answered.replace(Some(ran.await.is_none()));
                });
                let gone = |number| {
                    dropped
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .iter()
                        .any(|(each, _)| *each == number)
                };
                until_undrained_on(&context, "the queued message was taken", || gone(1));
                open.send(()).expect("the work waits");
                until_undrained_on(&context, "the run ended", || answer.borrow().is_some());
                assert_eq!(*answer.borrow(), Some(true), "no owner to answer");
                assert!(received.borrow().is_empty(), "nothing reached anyone");
                let dropped = dropped
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                assert_eq!(
                    dropped,
                    [(1, main), (2, worker)],
                    "the first taken and let go here, the second dropped where it was sent"
                );
            })
            .expect("the context is this thread's");
    }

    /// The one use of `glib::SendWeakRef`, which proves on every lint run
    /// that `clippy.toml`'s ban still names the type and still fires: were
    /// the type moved, this would not compile; were the ban dead, the
    /// expectation would be unfulfilled.
    #[test]
    #[expect(
        clippy::disallowed_types,
        reason = "the one use proving clippy.toml's ban of glib::SendWeakRef names the type and fires (rulebook R12.5)"
    )]
    fn the_ban_of_a_sendable_weak_reference_names_its_type_and_fires() {
        let object = glib::Object::new::<glib::Object>();
        let reference: glib::object::SendWeakRef<glib::Object> =
            glib::object::SendWeakRef::from(object.downgrade());
        assert_eq!(reference.upgrade(), Some(object));
    }

    proptest! {
        /// Whatever is sent reaches the receiver whole, in order, on the
        /// thread that ran the future.
        #[test]
        fn whatever_is_sent_is_received_whole_and_in_order(
            messages in prop::collection::vec(any::<u32>(), 0..300),
        ) {
            let main = std::thread::current().id();
            let (received, result) = ran(messages.clone());
            prop_assert_eq!(result.ok().map(|(count, _)| count), Some(messages.len()));
            prop_assert_eq!(
                received.iter().map(|(message, _)| *message).collect::<Vec<_>>(),
                messages
            );
            prop_assert!(received.iter().all(|(_, thread)| *thread == main));
        }
    }
}
