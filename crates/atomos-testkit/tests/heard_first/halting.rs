// SPDX-License-Identifier: Apache-2.0

//! A log that holds its own thread inside `tracing`'s question whether a
//! statement is listened to, until it is told to answer "never": how
//! `heard_first.rs` and `heard_first_act.rs` force the order in which a
//! statement's answer and a capture's opening meet.

use std::sync::Mutex;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread::ThreadId;

use tracing::subscriber::Interest;

/// Where [`say`] says its line: the one statement the halting log stops at.
const TARGET: &str = "heard_first";

/// Say `whose` line from the one statement every thread reaches.
pub(crate) fn say(whose: &str) {
    tracing::info!(target: TARGET, "{whose}");
}

/// Reach [`say`]'s statement first on a thread of its own, under a halting
/// log, after `first`, whose answer the thread holds for as long as it
/// runs: answers that thread, once it is inside the question, and the
/// sender that tells it to answer.
pub(crate) fn asking<T>(
    first: impl FnOnce() -> T + Send + 'static,
) -> (std::thread::JoinHandle<()>, SyncSender<()>) {
    let (reached, at_question) = sync_channel(0);
    let (go, told) = sync_channel(0);
    let asking = std::thread::spawn(move || {
        let _held = first();
        let halting = Halting {
            thread: std::thread::current().id(),
            reached: Mutex::new(reached),
            go: Mutex::new(told),
        };
        tracing::subscriber::with_default(halting, || say("the first thread's"));
    });
    at_question.recv().expect("the first thread asks");
    (asking, go)
}

/// The log of the thread that reaches the statement first: asked by
/// `tracing`, on that thread, whether the statement is listened to, it says
/// it reached the question and answers only once told to go on.
struct Halting {
    /// The thread it halts.
    thread: ThreadId,
    /// Told the question was reached.
    reached: Mutex<SyncSender<()>>,
    /// Told when to answer.
    go: Mutex<Receiver<()>>,
}

impl tracing::Subscriber for Halting {
    fn register_callsite(&self, metadata: &'static tracing::Metadata<'static>) -> Interest {
        if metadata.target() == TARGET && std::thread::current().id() == self.thread {
            let _ = self.reached.lock().expect("reached").send(());
            let _ = self.go.lock().expect("go").recv();
        }
        Interest::never()
    }

    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        false
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, _: &tracing::Event<'_>) {}

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}
