// SPDX-License-Identifier: Apache-2.0

//! A test's own subscriber -- set by `tracing::subscriber::with_default`,
//! as `atomos-engine`'s `tests/facility.rs` and `atomos-oci`'s fetch tests
//! set theirs -- that is the only log its process knows: here `tracing`,
//! were it left to itself, would take whether a statement is listened to
//! from the thread that reaches it first and keep that answer for every
//! thread (tracing-core's `Dispatchers::rebuilder`). One test, in a binary
//! of its own, so that no other log is known beside it.

use std::sync::{Arc, Mutex};

/// Every line said to it, as its message.
#[derive(Default)]
struct Lines(Mutex<Vec<String>>);

/// A line's message.
struct Message<'a>(&'a mut String);

impl tracing::field::Visit for Message<'_> {
    fn record_debug(&mut self, _: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, "{value:?}");
    }
}

/// A subscriber of the test's own, which hears every line.
struct Own(Arc<Lines>);

impl tracing::Subscriber for Own {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = String::new();
        event.record(&mut Message(&mut line));
        self.0
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(line);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Requirement: a test's own subscriber hears a line said on its thread,
/// whichever thread reached the statement first, once the test made the
/// log nobody speaks to known (`atomos_testkit::heard::unheard_known`).
/// Technique: one statement, reached first on a thread no log listens on
/// while the test's subscriber is the only one the process knows, then
/// inside that subscriber. Oracle: the subscriber holds the second line,
/// and only it -- without the call it holds none, every run (the facility
/// test's "built" missing, 2026-12-25).
#[test]
fn a_statement_first_reached_where_nobody_listens_is_heard_by_a_test_s_own_subscriber() {
    fn say(whose: &str) {
        tracing::info!("{whose}");
    }
    atomos_testkit::heard::unheard_known();
    let lines = Arc::new(Lines::default());
    tracing::subscriber::with_default(Own(Arc::clone(&lines)), || {
        std::thread::spawn(|| say("nobody's")).join().expect("said");
        say("its own");
    });
    let heard = lines
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(heard, ["its own"]);
}
