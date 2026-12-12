// SPDX-License-Identifier: Apache-2.0

//! The log, listened to: what a test binary's code says through `tracing`,
//! kept for its tests to ask -- what a sandbox says from a thread of its own,
//! what a build says it did.

use std::sync::Mutex;

/// Every line logged at `debug` or louder, with its level, in the order it
/// was.
static HEARD: Mutex<Vec<(tracing::Level, String)>> = Mutex::new(Vec::new());

/// Listen to the log, everywhere in this process, from now on: once a
/// binary, before its first test.
pub(crate) fn listen() {
    tracing::subscriber::set_global_default(Heard).expect("the only listener");
}

/// Every line heard so far.
pub(crate) fn heard() -> Vec<(tracing::Level, String)> {
    HEARD.lock().expect("what was heard").clone()
}

/// A listener for the log that keeps what it says at `debug` and louder.
struct Heard;

impl tracing::Subscriber for Heard {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::DEBUG
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        use std::fmt::Write as _;
        let mut message = String::new();
        event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                if field.name() == "message" {
                    let _ = write!(message, "{value:?}");
                }
            },
        );
        HEARD
            .lock()
            .expect("what was heard")
            .push((*event.metadata().level(), message));
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}
