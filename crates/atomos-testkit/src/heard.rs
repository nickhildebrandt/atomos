// SPDX-License-Identifier: Apache-2.0

//! The log, listened to: what a test process's code says through `tracing`,
//! kept for its tests to ask -- what a sandbox says from a thread of its own,
//! what a build says it did, what a store could not keep and why.
//!
//! One listener for the whole process, since a line is said from any thread:
//! [`listen`] sets it the first time it is called and does nothing after, so
//! that every test of a binary may call it, in any order.

use std::sync::{Mutex, Once};

/// Every line logged at `debug` or louder, with its level, in the order it
/// was.
static HEARD: Mutex<Vec<(tracing::Level, String)>> = Mutex::new(Vec::new());

/// Whether this process listens already.
static LISTENING: Once = Once::new();

/// Listen to the log, everywhere in this process, from now on.
///
/// # Panics
///
/// Where something else listens to the log of this process already.
pub fn listen() {
    LISTENING.call_once(|| {
        tracing::subscriber::set_global_default(Heard).expect("the only listener");
    });
}

/// Every line heard so far, with its level.
///
/// # Panics
///
/// Where a test panicked while it held what was heard.
#[must_use]
pub fn heard() -> Vec<(tracing::Level, String)> {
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

#[cfg(test)]
mod tests {
    use super::{heard, listen};

    #[test]
    fn a_line_is_heard_with_its_level_and_a_span_is_no_line() {
        listen();
        listen();
        let before = heard().len();
        let span = tracing::info_span!("a span", step = tracing::field::Empty);
        let other = tracing::info_span!("another");
        span.follows_from(&other);
        span.record("step", "apt");
        {
            let _inside = span.enter();
            tracing::info!(step = "apt", "heard: a line from inside a span");
        }
        tracing::debug!("heard: quiet, and still heard");
        tracing::trace!("heard: too quiet to keep");
        let said: Vec<(tracing::Level, String)> = heard()
            .split_off(before)
            .into_iter()
            .filter(|(_, line)| line.starts_with("heard: "))
            .collect();
        assert_eq!(
            said,
            [
                (
                    tracing::Level::INFO,
                    "heard: a line from inside a span".to_owned()
                ),
                (
                    tracing::Level::DEBUG,
                    "heard: quiet, and still heard".to_owned()
                ),
            ]
        );
    }
}
