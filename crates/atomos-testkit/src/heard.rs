// SPDX-License-Identifier: Apache-2.0

//! The log, listened to: what a test process's code says through `tracing`,
//! kept for its tests to ask -- what a sandbox says from a thread of its own,
//! what a build says it did, what a store could not keep and why.
//!
//! One listener for the whole process, since a line is said from any thread:
//! [`listen`] sets it the first time it is called and does nothing after, so
//! that every test of a binary may call it, in any order.

use std::sync::{Condvar, Mutex, Once};
use std::time::Duration;

use crate::timeout::Timeout;

/// Every line logged at `debug` or louder, with its level, in the order it
/// was.
static HEARD: Mutex<Vec<(tracing::Level, String)>> = Mutex::new(Vec::new());

/// Told of every line as it is heard, for a test that waits for one.
static SAID: Condvar = Condvar::new();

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

/// Whether a line `matching` is heard within `within`: at once where one
/// was heard already, and otherwise as soon as one is said -- an event
/// waited for, never a while (§5d rule 44): what a sandbox's programs
/// print, say, which their build logs from a thread of its own.
///
/// # Panics
///
/// Where a test panicked while it held what was heard.
#[must_use]
pub fn awaited(matching: impl Fn(&str) -> bool, within: Timeout) -> bool {
    awaited_by(matching, within.duration())
}

/// [`awaited`] with a bound of any length: its tests show a bound of none,
/// which no category is.
fn awaited_by(matching: impl Fn(&str) -> bool, bound: Duration) -> bool {
    let heard = |held: &Vec<(tracing::Level, String)>| held.iter().any(|(_, line)| matching(line));
    let (held, _) = crate::waited::notified_by(
        &SAID,
        HEARD.lock().expect("what was heard"),
        bound,
        |held| !heard(held),
    )
    .expect("what was heard");
    heard(&held)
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
        SAID.notify_all();
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{awaited, awaited_by, heard, listen};
    use crate::timeout::Timeout;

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
            tracing::info!(step = "apt", "heard here: a line from inside a span");
        }
        tracing::debug!("heard here: quiet, and still heard");
        tracing::trace!("heard here: too quiet to keep");
        let said: Vec<(tracing::Level, String)> = heard()
            .split_off(before)
            .into_iter()
            // Its own lines alone: the other tests of the binary, on threads
            // of their own, are heard meanwhile.
            .filter(|(_, line)| line.starts_with("heard here: "))
            .collect();
        assert_eq!(
            said,
            [
                (
                    tracing::Level::INFO,
                    "heard here: a line from inside a span".to_owned()
                ),
                (
                    tracing::Level::DEBUG,
                    "heard here: quiet, and still heard".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn a_line_is_awaited_as_it_is_said_and_found_once_it_was() {
        listen();
        let said = |line: &str| line == "heard: said by another thread";
        // Said once the waiter waits, from a thread of its own; a line said
        // earlier is found at once.
        let waiting = std::thread::spawn(move || awaited(said, Timeout::Answer));
        let speaker = std::thread::spawn(|| tracing::info!("heard: said by another thread"));
        speaker.join().expect("said");
        assert!(waiting.join().expect("awaited"), "heard as it was said");
        assert!(awaited(said, Timeout::Answer), "and afterwards");
    }

    /// Verifies: REQ-CI-647. Technique: boundary. Oracle: specification.
    ///
    /// A line never said, awaited with a bound of none -- over as the wait
    /// begins: it is not heard, and the wait ends at its bound rather than
    /// going on for a line that does not come.
    #[test]
    fn a_line_never_said_is_not_heard_once_its_bound_is_over() {
        listen();
        assert!(!awaited_by(
            |line| line == "heard: never said",
            Duration::ZERO
        ));
    }
}
