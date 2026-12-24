// SPDX-License-Identifier: Apache-2.0

//! The log, listened to: what a test process's code says through `tracing`,
//! kept for its tests to ask -- what a sandbox says from a thread of its own,
//! what a build says it did, what a store could not keep and why.
//!
//! One listener for the whole process, since a line is said from any thread:
//! [`listen`] sets it the first time it is called and does nothing after, so
//! that every test of a binary may call it, in any order.

use std::sync::{Condvar, Mutex, Once};
use std::time::Instant;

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

/// Whether a line `matching` is heard by `until` -- a deadline a
/// [`Timeout`](crate::timeout::Timeout) sets: at once where one was heard
/// already, and otherwise as soon as one is said -- an event waited for,
/// never a while (§5d rule 44): what a sandbox's programs print, say, which
/// their build logs from a thread of its own.
///
/// # Panics
///
/// Where a test panicked while it held what was heard.
#[must_use]
pub fn awaited(matching: impl Fn(&str) -> bool, until: Instant) -> bool {
    let heard = |held: &Vec<(tracing::Level, String)>| held.iter().any(|(_, line)| matching(line));
    let (held, _) = SAID
        .wait_timeout_while(
            HEARD.lock().expect("what was heard"),
            until.saturating_duration_since(Instant::now()),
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
        let mut message = Message(String::new());
        event.record(&mut message);
        HEARD
            .lock()
            .expect("what was heard")
            .push((*event.metadata().level(), message.0));
        SAID.notify_all();
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// A line's message as text: as it was written, or -- where it was logged
/// as its bytes, as a sandbox's programs' lines are (`atomos-output`
/// escapes them where they are shown, §6b) -- those bytes read as text.
struct Message(String);

impl tracing::field::Visit for Message {
    fn record_bytes(&mut self, field: &tracing::field::Field, value: &[u8]) {
        if field.name() == "message" {
            self.0.push_str(&String::from_utf8_lossy(value));
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::{awaited, heard, listen};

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
        tracing::debug!(
            said = b"unkept".as_slice(),
            message = b"heard: said as its bytes".as_slice()
        );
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
                (tracing::Level::DEBUG, "heard: said as its bytes".to_owned()),
            ]
        );
    }

    #[test]
    fn a_line_is_awaited_as_it_is_said_and_one_never_said_is_not() {
        listen();
        let said = |line: &str| line == "heard: said by another thread";
        // Said once the waiter waits, from a thread of its own; a line said
        // earlier is found at once.
        let until = || Instant::now() + crate::timeout::Timeout::Answer.duration();
        let waiting = std::thread::spawn(move || awaited(said, until()));
        let speaker = std::thread::spawn(|| tracing::info!("heard: said by another thread"));
        speaker.join().expect("said");
        assert!(waiting.join().expect("awaited"), "heard as it was said");
        assert!(awaited(said, until()), "and afterwards");
        // A line never said is not heard once its deadline has passed: one
        // passed already here.
        assert!(!awaited(|line| line == "heard: never said", Instant::now()));
    }
}
