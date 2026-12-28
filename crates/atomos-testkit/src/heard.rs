// SPDX-License-Identifier: Apache-2.0

//! The log, listened to: what a test's code says through `tracing`, kept for
//! the test that listens and for no other -- what a sandbox says from a
//! thread of its own, what a build says it did, what a store could not keep
//! and why.
//!
//! A line is the test's own by how it came to be, never by what it says
//! (CONTRIBUTING §5d rule 43): [`listen`] makes a capture the log of the
//! thread that calls it, for as long as the test holds the [`Heard`] it
//! answers, and the capture hears what is said on that thread and on every
//! thread that thread's log is handed to -- by the test, through
//! [`inherited`], or by the code it runs where it hands a thread it starts
//! for a part of its work the log of the thread that starts it, as the
//! engine does. `tracing`'s dispatcher is a thread's own and the standard
//! library hands nothing to a thread it starts, so a line said anywhere
//! else -- another test's, a thread nobody handed the log to -- is never
//! heard here: two tests of one process that listen at once each hear
//! their own lines alone.
//!
//! A capture opened inside another, on the same thread, hears what it hears
//! for both: the enclosing one misses nothing said meanwhile.

use std::marker::PhantomData;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

use tracing::level_filters::LevelFilter;

use crate::timeout::Timeout;

/// A log nobody speaks to, known to `tracing` from the first capture on and
/// for as long as the process runs. While `tracing` knows a single log, it
/// asks the log of the thread that reaches a statement first whether the
/// statement is listened to, and keeps that answer for every thread
/// (tracing-core's `Dispatchers::rebuilder`): a statement first reached on a
/// thread no capture listens to would be heard by no capture after it.
/// Beside this one, which answers "never", `tracing` asks every log it
/// knows, and where a capture answers otherwise the two answers make
/// "sometimes": each line asks the log of the thread it is said on.
///
/// It listens to no level, and tells `tracing` so: while it is the only log
/// known, `tracing` lets no statement be reached at all, so that the single
/// log's answer -- asked without the lock that orders every other, and kept
/// whenever it comes -- is asked of no statement. A statement another
/// thread first reached while the first capture was being made, its answer
/// asked so and kept after the capture's own, was heard by no capture until
/// another was made (the engine's variables test under load, 2026-12-27,
/// the only one of its process that listens). Held
/// by `tests/heard_alone.rs`, whose one capture is the only one its process
/// knows, and by `tests/own_subscriber_alone.rs` for a test's own
/// subscriber ([`unheard_known`]).
static UNHEARD: OnceLock<tracing::Dispatch> = OnceLock::new();

/// Make `UNHEARD`, the log nobody speaks to, known to `tracing`, once for
/// the process: what [`listen`] does first, and what a test with a
/// subscriber of its own -- set by `tracing::subscriber::with_default` or
/// `set_default` rather than by [`listen`] -- calls before it sets it, so
/// that its subscriber hears a statement whichever thread reached it first.
pub fn unheard_known() {
    UNHEARD.get_or_init(|| {
        tracing::Dispatch::new(Listener {
            lines: Arc::new(Lines::new(None)),
            deepest: LevelFilter::OFF,
        })
    });
}

/// Listen to the log of this thread, and of every thread its log is handed
/// to, for as long as the answer is held.
#[must_use = "a capture hears only while it is held"]
pub fn listen() -> Heard {
    unheard_known();
    let enclosing = tracing::dispatcher::get_default(|current| {
        current
            .downcast_ref::<Listener>()
            .map(|listener| Arc::clone(&listener.lines))
    });
    let lines = Arc::new(Lines::new(enclosing));
    let dispatch = tracing::Dispatch::new(Listener {
        lines: Arc::clone(&lines),
        deepest: LevelFilter::DEBUG,
    });
    let listening = tracing::dispatcher::set_default(&dispatch);
    Heard {
        lines,
        _listening: listening,
        _here: PhantomData,
    }
}

/// A capture of the log, the log of the thread that opened it until it is
/// dropped there -- and on no other thread, whose log it would give back
/// in its place:
///
/// ```compile_fail,E0277
/// let log = atomos_testkit::heard::listen();
/// std::thread::spawn(move || drop(log));
/// ```
pub struct Heard {
    /// What it heard.
    lines: Arc<Lines>,
    /// The thread's log before it, given back when it is dropped.
    _listening: tracing::dispatcher::DefaultGuard,
    /// Dropped on the thread that listens, whose log it gives back, and on
    /// no other: a `MutexGuard` is not `Send`, and is `Sync`, so that a
    /// thread the test starts may still ask what was heard.
    _here: PhantomData<std::sync::MutexGuard<'static, ()>>,
}

impl Heard {
    /// Every line heard so far, with its level, in the order it was said.
    ///
    /// # Panics
    ///
    /// Where a thread panicked while it held what was heard.
    #[must_use]
    pub fn heard(&self) -> Vec<(tracing::Level, String)> {
        self.lines.said.lock().expect("what was heard").clone()
    }

    /// Whether a line `matching` is heard within `within`: at once where one
    /// was heard already, and otherwise as soon as one is said -- an event
    /// waited for, never a while (§5d rule 44): what a sandbox's programs
    /// print, say, which their build logs from a thread of its own.
    ///
    /// # Panics
    ///
    /// Where a thread panicked while it held what was heard.
    #[must_use]
    pub fn awaited(&self, matching: impl Fn(&str) -> bool, within: Timeout) -> bool {
        self.awaited_by(matching, within.duration())
    }

    /// [`Self::awaited`] with a bound of any length: its tests show a bound
    /// of none, which no category is.
    fn awaited_by(&self, matching: impl Fn(&str) -> bool, bound: Duration) -> bool {
        let heard =
            |held: &Vec<(tracing::Level, String)>| held.iter().any(|(_, line)| matching(line));
        let (held, _) = crate::waited::notified_by(
            &self.lines.told,
            self.lines.said.lock().expect("what was heard"),
            bound,
            |held| !heard(held),
        )
        .expect("what was heard");
        heard(&held)
    }
}

/// `work`, for a thread the test starts: it says its lines where this
/// thread's go -- to the capture that listens here, where one does.
///
/// The same three lines as `atomos_engine::threads::inherited`, which hands
/// the log to the threads the engine starts: written twice, since the
/// engine cannot depend on the testkit and no lower crate both reach
/// depends on `tracing` (roadmap M0.303).
pub fn inherited<R>(work: impl FnOnce() -> R) -> impl FnOnce() -> R {
    let log = tracing::dispatcher::get_default(tracing::Dispatch::clone);
    move || tracing::dispatcher::with_default(&log, work)
}

impl std::fmt::Debug for Heard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Heard").finish_non_exhaustive()
    }
}

/// Every line heard, one to a row, its level before it: what a runner of
/// tests shows with one that failed.
impl std::fmt::Display for Heard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.heard()
            .iter()
            .try_for_each(|(level, line)| writeln!(f, "{level:>5} {line}"))
    }
}

/// What a log heard: every line it keeps, with its level, in the order it
/// was said -- a capture's at `debug` or louder, the unheard log's none.
struct Lines {
    /// The lines.
    said: Mutex<Vec<(tracing::Level, String)>>,
    /// Told of every line as it is heard, for a test that waits for one.
    told: Condvar,
    /// The capture this one was opened inside, which hears its lines too.
    enclosing: Option<Arc<Self>>,
}

impl Lines {
    /// None yet, kept in `enclosing` too where it is a capture's.
    fn new(enclosing: Option<Arc<Self>>) -> Self {
        Self {
            said: Mutex::new(Vec::new()),
            told: Condvar::new(),
            enclosing,
        }
    }

    /// Keep a line, here and in every capture around this one.
    fn keep(&self, level: tracing::Level, line: &str) {
        if let Some(enclosing) = &self.enclosing {
            enclosing.keep(level, line);
        }
        self.said
            .lock()
            .expect("what was heard")
            .push((level, line.to_owned()));
        self.told.notify_all();
    }
}

/// A log that keeps what is said down to a level: a capture, which keeps
/// what is said at `debug` and louder; and `UNHEARD`, which keeps nothing.
struct Listener {
    /// What it keeps.
    lines: Arc<Lines>,
    /// The quietest level it keeps, which it tells `tracing`.
    deepest: LevelFilter,
}

impl tracing::Subscriber for Listener {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= self.deepest
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.deepest)
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        self.lines.keep(*event.metadata().level(), &message.0);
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
    use std::sync::Barrier;
    use std::time::Duration;

    use super::{inherited, listen};
    use crate::timeout::Timeout;

    #[test]
    fn a_line_is_heard_with_its_level_and_a_span_is_no_line() {
        let log = listen();
        let span = tracing::info_span!("a span", step = tracing::field::Empty);
        let other = tracing::info_span!("another");
        span.follows_from(&other);
        span.record("step", "apt");
        {
            let _inside = span.enter();
            tracing::info!(step = "apt", "a line from inside a span");
        }
        tracing::debug!("quiet, and still heard");
        tracing::debug!(
            said = b"unkept".as_slice(),
            message = b"said as its bytes".as_slice()
        );
        tracing::trace!("too quiet to keep");
        assert_eq!(
            format!("{log:?}"),
            "Heard { .. }",
            "what it heard is not said twice"
        );
        assert_eq!(
            log.to_string(),
            " INFO a line from inside a span\nDEBUG quiet, and still heard\nDEBUG said as its \
             bytes\n"
        );
        assert_eq!(
            log.heard(),
            [
                (tracing::Level::INFO, "a line from inside a span".to_owned()),
                (tracing::Level::DEBUG, "quiet, and still heard".to_owned()),
                (tracing::Level::DEBUG, "said as its bytes".to_owned()),
            ]
        );
    }

    #[test]
    fn a_line_is_awaited_as_it_is_said_and_found_once_it_was() {
        let log = listen();
        let said = |line: &str| line == "said by another thread";
        // Said from a thread the capture is handed to, once the waiter
        // waits or before; a line said earlier is found at once.
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| log.awaited(said, Timeout::Answer));
            scope
                .spawn(inherited(|| tracing::info!("said by another thread")))
                .join()
                .expect("said");
            assert!(waiting.join().expect("awaited"), "heard as it was said");
        });
        assert!(log.awaited(said, Timeout::Answer), "and afterwards");
        // A line never said is not heard once its bound has passed: one of
        // none here.
        assert!(!log.awaited_by(|line| line == "never said", Duration::ZERO));
    }

    /// Requirement: a capture hears its own test's lines and no other's
    /// (CONTRIBUTING §5d rule 43). Technique: two captures open at once on
    /// two threads -- both opened before either speaks, both speaking before
    /// either reads -- each also handed to a thread of its own, and a thread
    /// handed neither. Oracle: each hears exactly the lines said on its
    /// thread and on the thread its log was handed to, in their order; the
    /// line said where neither was handed is heard by neither.
    #[test]
    fn two_captures_at_once_each_hear_their_own_lines_alone() {
        let opened = Barrier::new(3);
        let spoken = Barrier::new(3);
        let listener = |name: &'static str| {
            let log = listen();
            opened.wait();
            tracing::info!("{name}, on its thread");
            std::thread::scope(|scope| {
                scope
                    .spawn(inherited(|| {
                        tracing::debug!("{name}, on a thread it handed");
                    }))
                    .join()
                    .expect("said");
            });
            spoken.wait();
            log.heard()
        };
        let (one, other) = std::thread::scope(|scope| {
            let one = scope.spawn(|| listener("one"));
            let other = scope.spawn(|| listener("other"));
            opened.wait();
            tracing::info!("nobody's, on a thread handed no capture");
            spoken.wait();
            (
                one.join().expect("one heard"),
                other.join().expect("the other heard"),
            )
        });
        for (name, heard) in [("one", one), ("other", other)] {
            assert_eq!(
                heard,
                [
                    (tracing::Level::INFO, format!("{name}, on its thread")),
                    (
                        tracing::Level::DEBUG,
                        format!("{name}, on a thread it handed")
                    ),
                ]
            );
        }
    }

    /// Requirement: a capture opened inside another hears what is said
    /// while it is held, and so does the enclosing one, which hears again
    /// alone once the inner one is dropped. Technique: state transitions of
    /// one thread's log -- outer, inner, outer again, none. Oracle: the order
    /// the lines were said in.
    #[test]
    fn a_capture_inside_another_hears_for_both_and_hands_the_log_back() {
        let outer = listen();
        tracing::info!("before");
        let inner = listen();
        tracing::info!("inside");
        let inside = inner.heard();
        drop(inner);
        tracing::info!("after");
        let around = outer.heard();
        drop(outer);
        tracing::info!("heard by nobody");
        let line = |said: &str| (tracing::Level::INFO, said.to_owned());
        assert_eq!(inside, [line("inside")]);
        assert_eq!(around, [line("before"), line("inside"), line("after")]);
        let fresh = listen();
        tracing::info!("alone");
        assert_eq!(
            fresh.heard(),
            [line("alone")],
            "a fresh capture hears no earlier line"
        );
    }
}
