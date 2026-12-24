// SPDX-License-Identifier: Apache-2.0

//! The log, listened to: what a test process's code says through `tracing`,
//! kept for its tests to ask -- what a sandbox says from a thread of its own,
//! what a build says it did, what a store could not keep and why.
//!
//! One listener for the whole process, since a line is said from any thread:
//! [`listen`] sets it the first time it is called and does nothing after, so
//! that every test of a binary may call it, in any order.
//!
//! What a test hears is said by the type it hears through, from the moment
//! it began to hear on:
//! - [`Thread`]: what the thread it was made on says, and nothing another
//!   thread says. A test of the usual harness runs on a thread of its own,
//!   beside other tests of its binary that say lines at the same time, and
//!   hears its own code's lines through it: a line its neighbour said is
//!   never its own (the capture of 2026-12-24, which held a neighbour's
//!   "said by another thread").
//! - [`Process`]: what every thread of the process says, for a test whose
//!   code says its lines from threads of its own -- a sandbox's, a build's --
//!   in a program whose own loop runs its tests one after another (the
//!   engine's `sandbox` and `offline`, the modules' `apt`): beside a test
//!   that runs at the same time, it hears that test's lines too. Only a
//!   [`Process`] waits for a line ([`Process::awaited`]): a thread that
//!   waits says nothing meanwhile.

use std::sync::{Condvar, Mutex, Once};
use std::thread::ThreadId;
use std::time::Instant;

/// A line heard: its level, the thread that said it, and its words.
struct Said {
    level: tracing::Level,
    thread: ThreadId,
    line: String,
}

/// Every line logged at `debug` or louder, in the order it was.
static HEARD: Mutex<Vec<Said>> = Mutex::new(Vec::new());

/// Told of every line as it is heard, for a test that waits for one.
static SAID: Condvar = Condvar::new();

/// Whether this process listens already.
static LISTENING: Once = Once::new();

/// Listen to the log, everywhere in this process, from now on: a line
/// `tracing` says is formatted only where something listens, so a test that
/// asks no line of it listens all the same where it is to run that
/// formatting.
///
/// # Panics
///
/// Where something else listens to the log of this process already.
pub fn listen() {
    LISTENING.call_once(|| {
        tracing::subscriber::set_global_default(Heard).expect("the only listener");
    });
}

/// How many lines have been heard so far: where a hearing that begins now
/// begins.
fn heard_so_far() -> usize {
    HEARD.lock().expect("what was heard").len()
}

/// What the thread it was made on says from then on, with its level, in the
/// order it was said: what another thread says, at the same time or not, is
/// not heard through it.
#[derive(Debug, Clone)]
pub struct Thread {
    thread: ThreadId,
    from: usize,
}

impl Thread {
    /// Hears what this thread says from now on, listening to the log
    /// ([`listen`]) where nothing does yet.
    ///
    /// # Panics
    ///
    /// As [`listen`], and where a test panicked while it held what was heard.
    #[must_use]
    pub fn from_now() -> Self {
        listen();
        Self {
            thread: std::thread::current().id(),
            from: heard_so_far(),
        }
    }

    /// Every line this thread said since it began to be heard, with its
    /// level.
    ///
    /// # Panics
    ///
    /// Where a test panicked while it held what was heard.
    #[must_use]
    pub fn heard(&self) -> Vec<(tracing::Level, String)> {
        HEARD.lock().expect("what was heard")[self.from..]
            .iter()
            .filter(|said| said.thread == self.thread)
            .map(|said| (said.level, said.line.clone()))
            .collect()
    }
}

/// What every thread of this process says from then on, with its level, in
/// the order it was said: for a test that runs alone in its process while
/// it hears, whose code says lines from threads of its own.
#[derive(Debug, Clone)]
pub struct Process {
    from: usize,
}

impl Process {
    /// Hears what every thread of this process says from now on, listening
    /// to the log ([`listen`]) where nothing does yet.
    ///
    /// # Panics
    ///
    /// As [`listen`], and where a test panicked while it held what was heard.
    #[must_use]
    pub fn from_now() -> Self {
        listen();
        Self {
            from: heard_so_far(),
        }
    }

    /// Every line said since this began to hear, with its level.
    ///
    /// # Panics
    ///
    /// Where a test panicked while it held what was heard.
    #[must_use]
    pub fn heard(&self) -> Vec<(tracing::Level, String)> {
        HEARD.lock().expect("what was heard")[self.from..]
            .iter()
            .map(|said| (said.level, said.line.clone()))
            .collect()
    }

    /// Whether a line `matching` is heard by `until` -- a deadline a
    /// [`Timeout`](crate::timeout::Timeout) sets: at once where one was
    /// heard already, and otherwise as soon as one is said -- an event
    /// waited for, never a while (§5d rule 44): what a sandbox's programs
    /// print, say, which their build logs from a thread of its own.
    ///
    /// # Panics
    ///
    /// Where a test panicked while it held what was heard.
    #[must_use]
    pub fn awaited(&self, matching: impl Fn(&str) -> bool, until: Instant) -> bool {
        let heard = |held: &Vec<Said>| held[self.from..].iter().any(|said| matching(&said.line));
        let (held, _) = SAID
            .wait_timeout_while(
                HEARD.lock().expect("what was heard"),
                until.saturating_duration_since(Instant::now()),
                |held| !heard(held),
            )
            .expect("what was heard");
        heard(&held)
    }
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
        let mut line = String::new();
        event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                if field.name() == "message" {
                    let _ = write!(line, "{value:?}");
                }
            },
        );
        HEARD.lock().expect("what was heard").push(Said {
            level: *event.metadata().level(),
            thread: std::thread::current().id(),
            line,
        });
        SAID.notify_all();
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::time::Instant;

    use super::{Process, Thread, listen};

    /// Equivalence partitioning of the levels -- info, debug, trace -- and
    /// of what is said -- a line, a span. Oracle: the module's documentation:
    /// `debug` and louder kept with its level, a span no line.
    /// Verifies: STD-TEST-13
    #[test]
    fn a_line_is_heard_with_its_level_and_a_span_is_no_line() {
        listen();
        let hearing = Thread::from_now();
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
        assert_eq!(
            hearing.heard(),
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

    /// The lines two threads say, interleaved line by line, each thread's
    /// turn handed to the other by a barrier, so that the order is the
    /// test's and never the scheduler's.
    fn two_threads_say_at_once(process: &Process) -> [Vec<(tracing::Level, String)>; 2] {
        let turns = Barrier::new(2);
        let speaker = |name: &'static str, first: bool| {
            let turns = &turns;
            move || {
                let hearing = Thread::from_now();
                // Both hear from before either says anything.
                turns.wait();
                for line in 0..3 {
                    if first {
                        tracing::info!("heard: {name} {line}");
                        turns.wait();
                        turns.wait();
                    } else {
                        turns.wait();
                        tracing::info!("heard: {name} {line}");
                        turns.wait();
                    }
                }
                hearing.heard()
            }
        };
        let heard = std::thread::scope(|scope| {
            let one = scope.spawn(speaker("one", true));
            let two = scope.spawn(speaker("two", false));
            [
                one.join().expect("the first speaker"),
                two.join().expect("the second"),
            ]
        });
        // Heard by the process in the order the turns gave.
        let lines: Vec<String> = process
            .heard()
            .into_iter()
            .map(|(_, line)| line)
            .filter(|line| line.starts_with("heard: one ") || line.starts_with("heard: two "))
            .collect();
        assert_eq!(
            lines,
            [
                "heard: one 0",
                "heard: two 0",
                "heard: one 1",
                "heard: two 1",
                "heard: one 2",
                "heard: two 2"
            ],
            "the process hears both, in the order they were said"
        );
        heard
    }

    /// State transition across threads, two saying lines at once, oracle
    /// the barrier's order: each thread hears its own lines alone, in its
    /// order, and the process hears both in the order they were said.
    /// Verifies: STD-TEST-13
    #[test]
    fn two_threads_saying_lines_at_once_each_hear_their_own_alone() {
        let process = Process::from_now();
        let [one, two] = two_threads_say_at_once(&process);
        let own = |name: &str| -> Vec<(tracing::Level, String)> {
            (0..3)
                .map(|line| (tracing::Level::INFO, format!("heard: {name} {line}")))
                .collect()
        };
        assert_eq!(one, own("one"));
        assert_eq!(two, own("two"));
    }

    /// Boundary value of a hearing's start, oracle the module's
    /// documentation: what was said before it began is not heard through
    /// it, by a thread or by the process.
    /// Verifies: STD-TEST-13
    #[test]
    fn what_was_said_before_a_hearing_began_is_not_heard() {
        listen();
        tracing::info!("heard: before the hearing");
        let thread = Thread::from_now();
        let process = Process::from_now();
        tracing::info!("heard: after it");
        assert_eq!(
            thread.heard(),
            [(tracing::Level::INFO, "heard: after it".to_owned())]
        );
        assert!(
            process
                .heard()
                .iter()
                .any(|(_, line)| line == "heard: after it")
        );
        assert!(
            process
                .heard()
                .iter()
                .all(|(_, line)| line != "heard: before the hearing"),
            "{:?}",
            process.heard()
        );
    }

    /// State transition of a wait, oracle [`Process::awaited`]'s
    /// documentation: a line said by another thread once the waiter waits
    /// ends the wait, one heard already is found at once, and one never said
    /// is not heard once the deadline has passed.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_line_is_awaited_as_it_is_said_and_one_never_said_is_not() {
        let process = Process::from_now();
        let said = |line: &str| line == "heard: said by another thread";
        let until = || Instant::now() + crate::timeout::Timeout::Answer.duration();
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| process.awaited(said, until()));
            let speaker = scope.spawn(|| tracing::info!("heard: said by another thread"));
            speaker.join().expect("said");
            assert!(waiting.join().expect("awaited"), "heard as it was said");
        });
        assert!(process.awaited(said, until()), "and afterwards");
        // A line never said is not heard once its deadline has passed: one
        // passed already here.
        assert!(!process.awaited(|line| line == "heard: never said", Instant::now()));
        // Nor is one said before the hearing began.
        assert!(!Process::from_now().awaited(said, Instant::now()));
    }
}
