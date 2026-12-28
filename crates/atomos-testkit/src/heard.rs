// SPDX-License-Identifier: Apache-2.0

//! The log, listened to: what a test's code says through atomos's events
//! (`atomos_journal::event`), kept for the test that listens and for no
//! other -- what a sandbox says from a thread of its own, what a build says
//! it did, what a store could not keep and why, and the spans of the work
//! it timed.
//!
//! A line is the test's own by how it came to be, never by what it says
//! (CONTRIBUTING §5d rule 43): [`listen`] makes a capture the listener of
//! the thread that calls it, for as long as the test holds the [`Heard`] it
//! answers, and the capture hears what is said on that thread and on every
//! thread that thread's listener is handed to -- by the test or by the code
//! it runs, through `atomos_journal::event::inherited`, as the engine hands
//! a thread it starts for a part of its work. A thread's listener is its
//! own and the standard library hands nothing to a thread it starts, so a
//! line said anywhere else -- another test's, a thread nobody handed the
//! listener to -- is never heard here: two tests of one process that
//! listen at once each hear their own lines alone.
//!
//! A capture keeps, in the order they came, each line at the priority it
//! listens at ([`listen_at`]; [`listen`], every line) -- its priority, the
//! catalogue's message it is an instance of, its text, its fields by name,
//! and the module that said it -- and each span begun and ended there at
//! that priority, by its name. A test asks for what was said by the
//! message ([`Heard::of`]), never by its prose, which may be reworded
//! (CONTRIBUTING §5d rule 27, decision 0256); for a debug line, which is
//! an instance of no message, by its text, a constant of the code that
//! says it, and for what it says by its fields ([`Heard::debug`],
//! decision 0352).
//! It is the one capture of a test: beside the command line's binding of
//! its display (`atomos_cli::events`) and the event module's own tests,
//! this crate alone may set a thread's listener, by `ci/owners.tsv`; the
//! event module hands one on to a thread a part of the work runs on
//! (`atomos_journal::event::inherited`).
//!
//! A capture opened inside another, on the same thread, hears what it hears
//! for both: the enclosing one misses nothing said meanwhile at the
//! priority it listens at.

use std::marker::PhantomData;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::event;
use atomos_journal::span::Span;

/// Listen to what is said on this thread, and on every thread its listener
/// is handed to, at every priority, for as long as the answer is held.
#[must_use = "a capture hears only while it is held"]
pub fn listen() -> Heard {
    listen_at(event::EVERY)
}

/// [`listen`], at `priority` and the more urgent ones alone.
#[must_use = "a capture hears only while it is held"]
#[expect(
    clippy::disallowed_methods,
    reason = "a test hears what its code says through atomos_testkit::heard alone, the one capture that sets a thread's listener and asks it (CONTRIBUTING.md §5d rule 43)"
)]
pub fn listen_at(priority: Priority) -> Heard {
    let enclosing = event::here().and_then(|listener| {
        let listener: &dyn std::any::Any = listener.as_ref();
        listener
            .downcast_ref::<Listener>()
            .map(|listener| Arc::clone(&listener.lines))
    });
    let lines = Arc::new(Lines {
        told: Mutex::new(Vec::new()),
        arrived: Condvar::new(),
        hears: priority,
        enclosing,
    });
    let hears = lines.hearing();
    let listening = event::listen_here(Arc::new(Listener {
        lines: Arc::clone(&lines),
        hears,
    }));
    Heard {
        lines,
        _listening: listening,
        _here: PhantomData,
    }
}

/// One thing a capture heard, in the order it came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Told {
    /// A line said.
    Said(Line),
    /// A span begun, by its name.
    Begun(&'static str),
    /// A span ended, by its name.
    Ended(&'static str),
}

/// A line a capture heard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Its priority.
    pub priority: Priority,
    /// The message of the catalogue it is an instance of: every line the
    /// build side says is one, but a debug line, which is none's.
    pub identity: Option<&'static atomos_catalogue::Entry>,
    /// Its text.
    pub text: String,
    /// Its fields of its own, each its name and its value.
    pub fields: Vec<(String, String)>,
    /// The module that said it, as `module_path!` names it.
    pub module: &'static str,
}

impl Line {
    /// Whether it is an instance of `message`, by the message's identifier.
    #[must_use]
    pub fn is(&self, message: &atomos_catalogue::Entry) -> bool {
        self.identity
            .is_some_and(|identity| identity.id == message.id)
    }

    /// Whether it is a debug line said with `text`, the constant of the
    /// code that says it: an instance of no message, at debug.
    #[must_use]
    pub fn is_debug(&self, text: &str) -> bool {
        self.identity.is_none() && matches!(self.priority, Priority::Debug(_)) && self.text == text
    }
}

/// A capture of what is said, the listener of the thread that opened it
/// until it is dropped there -- and on no other thread, whose listener it
/// would give back in its place:
///
/// ```compile_fail,E0277
/// let log = atomos_testkit::heard::listen();
/// std::thread::spawn(move || drop(log));
/// ```
pub struct Heard {
    /// What it heard.
    lines: Arc<Lines>,
    /// The thread's listener before it, given back when it is dropped.
    _listening: event::Here,
    /// Dropped on the thread that listens, whose listener it gives back,
    /// and on no other: a `MutexGuard` is not `Send`, and is `Sync`, so that
    /// a thread the test starts may still ask what was heard.
    _here: PhantomData<std::sync::MutexGuard<'static, ()>>,
}

impl Heard {
    /// Every line heard so far, with its priority and its text, in the
    /// order it was said.
    ///
    /// # Panics
    ///
    /// Where a thread panicked while it held what was heard.
    #[must_use]
    pub fn heard(&self) -> Vec<(Priority, String)> {
        self.said()
            .into_iter()
            .map(|line| (line.priority, line.text))
            .collect()
    }

    /// The text of every line heard so far that is an instance of
    /// `message`, in the order it was said: what a test asks of what its
    /// code said, by the catalogue's message rather than by its prose.
    ///
    /// # Panics
    ///
    /// Where a thread panicked while it held what was heard.
    #[must_use]
    pub fn of(&self, message: &atomos_catalogue::Entry) -> Vec<String> {
        self.said()
            .into_iter()
            .filter(|line| line.is(message))
            .map(|line| line.text)
            .collect()
    }

    /// The fields of every debug line heard so far said with `text`, each
    /// its name and its value, in the order it was said: what a test asks
    /// of a debug line, by its text -- a constant of the code that says
    /// it, never prose of the test's own -- and of what it says by its
    /// fields (decision 0352).
    ///
    /// # Panics
    ///
    /// Where a thread panicked while it held what was heard.
    #[must_use]
    pub fn debug(&self, text: &str) -> Vec<Vec<(String, String)>> {
        self.said()
            .into_iter()
            .filter(|line| line.is_debug(text))
            .map(|line| line.fields)
            .collect()
    }

    /// Every line heard so far, whole -- its message, its text, its fields,
    /// its module -- in the order it was said, without the spans.
    ///
    /// # Panics
    ///
    /// Where a thread panicked while it held what was heard.
    #[must_use]
    pub fn said(&self) -> Vec<Line> {
        self.lines
            .told
            .lock()
            .expect("what was heard")
            .iter()
            .filter_map(|told| match told {
                Told::Said(line) => Some(line.clone()),
                Told::Begun(_) | Told::Ended(_) => None,
            })
            .collect()
    }

    /// Everything heard so far, lines and spans, in the order it came.
    ///
    /// # Panics
    ///
    /// Where a thread panicked while it held what was heard.
    #[must_use]
    pub fn told(&self) -> Vec<Told> {
        self.lines.told.lock().expect("what was heard").clone()
    }

    /// Whether a line that is an instance of `message`, its text
    /// `matching`, is heard by `until` -- a deadline a
    /// [`Timeout`](crate::timeout::Timeout) sets: at once where one was
    /// heard already, and otherwise as soon as one is said -- an event waited
    /// for, never a while (§5d rule 44): what a sandbox's programs print,
    /// say, which their build says from a thread of its own. Found by its
    /// message first, as every line a test asks for ([`Heard::of`]); its
    /// text tells one instance from another.
    ///
    /// # Panics
    ///
    /// Where a thread panicked while it held what was heard.
    #[must_use]
    pub fn awaited(
        &self,
        message: &atomos_catalogue::Entry,
        matching: impl Fn(&str) -> bool,
        until: Instant,
    ) -> bool {
        self.awaited_line(|line| line.is(message) && matching(&line.text), until)
    }

    /// [`Heard::awaited`], for a debug line said with `text`, its fields
    /// `matching`: found by its text, the constant of the code that says
    /// it, as [`Heard::debug`] finds one; its fields tell one from another.
    ///
    /// # Panics
    ///
    /// Where a thread panicked while it held what was heard.
    #[must_use]
    pub fn awaited_debug(
        &self,
        text: &str,
        matching: impl Fn(&[(String, String)]) -> bool,
        until: Instant,
    ) -> bool {
        self.awaited_line(|line| line.is_debug(text) && matching(&line.fields), until)
    }

    /// Whether a line `is` is heard by `until`, at once where one was
    /// heard already.
    fn awaited_line(&self, is: impl Fn(&Line) -> bool, until: Instant) -> bool {
        let heard = |held: &Vec<Told>| {
            held.iter()
                .any(|told| matches!(told, Told::Said(line) if is(line)))
        };
        let (held, _) = self
            .lines
            .arrived
            .wait_timeout_while(
                self.lines.told.lock().expect("what was heard"),
                until.saturating_duration_since(Instant::now()),
                |held| !heard(held),
            )
            .expect("what was heard");
        heard(&held)
    }
}

impl std::fmt::Debug for Heard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Heard").finish_non_exhaustive()
    }
}

/// Every line heard, one to a row, its priority's word before it: what a
/// runner of tests shows with one that failed.
impl std::fmt::Display for Heard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.heard()
            .iter()
            .try_for_each(|(priority, line)| writeln!(f, "{:>7} {line}", priority.word()))
    }
}

/// What a capture heard, in the order it came.
struct Lines {
    /// The lines and the spans.
    told: Mutex<Vec<Told>>,
    /// Told of every line as it is heard, for a test that waits for one.
    arrived: Condvar,
    /// The least urgent priority it keeps.
    hears: Priority,
    /// The capture this one was opened inside, which hears its lines too.
    enclosing: Option<Arc<Self>>,
}

impl Lines {
    /// The least urgent priority this capture or one around it keeps.
    fn hearing(&self) -> Priority {
        self.enclosing
            .as_ref()
            .map_or(self.hears, |enclosing| enclosing.hearing().max(self.hears))
    }

    /// Keep what was told at `priority`, here and in every capture around
    /// this one, each where it listens at that priority.
    fn keep(&self, priority: Priority, told: &Told) {
        if let Some(enclosing) = &self.enclosing {
            enclosing.keep(priority, told);
        }
        if priority <= self.hears {
            self.told.lock().expect("what was heard").push(told.clone());
            self.arrived.notify_all();
        }
    }
}

/// The listener a capture is.
struct Listener {
    /// What it keeps.
    lines: Arc<Lines>,
    /// The least urgent priority it or a capture around it keeps.
    hears: Priority,
}

impl event::Listener for Listener {
    fn hears(&self) -> Priority {
        self.hears
    }

    fn said(&self, entry: &Entry<'_>, module: &'static str) {
        let line = Line {
            priority: entry.priority,
            identity: entry.identity,
            text: entry.message.to_owned(),
            fields: entry
                .fields
                .iter()
                .map(|field| (field.name().word().to_owned(), field.value().to_owned()))
                .collect(),
            module,
        };
        self.lines.keep(entry.priority, &Told::Said(line));
    }

    fn begun(&self, span: &Span) {
        self.lines.keep(span.priority(), &Told::Begun(span.name()));
    }

    fn ended(&self, span: &Span) {
        self.lines.keep(span.priority(), &Told::Ended(span.name()));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::time::Instant;

    use atomos_journal::Priority;
    use atomos_journal::entry::FieldName;
    use atomos_journal::event::{EVERY, inherited};
    use proptest::prelude::{any, prop, proptest};

    use super::{Line, Told, listen, listen_at};
    use crate::timeout::Timeout;

    const MODULE: &str = module_path!();

    /// The message the tests' lines are instances of.
    static SAID: atomos_catalogue::Entry = atomos_catalogue::Entry {
        id: "said-by-a-capture-s-test",
        category: atomos_catalogue::Category::Build,
        kind: atomos_catalogue::Kind::Information,
        known: atomos_catalogue::Known::Operation,
        subject: None,
        title: "A test of the capture said a line",
        impact: None,
        explanation: atomos_catalogue::Explanation::Logged(&atomos_catalogue::journal::Logged {
            explanation: "A line the capture's own tests say.",
            remedy: "Nothing.",
            finding: None,
        }),
        message_id: Some(atomos_catalogue::journal::MessageId::new(
            0x5c1d_0e4b_8a37_4f62_b9c5_2d71_e8f0_3a96,
        )),
    };

    /// Another message, which a test asks for besides [`SAID`].
    static OTHER: atomos_catalogue::Entry = atomos_catalogue::Entry {
        id: "said-otherwise-by-a-capture-s-test",
        category: atomos_catalogue::Category::Build,
        kind: atomos_catalogue::Kind::Information,
        known: atomos_catalogue::Known::Operation,
        subject: None,
        title: "A test of the capture said another line",
        impact: None,
        explanation: atomos_catalogue::Explanation::Logged(&atomos_catalogue::journal::Logged {
            explanation: "Another line the capture's own tests say.",
            remedy: "Nothing.",
            finding: None,
        }),
        message_id: Some(atomos_catalogue::journal::MessageId::new(
            0x9e02_6b7d_41c8_4d1a_a5f3_7c90_2b6e_d154,
        )),
    };

    /// A line as a capture keeps one said here, an instance of [`SAID`] of
    /// no fields.
    fn line(priority: Priority, text: &str) -> Told {
        Told::Said(Line {
            priority,
            identity: Some(&SAID),
            text: text.to_owned(),
            fields: Vec::new(),
            module: MODULE,
        })
    }

    /// A debug line as a capture keeps one said here: an instance of no
    /// message, of `fields`.
    fn debug(text: &str, fields: &[(&str, &str)]) -> Told {
        Told::Said(Line {
            priority: EVERY,
            identity: None,
            text: text.to_owned(),
            fields: fields
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            module: MODULE,
        })
    }

    /// The field the tests' debug lines are said with.
    const NAMED: FieldName = FieldName::new("ATOMOS_NAMED");

    /// Verifies: REQ-OBSERVE-380. Technique: state-transition. Oracle:
    /// specification -- the order said, and the lines alone as `heard` and
    /// the display give them. A capture keeps each line with its priority
    /// and every span begun and ended, nested ones in their order, the
    /// lines inside them between.
    #[test]
    fn nested_spans_are_heard_by_name_in_order_around_their_lines() {
        let log = listen();
        {
            let _build = atomos_journal::span!(Info, "build");
            atomos_journal::event!(Info, &SAID, "a line from inside a span");
            let _sign = atomos_journal::span!(Info, "sign");
            atomos_journal::event!(Debug, "quiet, and still heard");
        }
        assert_eq!(
            log.told(),
            [
                Told::Begun("build"),
                line(Priority::Info, "a line from inside a span"),
                Told::Begun("sign"),
                debug("quiet, and still heard", &[]),
                Told::Ended("sign"),
                Told::Ended("build"),
            ]
        );
        assert_eq!(
            format!("{log:?}"),
            "Heard { .. }",
            "what it heard is not said twice"
        );
        assert_eq!(
            log.to_string(),
            "   info a line from inside a span\n  debug quiet, and still heard\n"
        );
        assert_eq!(
            log.heard(),
            [
                (Priority::Info, "a line from inside a span".to_owned()),
                (EVERY, "quiet, and still heard".to_owned()),
            ]
        );
    }

    /// Verifies: REQ-OBSERVE-380. Technique: partition. Oracle:
    /// specification -- the texts asked for by each message. A line is
    /// kept as the instance of its message, and asked for by it: the lines
    /// of one message alone, in their order, an escape kept in its text as
    /// it was said; the classes are a line of the message asked for, one of
    /// another, and a message none was said of.
    #[test]
    fn a_line_is_asked_for_by_its_message() {
        static NONE: atomos_catalogue::Entry = atomos_catalogue::Entry {
            id: "said-by-no-capture-s-test",
            category: atomos_catalogue::Category::Build,
            kind: atomos_catalogue::Kind::Information,
            known: atomos_catalogue::Known::Operation,
            subject: None,
            title: "No test of the capture says this",
            impact: None,
            explanation: atomos_catalogue::Explanation::Logged(
                &atomos_catalogue::journal::Logged {
                    explanation: "A message the capture's own tests say nothing of.",
                    remedy: "Nothing.",
                    finding: None,
                },
            ),
            message_id: Some(atomos_catalogue::journal::MessageId::new(
                0x2f8a_63d0_c51e_4b97_8e46_0a1c_d7b2_95e3,
            )),
        };
        let log = listen();
        atomos_journal::event!(Notice, &SAID, "said with \x1b[2J in it");
        atomos_journal::event!(Info, &OTHER, "said otherwise");
        atomos_journal::event!(Error, &SAID, "said again");
        assert_eq!(log.of(&SAID), ["said with \x1b[2J in it", "said again"]);
        assert_eq!(log.of(&OTHER), ["said otherwise"]);
        assert_eq!(log.of(&NONE), Vec::<String>::new());
        assert_eq!(
            log.said()
                .iter()
                .map(|line| line.identity.map(|message| message.id))
                .collect::<Vec<_>>(),
            [Some(SAID.id), Some(OTHER.id), Some(SAID.id)]
        );
    }

    /// Verifies: REQ-OBSERVE-380. Technique: partition. Oracle:
    /// specification -- each capture's lines. A capture asked for a priority
    /// keeps that priority and the more urgent ones, lines and spans, and
    /// nothing quieter; one inside it at a quieter priority keeps what it
    /// asked, and the enclosing one still only its own. The classes are a
    /// line's priority against the capture's: above, at, below.
    #[test]
    fn a_capture_keeps_the_priority_it_asked_and_louder() {
        let log = listen_at(Priority::Info);
        atomos_journal::event!(Error, &SAID, "failed");
        atomos_journal::event!(Info, &SAID, "informed");
        atomos_journal::event!(Debug, "too quiet to keep");
        drop(atomos_journal::span!(Debug, "a quiet span"));
        let every = listen();
        atomos_journal::event!(Debug, "kept inside alone");
        drop(atomos_journal::span!(Debug, "a quiet span inside"));
        assert_eq!(
            every.told(),
            [
                debug("kept inside alone", &[]),
                Told::Begun("a quiet span inside"),
                Told::Ended("a quiet span inside"),
            ]
        );
        drop(every);
        assert_eq!(
            log.told(),
            [
                line(Priority::Error, "failed"),
                line(Priority::Info, "informed")
            ]
        );
    }

    /// Verifies: REQ-OBSERVE-380. Technique: state-transition. Oracle:
    /// specification -- a line said from a thread the capture is handed to
    /// is awaited as it is said, and found at once afterwards; a line never
    /// said is not, once its deadline has passed, nor the same text said as
    /// another message.
    #[test]
    fn a_line_is_awaited_as_it_is_said_and_one_never_said_is_not() {
        let log = listen();
        let said = |line: &str| line == "said by another thread";
        let until = || Instant::now() + Timeout::Answer.duration();
        // Said from a thread the capture is handed to, once the waiter
        // waits or before; a line said earlier is found at once.
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| log.awaited(&SAID, said, until()));
            scope
                .spawn(inherited(|| {
                    atomos_journal::event!(Info, &SAID, "said by another thread");
                }))
                .join()
                .expect("said");
            assert!(waiting.join().expect("awaited"), "heard as it was said");
        });
        assert!(log.awaited(&SAID, said, until()), "and afterwards");
        assert!(
            !log.awaited(&OTHER, said, Instant::now()),
            "another message"
        );
        // A line never said is not heard once its deadline has passed: one
        // passed already here.
        assert!(!log.awaited(&SAID, |line| line == "never said", Instant::now()));
    }

    /// Verifies: REQ-OBSERVE-380. Technique: partition. Oracle:
    /// specification -- the fields asked for by each text, and whether
    /// each is awaited. A debug line is kept as an instance of no message
    /// and asked for by its text, its fields by name in their order
    /// (decision 0352); the classes are a debug line of the text asked
    /// for, one of another text, a line of a message with the same text,
    /// and a text none was said with.
    #[test]
    fn a_debug_line_is_asked_for_by_its_text_and_its_fields() {
        const ANOTHER: FieldName = FieldName::new("ATOMOS_ANOTHER");
        let log = listen();
        atomos_journal::event!(Debug, fields = &[(NAMED, "first"), (ANOTHER, "")], "a step");
        atomos_journal::event!(Debug, "another step");
        atomos_journal::event!(Info, &SAID, "a step");
        atomos_journal::event!(Debug, fields = &[(NAMED, "second")], "a step");
        let named = |value: &str| vec![("ATOMOS_NAMED".to_owned(), value.to_owned())];
        let mut first = named("first");
        first.push(("ATOMOS_ANOTHER".to_owned(), String::new()));
        assert_eq!(log.debug("a step"), [first, named("second")]);
        assert_eq!(log.debug("another step"), [Vec::<(String, String)>::new()]);
        assert_eq!(log.debug("never said"), Vec::<Vec<(String, String)>>::new());
        assert_eq!(log.of(&SAID), ["a step"]);
        let second = |fields: &[(String, String)]| fields == named("second").as_slice();
        assert!(log.awaited_debug("a step", second, Instant::now()));
        assert!(!log.awaited_debug("another step", second, Instant::now()));
        assert!(!log.awaited(&SAID, |line| line == "another step", Instant::now()));
    }

    /// Verifies: REQ-OBSERVE-380. Technique: scenario. Oracle:
    /// specification -- each hears exactly the lines said on its thread and
    /// on the thread its listener was handed to, in their order; the line
    /// said where neither was handed is heard by neither. A capture hears
    /// its own test's lines and no other's (CONTRIBUTING §5d rule 43): two
    /// captures open at once on two threads -- both opened before either
    /// speaks, both speaking before either reads -- each also handed to a
    /// thread of its own, and a thread handed neither.
    #[test]
    fn two_captures_at_once_each_hear_their_own_lines_alone() {
        let opened = Barrier::new(3);
        let spoken = Barrier::new(3);
        let listener = |name: &'static str| {
            let log = listen();
            opened.wait();
            atomos_journal::event!(Info, &SAID, "{name}, on its thread");
            std::thread::scope(|scope| {
                scope
                    .spawn(inherited(|| {
                        atomos_journal::event!(
                            Debug,
                            fields = &[(NAMED, name)],
                            "on a thread it handed"
                        );
                    }))
                    .join()
                    .expect("said");
            });
            spoken.wait();
            (log.heard(), log.debug("on a thread it handed"))
        };
        let (one, other) = std::thread::scope(|scope| {
            let one = scope.spawn(|| listener("one"));
            let other = scope.spawn(|| listener("other"));
            opened.wait();
            atomos_journal::event!(Info, &SAID, "nobody's, on a thread handed no capture");
            spoken.wait();
            (
                one.join().expect("one heard"),
                other.join().expect("the other heard"),
            )
        });
        for (name, (heard, handed)) in [("one", one), ("other", other)] {
            assert_eq!(
                heard,
                [
                    (Priority::Info, format!("{name}, on its thread")),
                    (EVERY, "on a thread it handed".to_owned()),
                ]
            );
            assert_eq!(handed, [[("ATOMOS_NAMED".to_owned(), name.to_owned())]]);
        }
    }

    /// Verifies: REQ-OBSERVE-380. Technique: state-transition. Oracle:
    /// specification -- the order the lines were said in. A capture opened
    /// inside another hears what is said while it is held, and so does the
    /// enclosing one, which hears again alone once the inner one is
    /// dropped; the transitions are one thread's listener's -- outer,
    /// inner, outer again, none.
    #[test]
    fn a_capture_inside_another_hears_for_both_and_hands_the_listener_back() {
        let outer = listen();
        atomos_journal::event!(Info, &SAID, "before");
        let inner = listen();
        atomos_journal::event!(Info, &SAID, "inside");
        let inside = inner.heard();
        drop(inner);
        atomos_journal::event!(Info, &SAID, "after");
        let around = outer.heard();
        drop(outer);
        atomos_journal::event!(Info, &SAID, "heard by nobody");
        let said = |said: &str| (Priority::Info, said.to_owned());
        assert_eq!(inside, [said("inside")]);
        assert_eq!(around, [said("before"), said("inside"), said("after")]);
        let fresh = listen();
        atomos_journal::event!(Info, &SAID, "alone");
        assert_eq!(
            fresh.heard(),
            [said("alone")],
            "a fresh capture hears no earlier line"
        );
    }

    /// Verifies: REQ-OBSERVE-380. Technique: scenario. Oracle:
    /// specification -- both hear the line said there, and the outer one
    /// its own besides. A capture opened on a thread the listener was
    /// handed to, started with `inherited`, hears for the capture it was
    /// handed from as well.
    #[test]
    fn a_capture_on_a_handed_thread_hears_for_the_one_it_was_handed_from() {
        let outer = listen();
        atomos_journal::event!(Info, &SAID, "outside");
        let inside = std::thread::scope(|scope| {
            scope
                .spawn(inherited(|| {
                    let inner = listen();
                    atomos_journal::event!(Info, &SAID, "on the handed thread");
                    inner.heard()
                }))
                .join()
                .expect("heard")
        });
        let said = |said: &str| (Priority::Info, said.to_owned());
        assert_eq!(inside, [said("on the handed thread")]);
        assert_eq!(
            outer.heard(),
            [said("outside"), said("on the handed thread")]
        );
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]

        /// Verifies: REQ-OBSERVE-380. Technique: property. Oracle:
        /// specification -- the fields said, name for name and value for
        /// value. Each line's fields are kept by name, each value as it was
        /// said, in their order, beside the message, over generated sets of
        /// fields: any count, names a journal takes, values of any text.
        #[test]
        fn every_field_set_is_kept_by_name_with_its_value(
            fields in prop::collection::vec(("[A-Z][A-Z0-9_]{0,20}", any::<String>()), 0..8),
            message in any::<String>(),
        ) {
            const OWN: FieldName = FieldName::new("ATOMOS_");
            let named: Vec<(FieldName, &str)> = fields
                .iter()
                .map(|(name, value)| (FieldName::derived(&OWN, name), value.as_str()))
                .collect();
            let log = listen();
            atomos_journal::event!(Notice, &SAID, fields = &named, "{message}");
            let told = log.told();
            proptest::prop_assert_eq!(
                told,
                [Told::Said(Line {
                    priority: Priority::Notice,
                    identity: Some(&SAID),
                    text: message,
                    fields: fields
                        .into_iter()
                        .map(|(name, value)| (format!("ATOMOS_{name}"), value))
                        .collect(),
                    module: MODULE,
                })]
            );
        }
    }
}
