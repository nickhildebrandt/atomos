// SPDX-License-Identifier: Apache-2.0

//! The build side's events: what atomos's own code on a build host says
//! about the work it does -- an [`Entry`] at its [`Priority`], said to
//! whoever listens -- and the spans of that work, each begun and ended
//! (decision 0023 as amended 2026-12-28, decision 0256 §1). One entry for
//! the whole of atomos: a program inside an image says it to the journal
//! ([`crate::say`]), and the build side says it here, where a person's
//! display (`atomos-output`) or a test's capture (`atomos_testkit::heard`)
//! hears it; where nobody listens, nothing is made of it.
//!
//! **Said by its macros.** [`event!`](crate::event!) says a line at its
//! priority, an instance of a message of the catalogue
//! ([`crate::message`]), as every entry of atomos's is (decision 0256 as
//! amended 2026-12-25) -- the build's own in [`crate::message::build`] --,
//! its text written as `format!` writes one; at debug a line of no
//! catalogue's message, its text a constant and its facts its fields, as
//! every debug line of atomos's is (decision 0352); and [`span!`](crate::span!)
//! begins a span that ends where it is dropped. Each names the module that
//! says it, as `module_path!` names it, which a display shows beside the
//! line and a timeline beside the span. Whether anybody listens at the
//! priority is asked before anything is written: a line nobody hears costs
//! a read of the thread's own state and no text.
//!
//! **Heard by one listener per thread.** A [`Listener`] is the process's
//! ([`listen`]), set once, or a thread's own ([`listen_here`]) for as long
//! as its guard is held, in place of the process's on that thread -- the
//! newest guard still held, whatever order the guards end in. A thread
//! starts with none of its own; [`inherited`] hands a thread that
//! is started for a part of some work the listener of the thread that
//! starts it, so that a test hears what its code says on the threads that
//! code starts, and another test's lines never.
//!
//! **Who may listen.** Setting a listener is granted by `ci/owners.tsv` to
//! the command line's binding of its display (`atomos_cli::events`), and to
//! the test kit's capture, `atomos_testkit::heard`, the one way a test
//! hears its code (CONTRIBUTING §5d rule 43): Clippy refuses [`listen`] and
//! [`listen_here`] everywhere else by their paths, and [`here`], through
//! which a listener is told an entry by hand, everywhere but that capture;
//! this module hands a thread its starter's listener ([`inherited`]). A
//! line is said at one of four priorities -- an error, a notice,
//! information, what a fault needs ([`error`], [`notice`], [`info`],
//! [`debug`]) -- and a span at one of two ([`Span::info`],
//! [`Span::debug`]); never as a warning, which is an entry of the
//! catalogue, said at the end (decision 0042, §6a), and for which there is
//! no function and no word of the macros.
//!
//! **A thread torn down.** What the destructor of a thread-local value
//! says after the thread's own listeners are gone is heard by the
//! process's listener, at the priority it hears, or by nobody, and ends
//! nothing.

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::panic::Location;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use crate::Priority;
use crate::entry::{Entry, FieldName, Place};
use crate::field::{Field, Technical};

/// What a listener that hears every line answers [`Listener::hears`] with,
/// and what a test compares a debug line's priority with: debug, the least
/// urgent. A value to hear and to compare by, which says nothing: outside
/// this crate a debug priority is never written (decision 0352), and a line
/// of the build side at it is said by [`event!`](crate::event!)'s `Debug`
/// alone.
pub const EVERY: Priority = crate::DEBUG;

/// Whoever hears the build side's events: a person's display, a test's
/// capture. `Any`, so that a capture finds the capture of its own kind it is
/// opened inside ([`here`]).
pub trait Listener: std::any::Any + Send + Sync {
    /// The least urgent priority it hears: [`EVERY`] for every entry.
    /// Asked once, as it is set.
    fn hears(&self) -> Priority;

    /// `entry`, said by the module `module`, as `module_path!` names it.
    fn said(&self, entry: &Entry<'_>, module: &'static str);

    /// `span`, begun on this thread.
    fn begun(&self, span: &Span);

    /// `span`, ended: dropped where it was begun, or on the thread it was
    /// handed to.
    fn ended(&self, span: &Span);
}

/// A span: a piece of work, timed from when it is begun to when it is
/// dropped, by its name and the module that does it, told to the listener
/// that heard it begin ([`span!`](crate::span!)).
pub struct Span {
    /// What the work is: `resolve`, `sign`, `recipe`.
    name: &'static str,
    /// The module that does it.
    module: &'static str,
    /// How much it matters.
    priority: Priority,
    /// When it began.
    started: Instant,
    /// The listener that heard it begin, which hears it end.
    listener: Option<Arc<dyn Listener>>,
}

impl Span {
    /// The span `name` of `module`, at the priority of information, begun
    /// now: told to the listener of this thread where it hears it. What
    /// [`span!`](crate::span!) writes for `Info`.
    #[must_use = "a span ends where it is dropped"]
    pub fn info(name: &'static str, module: &'static str) -> Self {
        Self::begin(Priority::Info, name, module)
    }

    /// [`Span::info`], at the priority of what only whoever looks for a
    /// fault needs.
    #[must_use = "a span ends where it is dropped"]
    pub fn debug(name: &'static str, module: &'static str) -> Self {
        Self::begin(crate::DEBUG, name, module)
    }

    /// The span `name` of `module`, at `priority`, begun now.
    fn begin(priority: Priority, name: &'static str, module: &'static str) -> Self {
        let mut span = Self {
            name,
            module,
            priority,
            started: Instant::now(),
            listener: None,
        };
        if heard(priority)
            && let Some(listener) = listener()
        {
            listener.begun(&span);
            span.listener = Some(listener);
        }
        span
    }

    /// What the work is.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The module that does it.
    #[must_use]
    pub fn module(&self) -> &'static str {
        self.module
    }

    /// How much it matters.
    #[must_use]
    pub fn priority(&self) -> Priority {
        self.priority
    }

    /// When it began.
    #[must_use]
    pub fn started(&self) -> Instant {
        self.started
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        if let Some(listener) = self.listener.take() {
            listener.ended(self);
        }
    }
}

impl std::fmt::Debug for Span {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Span")
            .field("name", &self.name)
            .field("module", &self.module)
            .field("priority", &self.priority)
            .finish_non_exhaustive()
    }
}

/// The process's listener, where one was set.
static PROCESS: OnceLock<Arc<dyn Listener>> = OnceLock::new();

/// Who listens, in one word: its lowest byte what the process's listener
/// hears -- its least urgent priority's level and one, so that nothing is
/// heard while it is 0, before one is set -- and above it how many guards
/// of a thread's own listener are held ([`THREAD`] each), two on a thread
/// that set one inside another. A line at a level the word does not exceed
/// is heard by nobody, and while no thread has a listener, whether a line
/// is heard is the process's answer alone, read with this word and no
/// thread's own state: a line nobody hears costs one load and one
/// comparison.
static LISTENING: AtomicUsize = AtomicUsize::new(0);

/// What each guard of a thread's own listener adds to [`LISTENING`] while
/// it is held.
const THREAD: usize = 1 << 8;

thread_local! {
    /// The thread's own listeners, each with what it hears, as [`LISTENING`]
    /// counts the process's, the newest last: each set by [`listen_here`]
    /// and held by its guard, which takes that one off as it is dropped,
    /// whatever order the guards are dropped in. The newest is the thread's
    /// listener.
    static HERE: RefCell<Own> = const { RefCell::new(Own(Vec::new())) };

    /// What the thread's own listener hears, as [`LISTENING`] counts the
    /// process's; none where the thread has none, and the process's is
    /// asked. Kept beside [`HERE`], so that whether a line is heard is read
    /// from a cell, never a borrow.
    static HERE_HEARS: Cell<Option<u8>> = const { Cell::new(None) };
}

/// A thread's own listeners, each with what it hears, the newest last
/// ([`HERE`]). Dropped as the thread is torn down, it leaves the thread
/// none: what a later destructor says is asked of the process's listener
/// alone, at the priority that one hears.
struct Own(Vec<(Arc<dyn Listener>, u8)>);

impl Drop for Own {
    fn drop(&mut self) {
        // A cell with nothing to drop, which a thread being torn down
        // still has.
        HERE_HEARS.set(None);
    }
}

/// What `listener` hears, as [`LISTENING`] counts the process's.
fn hearing(listener: &dyn Listener) -> u8 {
    listener.hears().level() + 1
}

/// The listener of this thread: its own, or the process's.
fn listener() -> Option<Arc<dyn Listener>> {
    own().or_else(|| PROCESS.get().cloned())
}

/// This thread's own listener, where it has one: none where its listeners
/// are gone already, as the thread is torn down.
fn own() -> Option<Arc<dyn Listener>> {
    HERE.try_with(|here| {
        here.borrow()
            .0
            .last()
            .map(|(listener, _)| Arc::clone(listener))
    })
    .ok()
    .flatten()
}

/// This thread's own listener, where it has one: what a capture opened on
/// it hears for besides itself. Granted to that capture alone, and to this
/// module's tests (`ci/owners.tsv`): a listener told an entry by hand is
/// told what no function of this module says, a warning among it.
#[must_use]
pub fn here() -> Option<Arc<dyn Listener>> {
    own()
}

/// Whether an entry at `priority` said on this thread is heard: what
/// [`event!`](crate::event!) asks before it writes a line.
#[must_use]
#[inline]
pub fn heard(priority: Priority) -> bool {
    // Ordering: Relaxed -- a hint read on every line: the listeners are published by their OnceLock
    // and the thread's own state, and a word read late only hears or misses a line said as one is
    // set.
    let listening = LISTENING.load(Ordering::Relaxed);
    // Nobody listens at it: neither the process, nor any thread.
    if usize::from(priority.level()) >= listening {
        return false;
    }
    // No thread has a listener of its own: the process's answer.
    if listening < THREAD {
        return true;
    }
    let [process, ..] = listening.to_le_bytes();
    let own = HERE_HEARS.try_with(Cell::get).ok().flatten();
    priority.level() < own.unwrap_or(process)
}

/// Says `text`, an instance of `message`, with `fields` of its own, by the
/// module `module`, at the priority of an error, to the listener of this
/// thread, where it hears it. What [`event!`](crate::event!) writes for
/// `Error`: there is one such function for each priority the build side
/// says, and none for a warning.
#[track_caller]
pub fn error(
    message: &'static atomos_catalogue::Entry,
    text: &str,
    fields: &[(FieldName, &str)],
    module: &'static str,
) {
    said_with(Priority::Error, message, text, fields, module);
}

/// [`error`], at the priority of a notice.
#[track_caller]
pub fn notice(
    message: &'static atomos_catalogue::Entry,
    text: &str,
    fields: &[(FieldName, &str)],
    module: &'static str,
) {
    said_with(Priority::Notice, message, text, fields, module);
}

/// [`error`], at the priority of information.
#[track_caller]
pub fn info(
    message: &'static atomos_catalogue::Entry,
    text: &str,
    fields: &[(FieldName, &str)],
    module: &'static str,
) {
    said_with(Priority::Info, message, text, fields, module);
}

/// Says `text`, a debug line -- what only whoever looks for a fault needs
/// -- with `fields` of its own, by the module `module`, to the listener of
/// this thread, where it hears it. What [`event!`](crate::event!) writes
/// for `Debug`: a debug line is an instance of no catalogue's message, its
/// text a constant a reader finds it by and its facts its fields, each
/// technical as [`error`]'s (decision 0352).
#[track_caller]
pub fn debug(text: &'static str, fields: &[(FieldName, &str)], module: &'static str) {
    let fields = technical(fields);
    said(
        &Entry {
            priority: crate::DEBUG,
            message: text,
            identity: None,
            fields: &fields,
            place: Place::Source(Location::caller()),
            audit: false,
        },
        module,
    );
}

/// Says `text`, an instance of `message`, at `priority`, with `fields` of
/// its own, by the module `module`, to the listener of this thread, where
/// it hears it. Each field is technical (decision 0352's classes): the
/// build side says its lines on a build host to its display and its
/// test's capture -- a step, a cause, a file of the work -- never to a
/// machine's journal, where a person's detail would be pseudonymised.
#[track_caller]
fn said_with(
    priority: Priority,
    message: &'static atomos_catalogue::Entry,
    text: &str,
    fields: &[(FieldName, &str)],
    module: &'static str,
) {
    let fields = technical(fields);
    said(&Entry::new(priority, message, text).with(&fields), module);
}

/// `fields`, each of the technical class: what the build side's lines are
/// said with.
fn technical(fields: &[(FieldName, &str)]) -> Vec<Field> {
    fields
        .iter()
        .map(|(name, value)| Field::new(name.clone(), &Technical(value)))
        .collect()
}

/// Whether a line at debug said on this thread is heard: what
/// [`event!`](crate::event!) asks for its `Debug`, which names no priority
/// at its caller, where a debug priority is never written (decision 0352).
#[doc(hidden)]
#[must_use]
#[inline]
pub fn debug_heard() -> bool {
    heard(crate::DEBUG)
}

/// Says `entry`, said by the module `module`, to the listener of this
/// thread, where it hears the entry's priority.
fn said(entry: &Entry<'_>, module: &'static str) {
    if heard(entry.priority)
        && let Some(listener) = listener()
    {
        listener.said(entry, module);
    }
}

/// Makes `listener` the process's: every thread that has none of its own
/// tells it what is said there, from now on. Once: false where the process
/// has one already, which is kept -- a test starts several commands in one
/// process, and the first display listens for all.
pub fn listen(listener: Arc<dyn Listener>) -> bool {
    let hears = hearing(listener.as_ref());
    let set = PROCESS.set(listener).is_ok();
    if set {
        // Ordering: Relaxed -- the listener is published by its OnceLock; the word only tells a
        // line whether to look.
        LISTENING.fetch_or(usize::from(hears), Ordering::Relaxed);
    }
    set
}

/// Makes `listener` this thread's own, in place of the process's or the one
/// before it, until the answer is dropped, which takes it off again.
#[must_use = "a thread's listener hears only while its guard is held"]
pub fn listen_here(listener: Arc<dyn Listener>) -> Here {
    let hears = hearing(listener.as_ref());
    // A thread whose listeners are gone, as it is torn down, keeps none.
    let _ = HERE.try_with(|here| {
        here.borrow_mut().0.push((Arc::clone(&listener), hears));
        HERE_HEARS.set(Some(hears));
    });
    // Ordering: Relaxed -- a count read as a hint; the guard's listener is its thread's own, read
    // on that thread.
    LISTENING.fetch_add(THREAD, Ordering::Relaxed);
    Here {
        listener,
        _thread: PhantomData,
    }
}

/// A thread's own listener, held: dropped, it takes that listener off the
/// thread's, which is then the newest still held, or the process's --
/// whatever order the guards of one thread are dropped in --, on the
/// thread that set it, and on no other, since it is not `Send`.
pub struct Here {
    /// The listener it set.
    listener: Arc<dyn Listener>,
    /// Dropped on the thread that set it: a `MutexGuard` is not `Send`.
    _thread: PhantomData<std::sync::MutexGuard<'static, ()>>,
}

impl Drop for Here {
    fn drop(&mut self) {
        // The newest of the listener it set, which is the one it set: a
        // listener set twice is the same either way. Dropped after the
        // borrow ends, so that a listener whose end says a line is asked
        // nothing while the thread's are being changed.
        let taken = HERE.try_with(|here| {
            let Own(here) = &mut *here.borrow_mut();
            let at = here
                .iter()
                .rposition(|(listener, _)| Arc::ptr_eq(listener, &self.listener));
            let taken = at.map(|at| here.remove(at));
            HERE_HEARS.set(here.last().map(|(_, hears)| *hears));
            taken
        });
        drop(taken);
        // Ordering: Relaxed -- a count read as a hint; the guard's listener is its thread's own,
        // read on that thread.
        LISTENING.fetch_sub(THREAD, Ordering::Relaxed);
    }
}

impl std::fmt::Debug for Here {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Here").finish_non_exhaustive()
    }
}

/// `work`, for a thread this one starts: told to this thread's own
/// listener, where it has one, as what is said here is -- the one way a
/// thread started for a part of some work says where its starter does.
#[expect(
    clippy::disallowed_methods,
    reason = "the one way a thread is handed its starter's listener, for the work it does for it (CONTRIBUTING.md §5d rule 43)"
)]
pub fn inherited<R>(work: impl FnOnce() -> R) -> impl FnOnce() -> R {
    let listener = own();
    move || match listener {
        Some(listener) => {
            let _here = listen_here(listener);
            work()
        }
        None => work(),
    }
}

/// Says a line of the build side at a priority, an instance of a message
/// of the catalogue ([`crate::message`]), to whoever listens on this thread
/// ([`event`](mod@crate::event)): its text written as `format!` writes one,
/// with `fields =` before it fields of its own. Nothing is written where
/// nobody hears the priority. The priority is named by its word: `Error`,
/// `Notice`, `Info` or `Debug`; the message by a reference to its static.
/// At `Debug` there is no message: a debug line's text is a constant
/// (`&'static str`) a reader finds it by, never formatted, and what it
/// says of the work is in its fields, made only where somebody hears it
/// (decision 0352). There is no warning: a warning of atomos's is an entry of the configuration's
/// catalogue, said at the end (decision 0042, §6a), and `Warning` is no
/// word this takes.
///
/// ```
/// use atomos_journal::message::build::{IMAGE_FILES_WRITTEN, PLAN_COUNTED};
///
/// let (count, programs) = (3, 1);
/// atomos_journal::event!(
///     Info,
///     &PLAN_COUNTED,
///     "the plan: {count} step(s), {programs} of them running a program"
/// );
/// const FILE: atomos_journal::entry::FieldName =
///     atomos_journal::entry::FieldName::new("ATOMOS_FILE");
/// atomos_journal::event!(Info, &IMAGE_FILES_WRITTEN, fields = &[(FILE, "a.img")], "wrote a.img");
/// ```
///
/// A notice is said where it happens:
///
/// ```
/// atomos_journal::event!(Notice, &atomos_journal::message::build::FILE_ATTRIBUTE_LEFT_OUT, "said where it happens");
/// ```
///
/// and a warning is not:
///
/// ```compile_fail
/// atomos_journal::event!(Warning, &atomos_journal::message::build::FILE_ATTRIBUTE_LEFT_OUT, "said where it happens");
/// ```
///
/// nor a line of no message:
///
/// ```compile_fail
/// atomos_journal::event!(Notice, "said where it happens");
/// ```
///
/// A debug line is a constant text, with its facts in fields:
///
/// ```
/// const STEP: atomos_journal::entry::FieldName =
///     atomos_journal::entry::FieldName::new("ATOMOS_STEP");
/// atomos_journal::event!(Debug, fields = &[(STEP, "apt")], "a step found");
/// atomos_journal::event!(Debug, "said where it happens");
/// ```
///
/// and never an instance of a catalogue's message:
///
/// ```compile_fail
/// atomos_journal::event!(Debug, &atomos_journal::message::build::FILE_ATTRIBUTE_LEFT_OUT, "said where it happens");
/// ```
///
/// nor a text with values formatted into it:
///
/// ```compile_fail
/// atomos_journal::event!(Debug, "said where it happens: {}", "apt");
/// ```
#[macro_export]
macro_rules! event {
    (Error, $($said:tt)+) => {
        $crate::event!(@ error, $crate::event::heard($crate::Priority::Error), $($said)+)
    };
    (Notice, $($said:tt)+) => {
        $crate::event!(@ notice, $crate::event::heard($crate::Priority::Notice), $($said)+)
    };
    (Info, $($said:tt)+) => {
        $crate::event!(@ info, $crate::event::heard($crate::Priority::Info), $($said)+)
    };
    (Debug, fields = $fields:expr, $text:expr) => {{
        if $crate::event::debug_heard() {
            $crate::event::debug($text, $fields, ::std::module_path!());
        }
    }};
    (Debug, $text:expr) => {{
        if $crate::event::debug_heard() {
            $crate::event::debug($text, &[], ::std::module_path!());
        }
    }};
    (@ $say:ident, $heard:expr, $message:expr, fields = $fields:expr, $($words:tt)+) => {{
        if $heard {
            $crate::event::$say(
                $message,
                &::std::format!($($words)+),
                $fields,
                ::std::module_path!(),
            );
        }
    }};
    (@ $say:ident, $heard:expr, $message:expr, $($words:tt)+) => {{
        if $heard {
            $crate::event::$say(
                $message,
                &::std::format!($($words)+),
                &[],
                ::std::module_path!(),
            );
        }
    }};
}

/// Begins a span of the build side's work, named by a literal, at a
/// priority named by its word, `Info` or `Debug`
/// ([`event::Span`](crate::event::Span)): it ends where it is dropped.
///
/// ```
/// let _signing = atomos_journal::span!(Info, "sign");
/// ```
#[macro_export]
macro_rules! span {
    (Info, $name:literal) => {
        $crate::event::Span::info($name, ::std::module_path!())
    };
    (Debug, $name:literal) => {
        $crate::event::Span::debug($name, ::std::module_path!())
    };
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the event module's own tests set a thread's listener, which they hold"
)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use super::{Listener, Span, heard, inherited, listen_here, said};
    use crate::Priority;
    use crate::entry::{Entry, FieldName, Place};

    /// The message the tests' lines are instances of.
    static SAID: atomos_catalogue::Entry = atomos_catalogue::Entry {
        id: "said-by-a-test",
        category: atomos_catalogue::Category::Build,
        kind: atomos_catalogue::Kind::Information,
        known: atomos_catalogue::Known::Operation,
        subject: None,
        title: "A test said a line",
        impact: None,
        check: None,
        message_id: Some(atomos_catalogue::journal::MessageId::new(
            0x0b1f_5c62_2f0e_4a8e_9d0d_63c2_5f3b_7a11,
        )),
        logged: Some(&atomos_catalogue::journal::Logged {
            explanation: "A line the event module's own tests say.",
            remedy: "Nothing.",
            finding: None,
        }),
    };

    /// What a listener of the test's own was told, one word each: `said`
    /// with the priority's word, the module and the message, `begun` and
    /// `ended` with the span's name, module and priority's word.
    #[derive(Default)]
    struct Told(Mutex<Vec<String>>);

    /// A listener that keeps what it is told, at `hears`.
    struct Keeping {
        hears: Priority,
        told: Arc<Told>,
    }

    impl Told {
        fn keep(&self, told: String) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(told);
        }

        fn taken(&self) -> Vec<String> {
            std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
        }
    }

    impl Listener for Keeping {
        fn hears(&self) -> Priority {
            self.hears
        }

        fn said(&self, entry: &Entry<'_>, module: &'static str) {
            self.told.keep(format!(
                "said {} {module} {:?}",
                entry.priority.word(),
                entry.message,
            ));
        }

        fn begun(&self, span: &Span) {
            self.told.keep(format!(
                "begun {} {} {}",
                span.name(),
                span.module(),
                span.priority().word()
            ));
        }

        fn ended(&self, span: &Span) {
            assert!(span.started() <= std::time::Instant::now());
            self.told.keep(format!("ended {}", span.name()));
        }
    }

    /// A listener of the test's own at `hears`, set on this thread.
    fn kept(hears: Priority) -> (Arc<Told>, super::Here) {
        let told = Arc::new(Told::default());
        let here = listen_here(Arc::new(Keeping {
            hears,
            told: Arc::clone(&told),
        }));
        (told, here)
    }

    /// A value that counts how often it was written: a line nobody hears
    /// writes nothing.
    struct Counted<'a>(&'a std::sync::atomic::AtomicUsize);

    impl std::fmt::Display for Counted<'_> {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            // Ordering: Relaxed -- a count the test reads on its own thread once the writes are
            // done.
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            formatter.write_str("counted")
        }
    }

    const MODULE: &str = module_path!();

    /// Verifies: REQ-OBSERVE-376. Technique: partition. Oracle: specification
    /// -- what the listener was told, in order, and how often the unheard
    /// value was written: never. A listener hears what is said at its
    /// priority and more urgent ones, by the module that said it, and
    /// nothing quieter; the classes are a line's priority against the
    /// listener's (above, at, below); a debug line's fields, like a text's
    /// values, are made only where it is heard.
    #[test]
    fn a_listener_hears_its_priority_and_louder_and_nothing_quieter_is_written() {
        const QUIET: FieldName = FieldName::new("ATOMOS_QUIET");
        let written = std::sync::atomic::AtomicUsize::new(0);
        let (told, here) = kept(Priority::Info);
        assert!(heard(Priority::Error) && heard(Priority::Info) && !heard(crate::DEBUG));
        crate::event!(Error, &SAID, "failed: {}", Counted(&written));
        crate::event!(Info, &SAID, "the plan: {} step(s)", 3);
        crate::event!(
            Debug,
            fields = &[(QUIET, Counted(&written).to_string().as_str())],
            "quiet"
        );
        drop(here);
        assert_eq!(
            told.taken(),
            [
                format!("said err {MODULE} \"failed: counted\""),
                format!("said info {MODULE} \"the plan: 3 step(s)\""),
            ]
        );
        assert_eq!(
            // Ordering: Relaxed -- a count written on this thread alone.
            written.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the line nobody hears is never written"
        );
    }

    /// Verifies: REQ-OBSERVE-376. Technique: partition. Oracle: specification
    /// -- the entry compared whole: its message, its text, its fields and
    /// its place. A line reaches the listener as the instance of its
    /// message, with its text and its own fields, said at the line of the
    /// macro's caller, and a debug line as an instance of none, its text
    /// the constant it was said with (decision 0352); the classes are a
    /// debug line with fields, a line of a message written with fields,
    /// and an entry said whole without.
    #[test]
    fn a_line_reaches_the_listener_as_its_message_its_text_and_its_fields() {
        /// An entry's message by name, its text, its fields by name, and the
        /// line it was said at.
        type Kept = (
            Option<&'static str>,
            String,
            Vec<(String, String)>,
            Option<u32>,
        );
        struct Whole(Arc<Mutex<Vec<Kept>>>);
        const STEP: FieldName = FieldName::new("ATOMOS_STEP");
        impl Listener for Whole {
            fn hears(&self) -> Priority {
                super::EVERY
            }
            fn said(&self, entry: &Entry<'_>, _: &'static str) {
                self.0.lock().unwrap_or_else(PoisonError::into_inner).push((
                    entry.identity.map(|message| message.id),
                    entry.message.to_owned(),
                    entry
                        .fields
                        .iter()
                        .map(|field| (field.name().word().to_owned(), field.value().to_owned()))
                        .collect(),
                    match entry.place {
                        Place::Source(location) => Some(location.line()),
                        Place::Library(_) => None,
                    },
                ));
            }
            fn begun(&self, _: &Span) {}
            fn ended(&self, _: &Span) {}
        }
        let kept = Arc::new(Mutex::new(Vec::new()));
        let here = listen_here(Arc::new(Whole(Arc::clone(&kept))));
        let line = line!();
        crate::event!(Debug, fields = &[(STEP, "dpkg")], "a \x1b[2J line");
        crate::event!(Info, &SAID, fields = &[(STEP, "apt")], "with a {}", "field");
        said(&Entry::new(crate::DEBUG, &SAID, "said whole"), MODULE);
        drop(crate::span!(Info, "no line"));
        drop(here);
        assert_eq!(
            *kept.lock().unwrap_or_else(PoisonError::into_inner),
            [
                (
                    None,
                    "a \x1b[2J line".to_owned(),
                    vec![("ATOMOS_STEP".to_owned(), "dpkg".to_owned())],
                    Some(line + 1)
                ),
                (
                    Some("said-by-a-test"),
                    "with a field".to_owned(),
                    vec![("ATOMOS_STEP".to_owned(), "apt".to_owned())],
                    Some(line + 2)
                ),
                (
                    Some("said-by-a-test"),
                    "said whole".to_owned(),
                    Vec::new(),
                    Some(line + 3)
                ),
            ]
        );
    }

    /// Verifies: REQ-OBSERVE-377. Technique: state-transition. Oracle:
    /// specification -- the order of what was told. A span is told as it
    /// begins and as it ends, by its name, its module and its priority,
    /// nested spans in the order they begin and end, lines inside them
    /// between; a span quieter than the listener is not told.
    #[test]
    fn nested_spans_are_told_as_they_begin_and_end_around_their_lines() {
        let (told, here) = kept(Priority::Info);
        {
            let _outer = crate::span!(Info, "build");
            {
                let _inner = crate::span!(Info, "sign");
                crate::event!(Info, &SAID, "signed");
                let _quiet = crate::span!(Debug, "quiet");
            }
        }
        drop(here);
        assert_eq!(
            told.taken(),
            [
                format!("begun build {MODULE} info"),
                format!("begun sign {MODULE} info"),
                format!("said info {MODULE} \"signed\""),
                "ended sign".to_owned(),
                "ended build".to_owned(),
            ]
        );
        let span = crate::span!(Info, "unheard");
        assert_eq!(
            format!("{span:?}"),
            format!("Span {{ name: \"unheard\", module: {MODULE:?}, priority: Info, .. }}")
        );
    }

    /// Verifies: REQ-OBSERVE-378. Technique: state-transition. Oracle:
    /// specification -- what each was told. A thread's own listener hears
    /// what is said there and on the threads its work is handed to, and
    /// nothing said on another; one set inside another hears in its place
    /// until it is dropped, which gives the one before back; with none,
    /// nothing is heard. The transitions are one thread's listener's --
    /// none, outer, inner, outer, none -- and a thread handed the work
    /// against one that is not.
    #[test]
    fn a_thread_s_listener_hears_its_thread_and_what_it_hands_and_gives_the_one_before_back() {
        assert!(
            !heard(Priority::Emergency),
            "nobody listens on a new thread"
        );
        crate::event!(Info, &SAID, "heard by nobody");
        super::info(&SAID, "said past the macro, to nobody", &[], MODULE);
        let (outer, outer_here) = kept(crate::DEBUG);
        crate::event!(Debug, "before");
        let (inner, inner_here) = kept(crate::DEBUG);
        std::thread::scope(|scope| {
            scope
                .spawn(inherited(|| crate::event!(Info, &SAID, "handed")))
                .join()
                .expect("said");
            scope
                .spawn(|| crate::event!(Info, &SAID, "not handed"))
                .join()
                .expect("said");
        });
        drop(inner_here);
        crate::event!(Debug, "after");
        drop(outer_here);
        crate::event!(Info, &SAID, "heard by nobody again");
        std::thread::spawn(inherited(|| {
            assert!(
                !heard(Priority::Emergency),
                "nothing handed: nobody listens"
            );
        }))
        .join()
        .expect("asked");
        assert_eq!(inner.taken(), [format!("said info {MODULE} \"handed\"")]);
        assert_eq!(
            outer.taken(),
            [
                format!("said debug {MODULE} \"before\""),
                format!("said debug {MODULE} \"after\""),
            ]
        );
        assert_eq!(format!("{:?}", kept(Priority::Info).1), "Here { .. }");
    }

    /// Verifies: REQ-OBSERVE-378. Technique: state-transition. Oracle:
    /// specification -- what each was told. Guards of one thread dropped in
    /// the order they were made, not its reverse: the first dropped takes
    /// its own listener off and no other, so the later one hears on; the
    /// last dropped leaves the thread none of its own. The transitions are
    /// none, first, second over first, second alone, none.
    #[test]
    fn a_guard_dropped_out_of_order_takes_its_own_listener_off_and_no_other() {
        let (first, first_here) = kept(crate::DEBUG);
        let (second, second_here) = kept(crate::DEBUG);
        drop(first_here);
        assert!(super::here().is_some(), "the second hears on");
        crate::event!(Info, &SAID, "after the first");
        drop(second_here);
        crate::event!(Info, &SAID, "after both");
        assert!(super::here().is_none(), "none of the thread's own is left");
        assert!(!heard(Priority::Emergency));
        assert_eq!(first.taken(), Vec::<String>::new());
        assert_eq!(
            second.taken(),
            [format!("said info {MODULE} \"after the first\"")]
        );
    }

    /// A value of a thread's own whose end says a line, begins and ends a
    /// span and gives up a listener of the thread's it holds, as a value
    /// dropped as the thread is torn down may.
    struct Ending(Option<(Arc<Told>, super::Here)>);

    impl Drop for Ending {
        fn drop(&mut self) {
            crate::event!(Info, &SAID, "said as the thread ends");
            drop(crate::span!(Info, "ended as the thread ends"));
            drop(self.0.take());
        }
    }

    std::thread_local! {
        /// An [`Ending`] made before the thread's listeners are.
        static BEFORE: std::cell::RefCell<Ending> = const { std::cell::RefCell::new(Ending(None)) };
        /// An [`Ending`] made after them.
        static AFTER: std::cell::RefCell<Ending> = const { std::cell::RefCell::new(Ending(None)) };
    }

    /// Verifies: REQ-OBSERVE-376. Technique: state-transition. Oracle:
    /// specification -- the process lives on: a thread-local value whose
    /// destructor panics aborts it. Two values of the thread's own, one made
    /// before the thread's listeners and one after, say a line, begin and
    /// end a span and drop a listener's guard as the thread ends; values of
    /// a thread are torn down in an order of their making or its reverse,
    /// so one of the two ends after the thread's listeners are gone, and is
    /// heard by the process's listener -- none here -- or by nobody.
    #[test]
    fn a_line_said_as_a_thread_is_torn_down_ends_nothing() {
        std::thread::spawn(|| {
            BEFORE.with(|ending| ending.borrow_mut().0 = None);
            let listening = kept(crate::DEBUG);
            BEFORE.with(|ending| ending.borrow_mut().0 = Some(listening));
            AFTER.with(|ending| ending.borrow_mut().0 = Some(kept(crate::DEBUG)));
        })
        .join()
        .expect("ended");
    }

    /// The doc test of a notice, the one of a warning and the one of a line
    /// of no message, each its line; and the debug line of no message, the
    /// one of a debug line of the catalogue's and the one of a debug text
    /// formatted, each its line.
    fn examples() -> ((String, String, String), (String, String, String)) {
        let source = include_str!("event.rs");
        let block = |opening: &str, after: &str| -> String {
            source
                .lines()
                .skip_while(|line| *line != after)
                .skip_while(|line| *line != opening)
                .nth(1)
                .unwrap_or_default()
                .to_owned()
        };
        let last = |opening: &str, after: &str| -> String {
            source
                .lines()
                .skip_while(|line| *line != after)
                .skip_while(|line| *line != opening)
                .skip(1)
                .take_while(|line| *line != "/// ```")
                .last()
                .unwrap_or_default()
                .to_owned()
        };
        (
            (
                block("/// ```", "/// A notice is said where it happens:"),
                block("/// ```compile_fail", "/// and a warning is not:"),
                block("/// ```compile_fail", "/// nor a line of no message:"),
            ),
            (
                last(
                    "/// ```",
                    "/// A debug line is a constant text, with its facts in fields:",
                ),
                block(
                    "/// ```compile_fail",
                    "/// and never an instance of a catalogue's message:",
                ),
                block(
                    "/// ```compile_fail",
                    "/// nor a text with values formatted into it:",
                ),
            ),
        )
    }

    /// Verifies: REQ-OBSERVE-379. Technique: syntax. Oracle: specification
    /// -- each example the compiler refuses is the one it takes but for the
    /// word `Warning`, or but for the message, so that it fails for that
    /// and never for a slip of its own; and the twin's line is said.
    #[test]
    fn a_warning_and_a_line_of_no_message_are_refused_where_the_same_notice_is_said() {
        const LEFT_OUT: &str = "&atomos_journal::message::build::FILE_ATTRIBUTE_LEFT_OUT, ";
        let ((notice, warning, unidentified), _) = examples();
        assert_eq!(
            notice,
            format!("/// atomos_journal::event!(Notice, {LEFT_OUT}\"said where it happens\");")
        );
        assert_eq!(warning.replace("Warning", "Notice"), notice);
        assert_eq!(
            unidentified.replace("(Notice, ", &format!("(Notice, {LEFT_OUT}")),
            notice
        );
        let (told, here) = kept(Priority::Notice);
        crate::event!(
            Notice,
            &crate::message::build::FILE_ATTRIBUTE_LEFT_OUT,
            "said where it happens"
        );
        drop(here);
        assert_eq!(
            told.taken(),
            [format!("said notice {MODULE} \"said where it happens\"")]
        );
    }

    /// Verifies: REQ-OBSERVE-379. Technique: syntax. Oracle: specification
    /// -- each debug example the compiler refuses is the one it takes but
    /// for a catalogue's message, or but for values formatted into its
    /// text, so that it fails for that and never for a slip of its own; and
    /// the twin's line is said, an instance of no message (decision 0352).
    #[test]
    fn a_debug_line_of_a_message_or_of_a_formatted_text_is_refused_where_its_constant_is_said() {
        const LEFT_OUT: &str = "&atomos_journal::message::build::FILE_ATTRIBUTE_LEFT_OUT, ";
        let (_, (debug, of_a_message, formatted)) = examples();
        assert_eq!(
            debug,
            "/// atomos_journal::event!(Debug, \"said where it happens\");"
        );
        assert_eq!(
            of_a_message.replace(LEFT_OUT, ""),
            debug,
            "the same line but for the message"
        );
        assert_ne!(of_a_message, debug);
        assert_eq!(
            formatted.replace(": {}\", \"apt\"", "\""),
            debug,
            "the same line but for the values"
        );
        assert_ne!(formatted, debug);
        let (told, here) = kept(crate::DEBUG);
        crate::event!(Debug, "said where it happens");
        drop(here);
        assert_eq!(
            told.taken(),
            [format!("said debug {MODULE} \"said where it happens\"")]
        );
    }
}
