// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/event.rs`; its unused kind cut, its signal 64
//! mended and its items documented.
//!
//! Events and their handlers: the functions a person defines with
//! `--on-signal`, `--on-variable`, `--on-process-exit`, `--on-job-exit` and
//! `--on-event`, and the firing of each when its event happens.
//!
//! A signal handler marks a signal as pending and nothing else (it may not
//! allocate or take a lock); the pending signals are fired later, with the
//! other events, by [`fire_delayed`]. An event fired while events are
//! blocked (`block`) waits until they are not.

use std::mem::Discriminant;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use atomos_aosh_common::{ScopeGuard, escape};
use atomos_aosh_widestring::str2wcstring;

use crate::{
    flogf,
    io::{IoChain, IoStreams},
    job_group::MaybeJobId,
    parser::{Block, Parser},
    prelude::*,
    proc::{InternalJobId, Pid},
    reader::reader_update_termsize,
    signal::{RawSignal, signal_check_cancel, signal_handle},
};

/// What an event handler waits for, and what an event is: the kinds of
/// event and the value that tells two of a kind apart.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventDescription {
    /// A signal arrived.
    Signal {
        /// The signal.
        signal: RawSignal,
    },
    /// A variable was set or erased.
    Variable {
        /// The variable's name.
        name: WString,
    },
    /// A process ended.
    ProcessExit {
        /// The process; a handler with none is called for every process.
        pid: Option<Pid>,
    },
    /// A job ended.
    JobExit {
        /// The job's process group as the handler was asked for it; a
        /// handler with none is called for every job.
        pid: Option<Pid>,
        /// The job a handler with a `pid` is called for.
        internal_job_id: InternalJobId,
    },
    /// A job ended, for the handlers its command substitution's caller
    /// defined (`--on-job-exit caller`).
    CallerExit {
        /// The job of the caller.
        caller_id: InternalJobId,
    },
    /// An event `emit` names.
    Generic {
        /// The event's name.
        param: WString,
    },
}

impl EventDescription {
    /// The name or variable an event of a kind with one is about.
    fn str_param1(&self) -> Option<&wstr> {
        match self {
            EventDescription::Signal { .. }
            | EventDescription::ProcessExit { .. }
            | EventDescription::JobExit { .. }
            | EventDescription::CallerExit { .. } => None,
            EventDescription::Variable { name } => Some(name),
            EventDescription::Generic { param } => Some(param),
        }
    }

    /// The kind's name, as `functions --handlers` shows and filters it.
    fn name(&self) -> &'static wstr {
        match self {
            EventDescription::Signal { .. } => L!("signal"),
            EventDescription::Variable { .. } => L!("variable"),
            EventDescription::ProcessExit { .. } => L!("process-exit"),
            EventDescription::JobExit { .. } => L!("job-exit"),
            EventDescription::CallerExit { .. } => L!("caller-exit"),
            EventDescription::Generic { .. } => L!("generic"),
        }
    }

    /// Whether `functions --handlers-type filter` shows a handler of this
    /// kind: every kind for an empty filter, the three kinds of an end for
    /// `exit`, and otherwise the kind named.
    fn matches_filter(&self, filter: &wstr) -> bool {
        if filter.is_empty() {
            return true;
        }
        match self {
            EventDescription::ProcessExit { .. }
            | EventDescription::JobExit { .. }
            | EventDescription::CallerExit { .. }
                if filter == "exit" =>
            {
                true
            }
            _ => filter == self.name(),
        }
    }
}

/// A function waiting for an event: what `function --on-...` defines.
#[derive(Debug)]
pub struct EventHandler {
    /// The event it waits for.
    pub desc: EventDescription,
    /// The function to call.
    pub function_name: WString,
    /// Set once the handler is taken out of the list of handlers; never
    /// cleared.
    pub removed: AtomicBool,
    /// Set once the handler was called.
    pub fired: AtomicBool,
}

impl EventHandler {
    /// A handler calling the function `name` (none: no name) on the event
    /// `desc`.
    #[must_use]
    pub fn new(desc: EventDescription, name: Option<WString>) -> Self {
        Self {
            desc,
            function_name: name.unwrap_or_default(),
            removed: AtomicBool::new(false),
            fired: AtomicBool::new(false),
        }
    }

    /// Whether the handler is called once at most: the end of one process
    /// or job, and the caller's job.
    fn is_one_shot(&self) -> bool {
        match self.desc {
            EventDescription::ProcessExit { pid } | EventDescription::JobExit { pid, .. } => {
                pid.is_some()
            }
            EventDescription::CallerExit { .. } => true,
            EventDescription::Signal { .. }
            | EventDescription::Variable { .. }
            | EventDescription::Generic { .. } => false,
        }
    }

    /// Whether the handler is called for `event`.
    fn matches(&self, event: &Event) -> bool {
        match (&self.desc, &event.desc) {
            (
                EventDescription::Signal { signal },
                EventDescription::Signal { signal: ev_signal },
            ) => signal == ev_signal,
            (EventDescription::Variable { name }, EventDescription::Variable { name: ev_name }) => {
                name == ev_name
            }
            (
                EventDescription::ProcessExit { pid },
                EventDescription::ProcessExit { pid: ev_pid },
            ) => pid.is_none() || pid == ev_pid,
            (
                EventDescription::JobExit {
                    pid,
                    internal_job_id,
                },
                EventDescription::JobExit {
                    internal_job_id: ev_internal_job_id,
                    ..
                },
            ) => pid.is_none() || internal_job_id == ev_internal_job_id,
            (
                EventDescription::CallerExit { caller_id },
                EventDescription::CallerExit {
                    caller_id: ev_caller_id,
                },
            ) => caller_id == ev_caller_id,
            (
                EventDescription::Generic { param },
                EventDescription::Generic { param: ev_param },
            ) => param == ev_param,
            (_, _) => false,
        }
    }
}

/// The handlers, shared with the firings that call them.
type EventHandlerList = Vec<Arc<EventHandler>>;

/// An event that happened, with the arguments its handlers are called
/// with.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// What happened.
    desc: EventDescription,
    /// The handlers' arguments.
    arguments: Vec<WString>,
}

impl Event {
    /// The event `emit desc` names, with no arguments.
    #[must_use]
    pub fn generic(desc: WString) -> Self {
        Self {
            desc: EventDescription::Generic { param: desc },
            arguments: vec![],
        }
    }

    /// The variable `name` was erased: `VARIABLE ERASE name`.
    #[must_use]
    pub fn variable_erase(name: WString) -> Self {
        Self {
            desc: EventDescription::Variable { name: name.clone() },
            arguments: vec!["VARIABLE".into(), "ERASE".into(), name],
        }
    }

    /// The variable `name` was set: `VARIABLE SET name`.
    #[must_use]
    pub fn variable_set(name: WString) -> Self {
        Self {
            desc: EventDescription::Variable { name: name.clone() },
            arguments: vec!["VARIABLE".into(), "SET".into(), name],
        }
    }

    /// The process `pid` ended with `status`: `PROCESS_EXIT pid status`.
    #[must_use]
    pub fn process_exit(pid: Pid, status: i32) -> Self {
        Self {
            desc: EventDescription::ProcessExit { pid: Some(pid) },
            arguments: vec![
                "PROCESS_EXIT".into(),
                pid.to_string().into(),
                status.to_string().into(),
            ],
        }
    }

    /// The job `jid` of the process group `pgid` ended: `JOB_EXIT pgid 0`
    /// (the 0 historical).
    #[must_use]
    pub fn job_exit(pgid: Pid, jid: InternalJobId) -> Self {
        Self {
            desc: EventDescription::JobExit {
                pid: Some(pgid),
                internal_job_id: jid,
            },
            arguments: vec!["JOB_EXIT".into(), pgid.to_string().into(), "0".into()],
        }
    }

    /// The job of a command substitution's caller ended: `JOB_EXIT job_id
    /// 0` (the 0 historical).
    #[must_use]
    pub fn caller_exit(internal_job_id: InternalJobId, job_id: MaybeJobId) -> Self {
        Self {
            desc: EventDescription::CallerExit {
                caller_id: internal_job_id,
            },
            arguments: vec!["JOB_EXIT".into(), job_id.to_wstring(), "0".into()],
        }
    }
}

/// Whether events are blocked in `parser`: by a block of its stack, or
/// globally (`block --global`).
fn events_blocked(parser: &Parser) -> bool {
    parser.blocks_iter_rev().any(|block| block.event_blocks) || parser.global_event_blocks != 0
}

/// The signals tracked: every number a handler may wait for, 1 to 64
/// (Linux's `SIGRTMAX`), signal `n` in slot `n - 1`. fish 4.10.0 tracked 0
/// to 63, so that a handler of signal 64, which `function --on-signal`
/// accepts, never ran.
const SIGNAL_COUNT: usize = 64;

/// The slot of the signal `sig` in the tables, if it is one of 1 to 64.
fn slot(sig: libc::c_int) -> Option<usize> {
    usize::try_from(sig)
        .ok()
        .and_then(|number| number.checked_sub(1))
        .filter(|index| *index < SIGNAL_COUNT)
}

/// The signals that arrived and are not fired yet, written by the signal
/// handler.
struct PendingSignals {
    /// Raised each time a signal arrives.
    counter: AtomicU32,
    /// Whether each signal arrived.
    received: [AtomicBool; SIGNAL_COUNT],
    /// The counter as [`Self::acquire_pending`] saw it last; never touched
    /// by the signal handler.
    last_counter: Mutex<u32>,
}

impl PendingSignals {
    /// Marks `sig` as arrived. Called from the signal handler, one at a
    /// time; two arrivals of a signal before they are fired are one.
    fn mark(&self, sig: libc::c_int) {
        if let Some(received) = slot(sig).and_then(|index| self.received.get(index)) {
            received.store(true, Ordering::Relaxed);
            self.counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The signals arrived since the last call, signal `n` as bit `n - 1`,
    /// cleared.
    fn acquire_pending(&self) -> u64 {
        let mut current = self
            .last_counter
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // An unchanged counter: no signal arrived.
        let count = self.counter.load(Ordering::Acquire);
        if count == *current {
            return 0;
        }
        *current = count;
        let mut result = 0;
        for (bit, received) in (0_u32..).zip(&self.received) {
            if received.swap(false, Ordering::Relaxed) {
                result |= 1_u64 << bit;
            }
        }
        result
    }
}

/// The signals arrived and not fired yet.
static PENDING_SIGNALS: PendingSignals = PendingSignals {
    counter: AtomicU32::new(0),
    received: [const { AtomicBool::new(false) }; SIGNAL_COUNT],
    last_counter: Mutex::new(0),
};

/// The handlers. The lock guards the list, not the handlers it shares.
static EVENT_HANDLERS: Mutex<EventHandlerList> = Mutex::new(Vec::new());

/// How many handlers wait for each signal, read by the signal handler.
static OBSERVED_SIGNALS: [AtomicU32; SIGNAL_COUNT] = [const { AtomicU32::new(0) }; SIGNAL_COUNT];

/// The events fired while events were blocked, to be fired once they are
/// not.
static BLOCKED_EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());

/// Locks `mutex`. A thread that panicked holding one of this module's
/// locks left a list whole (each change is one push, removal or take), so
/// the list is taken as it is.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Counts one more handler of `sig`.
fn inc_signal_observed(sig: RawSignal) {
    if let Some(sig) = slot(sig.code()).and_then(|index| OBSERVED_SIGNALS.get(index)) {
        sig.fetch_add(1, Ordering::Relaxed);
    }
}

/// Counts one handler of `sig` less.
fn dec_signal_observed(sig: RawSignal) {
    if let Some(sig) = slot(sig.code()).and_then(|index| OBSERVED_SIGNALS.get(index)) {
        sig.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Whether a handler waits for the signal `sig`. Safe in a signal handler.
#[must_use]
pub fn is_signal_observed(sig: libc::c_int) -> bool {
    slot(sig)
        .and_then(|index| OBSERVED_SIGNALS.get(index))
        .is_some_and(|count| count.load(Ordering::Relaxed) > 0)
}

/// What the handler of `evt` is, for a stack trace's line.
#[must_use]
pub fn get_desc(parser: &Parser, evt: &Event) -> WString {
    let s = match &evt.desc {
        EventDescription::Signal { signal } => {
            format!("signal handler for {} ({})", signal.name(), signal.desc())
        }
        EventDescription::Variable { name } => format!("handler for variable '{name}'"),
        EventDescription::ProcessExit { pid: None } => "exit handler for any process".to_owned(),
        EventDescription::ProcessExit { pid: Some(pid) } => {
            format!("exit handler for process {pid}")
        }
        EventDescription::JobExit { pid: None, .. } => "exit handler for any job".to_owned(),
        EventDescription::JobExit { pid: Some(pid), .. } => match parser.job_get_from_pid(*pid) {
            Some(job) => format!(
                "exit handler for job {}, '{}'",
                job.job_id(),
                job.command_str
            ),
            None => format!("exit handler for job with pid {pid}"),
        },
        EventDescription::CallerExit { .. } => {
            "exit handler for command substitution caller".to_owned()
        }
        EventDescription::Generic { param } => format!("handler for generic event '{param}'"),
    };
    str2wcstring(&s)
}

/// Adds the handler `eh`; a signal's handler has the Shell catch it.
pub fn add_handler(eh: EventHandler) {
    if let EventDescription::Signal { signal } = eh.desc {
        signal_handle(signal);
        inc_signal_observed(signal);
    }
    lock(&EVENT_HANDLERS).push(Arc::new(eh));
}

/// Takes out every handler `pred` holds for, and counts the signals'
/// handlers down.
fn remove_handlers_if(pred: impl Fn(&EventHandler) -> bool) {
    lock(&EVENT_HANDLERS).retain(|handler| {
        if !pred(handler) {
            return true;
        }
        handler.removed.store(true, Ordering::Relaxed);
        if let EventDescription::Signal { signal } = handler.desc {
            dec_signal_observed(signal);
        }
        false
    });
}

/// Takes out every handler of the function `name`.
pub fn remove_function_handlers(name: &wstr) {
    remove_handlers_if(|handler| handler.function_name == name);
}

/// The handlers of the function `name`.
#[must_use]
pub fn get_function_handlers(name: &wstr) -> EventHandlerList {
    lock(&EVENT_HANDLERS)
        .iter()
        .filter(|handler| handler.function_name == name)
        .cloned()
        .collect()
}

/// Calls each handler of `event`, in the order they were added, with
/// tracing off and the last statuses kept; then takes out the one-shot
/// handlers called. Most events have no handler, so that path allocates
/// nothing.
fn fire_internal(parser: &mut Parser, event: &Event) {
    let _saved = parser.push_scope(|scope| {
        scope.is_event = true;
        scope.suppress_fish_trace = true;
    });

    let fire: Vec<_> = lock(&EVENT_HANDLERS)
        .iter()
        .filter(|handler| handler.matches(event))
        .cloned()
        .collect();

    let mut fired_one_shot = false;
    for handler in fire {
        // A handler called before may have taken this one out.
        if handler.removed.load(Ordering::Relaxed) {
            continue;
        }

        let mut buffer = handler.function_name.clone();
        for arg in &event.arguments {
            buffer.push(' ');
            buffer.push_utfstr(&escape(arg));
        }

        // A handler is no part of the main flow: it runs non-interactive.
        let _non_interactive = parser.push_scope(|scope| scope.is_interactive = false);
        let saved_statuses = parser.last_statuses();
        let parser = &mut **ScopeGuard::new(&mut *parser, |parser| {
            parser.set_last_statuses(saved_statuses);
        });

        flogf!(
            event,
            "Firing event '%s' to handler '%s'",
            event.desc.str_param1().unwrap_or(L!("")),
            handler.function_name
        );

        let block = parser.push_block(Block::event_block(event.clone()));
        parser.eval(&buffer, &IoChain::new());
        parser.pop_block(block);

        handler.fired.store(true, Ordering::Relaxed);
        fired_one_shot |= handler.is_one_shot();
    }

    if fired_one_shot {
        remove_handlers_if(|handler| {
            handler.fired.load(Ordering::Relaxed) && handler.is_one_shot()
        });
    }
}

/// Fires the events that waited: those fired while events were blocked,
/// and the signals arrived. Not inside a handler, nor while the Shell
/// unwinds after a cancel.
pub fn fire_delayed(parser: &mut Parser) {
    if parser.scope().is_event {
        return;
    }
    if signal_check_cancel() != 0 {
        return;
    }

    // Not kept locked: the handler of SIGWINCH may come back here.
    let mut to_send = std::mem::take(&mut *lock(&BLOCKED_EVENTS));

    let signals: u64 = PENDING_SIGNALS.acquire_pending();
    for number in 1..=64_i32 {
        if signals & (1_u64 << (number - 1)) == 0 {
            continue;
        }
        let sig = RawSignal::new(number);
        // The only variables a signal changes: $COLUMNS and $LINES.
        if sig == libc::SIGWINCH {
            reader_update_termsize(parser);
        }
        to_send.push(Event {
            desc: EventDescription::Signal { signal: sig },
            arguments: vec![sig.name().into()],
        });
    }

    // The blocked events' list is locked only once one is blocked again,
    // and then kept: fire_internal never takes it.
    let mut blocked_events = None;
    for event in to_send {
        if events_blocked(parser) {
            blocked_events
                .get_or_insert_with(|| lock(&BLOCKED_EVENTS))
                .push(event);
        } else {
            fire_internal(parser, &event);
        }
    }
}

/// Marks the signal `signal` as arrived. Called from the signal handler.
pub fn enqueue_signal(signal: libc::c_int) {
    PENDING_SIGNALS.mark(signal);
}

/// Fires `event` in `parser`, after the events that waited; while events
/// are blocked, it waits too.
pub fn fire(parser: &mut Parser, event: Event) {
    fire_delayed(parser);
    if events_blocked(parser) {
        lock(&BLOCKED_EVENTS).push(event);
    } else {
        fire_internal(parser, &event);
    }
}

/// The kinds `functions --handlers-type` takes.
pub const EVENT_FILTER_NAMES: [&wstr; 7] = [
    L!("signal"),
    L!("variable"),
    L!("exit"),
    L!("process-exit"),
    L!("job-exit"),
    L!("caller-exit"),
    L!("generic"),
];

/// Writes the handlers of the kind `type_filter` (all for an empty one)
/// to `streams`' output, as `functions --handlers` shows them: a heading
/// `Event <kind>` before each kind's handlers, a blank line between kinds.
pub fn print(streams: &mut IoStreams, type_filter: &wstr) {
    let mut handlers = lock(&EVENT_HANDLERS).clone();
    handlers.sort_by(|first, second| first.desc.cmp(&second.desc));

    let mut last_kind: Option<Discriminant<EventDescription>> = None;
    for handler in handlers {
        if !handler.desc.matches_filter(type_filter) {
            continue;
        }

        // One heading a kind: variables of two names are one kind.
        let kind = std::mem::discriminant(&handler.desc);
        if last_kind != Some(kind) {
            if last_kind.is_some() {
                streams.out.append(L!("\n"));
            }
            last_kind = Some(kind);
            streams
                .out
                .append(&sprintf!("Event %s\n", handler.desc.name()));
        }

        match &handler.desc {
            EventDescription::Signal { signal } => {
                let name: WString = signal.name().into();
                streams
                    .out
                    .append(&sprintf!("%s %s\n", name, handler.function_name));
            }
            EventDescription::ProcessExit { .. } | EventDescription::JobExit { .. } => {}
            EventDescription::CallerExit { .. } => {
                streams
                    .out
                    .append(&sprintf!("caller-exit %s\n", handler.function_name));
            }
            EventDescription::Variable { name: param } | EventDescription::Generic { param } => {
                streams
                    .out
                    .append(&sprintf!("%s %s\n", param, handler.function_name));
            }
        }
    }
}

/// Fires the event `name` with `arguments`, as `emit` does.
pub fn fire_generic(parser: &mut Parser, name: WString, arguments: Vec<WString>) {
    fire(
        parser,
        Event {
            desc: EventDescription::Generic { param: name },
            arguments,
        },
    );
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::{
        Event, EventDescription, EventHandler, PendingSignals, add_handler, dec_signal_observed,
        enqueue_signal, fire, fire_delayed, fire_generic, get_desc, get_function_handlers,
        inc_signal_observed, is_signal_observed, print, remove_function_handlers,
    };
    use crate::env::Environment as _;
    use crate::io::{IoChain, IoStreams, OutputStream, StringOutputStream};
    use crate::prelude::*;
    use crate::proc::{InternalJobId, Job, JobProperties, Pid};
    use crate::signal::RawSignal;
    use crate::tests::prelude::{TestParser, serial, test_init};
    use crate::trace::tests::logged;

    /// Runs `script` in `parser`.
    fn run(parser: &mut TestParser, script: &str) {
        parser.eval(&WString::from_str(script), &IoChain::new());
    }

    /// The global variable `name`'s elements, joined by spaces.
    fn global(parser: &TestParser, name: &str) -> String {
        parser
            .vars()
            .get(&WString::from_str(name))
            .map_or_else(String::new, |var| {
                var.as_list()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
    }

    /// `functions --handlers` of the kind `filter`.
    fn handlers_shown(filter: &wstr) -> String {
        let mut out = OutputStream::String(StringOutputStream::new());
        let mut errors = OutputStream::Null;
        let io_chain = IoChain::new();
        let mut streams = IoStreams::new(&mut out, &mut errors, &io_chain);
        print(&mut streams, filter);
        out.contents().to_string()
    }

    /// A process id.
    fn pid(number: i32) -> Pid {
        Pid::new(number)
    }

    /// A new job's id, never given before.
    fn job_id() -> InternalJobId {
        Job::new(JobProperties::default(), WString::new()).internal_job_id
    }

    /// Verifies: REQ-SHELL-58. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_handler_matches_the_events_of_its_kind_and_value_alone() {
        let job = job_id();
        let other_job = job_id();
        let usr1 = RawSignal::new(libc::SIGUSR1);
        let handler = |desc| EventHandler::new(desc, None);
        let rows: [(EventDescription, Event, bool); 12] = [
            (
                EventDescription::Signal { signal: usr1 },
                signal_event(usr1),
                true,
            ),
            (
                EventDescription::Signal { signal: usr1 },
                signal_event(RawSignal::new(libc::SIGUSR2)),
                false,
            ),
            (
                EventDescription::Variable { name: "x".into() },
                Event::variable_set("x".into()),
                true,
            ),
            (
                EventDescription::Variable { name: "x".into() },
                Event::variable_erase("y".into()),
                false,
            ),
            (
                EventDescription::ProcessExit { pid: None },
                Event::process_exit(pid(7), 0),
                true,
            ),
            (
                EventDescription::ProcessExit { pid: Some(pid(7)) },
                Event::process_exit(pid(7), 1),
                true,
            ),
            (
                EventDescription::ProcessExit { pid: Some(pid(8)) },
                Event::process_exit(pid(7), 1),
                false,
            ),
            (
                EventDescription::JobExit {
                    pid: None,
                    internal_job_id: other_job,
                },
                Event::job_exit(pid(7), job),
                true,
            ),
            (
                EventDescription::JobExit {
                    pid: Some(pid(9)),
                    internal_job_id: job,
                },
                Event::job_exit(pid(7), job),
                true,
            ),
            (
                EventDescription::JobExit {
                    pid: Some(pid(7)),
                    internal_job_id: other_job,
                },
                Event::job_exit(pid(7), job),
                false,
            ),
            (
                EventDescription::CallerExit { caller_id: job },
                Event::caller_exit(job, crate::job_group::MaybeJobId(None)),
                true,
            ),
            (
                EventDescription::Generic { param: "e".into() },
                Event::process_exit(pid(7), 0),
                false,
            ),
        ];
        for (desc, event, expected) in rows {
            assert_eq!(
                handler(desc.clone()).matches(&event),
                expected,
                "{desc:?} on {event:?}"
            );
        }
        assert!(
            handler(EventDescription::Generic { param: "e".into() })
                .matches(&Event::generic("e".into()))
        );
        assert!(
            !handler(EventDescription::CallerExit { caller_id: job }).matches(&Event::caller_exit(
                other_job,
                crate::job_group::MaybeJobId(None)
            ))
        );
    }

    /// A signal's event.
    fn signal_event(signal: RawSignal) -> Event {
        Event {
            desc: EventDescription::Signal { signal },
            arguments: vec![signal.name().into()],
        }
    }

    /// Verifies: REQ-SHELL-58. Technique: partition. Oracle: specification.
    #[test]
    fn only_the_end_of_one_process_job_or_caller_is_a_one_shot_handler() {
        let job = job_id();
        let one_shot = |desc| EventHandler::new(desc, None).is_one_shot();
        assert!(one_shot(EventDescription::ProcessExit {
            pid: Some(pid(3))
        }));
        assert!(!one_shot(EventDescription::ProcessExit { pid: None }));
        assert!(one_shot(EventDescription::JobExit {
            pid: Some(pid(3)),
            internal_job_id: job
        }));
        assert!(!one_shot(EventDescription::JobExit {
            pid: None,
            internal_job_id: job
        }));
        assert!(one_shot(EventDescription::CallerExit { caller_id: job }));
        assert!(!one_shot(EventDescription::Generic { param: "e".into() }));
        assert!(!one_shot(EventDescription::Variable { name: "v".into() }));
        assert!(!one_shot(EventDescription::Signal {
            signal: RawSignal::new(libc::SIGINT)
        }));
    }

    /// Verifies: REQ-SHELL-58. Technique: partition. Oracle: specification.
    #[test]
    fn a_kind_filter_selects_its_kind_and_exit_selects_every_end() {
        let job = job_id();
        let kinds = [
            (
                EventDescription::Signal {
                    signal: RawSignal::new(libc::SIGINT),
                },
                "signal",
                false,
            ),
            (
                EventDescription::Variable { name: "v".into() },
                "variable",
                false,
            ),
            (
                EventDescription::ProcessExit { pid: None },
                "process-exit",
                true,
            ),
            (
                EventDescription::JobExit {
                    pid: None,
                    internal_job_id: job,
                },
                "job-exit",
                true,
            ),
            (
                EventDescription::CallerExit { caller_id: job },
                "caller-exit",
                true,
            ),
            (
                EventDescription::Generic { param: "e".into() },
                "generic",
                false,
            ),
        ];
        for (desc, name, is_exit) in kinds {
            assert!(desc.matches_filter(L!("")));
            assert!(desc.matches_filter(&WString::from_str(name)), "{name}");
            assert_eq!(desc.matches_filter(L!("exit")), is_exit, "{name}");
            assert!(!desc.matches_filter(L!("any")), "{name}");
        }
    }

    /// Verifies: REQ-SHELL-58. Technique: boundary. Oracle: specification.
    #[test]
    fn a_signal_marked_twice_is_pending_once_and_numbers_beyond_one_to_64_are_ignored() {
        let pending = PendingSignals {
            counter: std::sync::atomic::AtomicU32::new(0),
            received: [const { std::sync::atomic::AtomicBool::new(false) }; super::SIGNAL_COUNT],
            last_counter: std::sync::Mutex::new(0),
        };
        assert_eq!(pending.acquire_pending(), 0);
        pending.mark(libc::SIGUSR1);
        pending.mark(libc::SIGUSR1);
        pending.mark(1);
        pending.mark(64);
        pending.mark(0);
        pending.mark(65);
        pending.mark(-1);
        // Signal n is bit n - 1: SIGHUP the lowest, SIGRTMAX (64) the highest.
        assert_eq!(
            pending.acquire_pending(),
            (1_u64 << (libc::SIGUSR1 - 1)) | 1 | (1_u64 << 63)
        );
        assert_eq!(
            pending.acquire_pending(),
            0,
            "the pending signals are cleared"
        );
    }

    /// Verifies: REQ-SHELL-58. Technique: scenario. Oracle: specification.
    #[test]
    fn handlers_run_on_their_events_with_the_event_s_arguments() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        run(
            parser,
            "function m5_on_event --on-event m5_event; set -g m5_event_got $argv; end
             function m5_on_variable --on-variable m5_watched; set -g m5_variable_got $argv; end
             function m5_on_exit --on-process-exit 4242; set -g m5_exit_got $argv; end
             function m5_on_any_exit --on-process-exit 0; set -g m5_any_exit_got $argv; end
             emit m5_event a 'b c'
             set -g m5_watched 1",
        );
        assert_eq!(global(parser, "m5_event_got"), "a b c");
        assert_eq!(global(parser, "m5_variable_got"), "VARIABLE SET m5_watched");
        fire(parser, Event::process_exit(pid(4242), 3));
        assert_eq!(global(parser, "m5_exit_got"), "PROCESS_EXIT 4242 3");
        assert_eq!(global(parser, "m5_any_exit_got"), "PROCESS_EXIT 4242 3");
        // The one-shot handler is gone after it ran; the other stays.
        assert!(get_function_handlers(L!("m5_on_exit")).is_empty());
        assert_eq!(get_function_handlers(L!("m5_on_any_exit")).len(), 1);
        run(parser, "set -e m5_watched");
        assert_eq!(
            global(parser, "m5_variable_got"),
            "VARIABLE ERASE m5_watched"
        );

        let shown = handlers_shown(L!("generic"));
        assert!(shown.starts_with("Event generic\n"), "{shown}");
        assert!(shown.contains("m5_event m5_on_event\n"), "{shown}");
        let shown = handlers_shown(L!("variable"));
        assert!(shown.contains("m5_watched m5_on_variable\n"), "{shown}");
        let shown = handlers_shown(L!(""));
        assert!(
            shown.contains("\n\nEvent "),
            "a blank line between kinds: {shown}"
        );

        for name in ["m5_on_event", "m5_on_variable", "m5_on_any_exit"] {
            remove_function_handlers(&WString::from_str(name));
            assert!(get_function_handlers(&WString::from_str(name)).is_empty());
        }
    }

    /// Verifies: REQ-SHELL-58. Technique: scenario. Oracle: specification.
    #[test]
    fn an_event_emitted_by_a_handler_runs_its_own_handlers_at_once() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        run(
            parser,
            "function m5_outer --on-event m5_outer_event; emit m5_inner_event; set -g m5_order $m5_order outer; end
             function m5_inner --on-event m5_inner_event; set -g m5_order $m5_order inner; end
             set -g m5_order
             emit m5_outer_event",
        );
        assert_eq!(global(parser, "m5_order"), "inner outer");
        for name in [L!("m5_outer"), L!("m5_inner")] {
            remove_function_handlers(name);
        }
    }

    /// Verifies: REQ-SHELL-58. Technique: scenario. Oracle: specification.
    #[test]
    fn a_handler_erased_by_an_earlier_one_of_the_same_event_does_not_run() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        run(
            parser,
            "function m5_first --on-event m5_twice; functions -e m5_second; set -g m5_ran $m5_ran first; end
             function m5_second --on-event m5_twice; set -g m5_ran $m5_ran second; end
             set -g m5_ran",
        );
        let log = logged("event", || run(parser, "emit m5_twice"));
        assert_eq!(global(parser, "m5_ran"), "first");
        assert!(
            log.contains("event: Firing event 'm5_twice' to handler 'm5_first'\n"),
            "{log}"
        );
        assert!(!log.contains("to handler 'm5_second'"), "{log}");
        remove_function_handlers(L!("m5_first"));
        run(parser, "functions -e m5_first");
    }

    /// Verifies: REQ-SHELL-58. Technique: scenario. Oracle: specification.
    #[test]
    fn a_window_size_change_is_fired_as_its_signal() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        run(
            parser,
            "function m5_on_winch --on-signal WINCH; set -g m5_winch_got $argv; end",
        );
        enqueue_signal(libc::SIGWINCH);
        fire_generic(parser, "m5_nothing".into(), vec![]);
        assert_eq!(global(parser, "m5_winch_got"), "SIGWINCH");
        remove_function_handlers(L!("m5_on_winch"));
    }

    /// Verifies: REQ-SHELL-58. Technique: boundary. Oracle: specification.
    #[test]
    fn signals_one_to_64_are_observed_and_numbers_beyond_never() {
        let _serial = serial();
        for number in [1, 64] {
            let signal = RawSignal::new(number);
            inc_signal_observed(signal);
            assert!(is_signal_observed(number), "{number}");
            dec_signal_observed(signal);
            assert!(!is_signal_observed(number), "{number}");
        }
        let beyond = RawSignal::new(65);
        inc_signal_observed(beyond);
        assert!(!is_signal_observed(65));
        dec_signal_observed(beyond);
        assert!(!is_signal_observed(0));
        assert!(!is_signal_observed(-1));
    }

    /// Verifies: REQ-SHELL-58. Technique: boundary. Oracle: specification.
    #[test]
    fn a_handler_of_signal_64_runs_when_the_signal_arrives() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        run(
            parser,
            "function m5_on_last_signal --on-signal 64; set -g m5_last_signal_got $argv; end",
        );
        assert!(is_signal_observed(64));
        enqueue_signal(64);
        fire_generic(parser, "m5_nothing".into(), vec![]);
        let got = global(parser, "m5_last_signal_got");
        remove_function_handlers(L!("m5_on_last_signal"));
        assert!(!got.is_empty(), "the handler of signal 64 did not run");
        assert!(!is_signal_observed(64));
    }

    /// Verifies: REQ-SHELL-58. Technique: state-transition. Oracle: reference.
    ///
    /// fish 4.10.0's `src/event.rs` (`fire_delayed`, fish-shell issue 6649): while a Ctrl-C
    /// (SIGINT) unwinds the Shell's work, no handler that waits starts; it
    /// runs once the cancel is over.
    #[test]
    fn a_waiting_signal_s_handler_runs_only_once_a_cancel_is_over() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        run(
            parser,
            "function m5_after_cancel --on-signal SIGUSR2; set -g m5_after_cancel_got $argv; end",
        );
        // The interactive handlers: SIGINT cancels instead of ending the
        // tests, and the tests' own come back on every way out.
        crate::signal::signal_set_handlers(true);
        let _handlers = atomos_aosh_common::ScopeGuard::new((), |()| {
            crate::signal::signal_clear_cancel();
            crate::signal::signal_set_handlers(false);
        });
        enqueue_signal(libc::SIGUSR2);
        let raised = nix::sys::signal::raise(nix::sys::signal::Signal::SIGINT);
        let cancelled = crate::signal::signal_check_cancel();
        fire_delayed(parser);
        let during = global(parser, "m5_after_cancel_got");
        crate::signal::signal_clear_cancel();
        fire_delayed(parser);
        let after = global(parser, "m5_after_cancel_got");
        remove_function_handlers(L!("m5_after_cancel"));
        assert_eq!(raised, Ok(()));
        assert_eq!(cancelled, libc::SIGINT);
        assert_eq!(during, "", "a handler ran during the cancel");
        assert_eq!(after, "SIGUSR2");
    }

    /// Verifies: REQ-SHELL-58. Technique: partition. Oracle: specification.
    #[test]
    fn a_caller_s_handler_is_listed_under_its_own_kind() {
        let _serial = serial();
        add_handler(EventHandler::new(
            EventDescription::CallerExit {
                caller_id: job_id(),
            },
            Some(L!("m5_caller").to_owned()),
        ));
        let shown = handlers_shown(L!("caller-exit"));
        assert_eq!(shown, "Event caller-exit\ncaller-exit m5_caller\n");
        remove_function_handlers(L!("m5_caller"));
        assert_eq!(handlers_shown(L!("caller-exit")), "");
    }

    /// Verifies: REQ-SHELL-58. Technique: partition. Oracle: specification.
    #[test]
    fn handlers_of_one_kind_share_one_heading() {
        let _serial = serial();
        for (variable, function) in [("m5_kind_b", "m5_kind_two"), ("m5_kind_a", "m5_kind_one")] {
            add_handler(EventHandler::new(
                EventDescription::Variable {
                    name: WString::from_str(variable),
                },
                Some(WString::from_str(function)),
            ));
        }
        let shown = handlers_shown(L!("variable"));
        remove_function_handlers(L!("m5_kind_one"));
        remove_function_handlers(L!("m5_kind_two"));
        assert!(
            shown.contains("Event variable\nm5_kind_a m5_kind_one\nm5_kind_b m5_kind_two\n"),
            "{shown}"
        );
        assert_eq!(shown.matches("Event variable").count(), 1, "{shown}");
    }

    /// Verifies: REQ-SHELL-58. Technique: partition. Oracle: specification.
    #[test]
    fn a_firing_is_logged_with_the_name_its_event_carries() {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new();
        let job = job_id();
        let events = [
            (Event::variable_set("m5_logged_var".into()), "m5_logged_var"),
            (Event::generic("m5_logged_event".into()), "m5_logged_event"),
            (signal_event(RawSignal::new(libc::SIGUSR1)), ""),
            (Event::process_exit(pid(7), 0), ""),
            (Event::job_exit(pid(7), job), ""),
            (
                Event::caller_exit(job, crate::job_group::MaybeJobId(None)),
                "",
            ),
        ];
        run(&mut parser, "function m5_logged; end");
        for (event, param) in events {
            add_handler(EventHandler::new(
                event.desc.clone(),
                Some(L!("m5_logged").to_owned()),
            ));
            let log = logged("event", || fire(&mut parser, event));
            remove_function_handlers(L!("m5_logged"));
            assert!(
                log.contains(&format!("Firing event '{param}' to handler 'm5_logged'")),
                "{param}: {log}"
            );
        }
        run(&mut parser, "functions -e m5_logged");
    }

    /// Verifies: REQ-SHELL-58. Technique: scenario. Oracle: specification.
    #[test]
    fn a_job_s_exit_handler_is_described_by_the_running_job() {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new();
        run(&mut parser, "command sleep 30 &");
        let last = global(&parser, "last_pid");
        let described = last
            .parse()
            .ok()
            .map(|number| get_desc(&parser, &Event::job_exit(pid(number), job_id())).to_string());
        run(&mut parser, "kill $last_pid; wait");
        assert_eq!(
            described.as_deref(),
            Some("exit handler for job 1, 'command sleep 30 &'"),
            "last_pid {last:?}"
        );
    }

    /// Verifies: REQ-SHELL-58. Technique: state-transition. Oracle: specification.
    #[test]
    fn an_event_fired_while_blocked_runs_once_the_block_is_lifted() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        run(
            parser,
            "function m5_counted --on-event m5_blocked; set -g m5_count (math $m5_count + 1); end
             set -g m5_count 0
             block --global
             emit m5_blocked
             set -g m5_during $m5_count
             block --erase",
        );
        assert_eq!(global(parser, "m5_during"), "0");
        fire_generic(parser, "m5_unrelated".into(), vec![]);
        assert_eq!(global(parser, "m5_count"), "1");
        remove_function_handlers(L!("m5_counted"));
        assert!(get_function_handlers(L!("m5_counted")).is_empty());
    }

    /// Verifies: REQ-SHELL-58. Technique: scenario. Oracle: specification.
    #[test]
    fn a_signal_s_handler_runs_when_the_signal_is_fired() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        run(
            parser,
            "function m5_on_signal --on-signal SIGUSR2; set -g m5_signal_got $argv; end",
        );
        assert!(is_signal_observed(libc::SIGUSR2));
        assert!(!is_signal_observed(-1));
        enqueue_signal(libc::SIGUSR2);
        fire_generic(parser, "m5_nothing".into(), vec![]);
        assert_eq!(global(parser, "m5_signal_got"), "SIGUSR2");
        let shown = handlers_shown(L!("signal"));
        assert!(shown.contains("SIGUSR2 m5_on_signal\n"), "{shown}");
        remove_function_handlers(L!("m5_on_signal"));
        assert!(get_function_handlers(L!("m5_on_signal")).is_empty());
        assert!(!is_signal_observed(libc::SIGUSR2));
    }

    /// Verifies: REQ-SHELL-58. Technique: partition. Oracle: specification.
    #[test]
    fn each_kind_of_handler_is_described_for_a_stack_trace() {
        let _serial = serial();
        test_init();
        let parser = TestParser::new();
        let job = job_id();
        let described = |event: Event| get_desc(&parser, &event).to_string();
        assert_eq!(
            described(signal_event(RawSignal::new(libc::SIGINT))),
            format!(
                "signal handler for SIGINT ({})",
                RawSignal::new(libc::SIGINT).desc()
            )
        );
        assert_eq!(
            described(Event::variable_set("v".into())),
            "handler for variable 'v'"
        );
        assert_eq!(
            described(Event::process_exit(pid(5), 0)),
            "exit handler for process 5"
        );
        assert_eq!(
            described(Event {
                desc: EventDescription::ProcessExit { pid: None },
                arguments: vec![]
            }),
            "exit handler for any process"
        );
        assert_eq!(
            described(Event::job_exit(pid(5), job)),
            "exit handler for job with pid 5"
        );
        assert_eq!(
            described(Event {
                desc: EventDescription::JobExit {
                    pid: None,
                    internal_job_id: job
                },
                arguments: vec![]
            }),
            "exit handler for any job"
        );
        assert_eq!(
            described(Event::caller_exit(job, crate::job_group::MaybeJobId(None))),
            "exit handler for command substitution caller"
        );
        assert_eq!(
            described(Event::generic("g".into())),
            "handler for generic event 'g'"
        );
        let handler = EventHandler::new(EventDescription::Generic { param: "g".into() }, None);
        assert!(handler.function_name.is_empty());
        assert!(!handler.removed.load(Ordering::Relaxed));
    }
}
