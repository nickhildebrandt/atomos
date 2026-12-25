// SPDX-License-Identifier: Apache-2.0

//! The log: what every part of atomos says about itself.
//!
//! Every module and every part of the software can log, through `tracing`,
//! at whatever level suits the line. What is seen of it is one switch: with
//! `--verbose`, every line, laid out between the steps -- when, how loud,
//! where from, what; without it, the warnings and the errors. Either way the
//! newest line is what the running step shows it is doing, so that a package
//! step that takes a minute says which package it is on.

use std::cell::RefCell;
use std::fmt::Write as _;
use std::time::Duration;

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

use crate::look::{self, Look};
use crate::{Output, timeline};

/// The display, as what hears the log: the process's subscriber itself.
/// It lays out lines -- a line inside a span is heard as any other, and a
/// span is no line -- and keeps only the spans a timeline times, where one
/// was asked for (roadmap M15.49), so it needs no registry of them.
pub(crate) struct Log {
    output: Output,
    /// The timeline's ear for spans, where `output` writes a timeline.
    spans: Option<timeline::Spans>,
}

impl Log {
    /// The display `output`, made the log's listener -- and its timeline's,
    /// for the spans it times, where one was asked for before.
    pub(crate) fn new(output: Output) -> Self {
        let spans = output
            .shared
            .timeline
            .get()
            .is_some()
            .then(|| timeline::Spans::new(output.clone()));
        Self { output, spans }
    }

    /// Whether a line is heard at all. atomos's own, down to its debugging
    /// -- the running step shows what it says -- and with `--verbose` down to
    /// its tracing; everybody else's, warnings and errors, and everything with
    /// `--verbose`.
    fn wanted(&self, metadata: &Metadata<'_>) -> bool {
        let level = *metadata.level();
        if level <= Level::WARN || self.output.verbose() {
            return true;
        }
        metadata.target().starts_with("atomos") && level <= Level::DEBUG
    }
}

impl Subscriber for Log {
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if self.wanted(metadata) {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.wanted(metadata)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(if self.output.verbose() {
            LevelFilter::TRACE
        } else {
            LevelFilter::DEBUG
        })
    }

    /// A span the timeline times an identity of its own, opened within its
    /// parent -- the one it names, or else the timed span this thread is in;
    /// none for a root -- every other the same one, [`timeline::UNTIMED`]:
    /// none of them is kept, so none is told apart.
    fn new_span(&self, attributes: &Attributes<'_>) -> Id {
        self.spans
            .as_ref()
            .map_or(Id::from_u64(timeline::UNTIMED), |spans| {
                let within = if attributes.is_root() {
                    None
                } else if let Some(parent) = attributes.parent() {
                    Some(parent.into_u64())
                } else {
                    ENTERED.with_borrow(|entered| entered.last().copied())
                };
                spans.opened(attributes.metadata(), within)
            })
    }

    fn clone_span(&self, id: &Id) -> Id {
        if let Some(spans) = &self.spans {
            spans.cloned(id);
        }
        id.clone()
    }

    /// Whether the span `id` closed with this handle: only a span the
    /// timeline times does, as its last handle goes, and is written then.
    fn try_close(&self, id: Id) -> bool {
        self.spans.as_ref().is_some_and(|spans| spans.closed(&id))
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut text = Text::default();
        event.record(&mut text);
        let metadata = event.metadata();
        self.output
            .logged(*metadata.level(), metadata.target(), &text.finished());
    }

    /// The timed span `id` entered on this thread, where a span opened
    /// without a parent of its own opens within it.
    fn enter(&self, id: &Id) {
        if id.into_u64() != timeline::UNTIMED {
            ENTERED.with_borrow_mut(|entered| entered.push(id.into_u64()));
        }
    }

    /// The timed span `id` left on this thread: the one entered last of
    /// that identity, as spans are left in the order opposite to their
    /// entering.
    fn exit(&self, id: &Id) {
        ENTERED.with_borrow_mut(|entered| {
            if let Some(at) = entered.iter().rposition(|held| *held == id.into_u64()) {
                entered.remove(at);
            }
        });
    }
}

thread_local! {
    /// The timed spans this thread is in, the innermost last.
    static ENTERED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

/// A line's message and its other fields, as text.
#[derive(Default)]
struct Text {
    message: String,
    fields: String,
}

impl Text {
    fn finished(self) -> String {
        if self.fields.is_empty() {
            self.message
        } else if self.message.is_empty() {
            self.fields.trim_start().to_owned()
        } else {
            format!("{}{}", self.message, self.fields)
        }
    }
}

impl Visit for Text {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            let _ = write!(self.fields, " {}={value:?}", field.name());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            let _ = write!(self.fields, " {}={value:?}", field.name());
        }
    }
}

/// A logged line as `--verbose` shows it: when, since the command started;
/// how loud; which part of atomos; what. A message of several lines keeps
/// its later lines under its first.
pub(crate) fn laid_out(
    look: Look,
    since: Duration,
    level: Level,
    target: &str,
    message: &str,
) -> String {
    let when = format!("{:>9.3}", since.as_secs_f64());
    let (loud, coloured) = match level {
        Level::ERROR => ("error", look.bad("error")),
        Level::WARN => ("warn", look.warn("warn")),
        Level::INFO => ("info", look.good("info")),
        Level::DEBUG => ("debug", look.dim("debug")),
        Level::TRACE => ("trace", look.dim("trace")),
    };
    // atomos's own parts without the name every one of them starts with, and
    // in a column of their own, so that the messages start under each other.
    let part = format!("{:<16}", target.strip_prefix("atomos_").unwrap_or(target));
    let padding = " ".repeat(5 - loud.len());
    let head = format!(
        "   {} {coloured}{padding} {} ",
        look.dim(&when),
        look.dim(&part)
    );
    let indent = " ".repeat(look::width(&head));
    let message = message.trim_end().replace('\n', &format!("\n{indent}"));
    format!("{head}{message}")
}
