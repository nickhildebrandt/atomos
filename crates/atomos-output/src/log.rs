// SPDX-License-Identifier: Apache-2.0

//! The log: what every part of atomos says about itself.
//!
//! Every module and every part of the software can log, through `tracing`,
//! at whatever level suits the line. What is seen of it is one switch: with
//! `--verbose`, every line, laid out between the steps -- when, how loud,
//! where from, what; without it, the warnings and the errors. Either way the
//! newest line is what the running step shows it is doing, so that a package
//! step that takes a minute says which package it is on.

use std::fmt::Write as _;
use std::time::Duration;

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

use crate::Output;
use crate::look::{self, Look};

/// The display, as what hears the log.
pub(crate) struct Log {
    output: Output,
}

impl Log {
    /// The display `output`, made the log's listener.
    pub(crate) fn new(output: Output) -> Self {
        Self { output }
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

impl<S: Subscriber> Layer<S> for Log {
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if self.wanted(metadata) {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>, _: Context<'_, S>) -> bool {
        self.wanted(metadata)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(if self.output.verbose() {
            LevelFilter::TRACE
        } else {
            LevelFilter::DEBUG
        })
    }

    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut record = Record::default();
        event.record(&mut record);
        let metadata = event.metadata();
        self.output
            .logged(*metadata.level(), metadata.target(), &record);
    }
}

/// A line something logged: its message and its other fields, each as it
/// was given -- the fields data, by their names and typed values, not text
/// -- until the line is said ([`Record::said`]).
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Record {
    /// The message, as its bytes: a program's line need not be UTF-8.
    message: Vec<u8>,
    /// The other fields, in the order they were given.
    fields: Vec<(&'static str, Value)>,
}

/// A field's value, as the line gave it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    /// A text.
    Text(String),
    /// Bytes, which need not be UTF-8.
    Bytes(Vec<u8>),
    /// A signed integer.
    Signed(i64),
    /// An unsigned integer.
    Unsigned(u64),
    /// A floating-point number.
    Float(f64),
    /// A truth value.
    Truth(bool),
    /// Anything else, as its `Debug` writes it.
    Debugged(String),
}

impl Record {
    /// The line as the display says it: its message, and each field as
    /// `<name>=<value>` after it, every text in it escaped by the one
    /// escape -- the message in the form that keeps its lines, a text or
    /// bytes a field holds quoted, and what a value's `Debug` or `Display`
    /// wrote quoted too unless it is a word of letters, digits and
    /// `_-.:/+@%,` alone, so that each value ends where the next field
    /// begins. What `Debug` wrote is shown as it wrote it, its own escapes
    /// with their backslashes.
    pub(crate) fn said(&self) -> String {
        let mut said = crate::escaped(&self.message);
        for (name, value) in &self.fields {
            if !said.is_empty() {
                said.push(' ');
            }
            let bytes = value.bytes();
            let value = match value {
                Value::Signed(_) | Value::Unsigned(_) | Value::Float(_) | Value::Truth(_) => {
                    crate::escaped(&bytes)
                }
                Value::Debugged(_) if is_a_word(&bytes) => crate::escaped(&bytes),
                Value::Text(_) | Value::Bytes(_) | Value::Debugged(_) => {
                    atomos_terminal_text::Foreign::new(&bytes).quoted()
                }
            };
            let _ = write!(said, "{}={value}", crate::escaped(name));
        }
        said
    }

    /// A field: the message where it is named so, another field else.
    fn field(&mut self, field: &Field, value: Value) {
        if field.name() == "message" {
            self.message.extend(value.bytes());
        } else {
            self.fields.push((field.name(), value));
        }
    }
}

/// Whether `bytes` are a word that needs no quotes to end where the next
/// field begins: one or more letters, digits and `_-.:/+@%,`.
fn is_a_word(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.:/+@%,".contains(byte))
}

#[cfg(test)]
impl Record {
    /// A line of `message` alone, as a test logs one.
    pub(crate) fn of(message: &str) -> Self {
        Self {
            message: message.as_bytes().to_vec(),
            fields: Vec::new(),
        }
    }
}

impl Value {
    /// The value as the bytes of its text.
    fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Text(text) | Self::Debugged(text) => text.as_bytes().to_vec(),
            Self::Bytes(bytes) => bytes.clone(),
            Self::Signed(number) => number.to_string().into_bytes(),
            Self::Unsigned(number) => number.to_string().into_bytes(),
            Self::Float(number) => number.to_string().into_bytes(),
            Self::Truth(truth) => truth.to_string().into_bytes(),
        }
    }
}

impl Visit for Record {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.field(field, Value::Text(value.to_owned()));
    }

    fn record_bytes(&mut self, field: &Field, value: &[u8]) {
        self.field(field, Value::Bytes(value.to_vec()));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.field(field, Value::Signed(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.field(field, Value::Unsigned(value));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.field(field, Value::Float(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.field(field, Value::Truth(value));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.field(field, Value::Debugged(format!("{value:?}")));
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
