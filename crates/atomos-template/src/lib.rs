// SPDX-License-Identifier: Apache-2.0

//! Rendering a template, and nothing else.
//!
//! A template and a context go in, text comes out. **No process, no filesystem,
//! no clock**: this crate cannot reach any of them, which is the whole reason it
//! is a crate rather than a function somewhere convenient
//! ([§15.7](../../../CONTRIBUTING.md)).
//!
//! Gathering the values is the resolution phase's work
//! ([decision 0016](../../../docs/decisions/0016-the-resolution-phase.md), in
//! `atomos-engine`), and it is the half that runs a command and reads a file. Rendering with them is this crate's, and it is the
//! half worth testing exhaustively: every loop, every condition and every filter
//! an operator can write ends up here.
//!
//! ## Three decisions that are not settings
//!
//! **A name nobody set is an error.** Jinja's own default is to render an
//! undefined variable as nothing at all, which in a configuration file means a
//! directive that silently loses its value — `ListenAddress` with nothing after
//! it, a firewall rule with an empty set. §6a: a build says what it cannot do.
//!
//! **Nothing is escaped.** Auto-escaping exists for HTML, and every file this
//! project renders is read by something that would choke on `&amp;`. A template
//! that needs a character escaped for the tool that reads it says so with a
//! filter.
//!
//! **No template can reach another.** `{% include %}` and `{% extends %}` need a
//! loader, the loader is a filesystem, and the filesystem is what this crate does
//! not have. A template that wants a shared fragment gets it as a variable.
//!
//! ## One sharp edge, kept rather than filed off
//!
//! A boolean renders as `True` or `False`, with a capital, because that is what
//! Jinja2 does and real Jinja2 syntax is the reason this engine was chosen. In a
//! configuration file that is a trap — `enabled=False` is not what anything
//! reads — and the way out is one filter: `{{ truth | lower }}`, or the
//! conditional that says what the tool actually wants: `{{ 'yes' if truth else
//! 'no' }}`.
//!
//! It is documented and pinned by a test rather than quietly corrected, because
//! an engine that is Jinja2 except in one place is worse than one that is Jinja2.
//!
//! ## What checks the output
//!
//! §7's rule, unchanged: the tool that reads the rendered file says whether the
//! file is right — `nft --check` for a ruleset, `NetworkManager --print-config`
//! for its configuration, `systemd-analyze verify` for a unit. What is tested *here* is the engine's own
//! behaviour: that a loop is a loop, that a missing name is a refusal, and that
//! the same inputs give the same bytes.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;

/// A value a template can use.
///
/// Small on purpose. It is what a configuration can express and what a module
/// can gather, and every one of them has an obvious rendering — which is what
/// keeps a template from depending on how some type happens to print itself.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// Text, rendered as it is.
    Text(String),
    /// A whole number.
    Number(i64),
    /// A number with a fractional part, which arithmetic can mix with a whole
    /// one: `{{ size * 1.5 }}`.
    Decimal(f64),
    /// True or false, which a condition can ask about.
    Truth(bool),
    /// Several values, which a loop can walk.
    List(Vec<Value>),
    /// Named values, which a loop can walk in **name order** — because two
    /// builds of one configuration have to render one file (§13).
    Table(BTreeMap<String, Value>),
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

impl From<String> for Value {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<i64> for Value {
    fn from(number: i64) -> Self {
        Self::Number(number)
    }
}

impl From<f64> for Value {
    fn from(number: f64) -> Self {
        Self::Decimal(number)
    }
}

impl From<bool> for Value {
    fn from(truth: bool) -> Self {
        Self::Truth(truth)
    }
}

impl Value {
    /// The same value as `minijinja` holds it.
    fn engine(&self) -> minijinja::Value {
        match self {
            Self::Text(text) => minijinja::Value::from(text.as_str()),
            Self::Number(number) => minijinja::Value::from(*number),
            Self::Decimal(number) => minijinja::Value::from(*number),
            Self::Truth(truth) => minijinja::Value::from(*truth),
            Self::List(values) => {
                minijinja::Value::from(values.iter().map(Self::engine).collect::<Vec<_>>())
            }
            Self::Table(values) => minijinja::Value::from_iter(
                values
                    .iter()
                    .map(|(name, value)| (name.clone(), value.engine())),
            ),
        }
    }
}

/// What a template is rendered with.
///
/// Names in order, so that a template that walks the context walks it the same
/// way on every machine (§13).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Context {
    values: BTreeMap<String, Value>,
}

impl Context {
    /// Nothing set yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// With this name set to this value.
    ///
    /// Takes the value rather than borrowing it, because a context is built once
    /// and rendered with — and replaces what was there, because two values under
    /// one name is a template that means one of them and a reader who cannot
    /// tell which.
    #[must_use]
    pub fn with(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.values.insert(name.into(), value.into());
        self
    }

    /// Set a name without consuming the context.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<Value>) {
        self.values.insert(name.into(), value.into());
    }
}

/// Why a template did not render.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The template is not a template.
    #[error("{at}: {why}")]
    Unreadable {
        /// Where, the way every error in this project says it: the template's
        /// name -- so that the message names the file rather than the string --
        /// and the line and column the engine stopped at, when it knows them.
        at: String,
        /// What the engine said.
        why: String,
    },

    /// It could not be rendered with these values.
    ///
    /// Most often a name nobody set, which this project refuses rather than
    /// rendering as nothing: a directive that silently lost its value is a
    /// configuration file that says something else (§6a).
    #[error("{at}: {why}")]
    Unrenderable {
        /// Where, as for [`Error::Unreadable`].
        at: String,
        /// What went wrong there: for a name nobody set, the name, and the
        /// names there are.
        why: String,
    },
}

/// Render a template with these values.
///
/// `what` is the template's name, and it exists only to be in the error: a
/// message about line 14 of "something" is a message somebody has to go looking
/// for.
///
/// # Errors
///
/// [`Error::Unreadable`] for a template the engine cannot parse and
/// [`Error::Unrenderable`] for one it cannot render — above all a name nobody
/// set.
pub fn render(what: &str, template: &str, context: &Context) -> Result<String, Error> {
    let mut environment = minijinja::Environment::new();

    // Nothing is escaped: every file this project renders is read by something
    // that would choke on `&amp;`.
    environment.set_auto_escape_callback(|_| minijinja::AutoEscape::None);
    // A name nobody set is a refusal rather than an empty string.
    environment.set_undefined_behavior(minijinja::UndefinedBehavior::Strict);
    // A bound on the work, so that a template is an answer and not a wait: a
    // loop over a sequence repeated a billion times is a few characters to
    // write, and without a bound it ran for as long as anybody let it.
    environment.set_fuel(Some(FUEL));
    // In every build, not only a debug one, which is the engine's default: a
    // test would otherwise prove a message the shipped program never prints.
    // Off rather than on because what it adds is the lines around the failure
    // and the values in scope, and [`place`] says why neither is printed.
    environment.set_debug(false);
    // Keep the newline a template file ends with: a configuration file without
    // a final newline is one some parsers read and others do not.
    environment.set_keep_trailing_newline(true);

    // In one step: a template added and then fetched is a fetch that cannot
    // fail, and a branch that cannot be reached is a branch nothing can test.
    // Named after what it is, so that the engine's own message and the lines
    // it quotes say which file they are about rather than `<string>`.
    let rendered = environment
        .template_from_named_str(what, template)
        .map_err(|error| Error::Unreadable {
            at: place(what, template, &error).0,
            why: engine_said(&error),
        })?;

    let mut out = Capped {
        out: Vec::new(),
        passed: false,
    };
    let rendered =
        rendered.render_captured_to(Value::Table(context.values.clone()).engine(), &mut out);
    if out.passed {
        return Err(Error::Unrenderable {
            at: what.to_owned(),
            why: format!(
                "what it renders to passed {} MiB, which no file this project writes comes near",
                LARGEST >> 20
            ),
        });
    }
    rendered
        .map(|_| String::from_utf8_lossy(&out.out).into_owned())
        .map_err(|error| {
            let (at, there) = place(what, template, &error);
            // The engine says "undefined value", and the place it gives is the
            // name: said as the name, beside the names there are, it is a
            // misspelling found at a glance.
            let why = match (error.kind(), there.map(shown)) {
                (minijinja::ErrorKind::UndefinedError, name) => format!(
                    "{} is not set{}",
                    name.map_or_else(|| "a name here".to_owned(), |name| format!("`{name}`")),
                    the_names_there_are(context)
                ),
                (_, Some(expression)) => format!("{}, in `{expression}`", engine_said(&error)),
                (_, None) => engine_said(&error),
            };
            Error::Unrenderable { at, why }
        })
}

/// How much work a template may make the engine do: far past any file this
/// project renders -- a loop over ten thousand hosts is a few hundred thousand
/// -- and far short of a wait.
const FUEL: u64 = 50_000_000;

/// How long what a template renders to may be: the files this project writes
/// are kilobytes, and a configuration that renders past this is not one
/// anybody wrote.
const LARGEST: usize = 16 << 20;

/// Where a template renders to, refusing past [`LARGEST`].
///
/// Printing a sequence repeated a billion times is one instruction to the
/// engine, and the bound on the work does not see it; the bound on what comes
/// out does.
struct Capped {
    out: Vec<u8>,
    /// Whether the bound was reached, which the engine reports only as a
    /// write that failed.
    passed: bool,
}

impl std::io::Write for Capped {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.out.len() + bytes.len() > LARGEST {
            self.passed = true;
            return Err(std::io::Error::other("past the bound"));
        }
        self.out.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Where the engine stopped: the template's name, the line and the column, and
/// the text there -- a name, an expression -- when the engine marks one.
///
/// Not the lines around it, which the engine can draw. The template is a file
/// the person has open, and for the configuration it is one in which a secret
/// written where a reference belongs would be quoted onto a terminal, a CI log,
/// a screenshot: the configuration's parser says the place and no more, for
/// the same reason.
///
/// The engine's mark is not trusted to be inside the text. Fuzzing found one
/// that runs backwards, and its own drawing of that was a crash in the middle
/// of saying what went wrong; such a mark gives the line alone.
fn place<'a>(what: &str, template: &'a str, error: &minijinja::Error) -> (String, Option<&'a str>) {
    let Some((before, there)) = error
        .range()
        .and_then(|range| Some((template.get(..range.start)?, template.get(range)?)))
    else {
        return (
            error
                .line()
                .map_or_else(|| what.to_owned(), |line| format!("{what}:{line}")),
            None,
        );
    };
    let line = before.matches('\n').count() + 1;
    let column = before
        .rsplit('\n')
        .next()
        .unwrap_or_default()
        .chars()
        .count()
        + 1;
    (format!("{what}:{line}:{column}"), Some(there))
}

/// The engine's words, without the place it ends them with: [`place`] says it
/// first, the way every other error does.
fn engine_said(error: &minijinja::Error) -> String {
    match error.detail() {
        Some(detail) => format!("{}: {detail}", error.kind()),
        None => error.kind().to_string(),
    }
}

/// Text from the template as an error shows it: on one line, nothing a
/// terminal would act on, and not past a width anybody reads.
fn shown(text: &str) -> String {
    const WIDEST: usize = 60;
    let line: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .map(|character| {
            if character.is_control() {
                char::REPLACEMENT_CHARACTER
            } else {
                character
            }
        })
        .collect();
    if line.chars().count() > WIDEST {
        format!("{}...", line.chars().take(WIDEST).collect::<String>())
    } else {
        line
    }
}

/// The names a template could have used, for the one it used and nobody set.
///
/// Names only: a value can be anything a command printed.
fn the_names_there_are(context: &Context) -> String {
    const SHOWN: usize = 20;
    let names: Vec<&str> = context.values.keys().map(String::as_str).collect();
    if names.is_empty() {
        return ", and no name is".to_owned();
    }
    match names.split_at_checked(SHOWN) {
        Some((shown, more)) if !more.is_empty() => format!(
            "; the names that are: {}, and {} more",
            shown.join(", "),
            more.len()
        ),
        _ => format!("; the names that are: {}", names.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::{Capped, LARGEST};
    use std::io::Write as _;

    #[test]
    fn the_bound_on_what_comes_out_is_the_bound_and_not_a_byte_less() {
        let mut out = Capped {
            out: Vec::new(),
            passed: false,
        };
        out.write_all(&vec![b'x'; LARGEST]).expect("up to it");
        out.flush().expect("nothing to flush");
        assert!(!out.passed);
        assert!(out.write_all(b"x").is_err(), "a byte past it");
        assert!(out.passed);
        assert_eq!(out.out.len(), LARGEST);
    }
}
