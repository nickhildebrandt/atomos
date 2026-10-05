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
    #[error("{what} could not be read as a template: {why}")]
    Unreadable {
        /// What it was called, so that the message names the file rather than
        /// the string.
        what: String,
        /// What the engine said, which includes the line.
        why: String,
    },

    /// It could not be rendered with these values.
    ///
    /// Most often a name nobody set, which this project refuses rather than
    /// rendering as nothing: a directive that silently lost its value is a
    /// configuration file that says something else (§6a).
    #[error("{what} could not be rendered: {why}")]
    Unrenderable {
        /// The template's name.
        what: String,
        /// What the engine said.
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
            what: what.to_owned(),
            why: error.to_string(),
        })?;

    let mut out = Capped {
        out: Vec::new(),
        passed: false,
    };
    let rendered =
        rendered.render_captured_to(Value::Table(context.values.clone()).engine(), &mut out);
    if out.passed {
        return Err(Error::Unrenderable {
            what: what.to_owned(),
            why: format!(
                "what it renders to passed {} MiB, which no file this project writes comes near",
                LARGEST >> 20
            ),
        });
    }
    rendered
        .map(|_| String::from_utf8_lossy(&out.out).into_owned())
        .map_err(|error| Error::Unrenderable {
            what: what.to_owned(),
            // The engine's own message says what went wrong and on which line
            // -- `undefined value (in sshd.j2:1)` -- and its debug information
            // shows the line itself and the names that were in scope, which is
            // what turns "undefined value" into "this name, here, and these
            // were the ones there were".
            why: explained(&error),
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

/// The engine's message, and the lines around the failure when it has them.
fn explained(error: &minijinja::Error) -> String {
    // Not when the place it names runs backwards: the engine's own drawing of
    // it subtracts the start from the end, and a span the parser left that way
    // was a crash in the middle of saying what went wrong.
    if error.range().is_some_and(|range| range.end < range.start) {
        return error.to_string();
    }
    // Trimmed rather than tested: an error with no debug information is the
    // message and nothing after it either way.
    format!("{error}\n{}", error.display_debug_info())
        .trim_end()
        .to_owned()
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
