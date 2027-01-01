// SPDX-License-Identifier: Apache-2.0

//! Rendering a template, and nothing else.
//!
//! A template and a context go in, text comes out. **No process, no filesystem,
//! no clock**: this crate cannot reach any of them, which is the whole reason it
//! is a crate rather than a function somewhere convenient
//! ([§15.7](../../../CONTRIBUTING.md)).
//!
//! Gathering the values is the caller's work -- the module whose file the
//! template is -- and it is the half that may run a command or read a file.
//! Rendering with them is this crate's, and it is the half worth testing
//! exhaustively: every loop, every condition and every filter a template can
//! hold ends up here.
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
    /// The same value as the engine holds it.
    fn engine(&self) -> atomos_jinja::Value {
        match self {
            Self::Text(text) => atomos_jinja::Value::from(text.as_str()),
            Self::Number(number) => atomos_jinja::Value::from(*number),
            Self::Decimal(number) => atomos_jinja::Value::from(*number),
            Self::Truth(truth) => atomos_jinja::Value::from(*truth),
            Self::List(values) => {
                atomos_jinja::Value::from(values.iter().map(Self::engine).collect::<Vec<_>>())
            }
            Self::Table(values) => atomos_jinja::Value::from_iter(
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
#[derive(Debug, Clone, PartialEq, Default)]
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

    /// The values as the engine holds them.
    fn engine(&self) -> atomos_jinja::Value {
        atomos_jinja::Value::from_iter(
            self.values
                .iter()
                .map(|(name, value)| (name.clone(), value.engine())),
        )
    }
}

atomos_error::error! {
    /// Why a template did not render.
    #[derive(Debug)]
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
    // The engine as atomos renders with it (decision 0030): it refuses a name
    // nobody set, escapes nothing, keeps the line break a file ends with --
    // every file this project renders is read by something that would choke
    // on `&amp;` -- and bounds the work, so that a template is an answer and
    // not a wait.
    let environment = atomos_jinja::Environment::new();
    let compiled = compiled(&environment, what, template)?;
    // The engine writes no more than 16 MiB: the write past it is refused,
    // and its error says so.
    let mut out = Vec::new();
    compiled
        .render_to_write(context.engine(), &mut out)
        .map(|()| String::from_utf8_lossy(&out).into_owned())
        .map_err(|error| unrenderable(what, template, context, &error))
}

/// The template, compiled.
///
/// In one step: a template added and then fetched is a fetch that cannot
/// fail, and a branch that cannot be reached is a branch nothing can test.
/// Named after what it is, so that the engine's own message and the lines it
/// quotes say which file they are about rather than `<string>`.
fn compiled<'environment, 'source>(
    environment: &'environment atomos_jinja::Environment<'source>,
    what: &'source str,
    template: &'source str,
) -> Result<atomos_jinja::Template<'environment, 'source>, Error> {
    environment
        .template_from_named_str(what, template)
        .map_err(|error| Error::Unreadable {
            at: place(what, template, &error).0,
            why: engine_said(&error),
        })
}

/// The error for a template the engine stopped rendering.
fn unrenderable(
    what: &str,
    template: &str,
    context: &Context,
    error: &atomos_jinja::Error,
) -> Error {
    let (at, there) = place(what, template, error);
    // The engine says "undefined value", and the place it gives is the
    // name: said as the name, beside the names there are, it is a
    // misspelling found at a glance. Only a name, though: what the
    // engine marks can be any expression, and an expression can hold a
    // literal -- the text of the file, which [`place`] says why no
    // error quotes.
    let why = if error.kind() == atomos_jinja::ErrorKind::UndefinedError {
        format!(
            "{} is not set{}",
            there
                .filter(|marked| is_a_name(marked))
                .map_or_else(|| "a name here".to_owned(), |name| format!("`{name}`")),
            the_names_there_are(context)
        )
    } else {
        engine_said(error)
    };
    Error::Unrenderable { at, why }
}

/// Where the engine stopped: the template's name, the line and the column, and
/// the text it marks there, when it marks one.
///
/// Not the lines around it, which the engine can draw. The template is a file
/// the person has open, one in which a secret written where a reference
/// belongs would be quoted onto a terminal, a CI log, a screenshot: the
/// configuration's parser says the place and no more, for the same reason.
///
/// The engine's mark is not trusted to be inside the text. Fuzzing found one
/// that runs backwards, and its own drawing of that was a crash in the middle
/// of saying what went wrong; such a mark gives the line alone.
fn place<'a>(
    what: &str,
    template: &'a str,
    error: &atomos_jinja::Error,
) -> (String, Option<&'a str>) {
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
    (at_the_end_of(what, before), Some(there))
}

/// The place a text ends at, as `name:line:column`.
fn at_the_end_of(what: &str, before: &str) -> String {
    let line = before.matches('\n').count() + 1;
    let column = before
        .rsplit('\n')
        .next()
        .unwrap_or_default()
        .chars()
        .count()
        + 1;
    format!("{what}:{line}:{column}")
}

/// The engine's words, without the place it ends them with: [`place`] says it
/// first, the way every other error does.
fn engine_said(error: &atomos_jinja::Error) -> String {
    match error.detail() {
        Some(detail) => format!("{}: {detail}", error.kind()),
        None => error.kind().to_string(),
    }
}

/// Whether what the engine marked is a name -- `who`, `who.name` -- and so
/// something a person may be shown, rather than an expression that may hold a
/// literal. Bounded, because a name is.
fn is_a_name(marked: &str) -> bool {
    (1..=64).contains(&marked.len())
        && marked
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '.'))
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
    use super::{at_the_end_of, is_a_name};

    #[test]
    fn a_place_is_the_line_and_the_character_after_the_text_before_it() {
        // Requirement: an error says its place as `name:line:column`, a
        // column counted in characters. Technique: partition (nothing
        // before, one line, several, characters of several bytes); oracle:
        // the place counted by hand.
        assert_eq!(at_the_end_of("a.j2", ""), "a.j2:1:1");
        assert_eq!(at_the_end_of("a.j2", "ab"), "a.j2:1:3");
        assert_eq!(at_the_end_of("a.j2", "ab\ncd\n"), "a.j2:3:1");
        assert_eq!(at_the_end_of("a.j2", "x\n\u{e9}\u{e9}"), "a.j2:2:3");
    }

    #[test]
    fn a_name_is_letters_digits_points_and_underscores_up_to_64() {
        // Requirement: only a name is shown of what the engine marked, never
        // an expression that may hold a literal. Technique: boundary (the
        // empty text, 64 and 65 characters) and partition (a dotted name,
        // a space, a quote); oracle: the rule.
        assert!(!is_a_name(""));
        assert!(is_a_name(&"a".repeat(64)));
        assert!(!is_a_name(&"a".repeat(65)));
        assert!(is_a_name("who.name_2"));
        assert!(!is_a_name("a b"));
        assert!(!is_a_name("'secret'"));
    }
}
