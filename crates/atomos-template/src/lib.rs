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
//! ## The configuration, rendered as YAML
//!
//! [`render_yaml`] is how the configuration itself is rendered, and it differs
//! in one thing: every value it prints is **one YAML value**, in the form the
//! place it lands in needs, unless the template says `| raw` -- so that what a
//! file or a command gave is never structure ([decision
//! 0021](../../../docs/decisions/0021-a-value-is-one-value.md)). A truth it
//! prints as a value is YAML's `true`, not Jinja's `True`.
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

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

mod yaml;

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

    /// The values as `minijinja` holds them.
    fn engine(&self) -> minijinja::Value {
        minijinja::Value::from_iter(
            self.values
                .iter()
                .map(|(name, value)| (name.clone(), value.engine())),
        )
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
    let environment = environment();
    let compiled = compiled(&environment, what, template)?;
    let mut out = Capped::new(None);
    let rendered = compiled
        .render_captured_to(context.engine(), &mut out)
        .map(drop);
    if out.passed {
        return Err(too_long(what));
    }
    rendered
        .map(|()| String::from_utf8_lossy(&out.out).into_owned())
        .map_err(|error| unrenderable(what, template, context, &error))
}

/// Render a configuration: as [`render`] does, with every value it prints
/// printed as **one YAML value** (Q-101).
///
/// A value from a file or a command is then text wherever it lands, never
/// structure: a key, a list entry, a block it brings with it. Where it is
/// printed -- after `key: `, inside quotes, in a block scalar -- decides how,
/// and a place where it could still be more than one value is refused with
/// what to write instead; decision 0021 has the table. `| raw` is the one way to
/// print a value as YAML, and says so where it is used.
///
/// Inside a `{% set %}` block or a `{% filter %}` block, a value is printed as
/// Jinja prints it: what those make is text the template goes on to use, and
/// that text is printed as one value where it lands.
///
/// # Errors
///
/// As [`render`], and [`Error::Unrenderable`] at the value's place in the
/// template for a value that could be more than one where it is printed.
pub fn render_yaml(what: &str, template: &str, context: &Context) -> Result<String, Error> {
    if let Some(offset) = template.find([yaml::OPEN, yaml::CLOSE]) {
        return Err(Error::Unreadable {
            at: at_the_end_of(what, &template[..offset]),
            why: MARKING.to_owned(),
        });
    }
    let marks = Arc::new(Mutex::new(Marks::default()));
    let mut environment = environment();
    environment.add_filter("raw", |value: minijinja::Value| {
        minijinja::Value::from_object(Raw(value.to_string()))
    });
    environment.set_formatter(printing(Arc::clone(&marks)));
    // Compiled once and the values converted once, however often it renders.
    let rendering = Rendering {
        what,
        template,
        context,
        compiled: compiled(&environment, what, template)?,
        values: context.engine(),
        marks,
    };
    loop {
        if let Marked::Text {
            text,
            printed,
            asked_at,
        } = rendering.marked()?
        {
            return match yaml::placed(&text, &printed) {
                Ok(placed) if placed.len() <= LARGEST => Ok(placed),
                Ok(_) => Err(too_long(what)),
                Err(unplaceable) => Err(rendering.where_it_was(&asked_at, unplaceable)),
            };
        }
    }
}

/// An engine set up the way every template here is rendered.
fn environment<'source>() -> minijinja::Environment<'source> {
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
    environment
}

/// The template, compiled.
///
/// In one step: a template added and then fetched is a fetch that cannot
/// fail, and a branch that cannot be reached is a branch nothing can test.
/// Named after what it is, so that the engine's own message and the lines it
/// quotes say which file they are about rather than `<string>`.
fn compiled<'environment, 'source>(
    environment: &'environment minijinja::Environment<'source>,
    what: &'source str,
    template: &'source str,
) -> Result<minijinja::Template<'environment, 'source>, Error> {
    environment
        .template_from_named_str(what, template)
        .map_err(|error| Error::Unreadable {
            at: place(what, template, &error).0,
            why: engine_said(&error),
        })
}

/// The error for a template that rendered past [`LARGEST`].
fn too_long(what: &str) -> Error {
    Error::Unrenderable {
        at: what.to_owned(),
        why: format!(
            "what it renders to passed {} MiB, which no file this project writes comes near",
            LARGEST >> 20
        ),
    }
}

/// The error for a template the engine stopped rendering.
fn unrenderable(what: &str, template: &str, context: &Context, error: &minijinja::Error) -> Error {
    let (at, there) = place(what, template, error);
    // The engine says "undefined value", and the place it gives is the
    // name: said as the name, beside the names there are, it is a
    // misspelling found at a glance. Only a name, though: what the
    // engine marks can be any expression, and an expression can hold a
    // literal -- the text of the file, which [`place`] says why no
    // error quotes.
    let why = if error.kind() == minijinja::ErrorKind::UndefinedError {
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
///
/// For a configuration it is also where a value printed into the text becomes
/// a mark: the one write that reaches it while the formatter is printing a
/// value is that value, and a value written into a capture never reaches it.
struct Capped {
    out: Vec<u8>,
    /// Whether the bound was reached, which the engine reports only as a
    /// write that failed.
    passed: bool,
    /// What the formatter shares with the text, for a configuration.
    marks: Option<Arc<Mutex<Marks>>>,
}

impl Capped {
    fn new(marks: Option<Arc<Mutex<Marks>>>) -> Self {
        Self {
            out: Vec::new(),
            passed: false,
            marks,
        }
    }
}

impl std::io::Write for Capped {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mark;
        let mut written = bytes;
        if let Some(marks) = &self.marks {
            let mut marks = lock(marks);
            if marks.printing {
                marks.reached = true;
                mark = format!("{}{}{}", yaml::OPEN, marks.printed.len(), yaml::CLOSE);
                written = mark.as_bytes();
            } else if std::str::from_utf8(bytes)
                .is_ok_and(|text| text.contains([yaml::OPEN, yaml::CLOSE]))
            {
                marks.stopped = Some(Stop::Stray);
                return Err(std::io::Error::other("a character values are marked with"));
            }
        }
        if self.out.len() + written.len() > LARGEST {
            self.passed = true;
            return Err(std::io::Error::other("past the bound"));
        }
        self.out.extend_from_slice(written);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What the formatter and the text share while a configuration renders.
#[derive(Debug, Default)]
struct Marks {
    /// How many values the template has printed, wherever they went.
    asked: usize,
    /// Whether the formatter is writing a value, and so whether a write is one.
    printing: bool,
    /// Whether the value being written reached the text rather than a capture.
    reached: bool,
    /// What each mark in the text stands for.
    printed: Vec<yaml::Printed>,
    /// When each mark's value was printed, counted as [`Marks::asked`] counts.
    asked_at: Vec<usize>,
    /// What the values that reached the text hold, bounded like the text.
    held: usize,
    /// Why this module stopped the render, if it did.
    stopped: Option<Stop>,
    /// The empty values known to go into a capture, which are written as
    /// nothing rather than looked for. Kept from one render to the next.
    into_captures: BTreeSet<usize>,
    /// The work the renders thrown away took, which the next one goes on
    /// from: each is a render again from the start, and without a bound they
    /// shared, a loop of empty values in captures was as many renders as
    /// turns. Kept from one render to the next.
    spent: u64,
    /// A value to stop at: to find where in the template a value is.
    stop: Option<usize>,
}

/// Why a render of a configuration was stopped by this module rather than by
/// the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// An empty value went into a capture, and the render is thrown away.
    Again,
    /// A character marks are made of was written as text.
    Stray,
}

impl Marks {
    /// Ready for the next render: what the ones before learned, kept; what
    /// one render finds, taken.
    fn taken(&mut self) -> Self {
        let kept = Self {
            into_captures: std::mem::take(&mut self.into_captures),
            spent: self.spent,
            stop: self.stop,
            ..Self::default()
        };
        std::mem::replace(self, kept)
    }
}

/// What a value written while nobody can tell where it goes is written as: an
/// empty value is no write at all, so it is looked for with this, and a render
/// in which it lands in a capture is thrown away.
const LOOKED_FOR: &str = "\u{e000}";

/// The marks, whoever held them last: nothing that holds them can panic.
fn lock(marks: &Mutex<Marks>) -> MutexGuard<'_, Marks> {
    marks.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A render of a configuration, with its values as marks.
enum Marked {
    /// An empty value went into a capture, and is known to now.
    Again,
    /// The text, and what its marks stand for.
    Text {
        text: String,
        printed: Vec<yaml::Printed>,
        asked_at: Vec<usize>,
    },
}

/// The formatter for a configuration: a value the template prints is written
/// as Jinja writes it, and becomes a mark if it reaches the text.
fn printing(
    marks: Arc<Mutex<Marks>>,
) -> impl Fn(
    &mut minijinja::Output<'_>,
    &minijinja::State<'_, '_>,
    &minijinja::Value,
) -> Result<(), minijinja::Error>
+ Send
+ Sync
+ 'static {
    move |out, engine, value| {
        if let Some(Raw(text)) = value.downcast_object_ref::<Raw>() {
            return Ok(out.write_str(text)?);
        }
        // An `if` without an `else` that was false: nothing, as Jinja prints
        // it. A name nobody set never gets here; the engine refuses it first.
        if value.is_undefined() {
            return Ok(());
        }
        let text = value
            .as_str()
            .map_or_else(|| Cow::Owned(value.to_string()), Cow::Borrowed);

        let mut state = lock(&marks);
        let asked = state.asked;
        state.asked += 1;
        let spent = state.spent + engine.fuel_levels().map_or(0, |(spent, _)| spent);
        if spent > FUEL {
            return Err(minijinja::Error::new(
                minijinja::ErrorKind::InvalidOperation,
                AGAIN_AND_AGAIN,
            ));
        }
        if state.stop == Some(asked) {
            return Err(minijinja::Error::new(
                minijinja::ErrorKind::InvalidOperation,
                "the value looked for",
            ));
        }
        let looked_for = text.is_empty() && !state.into_captures.contains(&asked);
        state.printing = true;
        state.reached = false;
        drop(state);
        let written = out.write_str(if looked_for { LOOKED_FOR } else { &text });
        let mut state = lock(&marks);
        state.printing = false;
        written?;

        if !state.reached {
            if looked_for {
                state.stopped = Some(Stop::Again);
                state.into_captures.insert(asked);
                state.spent = spent;
                return Err(minijinja::Error::new(
                    minijinja::ErrorKind::InvalidOperation,
                    "an empty value in a capture",
                ));
            }
            return Ok(());
        }
        let mut held = state.held;
        let printed = yaml::printed(value, &mut held)
            .map_err(|why| minijinja::Error::new(minijinja::ErrorKind::InvalidOperation, why))?;
        if held > LARGEST {
            return Err(minijinja::Error::new(
                minijinja::ErrorKind::InvalidOperation,
                format!(
                    "the values it prints passed {} MiB, which no configuration comes near",
                    LARGEST >> 20
                ),
            ));
        }
        state.held = held;
        state.printed.push(printed);
        state.asked_at.push(asked);
        Ok(())
    }
}

/// What `| raw` makes of a value: its text, printed as it is wherever it
/// lands -- YAML, if the text is.
#[derive(Debug)]
struct Raw(String);

impl minijinja::value::Object for Raw {
    fn repr(self: &Arc<Self>) -> minijinja::value::ObjectRepr {
        minijinja::value::ObjectRepr::Plain
    }

    fn render(self: &Arc<Self>, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(&self.0)
    }
}

/// Why a configuration may not hold the characters its values are marked with.
const MARKING: &str = "U+E000 or U+E001, characters set aside for private use, which a \
                       configuration is rendered by marking its values with: take it out, or \
                       write it as `\\ue000` inside double quotes";

/// Why a configuration is refused that prints a great many empty values into
/// captures.
const AGAIN_AND_AGAIN: &str = "finding where the empty values it prints go took the whole bound \
                               on the work: an empty value printed inside a `{% set %}` or \
                               `{% filter %}` block or a macro is found by rendering again up to \
                               it, so thousands of them are thousands of renders -- print one \
                               only when it is not empty, `{% if v %}{{ v }}{% endif %}`";

/// A configuration being rendered, as often as it takes to know where its
/// values go.
struct Rendering<'a, 'environment> {
    what: &'a str,
    template: &'a str,
    context: &'a Context,
    compiled: minijinja::Template<'environment, 'a>,
    /// The context as the engine holds it.
    values: minijinja::Value,
    marks: Arc<Mutex<Marks>>,
}

impl Rendering<'_, '_> {
    /// One render, with its values as marks.
    fn marked(&self) -> Result<Marked, Error> {
        let mut out = Capped::new(Some(Arc::clone(&self.marks)));
        let rendered = self
            .compiled
            .render_captured_to(self.values.clone(), &mut out)
            .map(drop);
        let marks = lock(&self.marks).taken();

        if out.passed {
            return Err(too_long(self.what));
        }
        if marks.stopped == Some(Stop::Again) {
            return Ok(Marked::Again);
        }
        match rendered {
            Ok(()) => Ok(Marked::Text {
                text: String::from_utf8_lossy(&out.out).into_owned(),
                printed: marks.printed,
                asked_at: marks.asked_at,
            }),
            Err(error) if marks.stopped == Some(Stop::Stray) => Err(Error::Unrenderable {
                at: place(self.what, self.template, &error).0,
                why: MARKING.to_owned(),
            }),
            Err(error) => Err(unrenderable(self.what, self.template, self.context, &error)),
        }
    }

    /// The error for a value that could not be placed, at its place in the
    /// template: the template is rendered again, the same way, and stopped at
    /// the value, which the engine places.
    fn where_it_was(&self, asked_at: &[usize], unplaceable: yaml::Unplaceable) -> Error {
        let found = asked_at.get(unplaceable.mark).and_then(|&asked| {
            lock(&self.marks).stop = Some(asked);
            self.marked().err()
        });
        let at = match found {
            Some(Error::Unrenderable { at, .. } | Error::Unreadable { at, .. }) => at,
            None => format!(
                "{}, line {} of what it renders to, column {}",
                self.what, unplaceable.line, unplaceable.column
            ),
        };
        Error::Unrenderable {
            at,
            why: unplaceable.why,
        }
    }
}

/// Where the engine stopped: the template's name, the line and the column, and
/// the text it marks there, when it marks one.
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
fn engine_said(error: &minijinja::Error) -> String {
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
    use super::{Capped, Context, LARGEST, Rendering, compiled, environment, yaml};
    use std::io::Write as _;

    #[test]
    fn a_value_the_second_render_does_not_find_is_placed_in_what_was_rendered() {
        // The second render is the first one again, so it always finds the
        // value; a mark it was never asked about still gets a place.
        let (environment, context) = (environment(), Context::new());
        let rendering = Rendering {
            what: "a.yaml",
            template: "a: b\n",
            context: &context,
            compiled: compiled(&environment, "a.yaml", "a: b\n").expect("a template"),
            values: context.engine(),
            marks: std::sync::Arc::default(),
        };
        let error = rendering.where_it_was(
            &[],
            yaml::Unplaceable {
                mark: 0,
                line: 3,
                column: 7,
                why: "why".to_owned(),
            },
        );
        assert_eq!(
            error.to_string(),
            "a.yaml, line 3 of what it renders to, column 7: why"
        );
    }

    #[test]
    fn the_bound_on_what_comes_out_is_the_bound_and_not_a_byte_less() {
        let mut out = Capped::new(None);
        out.write_all(&vec![b'x'; LARGEST]).expect("up to it");
        out.flush().expect("nothing to flush");
        assert!(!out.passed);
        assert!(out.write_all(b"x").is_err(), "a byte past it");
        assert!(out.passed);
        assert_eq!(out.out.len(), LARGEST);
    }
}
