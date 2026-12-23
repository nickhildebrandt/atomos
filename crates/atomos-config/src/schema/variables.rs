// SPDX-License-Identifier: Apache-2.0

//! Values the configuration looks up once, before anything is built.
//!
//! A variable has a name and exactly one source: a literal, a file on the build
//! machine, or a command run there (§15.7). What it is *for* is everywhere: a
//! variable may be used anywhere in the file, as `{{ name }}`, because the
//! configuration is rendered with the resolved values before it is parsed.
//!
//! ## The two halves, and which crate does which
//!
//! This one owns **what may be written**: the block, its shape, and every way it
//! can be wrong. Resolving it — reading a file, running a command — is the
//! engine's, because this crate runs no process and reads nothing a variable
//! names (the inputs check, which looks at the files a configuration copies,
//! is the one part of it that touches the filesystem at all), and rendering is
//! the template library's. That split is §15.7's and it is the
//! reason the dangerous half is one function in one file.
//!
//! ## Why the block is read twice
//!
//! Once on its own, before anything else, and once as part of the configuration.
//! [`block_of`] does the first: it finds the top-level `variables:` block in the
//! **unrendered** text and parses only that, because the rest of the file may
//! still be full of `{{ … }}` and is not YAML anybody can read yet. The second
//! is the ordinary parse of the rendered file, which sees the block like any
//! other and validates it again.
//!
//! So the block's extent is decided textually, and the rule that makes that safe
//! is YAML's own: a top-level key starts in column one. The block runs from
//! `variables:` to the next line that begins with a character other than a space
//! — blank lines and comments included, because neither ends a block.
//!
//! ## What a variable may not do
//!
//! **Refer to another variable.** Everything is resolved once, in one pass
//! (§14b); a variable that could name another is a small language with an
//! evaluation order, and the next question after it is whether the order is
//! documented.
//!
//! ## What a variable may be
//!
//! **Any value YAML can hold** (Q-069): text, a number, true or false, a list
//! to loop over, a table, and tables inside lists. The file is rendered with
//! Jinja's full expressiveness — loops, conditions, arithmetic, filters —
//! and none of that costs determinism, because all of it happens once, in the
//! resolution phase, before anything is built (§14b).

use std::collections::BTreeMap;

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::units::Limit;
use crate::error::{Error, Location};
use crate::schema::registry::{self, Absence, Described, Field, Kind, Shape, Shaped, Value, Word};

/// A value written in the file: whatever YAML can hold.
///
/// Which one a scalar is, is YAML's own resolution: `true` is a truth before it
/// is text, `8` is a number before it is text, `2.5` a decimal — and `2.4.1` is
/// text, because it is none of the others.
#[derive(Debug, Clone, PartialEq)]
pub enum Datum {
    /// True or false.
    Truth(bool),
    /// A whole number.
    Number(i64),
    /// A number with a fractional part.
    Decimal(f64),
    /// Text.
    Text(String),
    /// Several values, which a loop can walk.
    List(Vec<Datum>),
    /// Named values, which a loop walks in name order (§13).
    Table(BTreeMap<String, Datum>),
}

impl Shaped for Datum {
    const SHAPE: Shape = Shape::Value(Value::Datum);
}

impl<'de> Deserialize<'de> for Datum {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(AnyValue)
    }
}

/// Said of a null, which YAML can hold and a variable cannot: a template that
/// printed it would print nothing, or `none`, where a value was meant.
const NOTHING: &str = "a null (`~`, `null`, or a key with nothing after it) is no value a \
                       variable can hold: write the value, or leave the entry out";

/// Said of a number past what a whole number holds. As a decimal it would be
/// rounded, and `{{ name }}` would print another number than the one written.
const TOO_LARGE: &str = "a number beyond 9223372036854775807 either way is more than a \
                         variable holds exactly; in quotes it is text";

/// Reads one [`Datum`], whatever YAML made of it.
///
/// By hand rather than derived: tried variant by variant, a number too large
/// for a whole one became a decimal that prints differently, and a null was
/// refused in words that name this type rather than anything in the file.
struct AnyValue;

impl<'de> serde::de::Visitor<'de> for AnyValue {
    type Value = Datum;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("text, a number, true or false, a list or a table")
    }

    fn visit_bool<E: serde::de::Error>(self, truth: bool) -> Result<Datum, E> {
        Ok(Datum::Truth(truth))
    }

    fn visit_i64<E: serde::de::Error>(self, number: i64) -> Result<Datum, E> {
        Ok(Datum::Number(number))
    }

    fn visit_u64<E: serde::de::Error>(self, number: u64) -> Result<Datum, E> {
        i64::try_from(number)
            .map(Datum::Number)
            .map_err(|_| E::custom(TOO_LARGE))
    }

    fn visit_u128<E: serde::de::Error>(self, _number: u128) -> Result<Datum, E> {
        Err(E::custom(TOO_LARGE))
    }

    fn visit_i128<E: serde::de::Error>(self, _number: i128) -> Result<Datum, E> {
        Err(E::custom(TOO_LARGE))
    }

    fn visit_f64<E: serde::de::Error>(self, number: f64) -> Result<Datum, E> {
        // 2^63: from here on every decimal is a whole number, and one a whole
        // number cannot hold.
        if number.abs() >= 9_223_372_036_854_775_808.0 {
            return Err(E::custom(TOO_LARGE));
        }
        Ok(Datum::Decimal(number))
    }

    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Datum, E> {
        Ok(Datum::Text(text.to_owned()))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Datum, E> {
        Err(E::custom(NOTHING))
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut items: A) -> Result<Datum, A::Error> {
        let mut out = Vec::new();
        while let Some(item) = items.next_element()? {
            out.push(item);
        }
        Ok(Datum::List(out))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut entries: A) -> Result<Datum, A::Error> {
        let mut out = BTreeMap::new();
        while let Some((name, value)) = entries.next_entry::<String, Datum>()? {
            out.insert(name, value);
        }
        Ok(Datum::Table(out))
    }
}

/// Where a variable's value comes from.
///
/// One map with one of three keys rather than three spellings of a variable: the
/// schema's rule is one spelling per thing, and a field that is sometimes a
/// string and sometimes a map is two syntaxes to learn and two paths to test.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Variable {
    /// Written in the file: any value YAML can hold.
    #[serde(default)]
    pub value: Option<Spanned<Datum>>,

    /// Read from a file on the build machine, trimmed.
    #[serde(default)]
    pub file: Option<Spanned<String>>,

    /// Run on the build machine: a program and its arguments, however many.
    ///
    /// Never a string that gets split, and never a `PATH` lookup — the first
    /// element is an absolute path to a program (§15.7).
    #[serde(default)]
    pub command: Option<Vec<Spanned<String>>>,

    /// Where the command runs. The configuration's own directory unless this
    /// says otherwise, and it may point outside it: the operator's source tree
    /// is theirs to lay out.
    #[serde(default)]
    pub working_directory: Option<Spanned<String>>,

    /// How long the command may run before it is stopped and the variable
    /// refused: [`PATIENCE`] seconds when this is not written, and no limit at
    /// all when it is `unlimited` -- the operator's deliberate, visible choice,
    /// so that leaving the field out never means waiting for ever (Q-086).
    #[serde(default)]
    pub timeout: Option<Spanned<Limit>>,

    /// How a command's output or a file's contents is read, when it is not
    /// text: `yaml` reads it as YAML, and JSON with it, since JSON is a subset
    /// of YAML (Q-073). The value is then a table or a list like a literal one,
    /// and output that does not parse is an error at the variable, naming where
    /// it came from.
    #[serde(default)]
    pub parse: Option<Spanned<Parse>>,
}

impl Described for Variable {
    const BLOCK: &'static registry::Block = {
        let (value, file, command, working_directory, timeout, parse) = match None::<&Self> {
            Some(Self {
                value,
                file,
                command,
                working_directory,
                timeout,
                parse,
            }) => (
                Some(value),
                Some(file),
                Some(command),
                Some(working_directory),
                Some(timeout),
                Some(parse),
            ),
            None => (None, None, None, None, None, None),
        };
        &registry::Block {
            name: "Variable",
            help: "Where a variable's value comes from. One map with one of three keys rather than \
                three spellings of a variable: the schema's rule is one spelling per thing, and a \
                field that is sometimes a string and sometimes a map is two syntaxes to learn and \
                two paths to test.",
            closed: true,
            fields: &[
                Field::of(
                    value,
                    "value",
                    Kind::Fact,
                    Absence::Nothing("none; one of `value`, `file` and `command` is written"),
                    "Written in the file: any value YAML can hold.",
                ),
                Field::of(
                    file,
                    "file",
                    Kind::Fact,
                    Absence::Nothing("none; one of `value`, `file` and `command` is written"),
                    "Read from a file on the build machine, trimmed.",
                ),
                Field::of(
                    command,
                    "command",
                    Kind::Fact,
                    Absence::Nothing("none; one of `value`, `file` and `command` is written"),
                    "Run on the build machine: a program and its arguments, however many. Never a \
                        string that gets split, and never a `PATH` lookup \u{2014} the first \
                        element is an absolute path to a program (\u{a7}15.7).",
                ),
                Field::of(
                    working_directory,
                    "working_directory",
                    Kind::Fact,
                    Absence::Filled("the file's own directory"),
                    "Where the command runs. The configuration's own directory unless this says \
                        otherwise, and it may point outside it: the operator's source tree is \
                        theirs to lay out.",
                ),
                Field::of(
                    timeout,
                    "timeout",
                    Kind::Tool,
                    Absence::Limit("60s"),
                    "How long the command may run before it is stopped and the variable refused: \
                        `PATIENCE` seconds when this is not written, and no limit at all when it \
                        is `unlimited` -- the operator's deliberate, visible choice, so that \
                        leaving the field out never means waiting for ever (Q-086).",
                ),
                Field::of(
                    parse,
                    "parse",
                    Kind::Fact,
                    Absence::Nothing("none: the value is the text as it is"),
                    "How a command's output or a file's contents is read, when it is not text: \
                        `yaml` reads it as YAML, and JSON with it, since JSON is a subset of YAML \
                        (Q-073). The value is then a table or a list like a literal one, and \
                        output that does not parse is an error at the variable, naming where it \
                        came from.",
                ),
            ],
        }
    };
}

/// How structured output is read.
///
/// One variant, and a closed list rather than a string: a format this project
/// does not read is a refusal at the check step, not a surprise at a build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Parse {
    /// YAML, and therefore JSON.
    Yaml,
}

impl Shaped for Parse {
    const SHAPE: Shape = {
        let (Some(Self::Yaml) | None) = None::<Self>;
        Shape::Value(Value::Word(&[Word {
            word: "yaml",
            help: "YAML, and therefore JSON.",
        }]))
    };
}

/// Structured output that does not read: what the parser said, where in the
/// output it was, and nothing else.
#[derive(Debug, thiserror::Error)]
#[error("{}", unstructured(why))]
pub struct Unstructured {
    /// What the reader said: boxed, as an error is passed on.
    pub why: Box<atomos_yaml::Error>,
}

/// What the reader said, after the line and the column where it says them.
fn unstructured(error: &atomos_yaml::Error) -> String {
    format!("{}: {}", error.location(), crate::parser_said(error))
}

/// Read structured output as a value.
///
/// With the parser the configuration itself is read with, so nothing new is
/// trusted with it (Q-073).
///
/// # Errors
///
/// [`Unstructured`]: what the parser said, where in the output it was, and
/// nothing else -- including for output that is empty, which is no value a
/// template could use. Not the excerpt the parser would quote: the output is
/// not a file anybody has open, and its name in the excerpt would be
/// `<input>`.
pub fn structured(text: &str) -> Result<Datum, Unstructured> {
    atomos_yaml::read::<Datum>(text).map_err(|error| Unstructured {
        why: Box::new(error),
    })
}

/// Just the variables, for reading the block before the file is renderable.
#[derive(Debug, Deserialize)]
struct JustTheBlock {
    #[serde(default)]
    variables: BTreeMap<String, Spanned<Variable>>,
}

impl Described for JustTheBlock {
    const BLOCK: &'static registry::Block = {
        let (variables,) = match None::<&Self> {
            Some(Self { variables }) => (Some(variables),),
            None => (None,),
        };
        &registry::Block {
            name: "JustTheBlock",
            help: "Just the variables, for reading the block before the file is renderable.",
            closed: false,
            fields: &[Field::of(
                variables,
                "variables",
                Kind::List,
                Absence::Nothing("none"),
                "The file's variables, each by its name.",
            )],
        }
    };
}

/// The variables block's description: what either file's reader reads alone,
/// before the rest of the file can be rendered, and so a root of the schema
/// registry's beside the files' own.
pub(crate) const READ_ALONE: &registry::Block = JustTheBlock::BLOCK;

/// How many seconds a command that fills a variable has when its variable says
/// nothing: long past what reading a version out of a repository takes, and
/// short enough that a command waiting on something that is not coming is
/// stopped and named within the minute (§13, Q-086).
pub const PATIENCE: u64 = 60;

/// What a variable is filled from, once the shape has been checked.
///
/// The engine matches on this instead of on three `Option`s, so "exactly one of
/// the three" is decided here and cannot be got wrong there.
#[derive(Debug, Clone, PartialEq)]
pub enum From {
    /// The value is in the file.
    Literal(Datum),
    /// The value is the contents of this path, relative to the configuration.
    File(String),
    /// The value is what this program printed, run in this directory.
    Command {
        /// The program and its arguments, the program absolute.
        argv: Vec<String>,
        /// Relative to the configuration's directory, when it was named.
        working_directory: Option<String>,
        /// How many seconds it may run, or `None` for as long as it takes --
        /// which only `timeout: unlimited` asks for.
        seconds: Option<u64>,
    },
}

impl Variable {
    /// Where this variable's value comes from.
    ///
    /// # Errors
    ///
    /// Never, for a variable the check step has seen: validation is what makes
    /// exactly one of the three present. The `None` is for a caller that skipped
    /// it.
    #[must_use]
    pub fn from(&self) -> Option<From> {
        match (&self.value, &self.file, &self.command) {
            (Some(value), None, None) => Some(From::Literal(value.value.clone())),
            (None, Some(file), None) => Some(From::File(file.value.clone())),
            (None, None, Some(command)) => Some(From::Command {
                argv: command.iter().map(|word| word.value.clone()).collect(),
                working_directory: self
                    .working_directory
                    .as_ref()
                    .map(|directory| directory.value.clone()),
                seconds: match self.timeout.as_ref().map(|given| &given.value) {
                    None => Some(PATIENCE),
                    Some(Limit::Unlimited) => None,
                    Some(Limit::Within(limit)) => Some(limit.seconds()),
                },
            }),
            _ => None,
        }
    }
}

/// Read the `variables:` block out of a configuration that has not been
/// rendered yet.
///
/// Each variable with where it is written, because resolving it is where most
/// of what goes wrong with one goes wrong, and that error says where too (§6).
///
/// # Errors
///
/// [`Error`] if the block is not valid YAML, if a variable is shaped
/// wrongly, or if one refers to another.
pub fn block_of(path: &str, source: &str) -> Result<BTreeMap<String, Spanned<Variable>>, Error> {
    let Some(block) = slice_of(source) else {
        return Ok(BTreeMap::new());
    };

    // A variable that names another is refused here rather than by the renderer,
    // because the message wants to say *why* — and because the renderer is not
    // running yet. A statement inside the block is the same thing by another
    // route. A comment is neither: the slice runs on through the comments after
    // the block, and one may well mention a tag.
    let tagged = block
        .text
        .split_terminator('\n')
        .zip(block.line..)
        .filter(|(line, _)| !line.trim_start().starts_with('#'))
        .find(|(line, _)| line.contains("{{") || line.contains("{%"));
    if let Some((_, line)) = tagged {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: Location { line, column: 1 },
            field: "variables".to_owned(),
            problem: "a variable that refers to another variable".to_owned(),
            expected: "a literal, a file, or a command".to_owned(),
            found: "a template tag inside the block".to_owned(),
            remedy: "everything is resolved once, in one pass (§14b): a variable that could \
                     name another would be a small language with an evaluation order. Put the \
                     value together where it is used instead"
                .to_owned(),
        }
        .at());
    }

    // The slice is padded with the newlines it came after, so every line number
    // in an error is the line in the file rather than the line in the slice.
    let padded = format!(
        "{}{}",
        "\n".repeat(usize::try_from(block.line).unwrap_or(1) - 1),
        block.text
    );
    let read: JustTheBlock = atomos_yaml::read(&padded).map_err(|error| Error::Parse {
        path: path.to_owned(),
        location: Some(crate::parser_location(&error)),
        message: format!("the variables block: {}", crate::parser_said(&error)),
    })?;
    validate(path, &read.variables)?;
    Ok(read.variables)
}

/// Where the block is in the file.
struct Block {
    /// Its text, starting with the `variables:` line.
    text: String,
    /// Which line that is, counting from one.
    line: u64,
}

/// The `variables:` block, as text.
///
/// Textual on purpose: the rest of the file is not YAML yet. The extent is
/// YAML's own rule — a top-level key starts in column one — and neither a blank
/// line nor a comment ends a block. A line ends at its line feed alone, as
/// atomos's YAML reads it: a carriage return before it stays in the slice,
/// where the reader refuses it as it refuses it in the whole file -- before
/// any variable is resolved, rather than after its command ran.
fn slice_of(source: &str) -> Option<Block> {
    let mut lines = source.split_terminator('\n').enumerate();
    let (start, _) = lines
        .find(|(_, line)| line.starts_with("variables:") && line.trim_end() != "variables: |")?;

    let mut text = String::new();
    for line in source.split_terminator('\n').skip(start) {
        let ends = !text.is_empty()
            && !line.trim().is_empty()
            && !line.starts_with(' ')
            && !line.starts_with('#');
        if ends {
            break;
        }
        text.push_str(line);
        text.push('\n');
    }
    Some(Block {
        text,
        line: u64::try_from(start).unwrap_or(0) + 1,
    })
}

/// Check every variable.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(
    path: &str,
    variables: &BTreeMap<String, Spanned<Variable>>,
) -> Result<(), Error> {
    for (name, variable) in variables {
        // A map key has no span of its own, so a message about the variable as
        // a whole points at its block -- even an empty one.
        let place = at(variable);
        validate_name(path, name, place)?;
        validate_source(path, name, place, &variable.value)?;
    }
    Ok(())
}

/// The name is written into a template tag, so it is what a template tag can
/// hold: lowercase, digits and underscores.
fn validate_name(path: &str, name: &str, place: Location) -> Result<(), Error> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: place,
        field: "variables".to_owned(),
        problem: "not a name a template tag can hold".to_owned(),
        expected: "up to 64 characters of a-z, 0-9 and _, starting with a letter".to_owned(),
        found: format!("{name:?}"),
        remedy: "the name is what `{{ name }}` writes, so it is limited to what that can \
                 mean without quoting"
            .to_owned(),
    }
    .at())
}

/// The fields that say how a source is read, each beside a source it can say
/// it of.
fn beside_their_source(path: &str, name: &str, variable: &Variable) -> Result<(), Error> {
    if let Some(parse) = &variable.parse
        && variable.value.is_some()
    {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(parse),
            field: format!("variables.{name}.parse"),
            problem: "a written value asked to be parsed".to_owned(),
            expected: "`parse` only beside `command` or `file`".to_owned(),
            found: "a variable that is a value".to_owned(),
            remedy: "a `value` is already YAML, so it is a table or a list as written; \
                     `parse: yaml` is for output that arrives as text"
                .to_owned(),
        }
        .at());
    }

    if let Some(directory) = &variable.working_directory
        && variable.command.is_none()
    {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(directory),
            field: format!("variables.{name}.working_directory"),
            problem: "a working directory for something that does not run".to_owned(),
            expected: "`working_directory` only beside `command`".to_owned(),
            found: "a variable that is a value or a file".to_owned(),
            remedy: "a file path is relative to the configuration; only a command has a \
                     directory to run in"
                .to_owned(),
        }
        .at());
    }

    if let Some(timeout) = &variable.timeout
        && variable.command.is_none()
    {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(timeout),
            field: format!("variables.{name}.timeout"),
            problem: "a time limit for something that does not run".to_owned(),
            expected: "`timeout` only beside `command`".to_owned(),
            found: "a variable that is a value or a file".to_owned(),
            remedy: "only a command can take long; a file is read and a value is written"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Exactly one source, and a command that is a program rather than a wish.
fn validate_source(
    path: &str,
    name: &str,
    place: Location,
    variable: &Variable,
) -> Result<(), Error> {
    let sources = usize::from(variable.value.is_some())
        + usize::from(variable.file.is_some())
        + usize::from(variable.command.is_some());
    if sources != 1 {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: place,
            field: format!("variables.{name}"),
            problem: if sources == 0 {
                "a variable with nothing to fill it".to_owned()
            } else {
                "a variable with more than one source".to_owned()
            },
            expected: "exactly one of `value`, `file` or `command`".to_owned(),
            found: format!("{sources} of them"),
            remedy: "one source per variable, so that what a value came from is one line \
                     rather than a precedence rule"
                .to_owned(),
        }
        .at());
    }

    beside_their_source(path, name, variable)?;

    let Some(command) = &variable.command else {
        return Ok(());
    };
    let Some(program) = command.first() else {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: place,
            field: format!("variables.{name}.command"),
            problem: "an empty command".to_owned(),
            expected: "a program and its arguments".to_owned(),
            found: "nothing".to_owned(),
            remedy: "name the program by its absolute path, then each argument as its own \
                     list entry"
                .to_owned(),
        }
        .at());
    };
    if program.value.starts_with('/') {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(program),
        field: format!("variables.{name}.command"),
        problem: "a program that would be looked up rather than named".to_owned(),
        expected: "an absolute path to the program".to_owned(),
        found: format!("{:?}", program.value),
        remedy: "§15.7 grants running a command and forbids a `PATH` lookup: which program \
                 ran must not depend on the environment the build happened to have. Write \
                 `/usr/bin/git` rather than `git`"
            .to_owned(),
    }
    .at())
}
