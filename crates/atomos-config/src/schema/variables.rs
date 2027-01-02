// SPDX-License-Identifier: Apache-2.0

//! Values the configuration looks up once, before anything is built.
//!
//! A variable has a name and exactly one source: a literal, a file of the
//! project, or a command run on the build machine (§15.7). What it is *for*
//! is the file it is declared in -- and, for a project's variable, every
//! machine's file of the project: a value `${name}` stands for, put into the
//! file as read ([`crate::substitution`], decision 0282 T1-T5).
//!
//! A file is the project's, as a copy's source is (D-20261224-1424-2,
//! R68-10): a configuration takes no file from the build machine, so a path
//! that is absolute, climbs out by `..` or leads out through a link is
//! refused. A command stays what it is, an input of the build machine's,
//! because what it gives is a fact of the moment the build runs -- the
//! version control's commit, the date -- that no file of the project holds;
//! its value is recorded, as a package's version is, and a build from the
//! record takes it from there rather than running it again (Q-328). A secret
//! is no variable's at all: a value lands in the configuration, which holds
//! none; it is the vault's.
//!
//! ## The two halves, and which crate does which
//!
//! This one owns **what may be written**: the list, each entry's shape, and
//! every way it can be wrong -- and where a value goes, which is reading. Filling
//! it -- reading a file, running a command -- is the engine's, because this
//! crate runs no process and reads nothing a variable names (the inputs check,
//! which looks at the files a configuration copies, is the one part of it that
//! touches the filesystem at all). That split is §15.7's and it is the reason
//! the dangerous half is one function in one file.
//!
//! ## The list is read first
//!
//! The file is read as YAML, whole ([`declared`]), and its `variables` taken
//! from it before anything else: they are resolved before the rest of the file
//! can be read, as what the rest holds may be their values. The ordinary read
//! of the file then sees the list like any other block.
//!
//! ## What a variable may not do
//!
//! **Refer to another variable.** Everything is resolved once, in one pass
//! (§14b); a variable that could name another is a small language with an
//! evaluation order, and the next question after it is whether the order is
//! documented. A `${name}` inside the list is refused where it is written.
//!
//! ## What a variable may be
//!
//! **Any value YAML can hold** but a null: text, a number, true or false, a
//! list, a table, and tables inside lists. Where it is the whole of a value it
//! is put in as itself, its kind kept; inside text, as text (decision 0282 T2).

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
    /// Several values.
    List(Vec<Datum>),
    /// Named values, in name order (§13).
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

/// Said of a null, which YAML can hold and a variable cannot: put where a
/// value goes it would be no value, and a field read as absent where a value
/// was meant.
const NOTHING: &str = "a null (`~`, `null`, or a key with nothing after it) is no value a \
                       variable can hold: write the value, or leave the entry out";

/// Said of a number past what a whole number holds. As a decimal it would be
/// rounded, and `${name}` would stand for another number than the one written.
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

/// One variable: its name, and where its value comes from.
///
/// One entry with one of three keys rather than three spellings of a
/// variable (rule S3): the schema's rule is one spelling per thing, and a
/// field that is sometimes a string and sometimes a map is two syntaxes to
/// learn and two paths to test. An entry of a list, its name first (rule S2):
/// a name is data, never a key.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Variable {
    /// What `${name}` names it by: a name by the one grammar of names.
    pub name: Spanned<String>,

    /// Written in the file: any value YAML can hold.
    #[serde(default)]
    pub value: Option<Spanned<Datum>>,

    /// Read from a file of the project, trimmed: by its path from the
    /// configuration's directory, never absolute, no `..` in it and no link
    /// on its way leading out (D-20261224-1424-2). Never the vault's: a
    /// variable's value lands in the configuration, which holds no secret.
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
        let (name, value, file, command, working_directory, timeout, parse) = match None::<&Self> {
            Some(Self {
                name,
                value,
                file,
                command,
                working_directory,
                timeout,
                parse,
            }) => (
                Some(name),
                Some(value),
                Some(file),
                Some(command),
                Some(working_directory),
                Some(timeout),
                Some(parse),
            ),
            None => (None, None, None, None, None, None, None),
        };
        &registry::Block {
            name: "Variable",
            help: "One variable: its name, and where its value comes from -- `value`, `file` or \
                `command`, one of the three.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the variable's name, which `${name}` writes"),
                    "What `${name}` names it by: a name by the one grammar of names.",
                ),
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
                    "A program run on the build machine, its absolute path first and then its \
                        arguments, whose output is the value.",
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
                    "How long the command may run before it is stopped and the variable refused, \
                        or `unlimited`.",
                ),
                Field::of(
                    parse,
                    "parse",
                    Kind::Fact,
                    Absence::Nothing("none: the value is the text as it is"),
                    "How a command's output or a file's contents is read where it is not text: \
                        `yaml` reads YAML or JSON into a table or a list.",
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

atomos_error::error! {
    /// Structured output that does not read: what the parser said, where in the
    /// output it was, and nothing else.
    #[error("{}", unstructured(why))]
    #[derive(Debug)]
    pub struct Unstructured {
        /// What the reader said: boxed, as an error is passed on.
        pub why: Box<atomos_yaml::Error>,
    }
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
/// variable could hold. Not the excerpt the parser would quote: the output is
/// not a file anybody has open, and its name in the excerpt would be
/// `<input>`.
pub fn structured(text: &str) -> Result<Datum, Unstructured> {
    atomos_yaml::read::<Datum>(text).map_err(|error| Unstructured {
        why: Box::new(error),
    })
}

/// What a command printed or a file held, read as text: a number where it is
/// written the way a number prints, and text otherwise.
///
/// Trailing line breaks are not part of a value — every command ends its output
/// with one — and nothing else is trimmed. Canonical form is the rule because it
/// keeps a value exact: a value that became a number reads as the same
/// characters it was read from, so text put around `${revision}` never differs
/// from what the command said -- `0123`, `+4` and `1.50` stay text.
#[must_use]
pub fn detected(text: &str) -> Datum {
    let trimmed = text.trim_end_matches(['\n', '\r']);
    if let Ok(number) = trimmed.parse::<i64>()
        && number.to_string() == trimmed
    {
        return Datum::Number(number);
    }
    if trimmed.contains('.')
        && let Ok(number) = trimmed.parse::<f64>()
        && number.is_finite()
        && number.to_string() == trimmed
    {
        return Datum::Decimal(number);
    }
    Datum::Text(trimmed.to_owned())
}

/// A file's variables alone, the rest of it left unread.
#[derive(Debug, Deserialize)]
pub(crate) struct Declarations {
    /// The variables, as written.
    #[serde(default)]
    pub(crate) variables: Vec<Spanned<Variable>>,
}

impl Described for Declarations {
    const BLOCK: &'static registry::Block = {
        let (variables,) = match None::<&Self> {
            Some(Self { variables }) => (Some(variables),),
            None => (None,),
        };
        &registry::Block {
            name: "Declarations",
            help: "A file's variables alone, the rest of it left unread.",
            closed: false,
            fields: &[Field::of(
                variables,
                "variables",
                Kind::List,
                Absence::Nothing("none: no variable is declared"),
                "The variables, as written.",
            )],
        }
    };
}

/// The variables' description: what either file's reader reads alone,
/// before the rest of the file can be read, and so a root of the schema
/// registry's beside the files' own.
pub(crate) const READ_ALONE: &registry::Block = Declarations::BLOCK;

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

/// The variables a configuration declares, read before its values are known.
///
/// The file is read as YAML, whole, and only its `variables` taken: the rest
/// may hold `${name}` where a number or a list goes, which reads only once
/// the values are in (decision 0282, T1). Each variable with where it is
/// written, because resolving it is where most of what goes wrong with one goes
/// wrong, and that error says where too (§6).
///
/// # Errors
///
/// [`Error`] if the file is not YAML, if a variable is shaped wrongly, if two
/// have one name, or if one refers to another.
pub fn declared(path: &str, source: &str) -> Result<Vec<Spanned<Variable>>, Error> {
    let mut document = atomos_yaml::document::Document::read(source)
        .map_err(|error| crate::substitution::unreadable(path, &error))?;
    crate::substitution::declarations(path, source, &mut document)
}

/// Check every variable, and that no two have one name.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(crate) fn validate(path: &str, variables: &[Spanned<Variable>]) -> Result<(), Error> {
    for (index, variable) in variables.iter().enumerate() {
        let name = &variable.value.name;
        super::units::named(
            path,
            "variables.name",
            name,
            atomos_brake::kept::NAME,
            "is what `${name}` writes",
        )?;
        if let Some(first) = variables[..index]
            .iter()
            .find(|earlier| earlier.value.name.value == name.value)
        {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(name),
                field: "variables.name".to_owned(),
                problem: "a name another variable of the file has".to_owned(),
                expected: "each variable's name once in its file".to_owned(),
                found: format!(
                    "{:?}, the name of the variable at line {}",
                    name.value,
                    at(&first.value.name).line
                ),
                remedy: "give one of them another name: `${name}` names one value, never a choice \
                         between two"
                    .to_owned(),
            }
            .at());
        }
        validate_source(path, at(variable), &variable.value)?;
    }
    Ok(())
}

/// The fields that say how a source is read, each beside a source it can say
/// it of.
fn beside_their_source(path: &str, variable: &Variable) -> Result<(), Error> {
    if let Some(parse) = &variable.parse
        && variable.value.is_some()
    {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(parse),
            field: "variables.parse".to_owned(),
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
            field: "variables.working_directory".to_owned(),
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
            field: "variables.timeout".to_owned(),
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
fn validate_source(path: &str, place: Location, variable: &Variable) -> Result<(), Error> {
    let sources = usize::from(variable.value.is_some())
        + usize::from(variable.file.is_some())
        + usize::from(variable.command.is_some());
    if sources != 1 {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: place,
            field: "variables".to_owned(),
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

    beside_their_source(path, variable)?;

    // A file of the project, as a copy's source is (D-20261224-1424-2,
    // R68-10): relative, no `..`; where links lead is judged when it is
    // read, beneath the configuration's directory.
    if let Some(file) = &variable.file {
        super::files::validate_source(path, file, "variables.file")?;
    }

    let Some(command) = &variable.command else {
        return Ok(());
    };
    let Some(program) = command.first() else {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: place,
            field: "variables.command".to_owned(),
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
        field: "variables.command".to_owned(),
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
