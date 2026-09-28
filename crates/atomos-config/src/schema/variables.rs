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
//! engine's, because this crate reaches no process and no filesystem, and
//! rendering is the template library's. That split is §15.7's and it is the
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
//! `MiniJinja`'s full expressiveness — loops, conditions, arithmetic, filters —
//! and none of that costs determinism, because all of it happens once, in the
//! resolution phase, before anything is built (§14b).

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// A value written in the file: whatever YAML can hold.
///
/// The order of the variants is the order they are tried in, and it is the
/// order YAML itself resolves a scalar in: `true` is a truth before it is text,
/// `8` is a number before it is text, `2.5` a decimal — and `2.4.1` is text,
/// because it is none of the others.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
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

    /// How a command's output or a file's contents is read, when it is not
    /// text: `yaml` reads it as YAML, and JSON with it, since JSON is a subset
    /// of YAML (Q-073). The value is then a table or a list like a literal one,
    /// and output that does not parse is an error at the variable, naming where
    /// it came from.
    #[serde(default)]
    pub parse: Option<Spanned<Parse>>,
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

/// Read structured output as a value.
///
/// With the parser the configuration itself is read with, so nothing new is
/// trusted with it (Q-073).
///
/// # Errors
///
/// What the parser said, in its own words — including for output that is
/// empty, which is no value a template could use.
pub fn structured(text: &str) -> Result<Datum, String> {
    serde_saphyr::from_str::<Datum>(text).map_err(|error| error.to_string())
}

/// Just the variables, for reading the block before the file is renderable.
#[derive(Debug, Deserialize)]
struct JustTheBlock {
    #[serde(default)]
    variables: BTreeMap<String, Variable>,
}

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
            }),
            _ => None,
        }
    }
}

/// Read the `variables:` block out of a configuration that has not been
/// rendered yet.
///
/// # Errors
///
/// [`ConfigError`] if the block is not valid YAML, if a variable is shaped
/// wrongly, or if one refers to another.
pub fn block_of(path: &str, source: &str) -> Result<BTreeMap<String, Variable>, ConfigError> {
    let Some(block) = slice_of(source) else {
        return Ok(BTreeMap::new());
    };

    // A variable that names another is refused here rather than by the renderer,
    // because the message wants to say *why* — and because the renderer is not
    // running yet. A statement inside the block is the same thing by another
    // route.
    if block.text.contains("{{") || block.text.contains("{%") {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: crate::error::Location {
                line: block.line,
                column: 1,
            },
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
    let read: JustTheBlock =
        serde_saphyr::from_str(&padded).map_err(|error| ConfigError::Parse {
            path: path.to_owned(),
            location: error.location().map(|where_it_is| crate::error::Location {
                line: where_it_is.line(),
                column: where_it_is.column(),
            }),
            message: format!("the variables block: {error}"),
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
/// line nor a comment ends a block.
fn slice_of(source: &str) -> Option<Block> {
    let mut lines = source.lines().enumerate();
    let (start, _) = lines
        .find(|(_, line)| line.starts_with("variables:") && line.trim_end() != "variables: |")?;

    let mut text = String::new();
    for line in source.lines().skip(start) {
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
/// Returns the first [`ConfigError::Invalid`] found.
pub(super) fn validate(
    path: &str,
    variables: &BTreeMap<String, Variable>,
) -> Result<(), ConfigError> {
    for (name, variable) in variables {
        validate_name(path, name, variable)?;
        validate_source(path, name, variable)?;
    }
    Ok(())
}

/// The name is written into a template tag, so it is what a template tag can
/// hold: lowercase, digits and underscores.
fn validate_name(path: &str, name: &str, variable: &Variable) -> Result<(), ConfigError> {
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
        location: somewhere(variable),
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

/// Exactly one source, and a command that is a program rather than a wish.
fn validate_source(path: &str, name: &str, variable: &Variable) -> Result<(), ConfigError> {
    let sources = usize::from(variable.value.is_some())
        + usize::from(variable.file.is_some())
        + usize::from(variable.command.is_some());
    if sources != 1 {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: somewhere(variable),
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

    if variable.working_directory.is_some() && variable.command.is_none() {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: somewhere(variable),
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

    let Some(command) = &variable.command else {
        return Ok(());
    };
    let Some(program) = command.first() else {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: somewhere(variable),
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

/// Somewhere inside the variable, for a message about the variable as a whole.
///
/// A map key has no span of its own, so the location is the first field that
/// does. A variable with no fields at all is the one case with nothing to point
/// at, and then the block is the answer.
fn somewhere(variable: &Variable) -> crate::error::Location {
    variable
        .value
        .as_ref()
        .map(at)
        .or_else(|| {
            [&variable.file, &variable.working_directory]
                .into_iter()
                .flatten()
                .map(at)
                .next()
        })
        .or_else(|| {
            variable
                .command
                .as_ref()
                .and_then(|command| command.first())
                .map(at)
        })
        .unwrap_or(crate::error::Location { line: 1, column: 1 })
}
