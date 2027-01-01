// SPDX-License-Identifier: Apache-2.0

//! `${name}` substituted on a file read as YAML, never on its text
//! ([decision 0282](../../../docs/decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md),
//! section 4; Q-270).
//!
//! - **T1.** The file is read as YAML first, whole, by atomos's reader
//!   ([`atomos_yaml::document`]); a value goes into the tree that reading
//!   made. Nothing a value holds can make indentation, a key or a line.
//! - **T2.** A scalar that is exactly `${name}`, written plain or in quotes,
//!   is the variable's value with its kind: text, a whole number, a decimal,
//!   `true` or `false`, a list or a table. Inside a longer text each `${name}`
//!   is put in as text -- a number as its digits, a yes or no as `true` or
//!   `false` -- and a list or a table there is refused at its `${`. A key is
//!   never substituted. `$${` is the characters `${` themselves, and the one
//!   escape: a lone `$`, `$$x` and a password hash's `$6$` are as written.
//! - **T3.** What a file or a command gave is data: put in once, never
//!   offered for substituting again, at any depth. The `variables` list
//!   itself refers to no variable: everything is resolved in one pass (§14b).
//! - **T4.** A project's variables are known in its file and in every
//!   machine's file of it; a machine's file's in that file alone; a name in
//!   both is refused naming both. A variable nothing uses is refused when the
//!   project is assembled (`project::assemble_every`), where every file of it
//!   has been read.
//! - **T5.** A `${name}` no file declares is refused at its `${`, naming the
//!   names near it; a refusal of a value put in names its `${`.
//! - **T6.** A field the file must write as it is ([`WRITTEN_AS_IS`]) takes
//!   no variable: a `${name}` there is refused at its `${`. Such a field is
//!   bounded by the build it is judged at, and a variable a command makes
//!   anew on each build would move it on with every one.
//!
//! This module runs nothing and reads nothing: the values come from the
//! resolution phase (`atomos-engine`'s `variables`), which alone may run a
//! command (§15.7).

use std::collections::{BTreeMap, BTreeSet};

use atomos_yaml::Spanned;
use atomos_yaml::document::{Document, Inserted, Replacement, Scalar, Step};
use serde::Deserialize;

use crate::error::{Error, Invalid, Location};
use crate::schema::variables::{Datum, Variable};

/// Variables' values by their names, as the build resolved them.
pub type Values = BTreeMap<String, Datum>;

/// What a file's `${name}` may stand for.
#[derive(Debug, Clone, Copy, Default)]
pub struct Scope<'s> {
    /// The values of the file's own variables. None where the file is read
    /// without them: a file that uses one of its variables is then refused.
    pub own: Option<&'s Values>,
    /// The project's variables, where the file is a machine's of a project.
    pub project: Option<Inherited<'s>>,
}

/// A project's variables, as a machine's file of it knows them.
#[derive(Debug, Clone, Copy)]
pub struct Inherited<'s> {
    /// The project's file, as the commands name it.
    pub file: &'s str,
    /// Its variables, as declared there.
    pub declared: &'s [Spanned<Variable>],
    /// Their values.
    pub values: &'s Values,
}

/// The key a file declares its variables under.
const VARIABLES: &str = "variables";

/// The fields a file writes as they are, never by a variable (T6):
/// `diagnostics.expires`, the day raised detail ends, which the build
/// judges against its own day and the 90 days after it (decision 0352).
pub const WRITTEN_AS_IS: &[&str] = &["diagnostics.expires"];

/// What a file is read as: the type, the names of the variables it used
/// -- its own and its project's -- for the check that every variable is used
/// somewhere (T4), and each key it writes at a field nothing builds, for
/// the refusal said after every other finding of the file
/// ([`crate::unbuilt`]).
#[derive(Debug)]
pub struct Read<T> {
    /// The file, read.
    pub read: T,
    /// The variables it used.
    pub used: BTreeSet<String>,
    /// The keys it writes at fields nothing builds.
    pub unbuilt: Vec<crate::unbuilt::Written>,
}

/// `source` read as a `T`, every `${name}` in it substituted from `scope`.
///
/// Answers what was read and the names of the variables it used -- its own
/// and its project's -- for the check that every variable is used somewhere
/// (T4).
///
/// # Errors
///
/// [`Error`] at its line and column: where the file is not YAML, where its
/// variables are not well formed, where a `${` names no variable it knows or
/// puts a list or a table into text, and where a value -- one put in among
/// them -- is not what its field takes.
pub fn read<'a, T: Deserialize<'a>>(
    path: &str,
    source: &'a str,
    scope: &Scope<'_>,
) -> Result<(T, BTreeSet<String>), Error> {
    substituted(path, (source, None), scope).map(|read| (read.read, read.used))
}

/// `source`, a file of the kind `file`, read as [`read`] reads it, and each
/// key it writes at a field nothing builds found
/// ([`crate::unbuilt::written`]).
///
/// # Errors
///
/// As [`read`]; after a value's refusals, each key it writes at a field
/// nothing builds.
pub fn read_file<'a, T: Deserialize<'a>>(
    path: &str,
    (source, file): (&'a str, crate::schema::registry::File),
    scope: &Scope<'_>,
) -> Result<Read<T>, Error> {
    substituted(path, (source, Some(file)), scope)
}

/// `source` read as [`read`] reads it, and where it is a file of the kind
/// `file`, the keys [`read_file`] finds.
fn substituted<'a, T: Deserialize<'a>>(
    path: &str,
    (source, file): (&'a str, Option<crate::schema::registry::File>),
    scope: &Scope<'_>,
) -> Result<Read<T>, Error> {
    let mut document = Document::read(source).map_err(|error| unreadable(path, &error))?;
    let own = declarations(path, source, &mut document)?;
    if let Some(project) = &scope.project {
        apart(path, &own, project)?;
    }
    let mut substituting = Substituting {
        path,
        lines: atomos_text_location::Lines::of(source),
        own: &own,
        scope,
        used: BTreeSet::new(),
        put: BTreeMap::new(),
        tally: Tally::default(),
    };
    document.replace(|scalar| {
        if under_variables(scalar.path) {
            return Ok(None);
        }
        substituting.scalar(scalar)
    })?;
    let unbuilt = file.map_or_else(Vec::new, |file| crate::unbuilt::written(&document, file));
    let read = document.read_every().map_err(|refusals| {
        let said = |error: &atomos_yaml::Error| {
            let location = crate::parser_location(error);
            match (
                substituting.put.get(&(location.line, location.column)),
                unreadable(path, error),
            ) {
                (
                    Some(name),
                    Error::Parse {
                        path,
                        location,
                        field,
                        message,
                        help,
                        withheld,
                    },
                ) => Error::Parse {
                    path,
                    location,
                    field,
                    message: format!("{message} -- the value `${{{name}}}` put in here"),
                    help,
                    withheld,
                },
                (_, refused) => refused,
            }
        };
        Error::several(
            said(refusals.first()),
            refusals
                .iter()
                .skip(1)
                .map(said)
                .chain(unbuilt.iter().map(|written| written.refused(path)))
                .collect(),
        )
    })?;
    Ok(Read {
        read,
        used: substituting.used,
        unbuilt,
    })
}

/// A place in a file where the value of a variable whose command was not
/// run stands (R139-7): a reading that builds no image puts in the
/// variable's stand-in there, and a refusal at it waits for the build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    /// Where a refusal of what stands there is said: its value's first
    /// `${`, the place a value put in is read at ([`read`]).
    pub location: Location,
    /// The field, as the configuration's errors name it.
    pub field: String,
    /// The variables not run whose values stand there, by name, in the
    /// order they are written.
    pub names: Vec<String>,
}

/// Every place in `source`, the file `path`, where a value of one of the
/// variables `names` stands -- the whole of a value, or text it is put
/// into -- in the order the file writes them: what a reading that ran
/// none of their commands puts a stand-in into ([`Standing`]). The
/// `variables` list itself refers to no variable (T3).
///
/// # Errors
///
/// Where the file is not YAML, as [`read`] refuses it.
pub fn standing(
    path: &str,
    source: &str,
    names: &BTreeSet<String>,
) -> Result<Vec<Standing>, Error> {
    let mut document = Document::read(source).map_err(|error| unreadable(path, &error))?;
    let lines = atomos_text_location::Lines::of(source);
    let mut found = Vec::new();
    let Ok(()) = document.replace(|scalar| -> Result<_, std::convert::Infallible> {
        if under_variables(scalar.path) {
            return Ok(None);
        }
        // A `${` that begins no variable is [`read`]'s to refuse: it
        // names nothing that stands here.
        let Ok(read) = pieces(scalar.text) else {
            return Ok(None);
        };
        let standing: Vec<String> = read
            .references()
            .map(|(_, name)| name)
            .filter(|name| names.contains(*name))
            .map(str::to_owned)
            .collect();
        if !standing.is_empty() {
            found.push(Standing {
                location: place(&lines, scalar, &openings_of(scalar), 0),
                field: field_of(scalar.path),
                names: standing,
            });
        }
        Ok(None)
    });
    Ok(found)
}

/// The reader's refusal of `path`, as the configuration's errors say it:
/// a type's refusal of its value ([`atomos_yaml::refuse`]) as a value
/// refused at its field, its parts each said on its own line, as a check
/// says one (D-20261225-0413-6); every other as the reader said it.
pub(crate) fn unreadable(path: &str, error: &atomos_yaml::Error) -> Error {
    if let atomos_yaml::Kind::Refused(refused) = error.kind() {
        return crate::error::Invalid {
            path: path.to_owned(),
            location: crate::parser_location(error),
            field: error.field().to_owned(),
            problem: refused.problem.clone(),
            expected: refused.expected.clone(),
            found: refused.found.clone(),
            remedy: refused.help.clone(),
        }
        .at();
    }
    Error::Parse {
        path: path.to_owned(),
        // A removed key is refused at the key, which is what is wrong,
        // not at what is written under it.
        location: Some(
            error
                .key()
                .filter(|_| crate::schema::removed::is_removal(error.kind()))
                .map_or_else(
                    || crate::parser_location(error),
                    |key| crate::error::Location {
                        line: key.line(),
                        column: key.column(),
                    },
                ),
        ),
        field: crate::parser_field(error).into(),
        message: crate::parser_said(error),
        help: crate::parser_help(error).map(String::into_boxed_str),
        withheld: crate::schema::removed::not_taken(error.kind()),
    }
}

/// The variables `document` declares, each checked, its other values left
/// as they are.
///
/// # Errors
///
/// As [`crate::schema::variables::declared`].
pub(crate) fn declarations(
    path: &str,
    source: &str,
    document: &mut Document<'_>,
) -> Result<Vec<Spanned<Variable>>, Error> {
    declarations_only(path, source, document)?;
    let read: crate::schema::variables::Declarations = document
        .read_as()
        .map_err(|error| unreadable(path, &error))?;
    crate::schema::variables::validate(path, &read.variables)?;
    Ok(read.variables)
}

/// The `variables` list of `document` read as it is read everywhere --
/// `$${` the characters `${` -- and every `${name}` in it refused: a
/// variable refers to no other (T3). The rest of the document is left as it
/// is.
fn declarations_only(path: &str, source: &str, document: &mut Document<'_>) -> Result<(), Error> {
    let lines = atomos_text_location::Lines::of(source);
    document.replace(|scalar| {
        if !under_variables(scalar.path) {
            return Ok(None);
        }
        let places = openings_of(scalar);
        let read = pieces(scalar.text)
            .map_err(|malformed| malformed_at(path, &lines, scalar, &places, &malformed))?;
        if let Some((index, name)) = read.references().next() {
            return Err(Invalid {
                path: path.to_owned(),
                location: place(&lines, scalar, &places, index),
                field: field_of(scalar.path),
                problem: "a variable that refers to another variable".to_owned(),
                expected: "a literal, a file, or a command".to_owned(),
                found: format!("`${{{name}}}`"),
                remedy: "everything is resolved once, in one pass (§14b): a variable that could \
                         name another would be a small language with an evaluation order. Put \
                         the value together where it is used instead, or write `$${` for the \
                         characters `${` themselves"
                    .to_owned(),
            }
            .at());
        }
        Ok(read.escaped.then(|| Replacement {
            value: Inserted::Text(read.text()),
            at: scalar.span.start,
        }))
    })
}

/// Whether a value at `path` is in the file's `variables` list.
fn under_variables(path: &[Step]) -> bool {
    matches!(path.first(), Some(Step::Key(key)) if key == VARIABLES)
}

/// A machine's own variables apart from its project's: a name in both is
/// refused, naming both (T4: no shadowing, no override).
fn apart(path: &str, own: &[Spanned<Variable>], project: &Inherited<'_>) -> Result<(), Error> {
    for variable in own {
        let name = &variable.value.name;
        let Some(theirs) = project
            .declared
            .iter()
            .find(|theirs| theirs.value.name.value == name.value)
        else {
            continue;
        };
        let there = crate::schema::at(&theirs.value.name);
        return Err(Invalid {
            path: path.to_owned(),
            location: crate::schema::at(name),
            field: "variables.name".to_owned(),
            problem: "a name a variable of the project has".to_owned(),
            expected: "a name of the machine's own: the project's variables are known in every \
                       machine's file of it"
                .to_owned(),
            found: format!(
                "{:?}, declared in {} at line {}, column {}",
                name.value, project.file, there.line, there.column
            ),
            remedy: "give the machine's variable another name, or delete it and use the \
                     project's: one name stands for one value in every file that reads it"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// What the values put into a file may come to at most: what the reader
/// takes of a text, so that a file with its values in it is bounded as a
/// file is -- a list of a million used a thousand times is refused, not
/// made.
#[derive(Debug, Clone, Copy, Default)]
struct Tally {
    /// Values put in, each item and entry one.
    values: usize,
    /// Bytes of text put in.
    bytes: usize,
}

/// One file's substitution, as it walks the file.
struct Substituting<'r, 's> {
    path: &'r str,
    lines: atomos_text_location::Lines<'r>,
    own: &'r [Spanned<Variable>],
    scope: &'r Scope<'s>,
    /// The variables used, by name.
    used: BTreeSet<String>,
    /// Where a whole value was put in, and whose: what a refusal there names.
    put: BTreeMap<(u64, u64), String>,
    tally: Tally,
}

impl<'s> Substituting<'_, 's> {
    /// What takes the place of `scalar`, if anything does.
    fn scalar(&mut self, scalar: &Scalar<'_>) -> Result<Option<Replacement>, Error> {
        let places = openings_of(scalar);
        let read = pieces(scalar.text).map_err(|malformed| {
            malformed_at(self.path, &self.lines, scalar, &places, &malformed)
        })?;
        if !read.escaped && read.references().next().is_none() {
            return Ok(None);
        }
        let field = field_of(scalar.path);
        if let Some((index, name)) = read.references().next()
            && WRITTEN_AS_IS.contains(&field.as_str())
        {
            return Err(Invalid {
                path: self.path.to_owned(),
                location: place(&self.lines, scalar, &places, index),
                field,
                problem: "a variable in a field written as it is".to_owned(),
                expected: "the value itself, as the file writes it".to_owned(),
                found: format!("`${{{name}}}`"),
                remedy: "the day raised detail ends is bounded by the day the image is built \
                         on: a variable a command makes on each build would move it on with \
                         every one; write the day itself"
                    .to_owned(),
            }
            .at());
        }
        if let [Piece::Reference(name)] = read.pieces.as_slice() {
            let at = opening(scalar, &places, 0);
            let datum = self.value_of(scalar, &places, 0, name)?;
            let value = self.inserted(scalar, &places, 0, datum)?;
            let location = self.lines.location(at);
            self.put
                .insert((location.line(), location.column()), (*name).to_owned());
            return Ok(Some(Replacement { value, at }));
        }
        let mut text = String::with_capacity(scalar.text.len());
        let mut index = 0;
        for piece in &read.pieces {
            match piece {
                Piece::Text(written) => text.push_str(written),
                Piece::Opening => text.push_str("${"),
                Piece::Reference(name) => {
                    let datum = self.value_of(scalar, &places, index, name)?;
                    let spliced = self.spliced(scalar, &places, index, name, datum)?;
                    // Counted before it is put in, so that no text grows
                    // past the bound first: what the file writes itself is
                    // bounded by its reader already.
                    self.count(scalar, &places, index, 0, spliced.len())?;
                    text.push_str(&spliced);
                    index += 1;
                }
            }
        }
        self.count(scalar, &places, 0, 1, 0)?;
        let at = if index == 0 {
            scalar.span.start
        } else {
            opening(scalar, &places, 0)
        };
        Ok(Some(Replacement {
            value: Inserted::Text(text),
            at,
        }))
    }

    /// The value `${name}`, the `index`th of `scalar`, stands for: the file's
    /// own variable's, or its project's.
    fn value_of(
        &mut self,
        scalar: &Scalar<'_>,
        places: &[usize],
        index: usize,
        name: &str,
    ) -> Result<&'s Datum, Error> {
        let location = place(&self.lines, scalar, places, index);
        let refused = |problem: &str, expected: String, remedy: String| {
            Invalid {
                path: self.path.to_owned(),
                location,
                field: field_of(scalar.path),
                problem: problem.to_owned(),
                expected,
                found: format!("`${{{name}}}`"),
                remedy,
            }
            .at()
        };
        if let Some(declared) = self.own.iter().find(|own| own.value.name.value == name) {
            self.used.insert(name.to_owned());
            return self.scope.own.and_then(|own| own.get(name)).ok_or_else(|| {
                refused(
                    "a variable whose value was not resolved",
                    format!(
                        "the value of the variable declared at line {}",
                        crate::schema::at(&declared.value.name).line
                    ),
                    "a variable's value is resolved by `atomos validate` and `atomos build` \
                     before the file is read; this file was read without it"
                        .to_owned(),
                )
            });
        }
        if let Some(project) = self.scope.project
            && let Some(datum) = project.values.get(name)
        {
            self.used.insert(name.to_owned());
            return Ok(datum);
        }
        let known: Vec<&str> = self
            .own
            .iter()
            .map(|own| own.value.name.value.as_str())
            .chain(
                self.scope
                    .project
                    .iter()
                    .flat_map(|project| project.declared.iter())
                    .map(|theirs| theirs.value.name.value.as_str()),
            )
            .collect();
        let near = atomos_yaml::near::nearest(name, known.iter().copied());
        Err(refused(
            "a variable no file declares here",
            if known.is_empty() {
                "a variable declared under `variables`, of which there is none".to_owned()
            } else {
                format!("one of the variables known here: {}", known.join(", "))
            },
            match near.as_slice() {
                [] => format!(
                    "declare it under `variables` -- `- name: {name}` with its `value`, `file` or \
                     `command` -- in this file, or in the project's file to know it in every \
                     machine's; `$${{` writes the characters `${{` themselves"
                ),
                [one] => format!("did you mean `${{{one}}}`?"),
                more => format!(
                    "did you mean one of {}?",
                    more.iter()
                        .map(|name| format!("`${{{name}}}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            },
        ))
    }

    /// `datum`, put in as the whole of a value, within the bounds.
    fn inserted(
        &mut self,
        scalar: &Scalar<'_>,
        places: &[usize],
        index: usize,
        datum: &Datum,
    ) -> Result<Inserted, Error> {
        let (values, bytes, depth) = measure(datum);
        if scalar.path.len() + depth > atomos_yaml::MOST_DEPTH {
            return Err(self.past(
                scalar,
                places,
                index,
                &format!(
                    "a value nested {depth} deep put in {} deep, past the {} levels a file holds",
                    scalar.path.len(),
                    atomos_yaml::MOST_DEPTH
                ),
            ));
        }
        self.count(scalar, places, index, values, bytes)?;
        Ok(as_inserted(datum))
    }

    /// `datum` put into text, as the `index`th `${name}` of `scalar`.
    fn spliced(
        &self,
        scalar: &Scalar<'_>,
        places: &[usize],
        index: usize,
        name: &str,
        datum: &Datum,
    ) -> Result<String, Error> {
        let kind = match datum {
            Datum::Text(text) => return Ok(text.clone()),
            Datum::Number(number) => return Ok(number.to_string()),
            Datum::Decimal(number) => return Ok(atomos_yaml::document::decimal(*number)),
            Datum::Truth(truth) => return Ok(truth.to_string()),
            Datum::List(_) => "a list",
            Datum::Table(_) => "a table",
        };
        Err(Invalid {
            path: self.path.to_owned(),
            location: place(&self.lines, scalar, places, index),
            field: field_of(scalar.path),
            problem: format!("{kind} put into text"),
            expected: "text, a number or true or false inside text; a list or a table as the \
                       whole of a value"
                .to_owned(),
            found: format!("`${{{name}}}`, {kind}"),
            remedy: format!(
                "write `${{{name}}}` alone where a {} goes, as the whole value",
                if kind == "a list" { "list" } else { "table" }
            ),
        }
        .at())
    }

    /// Count what is put in, and refuse it past the bounds.
    fn count(
        &mut self,
        scalar: &Scalar<'_>,
        places: &[usize],
        index: usize,
        values: usize,
        bytes: usize,
    ) -> Result<(), Error> {
        let tally = Tally {
            values: self.tally.values.saturating_add(values),
            bytes: self.tally.bytes.saturating_add(bytes),
        };
        if tally.values > atomos_yaml::MOST_VALUES {
            return Err(self.past(
                scalar,
                places,
                index,
                &format!(
                    "the values put into the file pass {}, which no configuration comes near",
                    atomos_yaml::MOST_VALUES
                ),
            ));
        }
        if tally.bytes > atomos_yaml::MOST_BYTES {
            return Err(self.past(
                scalar,
                places,
                index,
                &format!(
                    "the text put into the file passes {}, which no configuration comes near",
                    atomos_quantity_notation::Memory(
                        u64::try_from(atomos_yaml::MOST_BYTES).unwrap_or(u64::MAX)
                    )
                    .written(&atomos_quantity_notation::Notation::ENGLISH)
                ),
            ));
        }
        self.tally = tally;
        Ok(())
    }

    /// The refusal of a value that would take the file past a bound.
    fn past(&self, scalar: &Scalar<'_>, places: &[usize], index: usize, why: &str) -> Error {
        Invalid {
            path: self.path.to_owned(),
            location: place(&self.lines, scalar, places, index),
            field: field_of(scalar.path),
            problem: "a value past what a file holds".to_owned(),
            expected: "the values put in within what the file itself could hold".to_owned(),
            found: why.to_owned(),
            remedy: "a variable holds a version, a list, a table: whatever gives this much is \
                     no value a configuration holds"
                .to_owned(),
        }
        .at()
    }
}

/// How many values `datum` is, its text's bytes, and how deep it is nested.
fn measure(datum: &Datum) -> (usize, usize, usize) {
    match datum {
        Datum::Text(text) => (1, text.len(), 0),
        Datum::Truth(_) | Datum::Number(_) | Datum::Decimal(_) => (1, 0, 0),
        Datum::List(items) => items.iter().map(measure).fold(
            (1, 0, 1),
            |(values, bytes, depth), (more, held, deep)| {
                (values + more, bytes + held, depth.max(deep + 1))
            },
        ),
        Datum::Table(entries) => {
            entries
                .iter()
                .fold((1, 0, 1), |(values, bytes, depth), (key, value)| {
                    let (more, held, deep) = measure(value);
                    (
                        values + more + 1,
                        bytes + held + key.len(),
                        depth.max(deep + 1),
                    )
                })
        }
    }
}

/// `datum` as data to put into a document.
fn as_inserted(datum: &Datum) -> Inserted {
    match datum {
        Datum::Text(text) => Inserted::Text(text.clone()),
        Datum::Number(number) => Inserted::Integer(*number),
        Datum::Decimal(number) => Inserted::Decimal(*number),
        Datum::Truth(truth) => Inserted::Truth(*truth),
        Datum::List(items) => Inserted::List(items.iter().map(as_inserted).collect()),
        Datum::Table(entries) => Inserted::Table(
            entries
                .iter()
                .map(|(key, value)| (key.clone(), as_inserted(value)))
                .collect(),
        ),
    }
}

/// One piece of a scalar's text.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece<'t> {
    /// Text as written.
    Text(&'t str),
    /// `$${`: the characters `${`.
    Opening,
    /// `${name}`.
    Reference(&'t str),
}

/// A scalar's text in its pieces.
#[derive(Debug)]
struct Pieces<'t> {
    pieces: Vec<Piece<'t>>,
    /// Whether it holds `$${`.
    escaped: bool,
}

impl<'t> Pieces<'t> {
    /// Each `${name}`, by its place among the `${` of the text.
    fn references(&self) -> impl Iterator<Item = (usize, &'t str)> + '_ {
        self.pieces
            .iter()
            .filter_map(|piece| match piece {
                Piece::Reference(name) => Some(*name),
                Piece::Text(_) | Piece::Opening => None,
            })
            .enumerate()
    }

    /// The text with every `$${` the characters `${`, where it holds no
    /// reference.
    fn text(&self) -> String {
        self.pieces
            .iter()
            .map(|piece| match piece {
                Piece::Text(text) | Piece::Reference(text) => *text,
                Piece::Opening => "${",
            })
            .collect()
    }
}

/// A `${` that begins no `${name}`: which of the text's `${` it is, and what
/// stands between it and the next `}` where that is short and could be a
/// name -- `Release`, `my_value` -- and so safe to say.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Malformed {
    index: usize,
    written: Option<String>,
}

/// `text` in its pieces: `$${` the characters `${`, `${name}` a reference,
/// anything else as written.
fn pieces(text: &str) -> Result<Pieces<'_>, Malformed> {
    let mut pieces = Vec::new();
    let (mut escaped, mut openings, mut from, mut at) = (false, 0, 0, 0);
    while let Some(found) = text[at..].find('$') {
        let dollar = at + found;
        let rest = &text[dollar..];
        if rest.starts_with("$${") {
            if from < dollar {
                pieces.push(Piece::Text(&text[from..dollar]));
            }
            pieces.push(Piece::Opening);
            escaped = true;
            at = dollar + 3;
            from = at;
        } else if let Some(inner) = rest.strip_prefix("${") {
            let name = inner.find('}').map(|end| &inner[..end]);
            match name {
                Some(name) if atomos_dns::name::is_name(name, atomos_brake::kept::NAME) => {
                    if from < dollar {
                        pieces.push(Piece::Text(&text[from..dollar]));
                    }
                    pieces.push(Piece::Reference(name));
                    at = dollar + 2 + name.len() + 1;
                    from = at;
                    openings += 1;
                }
                _ => {
                    return Err(Malformed {
                        index: openings,
                        written: name
                            .filter(|name| {
                                name.len() <= 2 * atomos_brake::kept::NAME
                                    && name.bytes().all(|byte| {
                                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
                                    })
                            })
                            .map(str::to_owned),
                    });
                }
            }
        } else {
            at = dollar + 1;
        }
    }
    if from < text.len() {
        pieces.push(Piece::Text(&text[from..]));
    }
    Ok(Pieces { pieces, escaped })
}

/// Where each `${` of `scalar` begins in the text of the file, but those of
/// `$${`: what its references are refused at. None where the scalar's
/// written form may hold them otherwise than its text -- an escape of a
/// double quoted scalar -- and the scalar's own start says it. Every other
/// way of writing a scalar changes only line breaks, indentation and a
/// doubled `'`, none of which makes or unmakes a `${`, so its openings are
/// its text's, in order.
fn openings_of(scalar: &Scalar<'_>) -> Vec<usize> {
    let written = scalar.written;
    // An escape in double quotes can write a `$` or a `{` of its own, or
    // take one away, so that the openings written are not those read even
    // where as many are: the value's own start is said then.
    if scalar.style == atomos_yaml::events::Style::DoubleQuoted && written.contains('\\') {
        return Vec::new();
    }
    // A literal block's text begins on the line after its header, `|` and
    // what follows it there -- a comment, whatever it says, among them.
    let mut at = if scalar.style == atomos_yaml::events::Style::Literal {
        written.find('\n').map_or(written.len(), |end| end + 1)
    } else {
        0
    };
    let mut found = Vec::new();
    while let Some(offset) = written[at..].find('$') {
        let dollar = at + offset;
        if written[dollar..].starts_with("$${") {
            at = dollar + 3;
        } else if written[dollar..].starts_with("${") {
            found.push(scalar.span.start + dollar);
            at = dollar + 2;
        } else {
            at = dollar + 1;
        }
    }
    found
}

/// The byte the `index`th `${` of `scalar` begins at.
fn opening(scalar: &Scalar<'_>, places: &[usize], index: usize) -> usize {
    places.get(index).copied().unwrap_or(scalar.span.start)
}

/// The `index`th `${` of `scalar`, as a refusal names it.
fn place(
    lines: &atomos_text_location::Lines<'_>,
    scalar: &Scalar<'_>,
    places: &[usize],
    index: usize,
) -> Location {
    let location = lines.location(opening(scalar, places, index));
    Location {
        line: location.line(),
        column: location.column(),
    }
}

/// The refusal of a `${` that begins no variable.
fn malformed_at(
    path: &str,
    lines: &atomos_text_location::Lines<'_>,
    scalar: &Scalar<'_>,
    places: &[usize],
    malformed: &Malformed,
) -> Error {
    Invalid {
        path: path.to_owned(),
        location: place(lines, scalar, places, malformed.index),
        field: field_of(scalar.path),
        problem: "a `${` that begins no variable".to_owned(),
        expected: format!(
            "`${{name}}` -- {} -- or `$${{` for the characters `${{` themselves",
            crate::schema::units::name_expected(atomos_brake::kept::NAME)
        ),
        found: malformed.written.as_ref().map_or_else(
            || "`${` with no name and `}` after it".to_owned(),
            |written| format!("`${{{written}}}`"),
        ),
        remedy: "a variable's name is written as every name is (docs/schema/rules.md#names); \
                 text that holds `${` writes it `$${`"
            .to_owned(),
    }
    .at()
}

/// A value's path, as the configuration's errors name a field.
fn field_of(path: &[Step]) -> String {
    let keys: Vec<&str> = path
        .iter()
        .filter_map(|step| match step {
            Step::Key(key) => Some(key.as_str()),
            Step::Item(_) => None,
        })
        .collect();
    keys.join(".")
}
