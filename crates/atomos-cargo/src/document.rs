// SPDX-License-Identifier: Apache-2.0

//! The one reading of TOML beneath every reader of Cargo's and rustup's
//! files: the `toml` crate's document, `toml::de::DeTable`, the reading
//! Cargo itself uses (decisions 0200 and 0286), which keeps the place of
//! every key and every value in the text -- so that a refusal names its
//! line, and a reader that allows one spelling alone holds the text to it.
//!
//! A manifest and the lock are read for what they mean ([`crate::manifest`],
//! [`crate::lock`]): any spelling TOML has of a statement is the statement.
//! Cargo's configuration and rustup's toolchain file are read for what
//! they mean and in the one spelling the repository writes them
//! ([`statements`]): each table by its header, each setting on a line of
//! its own as `key = "text"`, `key = ["text", "text"]` or, for a path
//! beneath the workspace, `key = { value = "text", relative = true }`, and
//! every other line empty or a comment -- a file that says the same in another spelling
//! is refused by its line, so that no review reads it one way and a tool
//! another.

use std::borrow::Cow;
use std::ops::Range;

use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::Error;

/// This reading's own source, as a program was built from it: the one
/// reader of the pin, `atomos-toolchain-file`, reads the pin's lines with
/// it ([`statements`]), so a program that acts by the pin holds it too, to
/// say whether a checkout's reading is the one it was built from
/// (`atomos_ci::schedule::CODE`).
pub const SOURCE: &[u8] = include_bytes!("document.rs");

/// The word the `toml` crate refuses a key or a table said twice with: the
/// one refusal it gives no kind of its own, so it is told by its message,
/// which a test holds to each such text.
const REPEATED: &str = "duplicate key";

/// A document read: its root table, and the refusals TOML itself gave.
pub(crate) struct Read<'t> {
    /// The root table, as far as it reads.
    pub(crate) root: DeTable<'t>,
    /// TOML's own refusals, in the order of the text.
    refusals: Vec<toml::de::Error>,
}

impl<'t> Read<'t> {
    /// `text`, read by the one reading of TOML.
    pub(crate) fn of(text: &'t str) -> Self {
        let (root, mut refusals) = DeTable::parse_recoverable(text);
        refusals.sort_by_key(|refusal| refusal.span().map_or(text.len(), |span| span.start));
        Self {
            root: root.into_inner(),
            refusals,
        }
    }

    /// TOML's first refusal, where it gave one: where, and whether it is a
    /// key or a table said twice.
    pub(crate) fn refused(&self) -> Option<Refused> {
        self.refusals.first().map(|refusal| Refused {
            offset: refusal.span().map_or(usize::MAX, |span| span.start),
            span: refusal.span(),
            repeated: refusal.message() == REPEATED,
        })
    }

    /// TOML's first refusal, as a manifest's and the lock's [`Error`]:
    /// its line, and TOML's own error as its source.
    pub(crate) fn error(&self, text: &str) -> Option<Error> {
        self.refusals.first().map(|refusal| {
            let line = line_of(text, refusal.span().map_or(usize::MAX, |span| span.start));
            Error::Unparsed {
                line,
                text: line_text(text, line).to_owned(),
                source: Box::new(refusal.clone()),
            }
        })
    }
}

/// A refusal TOML itself gave.
pub(crate) struct Refused {
    /// Where in the text.
    pub(crate) offset: usize,
    /// What of the text it points at.
    pub(crate) span: Option<Range<usize>>,
    /// Whether it is a key or a table said twice.
    pub(crate) repeated: bool,
}

/// The line `offset` of `text` is on, counting from one: the last line for
/// the end of the text, where TOML places what it found missing.
pub(crate) fn line_of(text: &str, offset: usize) -> usize {
    let before = text.as_bytes().get(..offset).unwrap_or(text.as_bytes());
    // The parts the line breaks before it divide it into.
    let line = before.split(|byte| *byte == b'\n').count();
    line.min(text.lines().count()).max(1)
}

/// Line `line` of `text`, counting from one, without its line break: the
/// text a refusal of a [`Statement`]'s line names.
#[must_use]
pub fn line_text(text: &str, line: usize) -> &str {
    line.checked_sub(1)
        .and_then(|at| text.lines().nth(at))
        .unwrap_or_default()
}

/// Whether `value`, a table or an array of tables, is declared by a header
/// of its own -- `[a.b]` or `[[a.b]]` -- rather than by a dotted key, as an
/// inline table, or as the parent of another table's header: TOML places a
/// table declared by its header at the header.
pub(crate) fn has_header(text: &str, value: &Spanned<DeValue<'_>>) -> bool {
    let said = text.get(value.span()).unwrap_or_default();
    match value.get_ref() {
        DeValue::Table(_) => said.starts_with('['),
        DeValue::Array(array) => {
            said.starts_with("[[")
                && !array.is_empty()
                && array
                    .iter()
                    .all(|item| matches!(item.get_ref(), DeValue::Table(_)))
        }
        _ => false,
    }
}

/// The tables of `value` where it is an array of tables declared by their
/// headers, `[[a.b]]` -- each item, with its place, a table -- and none
/// otherwise: a value of another kind, an inline array, or one written
/// `[[...]]` that holds another array.
pub(crate) fn header_tables<'a, 't>(
    text: &str,
    value: &'a Spanned<DeValue<'t>>,
) -> Option<Vec<(&'a Spanned<DeValue<'t>>, &'a DeTable<'t>)>> {
    let DeValue::Array(array) = value.get_ref() else {
        return None;
    };
    if !text.get(value.span()).unwrap_or_default().starts_with("[[") {
        return None;
    }
    array
        .iter()
        .map(|item| match item.get_ref() {
            DeValue::Table(table) => Some((item, table)),
            _ => None,
        })
        .collect()
}

/// Whether `value`, a table, is an inline table, `{ ... }`.
pub(crate) fn is_inline(text: &str, value: &Spanned<DeValue<'_>>) -> bool {
    matches!(value.get_ref(), DeValue::Table(_))
        && text
            .get(value.span())
            .is_some_and(|said| said.starts_with('{'))
}

/// The strings `value` is, where it is an array of strings alone.
pub(crate) fn strings<'v>(value: &'v DeValue<'_>) -> Option<Vec<&'v str>> {
    let DeValue::Array(array) = value else {
        return None;
    };
    array.iter().map(|item| item.get_ref().as_str()).collect()
}

/// A value a setting of [`statements`] holds: one string, an array of
/// strings, or a path beneath the workspace -- the forms Cargo's
/// configuration and rustup's toolchain file are read in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// `"text"`.
    Text(String),
    /// `["text", "text"]`.
    Texts(Vec<String>),
    /// `{ value = "text", relative = true }`: Cargo's `[env]` form of a
    /// path it takes beneath the workspace.
    Relative(String),
}

impl Value {
    /// The value written in its one spelling: a basic string, an array of
    /// them on one line, a comma and a space between each two, and a
    /// relative path as an inline table of its value first.
    fn spelled(&self) -> String {
        match self {
            Self::Text(text) => format!("\"{text}\""),
            Self::Relative(path) => format!("{{ value = \"{path}\", relative = true }}"),
            Self::Texts(texts) => {
                let texts: Vec<String> = texts.iter().map(|text| format!("\"{text}\"")).collect();
                format!("[{}]", texts.join(", "))
            }
        }
    }
}

/// A statement of a file read in the one spelling the repository writes,
/// by its line, counting from one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    /// A table, declared by its header on a line of its own: `[a.b]`.
    Table {
        /// The names of its header, dotted apart.
        names: Vec<String>,
        /// Its line.
        line: usize,
    },
    /// A setting, on a line of its own: `key = value`.
    Setting {
        /// The names of the table it is in.
        table: Vec<String>,
        /// Its key.
        key: String,
        /// Its value.
        value: Value,
        /// Its line.
        line: usize,
    },
    /// A line that is no comment, no empty line and no statement in the one
    /// spelling: a table not declared by its header, an inline table other
    /// than a [`Value::Relative`], an array of tables, a value of another form than [`Value`], a key or a
    /// header spelled otherwise, two statements or a comment on one line, a
    /// value over lines, or a text TOML does not read.
    Unspelled(usize),
    /// A line that says a key or a table again, which TOML refuses.
    Repeated(usize),
}

impl Statement {
    /// Its line.
    #[must_use]
    pub fn line(&self) -> usize {
        match self {
            Self::Table { line, .. }
            | Self::Setting { line, .. }
            | Self::Unspelled(line)
            | Self::Repeated(line) => *line,
        }
    }
}

/// The statements of `text`, in the order of its lines: the tables and
/// settings it says in the one spelling the repository writes, and a line
/// for each it says otherwise.
///
/// What it means is TOML's: a setting is in the table TOML places it in,
/// whatever line its header is on. How it is written is held to the one
/// spelling by the place TOML read each header, key and value from -- the
/// text at that place, and the line it is on, whole -- never by a reading
/// of the lines of its own. Where TOML refuses the text, its refusal is a
/// line of the answer, beside the statements of what it read up to it.
#[must_use]
pub fn statements(text: &str) -> Vec<Statement> {
    let read = Read::of(text);
    let mut statements = Vec::new();
    walk(text, &read.root, &[], &mut statements);
    // Every line no statement is on is empty or a comment, as the
    // repository writes one: what TOML reads past, a comment indented or
    // after white space, is no such line. Where TOML refuses the text, the
    // places of what it read are no longer the lines' own, and the lines
    // before its refusal are held only to that: a line of white space or an
    // indented comment is named before the refusal that comes after it.
    let refused = read.refused().map(|refused| {
        let line = line_of(text, refused.offset);
        if refused.repeated {
            Statement::Repeated(line)
        } else {
            Statement::Unspelled(line)
        }
    });
    let before = refused.as_ref().map_or(usize::MAX, Statement::line);
    let said: Vec<usize> = statements.iter().map(Statement::line).collect();
    for (at, line) in text
        .lines()
        .enumerate()
        .take_while(|(at, _)| at + 1 < before)
    {
        let written = line.is_empty() || line.starts_with('#');
        let passed_over = line.trim().is_empty() || line.trim_start().starts_with('#');
        let unsaid = if refused.is_some() {
            passed_over
        } else {
            !said.contains(&(at + 1))
        };
        if unsaid && !written {
            statements.push(Statement::Unspelled(at + 1));
        }
    }
    statements.extend(refused);
    statements.sort_by_key(Statement::line);
    statements
}

/// Whether `name` is a bare key, written without quotes.
fn is_bare(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// The statements of `table`, at `path`, into `statements`.
fn walk<'t>(
    text: &str,
    table: &DeTable<'t>,
    path: &[Cow<'t, str>],
    statements: &mut Vec<Statement>,
) {
    for (key, value) in table {
        let names: Vec<Cow<'t, str>> = path.iter().chain([key.get_ref()]).cloned().collect();
        let line = line_of(text, key.span().start);
        match value.get_ref() {
            DeValue::Table(inner) if has_header(text, value) => {
                let line = line_of(text, value.span().start);
                let header = format!("[{}]", names.join("."));
                let spelled = names.iter().all(|name| is_bare(name))
                    && text.get(value.span()) == Some(header.as_str())
                    && line_text(text, line) == header;
                statements.push(if spelled {
                    Statement::Table {
                        names: names.iter().map(ToString::to_string).collect(),
                        line,
                    }
                } else {
                    Statement::Unspelled(line)
                });
                walk(text, inner, &names, statements);
            }
            // A table a dotted key or another table's header made: what is
            // in it says where it is.
            DeValue::Table(inner) if !is_inline(text, value) => {
                walk(text, inner, &names, statements);
            }
            // An inline table: a path beneath the workspace, in its one
            // spelling, or nothing this reading reads.
            DeValue::Table(inner) => statements.push(match relative(inner) {
                Some(said) => setting(
                    text,
                    (path, key.get_ref().as_ref(), line),
                    Value::Relative(said.to_owned()),
                ),
                None => Statement::Unspelled(line),
            }),
            DeValue::String(said) => statements.push(setting(
                text,
                (path, key.get_ref().as_ref(), line),
                Value::Text(said.to_string()),
            )),
            other => statements.push(match strings(other) {
                Some(texts) => setting(
                    text,
                    (path, key.get_ref().as_ref(), line),
                    Value::Texts(texts.into_iter().map(str::to_owned).collect()),
                ),
                _ => Statement::Unspelled(line),
            }),
        }
    }
}

/// The text of `table`, an inline table, where it holds `value`, a string,
/// and `relative = true`, and nothing else: Cargo's `[env]` form of a path
/// beneath the workspace. None for any other table.
fn relative<'v>(table: &'v DeTable<'_>) -> Option<&'v str> {
    let mut said = None;
    let mut relative = false;
    for (key, value) in table {
        match (key.get_ref().as_ref(), value.get_ref()) {
            ("value", DeValue::String(text)) => said = Some(text.as_ref()),
            ("relative", DeValue::Boolean(true)) => relative = true,
            _ => return None,
        }
    }
    said.filter(|_| relative)
}

/// The setting `key = value` of the table at `path`, on line `line` of
/// `text`: a [`Statement::Setting`] where the line is that and nothing else,
/// in the one spelling.
fn setting(
    text: &str,
    (path, key, line): (&[Cow<'_, str>], &str, usize),
    value: Value,
) -> Statement {
    if is_bare(key) && line_text(text, line) == format!("{key} = {}", value.spelled()) {
        Statement::Setting {
            table: path.iter().map(ToString::to_string).collect(),
            key: key.to_owned(),
            value,
            line,
        }
    } else {
        Statement::Unspelled(line)
    }
}

#[cfg(test)]
mod tests {
    use super::{Read, Statement, Value, line_of, statements};
    use crate::Error;

    fn table(names: &[&str], line: usize) -> Statement {
        Statement::Table {
            names: names.iter().map(|&name| name.to_owned()).collect(),
            line,
        }
    }

    fn setting(table: &[&str], key: &str, value: Value, line: usize) -> Statement {
        Statement::Setting {
            table: table.iter().map(|&name| name.to_owned()).collect(),
            key: key.to_owned(),
            value,
            line,
        }
    }

    /// Verifies: REQ-DEP-2, REQ-DEP-10. Technique: scenario, every
    /// statement of the one spelling with comments and empty lines between.
    /// Oracle: specification -- each table and setting by its line, in the
    /// table TOML places it in.
    #[test]
    fn the_one_spelling_is_read_statement_by_statement() {
        let read = statements(
            "# A comment.\n\n[a.b-c]\nflags = [\"-C\", \"x\"]\nnone = []\n# Between.\n[d]\n\
             name = \"text\"\ntop_level = \"\"\n",
        );
        assert_eq!(
            read,
            [
                table(&["a", "b-c"], 3),
                setting(
                    &["a", "b-c"],
                    "flags",
                    Value::Texts(vec!["-C".to_owned(), "x".to_owned()]),
                    4
                ),
                setting(&["a", "b-c"], "none", Value::Texts(Vec::new()), 5),
                table(&["d"], 7),
                setting(&["d"], "name", Value::Text("text".to_owned()), 8),
                setting(&["d"], "top_level", Value::Text(String::new()), 9),
            ]
        );
        assert_eq!(statements(""), []);
    }

    /// Verifies: REQ-DEP-2, REQ-DEP-10. Technique: equivalence partitioning
    /// over the spellings TOML reads alike -- each form of a table, of a key,
    /// of a string and of an array, a comment beside a statement or
    /// indented, a value over lines. Oracle: specification -- each refused
    /// by its line, and nothing of it read as a statement.
    #[test]
    fn every_other_spelling_is_its_line_refused() {
        for (text, line) in [
            ("a.b = \"x\"\n", 1),
            ("a = { b = \"x\" }\n", 1),
            ("[[a]]\nb = \"x\"\n", 1),
            ("[ a ]\n", 1),
            ("[a] # comment\n", 1),
            ("['a']\n", 1),
            ("[\"a b\"]\n", 1),
            ("[a]\nb=\"x\"\n", 2),
            ("[a]\n b = \"x\"\n", 2),
            ("[a]\nb = \"x\" # comment\n", 2),
            ("[a]\nb = 'x'\n", 2),
            ("[a]\nb = \"\\u0078\"\n", 2),
            ("[a]\nb = \"\"\"x\"\"\"\n", 2),
            ("[a]\nb = [\"x\",]\n", 2),
            ("[a]\nb = [\"x\" , \"y\"]\n", 2),
            ("[a]\nb = [\n  \"x\",\n]\n", 2),
            ("[a]\nb = 1\n", 2),
            ("[a]\nb = true\n", 2),
            ("[a]\nb = [1]\n", 2),
            ("[a]\n\"b\" = \"x\"\n", 2),
            ("[a]\n  # indented\n", 2),
            ("[a]\n \n", 2),
        ] {
            let read = statements(text);
            assert!(
                read.contains(&Statement::Unspelled(line)),
                "{text:?}: {read:?}"
            );
            assert!(
                read.iter().all(|statement| match statement {
                    Statement::Table { names, .. } => names == &["a"],
                    Statement::Setting { .. } | Statement::Repeated(_) => false,
                    Statement::Unspelled(_) => true,
                }),
                "{text:?}: {read:?}"
            );
        }
    }

    /// Verifies: REQ-DEP-2, REQ-DEP-10. Technique: equivalence partitioning
    /// over the spellings of an inline table TOML reads alike and over its
    /// keys and their values. Oracle: specification -- `{ value = "<text>",
    /// relative = true }` read as a relative value, every other spelling,
    /// key or value refused by its line.
    #[test]
    fn a_relative_value_is_read_in_its_one_spelling_alone() {
        assert_eq!(
            statements("[env]\nA = { value = \"target/x\", relative = true }\n"),
            [
                table(&["env"], 1),
                setting(&["env"], "A", Value::Relative("target/x".to_owned()), 2),
            ]
        );
        for text in [
            "[env]\nA = { relative = true, value = \"target/x\" }\n",
            "[env]\nA = {value = \"target/x\", relative = true}\n",
            "[env]\nA = { value = \"target/x\", relative = false }\n",
            "[env]\nA = { value = \"target/x\" }\n",
            "[env]\nA = { value = \"target/x\", relative = true, force = true }\n",
            "[env]\nA = { value = 1, relative = true }\n",
            "[env]\nA = { value = \"target/x\", relative = true } # comment\n",
        ] {
            let read = statements(text);
            assert_eq!(
                read,
                [table(&["env"], 1), Statement::Unspelled(2)],
                "{text:?}"
            );
        }
    }

    /// Verifies: REQ-DEP-2, REQ-DEP-10. Technique: equivalence partitioning
    /// over what is said twice -- a table, a setting, a table of a dotted
    /// key -- and over texts TOML does not read. Oracle: TOML's refusal, by
    /// the line it is on: a repetition told as one, the rest unspelled.
    #[test]
    fn what_toml_refuses_is_its_line_and_a_repetition_is_told() {
        for (text, refused) in [
            ("[a]\n[a]\n", Statement::Repeated(2)),
            ("[a]\nb = \"x\"\nb = \"y\"\n", Statement::Repeated(3)),
            ("a.b = \"x\"\n[a]\n", Statement::Repeated(2)),
            ("[a]\nb = \"x\n", Statement::Unspelled(2)),
            ("[a]\nb = [\"x\" \"y\"]\n", Statement::Unspelled(2)),
            ("[a]\nb = [\n", Statement::Unspelled(2)),
            ("[a]\nb = x\n", Statement::Unspelled(2)),
            ("[a]\r\nb = \"x\"\rc = \"y\"\n", Statement::Unspelled(2)),
        ] {
            let read = statements(text);
            assert!(read.contains(&refused), "{text:?}: {read:?}");
        }
    }

    /// Requirement: a refusal names the line it is on, as every reader of
    /// this crate says one. Technique:
    /// boundary value -- a place at the
    /// start, within, at a line's break and past the text's end. Oracle:
    /// specification -- the line counting from one, the last line for the
    /// end, and the refusal naming the line and its text.
    #[test]
    fn a_place_is_its_line() {
        let text = "a\nbc\n";
        assert_eq!(line_of(text, 0), 1);
        assert_eq!(line_of(text, 1), 1);
        assert_eq!(line_of(text, 3), 2);
        assert_eq!(line_of(text, 5), 2, "the end is the last line");
        assert_eq!(line_of(text, 99), 2);
        assert_eq!(line_of("", 0), 1);
        assert_eq!(
            Error::at(text, 3, "a form"),
            Error::Line {
                line: 2,
                text: "bc".to_owned(),
                form: "a form"
            }
        );
        let error = Read::of("a = \"open\n").error("a = \"open\n");
        assert!(
            matches!(
                &error,
                Some(Error::Unparsed { line: 1, text, source })
                    if text == "a = \"open" && !source.message().is_empty()
            ),
            "{}",
            error
                .as_ref()
                .map_or_default(|error| atomos_error::said(error))
        );
        assert_eq!(Read::of("a = 1\n").error("a = 1\n"), None);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DEP-2, REQ-DEP-10. Technique: property, over any
        /// text. Oracle: the reading never panics, every statement names a
        /// line the text has, and the statements are in their lines' order.
        #[test]
        fn any_text_is_read_by_the_lines_it_has(text in "(?s).{0,200}") {
            let read = statements(&text);
            let lines = text.lines().count().max(1);
            proptest::prop_assert!(
                read.iter().all(|statement| (1..=lines).contains(&statement.line())),
                "{text:?}: {read:?}"
            );
            proptest::prop_assert!(
                read.windows(2).all(|pair| pair[0].line() <= pair[1].line()),
                "{text:?}: {read:?}"
            );
        }
    }
}
