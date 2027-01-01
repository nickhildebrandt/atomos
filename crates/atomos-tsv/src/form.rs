// SPDX-License-Identifier: MIT OR Apache-2.0

//! A table's form: the columns its reader declares, by name and in their
//! order, once -- and every row read and written by it.
//!
//! A row is a line of its columns, a tab between two (IANA's
//! `text/tab-separated-values`): exactly as many as the form declares,
//! none of them empty but one the form names optional. A line that is
//! blank, or begins with `#`, is a table's prose, never a row. A reader
//! turns the columns into its own row type, one per table, by destructuring
//! the array the form gives it, so that the count of its names and of its
//! columns is the compiler's to hold equal.
//!
//! A form whose columns may hold any text names them escaped
//! ([`Form::with_escaped`]): an [`Escaped`] form, which writes them in the
//! one escape ([`escape`](fn@crate::escape)) and reads them back unescaped. It is a type
//! of its own, so that a table whose columns hold no escape keeps its
//! columns borrowed from its text, as they are written, and a table whose
//! columns do is never read without its escapes undone.

use std::borrow::Cow;

use atomos_text_location::Location;

use crate::declaration::Wrong;
use crate::escape;
use crate::line::{self, Columns, Line, Lines};
use crate::list;
use crate::refusal::{Misfit, OtherForm, Refused};

/// The columns every row of a table has, by name, in their order: what the
/// reader of a table declares of it, once, and reads and writes it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Form<const N: usize> {
    names: [&'static str; N],
    optional: &'static [&'static str],
}

/// Why a list's header does not declare its reader's form, each condition
/// a variant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Undeclared {
    /// The header is no declaration: each line it lacks, and each wrong
    /// line by its place, with why.
    #[error("{}", wrong_lines(.0))]
    Malformed(Vec<Wrong>),
    /// The header declares other columns than the reader reads.
    #[error(
        "line {}, column {} declares the columns `{declared}`, where its reader reads `{read}`",
        at.line(),
        at.column()
    )]
    Other {
        /// Where: the first column its `# columns:` line declares.
        at: Location,
        /// The columns the header declares, as written, a space between.
        declared: String,
        /// The columns the reader's form names, a space between.
        read: String,
    },
}

impl Undeclared {
    /// Where the header is wrong: the first column its `# columns:` line
    /// declares where it declares other columns, the first wrong line's
    /// place where it is no declaration; none where it only lacks a line,
    /// which is said of the table and has no place (clarity round 22's
    /// A22-9) -- so that a finding is placed where its refusal says, never
    /// at line 0 beside a message that names the line.
    #[must_use]
    pub fn at(&self) -> Option<Location> {
        match self {
            Self::Other { at, .. } => Some(*at),
            Self::Malformed(wrong) => wrong.iter().find_map(|wrong| match wrong {
                Wrong::At { at, .. } => Some(*at),
                Wrong::Lacks(_) => None,
            }),
        }
    }
}

/// What is wrong with a header, each said by itself, a semicolon between.
fn wrong_lines(wrong: &[Wrong]) -> String {
    wrong
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// A row of a table: its line and its columns, in its form's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fields<'t, const N: usize> {
    /// The line, counting from one.
    pub line: usize,
    /// The columns, each as written, in the form's order.
    pub values: [&'t str; N],
}

/// Why a row cannot be written in its form, each condition a variant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unwritable {
    /// The column named is empty, or white space alone.
    #[error("the column `{0}` is empty: every row writes every column")]
    Empty(&'static str),
    /// The column named holds a tab or a line's end, which part columns
    /// and rows: a column of any text is one its form names escaped.
    #[error("the column `{0}` holds a tab or a line's end, which part columns and rows")]
    Separator(&'static str),
    /// The first column, named, begins with `#`, which makes the line a
    /// table's prose.
    #[error("the column `{0}` begins with `#`, which makes its line a table's prose")]
    Prose(&'static str),
    /// The kind column, named, holds a kind no form of its table declares.
    #[error("the column `{column}` says the kind `{said}`, which no form of its table declares")]
    UnknownKind {
        /// The kind column.
        column: &'static str,
        /// The kind it was given.
        said: String,
    },
    /// The column named to say a row's kind is none of its prefix's, so
    /// that no row written would read back.
    #[error("the prefix has no column `{0}` to say a row's kind: name one of its columns")]
    NoKindColumn(&'static str),
    /// A row's columns written by a form that is not its kind's, so that
    /// it would read back as no row of its kind.
    #[error(
        "the kind `{}` has the columns `{}`, not `{}`: write a row by its kind's form",
        .0.kind,
        .0.declared,
        .0.read
    )]
    OtherForm(Box<OtherForm>),
}

impl<const N: usize> Form<N> {
    /// The form of a table whose rows have the columns `names`, in that
    /// order.
    #[must_use]
    pub const fn new(names: [&'static str; N]) -> Self {
        Self {
            names,
            optional: &[],
        }
    }

    /// This form, its columns named in `optional` left empty where a row
    /// has nothing to say in them -- as a package's field it does not
    /// declare -- each read and written as the empty text. The first
    /// column names its row and is never optional; white space alone is
    /// no column in any.
    #[must_use]
    pub const fn with_optional(self, optional: &'static [&'static str]) -> Self {
        Self {
            names: self.names,
            optional,
        }
    }

    /// This form, its columns named in `escaped` written in the one escape
    /// and read back unescaped: a form for a table whose columns may hold
    /// any text, a tab and a line's end among it.
    #[must_use]
    pub const fn with_escaped(self, escaped: &'static [&'static str]) -> Escaped<N> {
        Escaped {
            form: self,
            escaped,
        }
    }

    /// Whether the column `at` of a form that `leads` its row, named
    /// `name`, may be empty: the row's first column never may.
    fn may_be_empty(&self, leads: bool, at: usize, name: &str) -> bool {
        (!leads || at > 0) && self.optional.contains(&name)
    }

    /// The columns' names, in their order.
    #[must_use]
    pub const fn names(&self) -> &[&'static str; N] {
        &self.names
    }

    /// Whether the list `text` declares in its header the columns of this
    /// form, and none other ([`list::declaration`]: `# columns:`), so
    /// that a list's columns are said once, in the list, and the form its
    /// reader reads it by is held to them.
    ///
    /// # Errors
    ///
    /// [`Undeclared`]: the header is no declaration, or declares other
    /// columns.
    pub fn declared(&self, text: &str) -> Result<(), Undeclared> {
        list::declaration(text, &self.names).map(|_| ())
    }

    /// The columns of `line`, read as one row of this form: or why it is
    /// none.
    ///
    /// # Errors
    ///
    /// [`Misfit`]: a column missing, empty, holding a carriage return, or
    /// one too many.
    pub fn row<'t>(&self, line: &'t str) -> Result<[&'t str; N], Misfit> {
        self.whole(&Line::alone(line), true)
            .map(|columns| columns.map(|(_, column)| column))
            .map_err(|refused| refused.misfit)
    }

    /// Each row of the table `text`, by its line, or the line that is no
    /// row with where and why: every line but a blank one and one that
    /// begins with `#`, a table's prose.
    #[must_use]
    pub fn rows<'f, 't>(&'f self, text: &'t str) -> Rows<'f, 't, N> {
        Rows {
            form: self,
            lines: line::lines(text),
        }
    }

    /// The line -- without its end -- that `values` make as a row of this
    /// form, which [`Form::row`] reads back as they are.
    ///
    /// # Errors
    ///
    /// [`Unwritable`]: a column empty, or holding a tab or a line's end; or
    /// the first beginning with `#`.
    pub fn write(&self, values: [&str; N]) -> Result<String, Unwritable> {
        self.written(&values, true)?;
        if let (Some(first), Some(name)) = (values.first(), self.names.first())
            && first.starts_with('#')
        {
            return Err(Unwritable::Prose(name));
        }
        Ok(values.join("\t"))
    }

    /// Whether `values` are columns this form writes, in a row it `leads`.
    pub(crate) fn written(&self, values: &[&str; N], leads: bool) -> Result<(), Unwritable> {
        for (at, (value, name)) in values.iter().zip(self.names).enumerate() {
            if value.trim().is_empty() && !(value.is_empty() && self.may_be_empty(leads, at, name))
            {
                return Err(Unwritable::Empty(name));
            }
            if value.contains(['\t', '\n', '\r']) {
                return Err(Unwritable::Separator(name));
            }
        }
        Ok(())
    }

    /// The next columns of `line`, from `columns` on, read as this form's,
    /// each by its first byte in the line, in a row it `leads` or that a
    /// prefix began.
    pub(crate) fn read<'t>(
        &self,
        line: &Line<'t>,
        columns: &mut Columns<'t>,
        leads: bool,
    ) -> Result<[(usize, &'t str); N], Refused> {
        let mut values = [(0, ""); N];
        for (index, (value, name)) in values.iter_mut().zip(self.names).enumerate() {
            let Some((at, column)) = columns.next() else {
                return Err(Refused {
                    at: line.end(),
                    misfit: Misfit::Missing(name.to_owned()),
                });
            };
            if column.trim().is_empty()
                && !(column.is_empty() && self.may_be_empty(leads, index, name))
            {
                return Err(Refused {
                    at: line.place(at),
                    misfit: Misfit::Empty(name.to_owned()),
                });
            }
            if let Some(carriage) = column.find('\r') {
                return Err(Refused {
                    at: line.place(at + carriage),
                    misfit: Misfit::CarriageReturn,
                });
            }
            *value = (at, column);
        }
        Ok(values)
    }

    /// The rest of `line` read as this form's columns, and none past them,
    /// in a row it `leads` or that a prefix began.
    pub(crate) fn whole<'t>(
        &self,
        line: &Line<'t>,
        leads: bool,
    ) -> Result<[(usize, &'t str); N], Refused> {
        self.rest(line, &mut line.columns(), leads)
    }

    /// The columns from `columns` on read as this form's, and none past
    /// them.
    pub(crate) fn rest<'t>(
        &self,
        line: &Line<'t>,
        columns: &mut Columns<'t>,
        leads: bool,
    ) -> Result<[(usize, &'t str); N], Refused> {
        let values = self.read(line, columns, leads)?;
        match columns.next() {
            Some((at, extra)) => Err(Refused {
                at: line.place(at),
                misfit: Misfit::Extra(extra.to_owned()),
            }),
            None => Ok(values),
        }
    }
}

/// The rows of a table, in their order: [`Form::rows`].
#[derive(Debug, Clone)]
pub struct Rows<'f, 't, const N: usize> {
    form: &'f Form<N>,
    lines: Lines<'t>,
}

impl<'t, const N: usize> Iterator for Rows<'_, 't, N> {
    type Item = Result<Fields<'t, N>, Refused>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = self.lines.by_ref().find(|line| !line.is_prose())?;
        Some(self.form.whole(&line, true).map(|values| Fields {
            line: line.number,
            values: values.map(|(_, value)| value),
        }))
    }
}

/// A form whose named columns hold any text, written in the one escape:
/// [`Form::with_escaped`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Escaped<const N: usize> {
    form: Form<N>,
    escaped: &'static [&'static str],
}

/// A row of a table of an [`Escaped`] form: its line and its columns, in its
/// form's order, each escaped one read back as it was before its escape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unescaped<'t, const N: usize> {
    /// The line, counting from one.
    pub line: usize,
    /// The columns, in the form's order: borrowed from the text where a
    /// column holds no escape.
    pub values: [Cow<'t, str>; N],
}

impl<const N: usize> Escaped<N> {
    /// The form, its escapes aside: its columns' names, and what it declares.
    #[must_use]
    pub const fn form(&self) -> &Form<N> {
        &self.form
    }

    /// Whether the list `text` declares in its header the columns of this
    /// form, and none other: [`Form::declared`].
    ///
    /// # Errors
    ///
    /// [`Undeclared`]: the header is no declaration, or declares other
    /// columns.
    pub fn declared(&self, text: &str) -> Result<(), Undeclared> {
        self.form.declared(text)
    }

    /// The columns of `line`, read as one row of this form, the escaped ones
    /// unescaped: or why it is none.
    ///
    /// # Errors
    ///
    /// [`Misfit`]: a column missing, empty, holding a carriage return or an
    /// unknown escape, or one too many.
    pub fn row<'t>(&self, line: &'t str) -> Result<[Cow<'t, str>; N], Misfit> {
        let line = Line::alone(line);
        self.form
            .whole(&line, true)
            .and_then(|columns| self.unescaped(&line, columns))
            .map_err(|refused| refused.misfit)
    }

    /// Each row of the table `text`, by its line, or the line that is no
    /// row with where and why: [`Form::rows`], each escaped column
    /// unescaped.
    #[must_use]
    pub fn rows<'f, 't>(&'f self, text: &'t str) -> EscapedRows<'f, 't, N> {
        EscapedRows {
            form: self,
            lines: line::lines(text),
        }
    }

    /// The line -- without its end -- that `values` make as a row of this
    /// form, each escaped column in the one escape, which [`Escaped::row`]
    /// reads back as they are.
    ///
    /// # Errors
    ///
    /// [`Unwritable`]: a column empty, or one not escaped holding a tab or a
    /// line's end; or the first beginning with `#`.
    pub fn write(&self, values: [&str; N]) -> Result<String, Unwritable> {
        let written = self.escape(values);
        self.form
            .write(written.each_ref().map(std::ops::Deref::deref))
    }

    /// `values` with each escaped column in the one escape.
    pub(crate) fn escape<'v>(&self, values: [&'v str; N]) -> [Cow<'v, str>; N] {
        let mut written = values.map(Cow::Borrowed);
        for ((slot, value), name) in written.iter_mut().zip(values).zip(self.form.names) {
            if self.escaped.contains(&name) {
                *slot = escape::escape(value);
            }
        }
        written
    }

    /// `columns` of `line`, each escaped one unescaped.
    pub(crate) fn unescaped<'t>(
        &self,
        line: &Line<'t>,
        columns: [(usize, &'t str); N],
    ) -> Result<[Cow<'t, str>; N], Refused> {
        let mut values = [const { Cow::Borrowed("") }; N];
        for ((value, (at, column)), name) in values.iter_mut().zip(columns).zip(self.form.names) {
            *value = if self.escaped.contains(&name) {
                escape::unescape(column).map_err(|unknown| Refused {
                    at: line.place(at + unknown.at),
                    misfit: Misfit::Escape(unknown.written()),
                })?
            } else {
                Cow::Borrowed(column)
            };
        }
        Ok(values)
    }
}

/// The rows of a table of an [`Escaped`] form, in their order:
/// [`Escaped::rows`].
#[derive(Debug, Clone)]
pub struct EscapedRows<'f, 't, const N: usize> {
    form: &'f Escaped<N>,
    lines: Lines<'t>,
}

impl<'t, const N: usize> Iterator for EscapedRows<'_, 't, N> {
    type Item = Result<Unescaped<'t, N>, Refused>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = self.lines.by_ref().find(|line| !line.is_prose())?;
        Some(
            self.form
                .form
                .whole(&line, true)
                .and_then(|columns| self.form.unescaped(&line, columns))
                .map(|values| Unescaped {
                    line: line.number,
                    values,
                }),
        )
    }
}

/// The cells of `line`, a line of a table read under no form its reader
/// declares -- as a merge of two sides of any table reads it, cell by cell
/// -- each as written, a tab between two, by the splitting every form reads
/// its columns by; none where the line holds a carriage return, which no
/// cell of a table holds.
#[must_use]
pub fn cells(line: &str) -> Option<Cells<'_>> {
    (!line.contains('\r')).then(|| Cells(Line::alone(line).columns()))
}

/// The cells of a line, in their order: [`cells`].
#[derive(Debug, Clone)]
pub struct Cells<'t>(Columns<'t>);

impl<'t> Iterator for Cells<'t> {
    type Item = &'t str;

    fn next(&mut self) -> Option<&'t str> {
        self.0.next().map(|(_, cell)| cell)
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use atomos_text_location::Location;
    use proptest::prelude::*;

    use super::{Fields, Form, Misfit, Refused, Undeclared, Unescaped, Unwritable, cells};
    use crate::declaration::{Lack, Wrong};

    const FORM: Form<3> = Form::new(["kind", "name", "why"]);

    /// A refusal at `line` and `column`, the offset `offset`.
    fn refused(line: u64, column: u64, offset: usize, misfit: Misfit) -> Refused {
        Refused {
            at: Location::new(line, column, offset),
            misfit,
        }
    }

    /// Verifies: REQ-CI-6087. Technique: partition over a line's forms
    /// -- a row, a column short, an empty column, white space alone, a
    /// carriage return inside a column and at its end, one column too
    /// many, a trailing tab. Oracle: specification (IANA's
    /// `text/tab-separated-values`: a record is its fields, a tab between
    /// two; this form's every field written).
    #[test]
    fn a_line_is_a_row_of_exactly_its_form_s_columns() {
        assert_eq!(FORM.row("a\tb\tc"), Ok(["a", "b", "c"]));
        assert_eq!(FORM.row("a\tb"), Err(Misfit::Missing("why".to_owned())));
        assert_eq!(FORM.row("a"), Err(Misfit::Missing("name".to_owned())));
        assert_eq!(FORM.row(""), Err(Misfit::Empty("kind".to_owned())));
        assert_eq!(FORM.row("a\t\tc"), Err(Misfit::Empty("name".to_owned())));
        assert_eq!(FORM.row("a\t \tc"), Err(Misfit::Empty("name".to_owned())));
        assert_eq!(FORM.row("a\tb\rc\tc"), Err(Misfit::CarriageReturn));
        assert_eq!(FORM.row("a\tb\tc\r"), Err(Misfit::CarriageReturn));
        assert_eq!(FORM.row("a\tb\tc\td"), Err(Misfit::Extra("d".to_owned())));
        assert_eq!(FORM.row("a\tb\tc\t"), Err(Misfit::Extra(String::new())));
        assert_eq!(FORM.names(), &["kind", "name", "why"]);
    }

    /// Verifies: REQ-CI-6087, C-REFUSALS-1. Technique: partition over a
    /// refusal's place -- a column missing at the line's end, an empty
    /// column, a carriage return inside a column, a column too many, each
    /// on a later line past a character of two bytes. Oracle:
    /// specification (CONTRIBUTING §6: a refusal names its line and its
    /// column in characters, where what is wrong begins).
    #[test]
    fn a_refusal_names_the_line_and_the_column_where_what_is_wrong_begins() {
        let text = "# prose\n\u{e9}\tb\n\u{e9}\t\tc\n\u{e9}\tb\rx\tc\n\u{e9}\tb\tc\td\n";
        let mut refusals: Vec<Refused> = Vec::new();
        for row in FORM.rows(text) {
            refusals.extend(row.err());
        }
        assert_eq!(
            refusals,
            [
                refused(2, 4, 12, Misfit::Missing("why".to_owned())),
                refused(3, 3, 16, Misfit::Empty("name".to_owned())),
                refused(4, 4, 23, Misfit::CarriageReturn),
                refused(5, 7, 35, Misfit::Extra("d".to_owned())),
            ]
        );
        let said: Vec<String> = refusals
            .iter()
            .map(|refused| atomos_error::said(refused))
            .collect();
        assert_eq!(
            said,
            [
                "line 2, column 4 has no column `why`: write it, a tab before it",
                "line 3, column 3 has the column `name` empty: every row writes every column",
                "line 4, column 4 has a carriage return in a column: a column holds no line's end",
                "line 5, column 7 has more columns than are declared, from `d` on: declare the \
                 column, or take it off",
            ]
        );
    }

    /// Verifies: REQ-CI-6087. Technique: partition over a table's
    /// lines -- prose (`#`), blank, white space alone, rows, a row that is
    /// none. Oracle: specification (a table's prose is never a row; a
    /// refusal names its line, counted from one).
    #[test]
    fn a_table_s_rows_are_read_by_their_lines_and_its_prose_passed_over() {
        let text = "# kind\tname\twhy\n\n  \npackage\tgit\tthe sources\nprogram\tcargo\n";
        let rows: Vec<_> = FORM.rows(text).collect();
        assert_eq!(
            rows,
            [
                Ok(Fields {
                    line: 4,
                    values: ["package", "git", "the sources"]
                }),
                Err(refused(5, 14, 57, Misfit::Missing("why".to_owned())))
            ]
        );
        assert_eq!(FORM.rows("").count(), 0);
        // A line may end as a carriage return and a line feed do.
        assert_eq!(
            FORM.rows("a\tb\tc\r\n").collect::<Vec<_>>(),
            [Ok(Fields {
                line: 1,
                values: ["a", "b", "c"]
            })]
        );
    }

    /// Verifies: REQ-CI-6087. Technique: partition over a written
    /// column -- written, empty, white space alone, a tab, a line feed, a
    /// carriage return, a first column of `#`. Oracle: specification (a
    /// field holds neither separator; what [`Form::rows`] passes over is
    /// never written as a row).
    #[test]
    fn a_row_is_written_only_where_it_reads_back() {
        assert_eq!(FORM.write(["a", "b c", "d"]), Ok("a\tb c\td".to_owned()));
        assert_eq!(FORM.write(["a", "", "d"]), Err(Unwritable::Empty("name")));
        assert_eq!(FORM.write([" ", "b", "d"]), Err(Unwritable::Empty("kind")));
        assert_eq!(FORM.write(["#a", "b", "d"]), Err(Unwritable::Prose("kind")));
        assert_eq!(FORM.write(["a", "#b", "d"]), Ok("a\t#b\td".to_owned()));
        for separator in ["\t", "\n", "\r"] {
            assert_eq!(
                FORM.write(["a", "b", &format!("c{separator}d")]),
                Err(Unwritable::Separator("why"))
            );
        }
    }

    /// Verifies: REQ-CI-6087, C-REFUSALS-1. Technique: partition over a
    /// list's header against its reader's form -- the same columns, other
    /// names, another order, a figure and a key the form cannot read, no
    /// declaration at all, the empty text. Oracle: specification
    /// (CONTRIBUTING §10's `# columns:` grammar; a line the text lacks has
    /// no place, and is said of the table).
    #[test]
    fn a_list_s_header_declares_the_form_its_reader_reads() {
        assert_eq!(
            FORM.declared("# kind: data\n# columns:\tkind\tname\twhy\na\tb\tc\n"),
            Ok(())
        );
        for (columns, declared) in [
            ("kind\tsort\twhy", "kind sort why"),
            ("name\tkind\twhy", "name kind why"),
            ("kind\tname\t#lines\twhy", "kind name #lines why"),
            ("kind\tname\t[varies:]\twhy", "kind name [varies:] why"),
        ] {
            assert_eq!(
                FORM.declared(&format!("# kind: data\n# columns:\t{columns}\n")),
                Err(Undeclared::Other {
                    at: Location::new(2, 12, 24),
                    declared: declared.to_owned(),
                    read: "kind name why".to_owned()
                })
            );
        }
        assert_eq!(
            FORM.declared("a\tb\tc\n"),
            Err(Undeclared::Malformed(vec![
                Wrong::Lacks(Lack::Kind),
                Wrong::Lacks(Lack::Columns)
            ]))
        );
        let undeclared = FORM
            .declared("")
            .expect_err("an empty text declares nothing");
        assert_eq!(
            atomos_error::said(&undeclared),
            "the table declares no kind: write `# kind: data` (each row a fact a rule needs, with \
             why) or `# kind: exceptions` (each row a breach: a debt or the owner's grant) before \
             its first row, with `# columns:` beside it, and in its prose why (CONTRIBUTING §10); \
             the table declares no columns: write `# columns:` and its rows' columns, a tab \
             before each -- a name, `#<unit>` for a figure, `[key:]` for one a row may have, and \
             `why` -- before its first row, as `# columns:<TAB>path<TAB>why` (CONTRIBUTING §10)"
        );
        assert_eq!(
            atomos_error::said(
                &FORM
                    .declared("# kind: data\n# columns:\tkind\tsort\twhy\n")
                    .expect_err("another column")
            ),
            "line 2, column 12 declares the columns `kind sort why`, where its reader reads `kind \
             name why`"
        );
    }

    /// Verifies: REQ-CI-6087, C-REFUSALS-1. Technique: partition over a
    /// header's refusal -- other columns, a wrong line after a lacking one,
    /// a wrong line alone, lacking lines alone. Oracle: specification (the
    /// review of tsvkinded1, finding 4: a finding is placed where its
    /// refusal says; a line the text lacks has no place, clarity round 22's
    /// A22-9).
    #[test]
    fn a_header_s_refusal_has_the_place_its_message_names() {
        let at = |text: &str| FORM.declared(text).expect_err("no declaration").at();
        assert_eq!(
            at("# kind: data\n# columns:\tkind\tsort\twhy\n"),
            Some(Location::new(2, 12, 24))
        );
        assert_eq!(
            at("# columns:\tkind\tname\twhy\n# kind: rows\n"),
            Some(Location::new(2, 9, 33))
        );
        assert_eq!(
            at("# kind: data\n# kind: data\n# columns:\tkind\tname\twhy\n"),
            Some(Location::new(2, 3, 15))
        );
        // The columns lacking, and the kind wrong: the wrong line's place.
        assert_eq!(at("# kind: rows\n"), Some(Location::new(1, 9, 8)));
        assert_eq!(at("a\tb\tc\n"), None);
        assert_eq!(at(""), None);
    }

    /// Verifies: REQ-CI-6087. Technique: partition over a column's
    /// emptiness in a form with optional columns -- an optional column
    /// empty, written, white space alone; the first column named optional;
    /// a column not named empty. Oracle: specification (an optional column
    /// is the empty text where a row says nothing; the first names the
    /// row).
    #[test]
    fn an_optional_column_alone_is_read_and_written_empty() {
        const PACKAGES: Form<3> =
            Form::new(["name", "depends", "why"]).with_optional(&["name", "depends"]);
        assert_eq!(PACKAGES.row("a\t\tc"), Ok(["a", "", "c"]));
        assert_eq!(PACKAGES.row("a\tb\tc"), Ok(["a", "b", "c"]));
        assert_eq!(
            PACKAGES.row("a\t \tc"),
            Err(Misfit::Empty("depends".to_owned()))
        );
        assert_eq!(
            PACKAGES.row("\tb\tc"),
            Err(Misfit::Empty("name".to_owned()))
        );
        assert_eq!(PACKAGES.row("a\tb\t"), Err(Misfit::Empty("why".to_owned())));
        assert_eq!(PACKAGES.write(["a", "", "c"]), Ok("a\t\tc".to_owned()));
        assert_eq!(
            PACKAGES.write(["a", " ", "c"]),
            Err(Unwritable::Empty("depends"))
        );
        assert_eq!(
            PACKAGES.write(["", "b", "c"]),
            Err(Unwritable::Empty("name"))
        );
        // Made at run time, as a reader may make it, the same form.
        let made = Form::new(["name", "depends", "why"]).with_optional(&["name", "depends"]);
        assert_eq!((made, made.row("a\t\tc")), (PACKAGES, Ok(["a", "", "c"])));
    }

    /// Verifies: REQ-CI-6087, C-REFUSALS-1. Technique: partition over an
    /// escaped form's columns -- one escaped holding each of the four, one
    /// not escaped holding a backslash, an unknown escape at its place, a
    /// separator in a column not escaped, a row with no escape borrowed.
    /// Oracle: specification (the one escape, applied to the columns the
    /// form names escaped alone).
    #[test]
    fn an_escaped_column_is_written_in_the_one_escape_and_read_back() {
        const NOTES: super::Escaped<3> =
            Form::new(["name", "path", "text"]).with_escaped(&["text"]);
        // The same form made as a program runs, not only as a constant.
        assert_eq!(
            Form::new(["name", "path", "text"]).with_escaped(&["text"]),
            NOTES
        );
        let written = NOTES
            .write(["a", "c:\\x", "one\ttwo\nthree\\\r"])
            .expect("written");
        assert_eq!(written, "a\tc:\\x\tone\\ttwo\\nthree\\\\\\r");
        assert_eq!(
            NOTES.row(&written),
            Ok([
                Cow::Borrowed("a"),
                Cow::Borrowed("c:\\x"),
                Cow::Owned("one\ttwo\nthree\\\r".to_owned())
            ])
        );
        let rows: Vec<_> = NOTES.rows("a\tb\tplain\n\u{e9}\tb\tc\\q\n").collect();
        assert!(matches!(
            rows.first(),
            Some(Ok(Unescaped {
                line: 1,
                values: [
                    Cow::Borrowed("a"),
                    Cow::Borrowed("b"),
                    Cow::Borrowed("plain")
                ]
            }))
        ));
        assert_eq!(
            rows.get(1),
            Some(&Err(refused(2, 6, 16, Misfit::Escape("\\q".to_owned()))))
        );
        assert_eq!(NOTES.row("a\tb\tc\\"), Err(Misfit::Escape("\\".to_owned())));
        assert_eq!(
            NOTES.write(["a", "b\tc", "d"]),
            Err(Unwritable::Separator("path"))
        );
        assert_eq!(NOTES.write(["a", "b", ""]), Err(Unwritable::Empty("text")));
        assert_eq!(NOTES.form().names(), &["name", "path", "text"]);
        assert_eq!(
            NOTES.declared("# kind: data\n# columns:\tname\tpath\ttext\n"),
            Ok(())
        );
    }

    /// Verifies: REQ-CI-6087. Technique: partition over a line read under
    /// no form -- cells, an empty cell, one cell, a carriage return.
    /// Oracle: specification (a line's cells are its columns as written, a
    /// tab between two; no cell holds a carriage return).
    #[test]
    fn a_line_under_no_form_is_its_cells_and_holds_no_carriage_return() {
        let read = |line| cells(line).map(Iterator::collect::<Vec<_>>);
        assert_eq!(read("a\t\tc "), Some(vec!["a", "", "c "]));
        assert_eq!(read(""), Some(vec![""]));
        assert_eq!(read("a\rb\tc"), None);
    }

    /// The first line of `rows` that is no row, where there is one.
    fn first_refusal(rows: super::Rows<'_, '_, 3>) -> Option<Refused> {
        for row in rows {
            if let Err(refused) = row {
                return Some(refused);
            }
        }
        None
    }

    /// A column a property writes: never empty, and holding neither
    /// separator.
    fn column() -> impl Strategy<Value = String> {
        "[^\t\r\n]{0,12}".prop_filter("a column is written", |column| {
            !column.trim().is_empty() && !column.starts_with('#')
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6087, C-REFUSALS-1. Technique: property.
        /// Oracle: invariant (a written row reads back as it was, at its
        /// line; a column taken away or added is refused at that line by
        /// the column it misses or the first it has too many, at the
        /// column in characters where that is).
        #[test]
        fn a_written_row_reads_back_and_a_column_more_or_less_is_refused_at_its_line(
            rows in proptest::collection::vec([column(), column(), column()], 1..8),
            at in any::<prop::sample::Index>(),
            extra in column(),
        ) {
            let mut text = String::new();
            for values in &rows {
                let [a, b, c] = values;
                text.push_str(&FORM.write([a, b, c]).expect("written"));
                text.push('\n');
            }
            let read: Vec<_> = FORM.rows(&text).collect::<Result<_, _>>().expect("read");
            prop_assert_eq!(read.len(), rows.len());
            for (index, (row, values)) in read.iter().zip(&rows).enumerate() {
                prop_assert_eq!(row.line, index + 1);
                prop_assert_eq!(row.values.map(str::to_owned), values.clone());
            }
            let broken = at.index(rows.len());
            let lines: Vec<String> = text.lines().map(str::to_owned).collect();
            let [a, b, c] = &rows[broken];
            let shorter_line = format!("{a}\t{b}");
            let shorter = lines
                .iter()
                .enumerate()
                .map(|(index, line)| if index == broken { shorter_line.clone() } else { line.clone() })
                .collect::<Vec<_>>()
                .join("\n");
            let line = u64::try_from(broken + 1).expect("a line");
            let start: usize = lines.iter().take(broken).map(|line| line.len() + 1).sum();
            let characters = |text: &str| u64::try_from(text.chars().count()).expect("a count");
            prop_assert_eq!(
                first_refusal(FORM.rows(&shorter)),
                Some(refused(
                    line,
                    characters(&shorter_line) + 1,
                    start + shorter_line.len(),
                    Misfit::Missing("why".to_owned())
                ))
            );
            let before = format!("{a}\t{b}\t{c}\t");
            let longer = lines
                .iter()
                .enumerate()
                .map(|(index, line)| if index == broken { format!("{line}\t{extra}") } else { line.clone() })
                .collect::<Vec<_>>()
                .join("\n");
            prop_assert_eq!(
                first_refusal(FORM.rows(&longer)),
                Some(refused(
                    line,
                    characters(&before) + 1,
                    start + before.len(),
                    Misfit::Extra(extra.clone())
                ))
            );
        }
    }
}
