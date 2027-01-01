// SPDX-License-Identifier: MIT OR Apache-2.0

//! A kinded table: rows whose columns vary by their kind.
//!
//! Every row begins with the same columns, a fixed prefix, one of which
//! says the row's kind; the columns after the prefix are the kind's own,
//! each kind a [`Form`] of its own width. The reader declares the prefix,
//! which of its columns is the kind, and every kind by its word, each
//! beside a value of the reader's own type of kinds and the names of the
//! kind's columns, so that it matches the kind it is handed whole -- no
//! word of a kind it did not declare reaches it -- and reads the rest of the
//! row by that kind's form ([`KindedRow::rest`]). A row of a kind no form
//! declares is refused at its kind's column, and a column more or fewer
//! than its kind declares where it is, as its prefix is read: a row's width
//! is its kind's whatever its reader does after, a kind of no columns
//! included. A kind's columns are read and written by its own form alone;
//! another is refused.
//!
//! ```
//! use atomos_tsv::{Form, Kinded};
//!
//! #[derive(Debug, Clone, Copy, PartialEq, Eq)]
//! enum Entry {
//!     File,
//!     Link,
//! }
//!
//! const FILE: Form<2> = Form::new(["mode", "owner"]);
//! const LINK: Form<1> = Form::new(["target"]);
//! const ENTRIES: Kinded<2, Entry> = Kinded::new(
//!     Form::new(["path", "kind"]),
//!     "kind",
//!     &[
//!         ("file", Entry::File, FILE.names().as_slice()),
//!         ("link", Entry::Link, LINK.names().as_slice()),
//!     ],
//! );
//!
//! let text = "/etc/a\tfile\t0644\troot\n/etc/b\tlink\t/etc/a\n";
//! let mut read = Vec::new();
//! for row in ENTRIES.rows(text) {
//!     let row = row.expect("a row of a declared kind");
//!     let [path, _] = row.prefix();
//!     match row.kind() {
//!         Entry::File => {
//!             let [mode, _owner] = row.rest(&FILE).expect("a file's columns");
//!             read.push((path, mode));
//!         }
//!         Entry::Link => {
//!             let [target] = row.rest(&LINK).expect("a link's column");
//!             read.push((path, target));
//!         }
//!     }
//! }
//! assert_eq!(read, [("/etc/a", "0644"), ("/etc/b", "/etc/a")]);
//! assert_eq!(
//!     ENTRIES.write(["/etc/b", "link"], &LINK, ["/etc/a"]).as_deref(),
//!     Ok("/etc/b\tlink\t/etc/a")
//! );
//! ```

use std::borrow::Cow;

use crate::form::{Escaped, Form, Unwritable};
use crate::line::{self, Columns, Line, Lines};
use crate::refusal::{Misfit, OtherForm, Refused};

/// A kinded table's form: its prefix, the prefix's column that says a
/// row's kind, and each kind it declares, by its word, beside the reader's
/// value for it and the names of the kind's columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kinded<const P: usize, K: 'static> {
    prefix: Form<P>,
    kind: &'static str,
    kinds: &'static [(&'static str, K, &'static [&'static str])],
}

/// A row of a kinded table, its prefix read and its kind known: the rest
/// of its columns is read by its kind's form ([`KindedRow::rest`]).
#[derive(Debug, Clone)]
pub struct KindedRow<'t, const P: usize, K> {
    line: Line<'t>,
    prefix: [&'t str; P],
    kind: K,
    /// The kind's word, the first byte of its column, and the names of the
    /// kind's columns its table declares.
    declared: (&'t str, usize, &'static [&'static str]),
    rest: Columns<'t>,
}

impl<const P: usize, K: Copy> Kinded<P, K> {
    /// The form of a kinded table whose rows begin with the columns of
    /// `prefix`, the one named `kind` saying each row's kind, one of
    /// `kinds`: each its word, the reader's value for it, and the names of
    /// its columns past the prefix, in their order -- its form's
    /// ([`Form::names`]).
    #[must_use]
    pub const fn new(
        prefix: Form<P>,
        kind: &'static str,
        kinds: &'static [(&'static str, K, &'static [&'static str])],
    ) -> Self {
        Self {
            prefix,
            kind,
            kinds,
        }
    }

    /// The prefix's form.
    #[must_use]
    pub const fn prefix(&self) -> &Form<P> {
        &self.prefix
    }

    /// The prefix of `line` read, and its kind: or why it is no row.
    fn begun<'t>(&self, line: Line<'t>) -> Result<KindedRow<'t, P, K>, Refused> {
        let mut columns = line.columns();
        let prefix = self.prefix.read(&line, &mut columns, true)?;
        let (at, said) = self
            .prefix
            .names()
            .iter()
            .zip(prefix)
            .find_map(|(name, column)| (*name == self.kind).then_some(column))
            .ok_or_else(|| Refused {
                at: line.end(),
                misfit: Misfit::Missing(self.kind.to_owned()),
            })?;
        let (kind, names) = self.of(said).ok_or_else(|| Refused {
            at: line.place(at),
            misfit: Misfit::UnknownKind {
                said: said.to_owned(),
                kinds: self.words(),
            },
        })?;
        // The row's width is its kind's, whatever its reader does after.
        let mut ahead = columns.clone();
        for name in names {
            if ahead.next().is_none() {
                return Err(Refused {
                    at: line.end(),
                    misfit: Misfit::Missing((*name).to_owned()),
                });
            }
        }
        if let Some((more, extra)) = ahead.next() {
            return Err(Refused {
                at: line.place(more),
                misfit: Misfit::Extra(extra.to_owned()),
            });
        }
        Ok(KindedRow {
            line,
            prefix: prefix.map(|(_, column)| column),
            kind,
            declared: (said, at, names),
            rest: columns,
        })
    }

    /// The kind the word `said` names, and its columns' names, where it is
    /// one declared.
    fn of(&self, said: &str) -> Option<(K, &'static [&'static str])> {
        self.kinds
            .iter()
            .find_map(|(word, kind, names)| (*word == said).then_some((*kind, *names)))
    }

    /// The kinds' words, each in backticks, a comma between two.
    fn words(&self) -> String {
        self.kinds
            .iter()
            .map(|(word, _, _)| format!("`{word}`"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// `line` read as a row of this table, its prefix and its kind: or why
    /// it is none.
    ///
    /// # Errors
    ///
    /// [`Refused`]: a column of the prefix missing, empty or holding a
    /// carriage return; a kind no form declares, at its column; or a column
    /// fewer or more than its kind declares, at its place.
    pub fn row<'t>(&self, line: &'t str) -> Result<KindedRow<'t, P, K>, Refused> {
        self.begun(Line::alone(line))
    }

    /// Each row of the table `text`, its prefix read and its kind known, by
    /// its line, or the line that is no row with where and why: every line
    /// but a table's prose.
    #[must_use]
    pub fn rows<'f, 't>(&'f self, text: &'t str) -> KindedRows<'f, 't, P, K> {
        KindedRows {
            form: self,
            lines: line::lines(text),
        }
    }

    /// The line -- without its end -- that `prefix` and its kind's columns,
    /// `rest` in the kind's `form`, make as a row of this table.
    ///
    /// # Errors
    ///
    /// [`Unwritable`]: a kind no form declares, a `form` that is not the
    /// kind's, or a column the prefix's or the kind's form does not write.
    pub fn write<const M: usize>(
        &self,
        prefix: [&str; P],
        form: &Form<M>,
        rest: [&str; M],
    ) -> Result<String, Unwritable> {
        let (begun, kind, names) = self.begin(prefix)?;
        if form.names()[..] != *names {
            return Err(Unwritable::OtherForm(Box::new(OtherForm {
                kind: kind.to_owned(),
                declared: names.join(" "),
                read: form.names().join(" "),
            })));
        }
        form.written(&rest, false)?;
        // A kind of no columns past the prefix writes the prefix alone: a
        // tab after it would be a column more.
        Ok(if M == 0 {
            begun
        } else {
            format!("{begun}\t{}", rest.join("\t"))
        })
    }

    /// [`Kinded::write`], the kind's columns in an [`Escaped`] form.
    ///
    /// # Errors
    ///
    /// [`Unwritable`]: a kind no form declares, a `form` that is not the
    /// kind's, or a column the prefix's or the kind's form does not write.
    pub fn write_escaped<const M: usize>(
        &self,
        prefix: [&str; P],
        form: &Escaped<M>,
        rest: [&str; M],
    ) -> Result<String, Unwritable> {
        let written = form.escape(rest);
        self.write(
            prefix,
            form.form(),
            written.each_ref().map(std::ops::Deref::deref),
        )
    }

    /// The prefix written, its kind one declared, and the kind's word and
    /// its columns' names.
    fn begin<'p>(
        &self,
        prefix: [&'p str; P],
    ) -> Result<(String, &'p str, &'static [&'static str]), Unwritable> {
        let Some((column, said)) = self
            .prefix
            .names()
            .iter()
            .zip(prefix)
            .find(|(name, _)| **name == self.kind)
        else {
            return Err(Unwritable::NoKindColumn(self.kind));
        };
        let Some((_, names)) = self.of(said) else {
            return Err(Unwritable::UnknownKind {
                column,
                said: said.to_owned(),
            });
        };
        Ok((self.prefix.write(prefix)?, said, names))
    }
}

impl<'t, const P: usize, K: Copy> KindedRow<'t, P, K> {
    /// Its line, counting from one.
    #[must_use]
    pub const fn line(&self) -> usize {
        self.line.number
    }

    /// Its prefix's columns, each as written, in the prefix's order.
    #[must_use]
    pub const fn prefix(&self) -> [&'t str; P] {
        self.prefix
    }

    /// Its kind.
    #[must_use]
    pub const fn kind(&self) -> K {
        self.kind
    }

    /// The rest of its columns, read as its kind's `form`, and none past
    /// them.
    ///
    /// # Errors
    ///
    /// [`Refused`]: a `form` that is not its kind's, at the kind's column;
    /// a column empty or holding a carriage return, at its place.
    pub fn rest<const M: usize>(mut self, form: &Form<M>) -> Result<[&'t str; M], Refused> {
        self.its(form)?;
        form.rest(&self.line, &mut self.rest, false)
            .map(|columns| columns.map(|(_, column)| column))
    }

    /// Nothing, where `form` is its kind's: its columns' names are the
    /// ones its table declares of its kind.
    fn its<const M: usize>(&self, form: &Form<M>) -> Result<(), Refused> {
        let (kind, at, names) = self.declared;
        if form.names()[..] == *names {
            return Ok(());
        }
        Err(Refused {
            at: self.line.place(at),
            misfit: Misfit::OtherForm(Box::new(OtherForm {
                kind: kind.to_owned(),
                declared: names.join(" "),
                read: form.names().join(" "),
            })),
        })
    }

    /// The rest of its columns, read as its kind's [`Escaped`] `form`, each
    /// escaped one unescaped, and none past them.
    ///
    /// # Errors
    ///
    /// [`Refused`]: a `form` that is not its kind's, at the kind's column;
    /// a column empty, holding a carriage return or an unknown escape, at
    /// its place.
    pub fn rest_escaped<const M: usize>(
        mut self,
        form: &Escaped<M>,
    ) -> Result<[Cow<'t, str>; M], Refused> {
        self.its(form.form())?;
        let columns = form.form().rest(&self.line, &mut self.rest, false)?;
        form.unescaped(&self.line, columns)
    }
}

/// The rows of a kinded table, in their order: [`Kinded::rows`].
#[derive(Debug, Clone)]
pub struct KindedRows<'f, 't, const P: usize, K: 'static> {
    form: &'f Kinded<P, K>,
    lines: Lines<'t>,
}

impl<'t, const P: usize, K: Copy> Iterator for KindedRows<'_, 't, P, K> {
    type Item = Result<KindedRow<'t, P, K>, Refused>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = self.lines.by_ref().find(|line| !line.is_prose())?;
        Some(self.form.begun(line))
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use atomos_text_location::Location;
    use proptest::prelude::*;

    use super::Kinded;
    use crate::form::{Form, Unwritable};
    use crate::refusal::{Misfit, OtherForm, Refused};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Claim {
        Mode,
        Says,
        Bare,
        Said,
    }

    const CLAIMS: Kinded<3, Claim> = Kinded::new(
        Form::new(["id", "level", "kind"]),
        "kind",
        &[
            ("mode", Claim::Mode, MODE.names().as_slice()),
            ("says", Claim::Says, SAYS.names().as_slice()),
            ("bare", Claim::Bare, NONE.names().as_slice()),
            ("said", Claim::Said, SAID.form().names().as_slice()),
        ],
    );
    const MODE: Form<2> = Form::new(["path", "mode"]);
    const SAYS: Form<1> = Form::new(["text"]);
    const NONE: Form<0> = Form::new([]);
    const UNSAID: Kinded<2, Claim> = Kinded::new(Form::new(["id", "level"]), "kind", MODES);
    const MODES: &[(&str, Claim, &[&str])] = &[("mode", Claim::Mode, MODE.names().as_slice())];
    const OPTIONAL: Form<1> = Form::new(["text"]).with_optional(&["text"]);
    const SAID: super::Escaped<2> = Form::new(["unit", "text"]).with_escaped(&["text"]);

    /// The rest of `row` read by its kind's form, each column owned.
    fn read(row: super::KindedRow<'_, 3, Claim>) -> Result<(Claim, Vec<String>), Refused> {
        let kind = row.kind();
        let rest: Vec<String> = match kind {
            Claim::Mode => row.rest(&MODE)?.map(str::to_owned).into(),
            Claim::Says => row.rest(&SAYS)?.map(str::to_owned).into(),
            Claim::Bare => row.rest(&NONE)?.map(str::to_owned).into(),
            Claim::Said => row.rest_escaped(&SAID)?.map(Cow::into_owned).into(),
        };
        Ok((kind, rest))
    }

    /// Verifies: REQ-CI-6087, C-REFUSALS-1. Technique: partition over a
    /// kinded row -- each kind, a kind no form declares, a prefix short, a
    /// kind's column short, one too many, a prose line between. Oracle:
    /// specification (the kinded form: a fixed prefix, the kind in one of
    /// its columns, the rest the kind's form; each refusal at its line and
    /// column).
    #[test]
    fn a_kinded_row_is_its_prefix_and_its_kind_s_columns() {
        let text = "a\t1\tmode\t/x\t0644\n# prose\nb\t2\tsays\thello\nc\t3\tsize\t9\nd\t4\n\
                    e\t5\tmode\t/x\nf\t6\tsays\thi\tmore\n\
                    g\t7\tbare\nh\t8\tsaid\tu\tx\\ty\n";
        let rows: Vec<_> = CLAIMS
            .rows(text)
            .map(|row| row.and_then(|row| Ok((row.line(), row.prefix()[0], read(row)?))))
            .collect();
        let refused = |line, column, offset, misfit| {
            Err(Refused {
                at: Location::new(line, column, offset),
                misfit,
            })
        };
        assert_eq!(
            rows,
            [
                Ok((
                    1,
                    "a",
                    (Claim::Mode, vec!["/x".to_owned(), "0644".to_owned()])
                )),
                Ok((3, "b", (Claim::Says, vec!["hello".to_owned()]))),
                refused(
                    4,
                    5,
                    44,
                    Misfit::UnknownKind {
                        said: "size".to_owned(),
                        kinds: "`mode`, `says`, `bare`, `said`".to_owned()
                    }
                ),
                refused(5, 4, 54, Misfit::Missing("kind".to_owned())),
                refused(6, 12, 66, Misfit::Missing("mode".to_owned())),
                refused(7, 13, 79, Misfit::Extra("more".to_owned())),
                Ok((8, "g", (Claim::Bare, Vec::new()))),
                Ok((
                    9,
                    "h",
                    (Claim::Said, vec!["u".to_owned(), "x\ty".to_owned()])
                )),
            ]
        );
        let said = atomos_error::said(&CLAIMS.row("c\t3\tsize").expect_err("no such kind"));
        assert_eq!(
            said,
            "line 1, column 5 has the kind `size`, which no form of its table declares: write one \
             of `mode`, `says`, `bare`, `said`"
        );
        // A kind's columns may be the empty text where its form says so,
        // its first among them: it does not lead the row.
        let row = CLAIMS.row("a\t1\tsays\t").expect("a row");
        assert_eq!(row.rest(&OPTIONAL), Ok([""]));
        assert_eq!(CLAIMS.prefix().names(), &["id", "level", "kind"]);
    }

    /// Verifies: REQ-CI-6087. Technique: partition over a kinded form
    /// whose kind is no column of its prefix: every row lacks it. Oracle:
    /// specification (a row says its kind in its prefix).
    #[test]
    fn a_prefix_without_its_kind_column_reads_no_row() {
        // The same form made as a program runs, not only as a constant.
        assert_eq!(
            Kinded::new(Form::new(["id", "level"]), "kind", MODES),
            UNSAID
        );
        assert_eq!(
            UNSAID.row("a\t1").map(|row| row.line()),
            Err(Refused {
                at: Location::new(1, 4, 3),
                misfit: Misfit::Missing("kind".to_owned())
            })
        );
        assert_eq!(
            UNSAID.write(["a", "1"], &SAYS, ["x"]),
            Err(Unwritable::NoKindColumn("kind"))
        );
    }

    /// Verifies: REQ-CI-6087, C-REFUSALS-1. Technique: partition over a
    /// row's width against its kind's, read by a reader that never reads
    /// the rest -- a kind of no columns with one more, a kind of two with
    /// one, two and three -- and over a row read or written by another
    /// kind's form, of the same width and of another. Oracle:
    /// specification (the coordinator's ruling of 2026-12-28 on
    /// tsvkinded1's review, finding 3: a row's width is its kind's whatever
    /// the caller does; a kind's columns are read and written by its own
    /// form alone).
    #[test]
    fn a_row_is_held_to_its_kind_s_width_and_read_and_written_by_its_form_alone() {
        let begun = |text: &'static str| CLAIMS.row(text).map(|row| (row.kind(), row.prefix()));
        let refused = |column, offset, misfit| Refused {
            at: Location::new(1, column, offset),
            misfit,
        };
        assert_eq!(begun("a\t1\tbare"), Ok((Claim::Bare, ["a", "1", "bare"])));
        assert_eq!(
            begun("a\t1\tbare\tmore"),
            Err(refused(10, 9, Misfit::Extra("more".to_owned())))
        );
        assert_eq!(
            begun("a\t1\tmode\t/x"),
            Err(refused(12, 11, Misfit::Missing("mode".to_owned())))
        );
        assert_eq!(
            begun("a\t1\tmode\t/x\t0644\tmore"),
            Err(refused(18, 17, Misfit::Extra("more".to_owned())))
        );
        assert!(begun("a\t1\tmode\t/x\t0644").is_ok());
        // Another kind's form, of the same width or another: refused at
        // the kind's column, as read and as written.
        let other = |kind: &str, read: &str| {
            refused(
                5,
                4,
                Misfit::OtherForm(Box::new(OtherForm {
                    kind: kind.to_owned(),
                    declared: "text".to_owned(),
                    read: read.to_owned(),
                })),
            )
        };
        let row = || CLAIMS.row("a\t1\tsays\thello").expect("a row");
        assert_eq!(row().rest(&OPTIONAL).map(|_| ()), Ok(()));
        assert_eq!(
            row().rest(&MODE).map(|_| ()),
            Err(other("says", "path mode"))
        );
        assert_eq!(
            row().rest(&Form::new(["said"])).map(|_| ()),
            Err(other("says", "said"))
        );
        assert_eq!(
            row().rest_escaped(&SAID).map(|_| ()),
            Err(other("says", "unit text"))
        );
        assert_eq!(
            atomos_error::said(&row().rest(&MODE).expect_err("another form")),
            "line 1, column 5 has the kind `says`, whose columns its table declares as `text`, \
             read as `path mode`: read a row by its kind's form"
        );
        let written = CLAIMS.write(["a", "1", "says"], &MODE, ["/x", "0644"]);
        assert_eq!(
            written,
            Err(Unwritable::OtherForm(Box::new(OtherForm {
                kind: "says".to_owned(),
                declared: "text".to_owned(),
                read: "path mode".to_owned()
            })))
        );
        assert_eq!(
            atomos_error::said(&written.expect_err("another form")),
            "the kind `says` has the columns `text`, not `path mode`: write a row by its kind's form"
        );
        assert_eq!(
            CLAIMS.write_escaped(["a", "1", "mode"], &SAID, ["u", "x"]),
            Err(Unwritable::OtherForm(Box::new(OtherForm {
                kind: "mode".to_owned(),
                declared: "path mode".to_owned(),
                read: "unit text".to_owned()
            })))
        );
    }

    /// Verifies: REQ-CI-6087. Technique: partition over a kinded row
    /// written -- each kind, a kind not declared, a column the kind's form
    /// does not write, an escaped kind's column holding a tab and an
    /// unknown escape read back. Oracle: specification (a row is written
    /// only where it reads back).
    #[test]
    fn a_kinded_row_is_written_only_where_it_reads_back() {
        assert_eq!(
            CLAIMS.write(["a", "1", "mode"], &MODE, ["/x", "0644"]),
            Ok("a\t1\tmode\t/x\t0644".to_owned())
        );
        assert_eq!(
            CLAIMS.write(["a", "1", "size"], &SAYS, ["9"]),
            Err(Unwritable::UnknownKind {
                column: "kind",
                said: "size".to_owned()
            })
        );
        assert_eq!(
            CLAIMS.write(["a", "1", "says"], &SAYS, [""]),
            Err(Unwritable::Empty("text"))
        );
        assert_eq!(
            CLAIMS.write(["#a", "1", "says"], &SAYS, ["x"]),
            Err(Unwritable::Prose("id"))
        );
        // A kind of no columns past the prefix: the prefix alone, which
        // reads back as a row of none.
        let written = CLAIMS
            .write(["a", "1", "bare"], &NONE, [])
            .expect("written");
        assert_eq!(written, "a\t1\tbare");
        assert_eq!(CLAIMS.row(&written).map(|row| row.rest(&NONE)), Ok(Ok([])));
        let written = CLAIMS
            .write_escaped(["a", "1", "said"], &SAID, ["u", "one\ttwo"])
            .expect("written");
        assert_eq!(written, "a\t1\tsaid\tu\tone\\ttwo");
        let row = CLAIMS.row(&written).expect("a row");
        assert_eq!(
            row.rest_escaped(&SAID),
            Ok([Cow::Borrowed("u"), Cow::Owned("one\ttwo".to_owned())])
        );
        let row = CLAIMS.row("a\t1\tsaid\tu\tx\\y").expect("a row");
        assert_eq!(
            row.rest_escaped(&SAID),
            Err(Refused {
                at: Location::new(1, 13, 12),
                misfit: Misfit::Escape("\\y".to_owned())
            })
        );
    }

    /// A column a property writes: never empty, holding no separator, and
    /// no prose where it leads.
    fn column() -> impl Strategy<Value = String> {
        "[^\t\r\n#]{1,10}".prop_filter("a column is written", |column| !column.trim().is_empty())
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6087, C-REFUSALS-1. Technique: property.
        /// Oracle: invariant (a kinded row written reads back equal; a
        /// kind's column more or less is refused at its line and column).
        #[test]
        fn a_kinded_row_written_reads_back_and_a_column_more_or_less_is_refused(
            id in column(),
            path in column(),
            mode in column(),
            extra in column(),
        ) {
            let written = CLAIMS.write([&id, "1", "mode"], &MODE, [&path, &mode]).expect("written");
            let row = CLAIMS.row(&written).expect("read");
            prop_assert_eq!((row.prefix(), row.kind()), ([id.as_str(), "1", "mode"], Claim::Mode));
            prop_assert_eq!(row.rest(&MODE), Ok([path.as_str(), mode.as_str()]));
            let characters = |text: &str| u64::try_from(text.chars().count()).expect("a count");
            let shorter = format!("{id}\t1\tmode\t{path}");
            prop_assert_eq!(
                CLAIMS.row(&shorter).expect_err("a column fewer"),
                Refused {
                    at: Location::new(1, characters(&shorter) + 1, shorter.len()),
                    misfit: Misfit::Missing("mode".to_owned()),
                }
            );
            let longer = format!("{written}\t{extra}");
            prop_assert_eq!(
                CLAIMS.row(&longer).expect_err("a column more"),
                Refused {
                    at: Location::new(1, characters(&written) + 2, written.len() + 1),
                    misfit: Misfit::Extra(extra.clone()),
                }
            );
        }
    }
}
