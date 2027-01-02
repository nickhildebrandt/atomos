// SPDX-License-Identifier: Apache-2.0

//! A table's form: the columns its reader declares, by name and in their
//! order, once -- and every row read and written by it.
//!
//! A row is a line of its columns, a tab between two (IANA's
//! `text/tab-separated-values`): exactly as many as the form declares,
//! none of them empty but one the form names optional. A line that is blank, or begins with `#`, is a
//! table's prose, never a row. A reader turns the columns into its own row
//! type, one per table, by destructuring the array the form gives it, so
//! that the count of its names and of its columns is the compiler's to
//! hold equal.

use std::iter::Enumerate;
use std::str::Lines;

use crate::declaration::Malformed;
use crate::list;

/// The columns every row of a table has, by name, in their order: what the
/// reader of a table declares of it, once, and reads and writes it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Form<const N: usize> {
    names: [&'static str; N],
    optional: &'static [&'static str],
}

/// What makes a line no row of its form, each condition a variant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misfit {
    /// The line ends before the column named.
    #[error("has no column `{0}`: write it, a tab before it")]
    Missing(&'static str),
    /// The column named is empty, or white space alone.
    #[error("has the column `{0}` empty: every row writes every column")]
    Empty(&'static str),
    /// The column named holds a carriage return, which a line of a table
    /// ends with or holds nowhere.
    #[error("has a carriage return in the column `{0}`: a column holds no line's end")]
    CarriageReturn(&'static str),
    /// A column past the last the form declares.
    #[error("has more columns than its {count}, from `{extra}` on")]
    Extra {
        /// How many columns the form declares.
        count: usize,
        /// The first column past them, as written.
        extra: String,
    },
}

/// A line of a table that is no row of its form: the line, from one, and
/// why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line} {misfit}")]
pub struct Refused {
    /// The line, counting from one.
    pub line: usize,
    /// Why it is no row.
    pub misfit: Misfit,
}

/// Why a list's header does not declare its reader's form, each condition
/// a variant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Undeclared {
    /// The header is no declaration: each wrong line, nought for a line
    /// it lacks, and why.
    #[error("{}", wrong_lines(.0))]
    Malformed(Vec<(usize, Malformed)>),
    /// The header declares other columns than the reader reads.
    #[error("declares the columns `{declared}`, where its reader reads `{read}`")]
    Other {
        /// The columns the header declares, as written, a space between.
        declared: String,
        /// The columns the reader's form names, a space between.
        read: String,
    },
}

/// The wrong lines of a header, each by its line, a semicolon between.
fn wrong_lines(wrong: &[(usize, Malformed)]) -> String {
    wrong
        .iter()
        .map(|(line, why)| format!("line {line} {why}"))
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
    /// and rows.
    #[error("the column `{0}` holds a tab or a line's end, which part columns and rows")]
    Separator(&'static str),
    /// The first column, named, begins with `#`, which makes the line a
    /// table's prose.
    #[error("the column `{0}` begins with `#`, which makes its line a table's prose")]
    Prose(&'static str),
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

    /// Whether the column `at`, named `name`, may be empty.
    fn may_be_empty(&self, at: usize, name: &str) -> bool {
        at > 0 && self.optional.contains(&name)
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
        let mut values = [""; N];
        let mut columns = line.split('\t');
        for (at, (value, name)) in values.iter_mut().zip(self.names).enumerate() {
            let column = columns.next().ok_or(Misfit::Missing(name))?;
            if column.trim().is_empty() && !(column.is_empty() && self.may_be_empty(at, name)) {
                return Err(Misfit::Empty(name));
            }
            if column.contains('\r') {
                return Err(Misfit::CarriageReturn(name));
            }
            *value = column;
        }
        match columns.next() {
            Some(extra) => Err(Misfit::Extra {
                count: N,
                extra: extra.to_owned(),
            }),
            None => Ok(values),
        }
    }

    /// Each row of the table `text`, by its line, or the line that is no
    /// row with why: every line but a blank one and one that begins with
    /// `#`, a table's prose.
    #[must_use]
    pub fn rows<'f, 't>(&'f self, text: &'t str) -> Rows<'f, 't, N> {
        Rows {
            form: self,
            lines: text.lines().enumerate(),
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
        for (at, (value, name)) in values.iter().zip(self.names).enumerate() {
            if value.trim().is_empty() && !(value.is_empty() && self.may_be_empty(at, name)) {
                return Err(Unwritable::Empty(name));
            }
            if value.contains(['\t', '\n', '\r']) {
                return Err(Unwritable::Separator(name));
            }
        }
        if let (Some(first), Some(name)) = (values.first(), self.names.first())
            && first.starts_with('#')
        {
            return Err(Unwritable::Prose(name));
        }
        Ok(values.join("\t"))
    }
}

/// The rows of a table, in their order: [`Form::rows`].
#[derive(Debug, Clone)]
pub struct Rows<'f, 't, const N: usize> {
    form: &'f Form<N>,
    lines: Enumerate<Lines<'t>>,
}

impl<'t, const N: usize> Iterator for Rows<'_, 't, N> {
    type Item = Result<Fields<'t, N>, Refused>;

    fn next(&mut self) -> Option<Self::Item> {
        let (index, line) = self
            .lines
            .by_ref()
            .find(|(_, line)| !line.trim().is_empty() && !line.starts_with('#'))?;
        let line_number = index + 1;
        Some(
            self.form
                .row(line)
                .map(|values| Fields {
                    line: line_number,
                    values,
                })
                .map_err(|misfit| Refused {
                    line: line_number,
                    misfit,
                }),
        )
    }
}

/// A fact a table says of itself in a line of its prose: the line begins
/// with the fact's mark (as a benchmark's readings' `# run:`), a tab, its
/// key, a tab and its value -- the value all that follows, a tab within it
/// its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fact<'t> {
    /// The line, counting from one.
    pub line: usize,
    /// Its key, as written.
    pub key: &'t str,
    /// Its value, as written.
    pub value: &'t str,
}

/// A line that begins with a fact's mark but is no fact of its form --
/// said by its line alone, as what it holds may be anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("line {line} is no fact: write its mark, a tab, its key, a tab and its value")]
pub struct Unstated {
    /// The line, counting from one.
    pub line: usize,
}

/// The facts of `text` that each line beginning with `mark` says, in their
/// order: its key and its value, neither empty nor white space alone. A
/// line that does not begin with `mark` is passed over, a row or prose
/// alike.
pub fn facts<'t>(
    text: &'t str,
    mark: &'t str,
) -> impl Iterator<Item = Result<Fact<'t>, Unstated>> + 't {
    text.lines().enumerate().filter_map(move |(index, line)| {
        let fact = line.strip_prefix(mark)?;
        let line = index + 1;
        Some(
            fact.strip_prefix('\t')
                .and_then(|fact| fact.split_once('\t'))
                .filter(|(key, value)| !key.trim().is_empty() && !value.trim().is_empty())
                .map(|(key, value)| Fact { line, key, value })
                .ok_or(Unstated { line }),
        )
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Fact, Fields, Form, Misfit, Refused, Undeclared, Unstated, Unwritable, facts};

    /// Verifies: REQ-CI-6087. Technique: partition over a line's forms
    /// -- a fact, its value holding a tab, its mark without a tab, a key
    /// alone, an empty key, a value of white space alone, a row and prose
    /// of another mark. Oracle: specification (the fact's form: its mark, a
    /// tab, its key, a tab and its value), a line refused by its number
    /// alone.
    #[test]
    fn a_fact_is_read_from_its_marked_line_and_a_malformed_one_refused_by_its_line() {
        let text = "# kind: data\n# run:\tmachine\tbuild13\n# run:\tnote\ta\tb\nrow\tx\n";
        assert_eq!(
            facts(text, "# run:").collect::<Vec<_>>(),
            [
                Ok(Fact {
                    line: 2,
                    key: "machine",
                    value: "build13"
                }),
                Ok(Fact {
                    line: 3,
                    key: "note",
                    value: "a\tb"
                }),
            ]
        );
        for malformed in [
            "# run: machine\tx",
            "# run:\tmachine",
            "# run:\t\tx",
            "# run:\tmachine\t ",
            "# run:",
        ] {
            let text = format!("# kind: data\n{malformed}\n");
            assert_eq!(
                facts(&text, "# run:").collect::<Vec<_>>(),
                [Err(Unstated { line: 2 })],
                "{malformed:?}"
            );
        }
        assert_eq!(
            Unstated { line: 7 }.to_string(),
            "line 7 is no fact: write its mark, a tab, its key, a tab and its value"
        );
        assert_eq!(facts("", "# run:").count(), 0);
    }

    const FORM: Form<3> = Form::new(["kind", "name", "why"]);

    /// Verifies: REQ-CI-6087. Technique: partition over a line's forms
    /// -- a row, a column short, an empty column, white space alone, a
    /// carriage return inside a column and at its end, one column too
    /// many, a trailing tab. Oracle: specification (IANA's
    /// `text/tab-separated-values`: a record is its fields, a tab between
    /// two; this form's every field written).
    #[test]
    fn a_line_is_a_row_of_exactly_its_form_s_columns() {
        assert_eq!(FORM.row("a\tb\tc"), Ok(["a", "b", "c"]));
        assert_eq!(FORM.row("a\tb"), Err(Misfit::Missing("why")));
        assert_eq!(FORM.row("a"), Err(Misfit::Missing("name")));
        assert_eq!(FORM.row(""), Err(Misfit::Empty("kind")));
        assert_eq!(FORM.row("a\t\tc"), Err(Misfit::Empty("name")));
        assert_eq!(FORM.row("a\t \tc"), Err(Misfit::Empty("name")));
        assert_eq!(FORM.row("a\tb\rc\tc"), Err(Misfit::CarriageReturn("name")));
        assert_eq!(FORM.row("a\tb\tc\r"), Err(Misfit::CarriageReturn("why")));
        assert_eq!(
            FORM.row("a\tb\tc\td"),
            Err(Misfit::Extra {
                count: 3,
                extra: "d".to_owned()
            })
        );
        assert_eq!(
            FORM.row("a\tb\tc\t"),
            Err(Misfit::Extra {
                count: 3,
                extra: String::new()
            })
        );
        assert_eq!(FORM.names(), &["kind", "name", "why"]);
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
                Err(Refused {
                    line: 5,
                    misfit: Misfit::Missing("why")
                })
            ]
        );
        let said = atomos_error::said(&rows[1].clone().expect_err("refused"));
        assert_eq!(
            said,
            "line 5 has no column `why`: write it, a tab before it"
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

    /// Verifies: REQ-CI-6087. Technique: partition over a list's
    /// header against its reader's form -- the same columns, other names,
    /// another order, a figure and a key the form cannot read, no
    /// declaration. Oracle: specification (CONTRIBUTING §10's `# columns:`
    /// grammar).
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
                    declared: declared.to_owned(),
                    read: "kind name why".to_owned()
                })
            );
        }
        let undeclared = FORM.declared("a\tb\tc\n").expect_err("no header");
        assert_eq!(
            atomos_error::said(&undeclared),
            "line 0 declares no kind: write `# kind: data` (each row a fact a rule needs, with \
             why) or `# kind: exceptions` (each row a breach: a debt or the owner's grant) before \
             its first row, with `# columns:` beside it, and in its prose why (CONTRIBUTING §10); \
             line 0 declares no columns: write `# columns:` and its rows' columns, a tab before \
             each -- a name, `#<unit>` for a figure, `[key:]` for one a row may have, and `why` -- \
             before its first row, as `# columns:<TAB>path<TAB>why` (CONTRIBUTING §10)"
        );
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
        assert_eq!(PACKAGES.row("a\t \tc"), Err(Misfit::Empty("depends")));
        assert_eq!(PACKAGES.row("\tb\tc"), Err(Misfit::Empty("name")));
        assert_eq!(PACKAGES.row("a\tb\t"), Err(Misfit::Empty("why")));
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

        /// Verifies: REQ-CI-6087. Technique: property. Oracle:
        /// invariant (a written row reads back as it was, at its line; a
        /// column taken away or added is refused at that line by the
        /// column it misses or the first it has too many).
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
            let [a, b, _] = &rows[broken];
            let shorter = lines
                .iter()
                .enumerate()
                .map(|(index, line)| if index == broken { format!("{a}\t{b}") } else { line.clone() })
                .collect::<Vec<_>>()
                .join("\n");
            prop_assert_eq!(
                first_refusal(FORM.rows(&shorter)),
                Some(Refused { line: broken + 1, misfit: Misfit::Missing("why") })
            );
            let longer = lines
                .iter()
                .enumerate()
                .map(|(index, line)| if index == broken { format!("{line}\t{extra}") } else { line.clone() })
                .collect::<Vec<_>>()
                .join("\n");
            prop_assert_eq!(
                first_refusal(FORM.rows(&longer)),
                Some(Refused { line: broken + 1, misfit: Misfit::Extra { count: 3, extra: extra.clone() } })
            );
        }
    }
}
