// SPDX-License-Identifier: Apache-2.0

//! A query's rows as Diesel reads them: each a row of one result libpq
//! holds, each field its value as the server sent it in binary, borrowed,
//! read only inside the result (`atomos_libpq::Answer::value`).

use std::borrow::Cow;
use std::num::NonZeroU32;
use std::ops::Range;
use std::rc::Rc;

use atomos_libpq::Answer;
use diesel::pg::{Pg, PgValue, TypeOidLookup};
use diesel::result::QueryResult;
use diesel::row::{PartialRow, RowIndex, RowSealed};

/// The rows of one result, each in turn (`LoadConnection::Cursor`).
#[derive(Debug)]
pub struct Cursor {
    /// The result the rows are of.
    answer: Rc<Answer>,
    /// The next row's number.
    next: Range<usize>,
}

impl Cursor {
    /// The rows of `answer`.
    pub(super) fn new(answer: Answer) -> Self {
        let rows = answer.rows();
        Self {
            answer: Rc::new(answer),
            next: 0..rows,
        }
    }
}

impl Iterator for Cursor {
    type Item = QueryResult<Row>;

    fn next(&mut self) -> Option<Self::Item> {
        let row = self.next.next()?;
        Some(Ok(Row {
            answer: Rc::clone(&self.answer),
            row,
        }))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.next.size_hint()
    }
}

/// A row of a result (`diesel::row::Row`).
#[derive(Debug, Clone)]
pub struct Row {
    /// The result.
    answer: Rc<Answer>,
    /// The row's number in it.
    row: usize,
}

impl RowSealed for Row {}

impl<'a> diesel::row::Row<'a, Pg> for Row {
    type Field<'f>
        = Field<'f>
    where
        'a: 'f,
        Self: 'f;
    type InnerPartialRow = Self;

    fn field_count(&self) -> usize {
        self.answer.columns()
    }

    fn get<'b, I>(&'b self, index: I) -> Option<Self::Field<'b>>
    where
        'a: 'b,
        Self: RowIndex<I>,
    {
        let column = self.idx(index)?;
        Some(Field {
            answer: &self.answer,
            row: self.row,
            column,
        })
    }

    fn partial_row(&self, range: Range<usize>) -> PartialRow<'_, Self::InnerPartialRow> {
        PartialRow::new(self, range)
    }
}

impl RowIndex<usize> for Row {
    fn idx(&self, index: usize) -> Option<usize> {
        (index < self.answer.columns()).then_some(index)
    }
}

impl<'a> RowIndex<&'a str> for Row {
    /// The first column of the name as libpq's own `PQfnumber()` reads it
    /// (PostgreSQL 17's documentation, section 32.3.2; 17.12's `fe-exec.c`):
    /// as SQL reads an identifier, its letters outside double quotes folded
    /// to lower case, a part inside them kept as written, a doubled quote
    /// one; a result may name two columns alike, and the first is the one
    /// a name reaches. So `ID` reaches the column `id`, and a column named
    /// with capitals is reached by its name quoted, `"ID"` -- where Diesel's
    /// own connection to PostgreSQL compares a name as written.
    fn idx(&self, name: &'a str) -> Option<usize> {
        let name = folded(name)?;
        (0..self.answer.columns())
            .find(|column| self.answer.column_name(*column) == Some(name.as_ref()))
    }
}

/// `name` as `PQfnumber()` reads it: letters outside double quotes folded
/// to lower case -- ASCII's, as libpq folds them in the C locale --, the
/// quotes taken away, a doubled quote inside them one; none for an empty
/// name, which names no column.
fn folded(name: &str) -> Option<Cow<'_, str>> {
    if name.is_empty() {
        return None;
    }
    if !name.contains('"') && !name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Some(Cow::Borrowed(name));
    }
    let mut folded = String::with_capacity(name.len());
    let mut quoted = false;
    let mut characters = name.chars().peekable();
    while let Some(character) = characters.next() {
        match (quoted, character) {
            (true, '"') if characters.peek() == Some(&'"') => {
                characters.next();
                folded.push('"');
            }
            (_, '"') => quoted = !quoted,
            (true, character) => folded.push(character),
            (false, character) => folded.push(character.to_ascii_lowercase()),
        }
    }
    Some(Cow::Owned(folded))
}

/// A field of a row (`diesel::row::Field`).
#[derive(Debug, Clone, Copy)]
pub struct Field<'f> {
    /// The result.
    answer: &'f Answer,
    /// The row.
    row: usize,
    /// The column.
    column: usize,
}

impl<'f> diesel::row::Field<'f, Pg> for Field<'f> {
    fn field_name(&self) -> Option<&str> {
        self.answer.column_name(self.column)
    }

    fn value(&self) -> Option<PgValue<'_>> {
        let bytes = self.answer.value(self.row, self.column).flatten()?;
        Some(PgValue::new(bytes, self))
    }
}

impl TypeOidLookup for Field<'_> {
    /// The column's type, as the server named it; a column of no type --
    /// OID 0, which the server never sends for a result's column -- reads
    /// as the greatest OID, which no type has, so that a value read as a
    /// type that asks its OID is refused rather than taken for another.
    fn lookup(&self) -> NonZeroU32 {
        self.answer
            .column_type(self.column)
            .and_then(NonZeroU32::new)
            .unwrap_or(NonZeroU32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use atomos_libpq::{Answer, Column, Status};
    use diesel::pg::TypeOidLookup;
    use diesel::row::{Field as _, Row as _};
    use proptest::prelude::*;

    use super::{Cursor, folded};

    /// A result of the columns `names`, each of `kind`, and `rows`.
    fn made(names: &[&str], kind: u32, rows: &[Vec<Option<&[u8]>>]) -> Answer {
        let columns: Vec<Column> = names
            .iter()
            .map(|name| Column {
                name: (*name).to_owned(),
                kind,
                binary: true,
            })
            .collect();
        Answer::made(Status::TuplesOk, &columns, rows).expect("made")
    }

    /// Verifies: REQ-DATABASE-206. Technique: equivalence partitioning --
    /// a field by number and by name, two columns of one name, a NULL, a
    /// field out of the row, a part of the row. Oracle: Diesel's `Row` and
    /// `Field` (2.4.1's documentation): a field's value is its bytes, none
    /// for NULL; a name reaches its first column, as libpq's `PQfnumber()`.
    #[test]
    fn a_row_s_fields_are_its_values_by_number_and_by_name() {
        let answer = made(
            &["id", "note", "id"],
            23,
            &[vec![Some(&[0, 0, 0, 1][..]), None, Some(&[0, 0, 0, 2][..])]],
        );
        let mut cursor = Cursor::new(answer);
        assert_eq!(cursor.size_hint(), (1, Some(1)));
        let row = cursor.next().expect("a row").expect("read");
        assert!(cursor.next().is_none());
        assert_eq!(row.field_count(), 3);
        let first = row.get(0).expect("a field");
        assert_eq!(first.field_name(), Some("id"));
        assert_eq!(
            first.value().map(|value| value.as_bytes().to_vec()),
            Some(vec![0, 0, 0, 1])
        );
        assert_eq!(first.lookup().get(), 23);
        let named = row.get("id").expect("a field");
        assert_eq!(
            named.value().map(|value| value.as_bytes().to_vec()),
            Some(vec![0, 0, 0, 1])
        );
        assert!(row.get("note").expect("a field").is_null());
        assert!(row.get(3).is_none());
        assert!(row.get("absent").is_none());
        let part = row.partial_row(1..3);
        assert_eq!(part.field_count(), 2);
        assert_eq!(
            part.get(1)
                .and_then(|field| field.value().map(|value| value.as_bytes().to_vec())),
            Some(vec![0, 0, 0, 2])
        );
    }

    /// Verifies: REQ-DATABASE-206. Technique: equivalence partitioning of a
    /// name -- lower case, capitals, quoted capitals, a doubled quote
    /// inside quotes, a part quoted inside a name, empty, and a letter
    /// beyond ASCII. Oracle: libpq's `PQfnumber()` (PostgreSQL 17's
    /// documentation, section 32.3.2, its examples: `FOO` and `foo` reach
    /// the column `foo`, `"FOO"` none of them, `"BAR"` the column `BAR`):
    /// a name reaches the column `PQfnumber()` would -- `ID`, as Diesel's
    /// `column_name = "ID"` names it, the column `id` -- and an empty one
    /// none.
    #[test]
    fn a_field_s_name_is_read_as_libpq_s_pqfnumber_reads_it() {
        let answer = made(
            &["foo", "BAR", "a\"b", "x\u{c4}"],
            23,
            &[vec![
                Some(&[0, 0, 0, 1][..]),
                Some(&[0, 0, 0, 2][..]),
                Some(&[0, 0, 0, 3][..]),
                Some(&[0, 0, 0, 4][..]),
            ]],
        );
        let row = Cursor::new(answer).next().expect("a row").expect("read");
        let at = |name: &str| {
            row.get(name)
                .and_then(|field| field.value().map(|value| value.as_bytes()[3]))
        };
        assert_eq!(
            (at("foo"), at("FOO"), at("Foo")),
            (Some(1), Some(1), Some(1))
        );
        assert_eq!(at("\"FOO\""), None);
        assert_eq!((at("BAR"), at("\"BAR\"")), (None, Some(2)));
        assert_eq!((at("\"a\"\"b\""), at("a\"\"\"b\"")), (Some(3), Some(3)));
        assert_eq!(
            (at("x\u{c4}"), at("X\u{c4}"), at("x\u{e4}")),
            (Some(4), Some(4), None)
        );
        assert_eq!(at(""), None);
        assert_eq!(folded("\"\""), Some("".into()));
        assert_eq!(folded("ab\"Cd\"EF").as_deref(), Some("abCdef"));
    }

    /// Verifies: REQ-DATABASE-206. Technique: boundary values -- a column of
    /// OID 0. Oracle: the specification -- a column of no type reads as no
    /// type, never another.
    #[test]
    fn a_column_of_no_type_reads_as_none_of_the_types() {
        let answer = made(&["untyped"], 0, &[vec![Some(&b"x"[..])]]);
        let row = Cursor::new(answer).next().expect("a row").expect("read");
        assert_eq!(row.get(0).expect("a field").lookup().get(), u32::MAX);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DATABASE-206. Technique: property-based, any number
        /// of rows. Oracle: the specification -- the cursor yields every row
        /// of the result once, in order, and then none.
        #[test]
        fn a_cursor_yields_every_row_once_in_order(count in 0_usize..40) {
            let values: Vec<[u8; 8]> = (0..count).map(|row| u64::try_from(row).expect("a row").to_be_bytes()).collect();
            let rows: Vec<Vec<Option<&[u8]>>> = values.iter().map(|value| vec![Some(&value[..])]).collect();
            let read: Vec<Vec<u8>> = Cursor::new(made(&["n"], 20, &rows))
                .map(|row| {
                    let row = row.expect("read");
                    row.get(0).and_then(|field| field.value().map(|value| value.as_bytes().to_vec())).expect("a value")
                })
                .collect();
            let expected: Vec<Vec<u8>> = values.iter().map(|value| value.to_vec()).collect();
            prop_assert_eq!(read, expected);
        }
    }
}
