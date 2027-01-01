// SPDX-License-Identifier: Apache-2.0

//! A command's result, `PGresult` (`libpq-fe.h`; PostgreSQL 17's
//! documentation, sections 32.3.1 to 32.3.3): what it came to, its columns
//! and its rows, each value as libpq holds it, read only inside the result.

use atomos_foreign::c_string;

use crate::diagnostic::Diagnostic;
use crate::error::{Error, allocated};
use crate::raw;

/// What a command came to, `ExecStatusType` (section 32.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(alias = "ExecStatusType")]
pub enum Status {
    /// `PGRES_EMPTY_QUERY`: the command was empty.
    EmptyQuery,
    /// `PGRES_COMMAND_OK`: a command that returns no rows succeeded.
    CommandOk,
    /// `PGRES_TUPLES_OK`: a command that returns rows succeeded.
    TuplesOk,
    /// `PGRES_COPY_OUT`: a copy out of the server began.
    CopyOut,
    /// `PGRES_COPY_IN`: a copy into the server began.
    CopyIn,
    /// `PGRES_BAD_RESPONSE`: the server's answer was not understood.
    BadResponse,
    /// `PGRES_NONFATAL_ERROR`: a notice or a warning.
    NonfatalError,
    /// `PGRES_FATAL_ERROR`: an error.
    FatalError,
    /// `PGRES_COPY_BOTH`: a copy both ways began.
    CopyBoth,
    /// `PGRES_SINGLE_TUPLE`: one row of a command's result, in single-row
    /// mode.
    SingleTuple,
    /// `PGRES_PIPELINE_SYNC`: a pipeline's synchronisation point.
    PipelineSync,
    /// `PGRES_PIPELINE_ABORTED`: a pipeline's command, not run after an
    /// error.
    PipelineAborted,
    /// `PGRES_TUPLES_CHUNK`: rows of a command's result, in chunked mode.
    TuplesChunk,
    /// A status this release does not name, by its value.
    Other(u32),
}

/// A column of a result made apart from a connection: its name, its type's
/// OID and whether its values are binary.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(alias = "PGresAttDesc")]
pub struct Column {
    /// The column's name.
    pub name: String,
    /// Its type's OID.
    pub kind: u32,
    /// Whether its values are binary, else text.
    pub binary: bool,
}

/// A command's result, owned, cleared when it is dropped.
#[derive(Debug)]
#[doc(alias = "PGresult")]
pub struct Answer {
    /// The result.
    raw: raw::Answer,
}

impl Answer {
    /// The result `raw` owns.
    pub(crate) fn new(raw: raw::Answer) -> Self {
        Self { raw }
    }

    /// `PQmakeEmptyPGresult()`, `PQsetResultAttrs()` and `PQsetvalue()`
    /// (section 32.12): a result of `status` made apart from any connection,
    /// of `columns` and `rows`, each row's values from its first column on
    /// -- the form a test or a fuzz target hands the reader of results.
    ///
    /// # Errors
    ///
    /// [`Error::Text`] for a column's name with a NUL; [`Error::Made`] for
    /// a row whose values are not one a column -- libpq refuses a value
    /// past the columns, and keeps no row it is given no value of -- and
    /// where libpq refuses a value; [`Error::Foreign`] where it could not
    /// allocate the result or its columns.
    #[doc(alias = "PQmakeEmptyPGresult")]
    #[doc(alias = "PQsetResultAttrs")]
    #[doc(alias = "PQsetvalue")]
    pub fn made(
        status: Status,
        columns: &[Column],
        rows: &[Vec<Option<&[u8]>>],
    ) -> Result<Self, Error> {
        let attributes = columns
            .iter()
            .map(|column| {
                Ok(raw::Attribute {
                    name: c_string(&column.name)?,
                    kind: column.kind,
                    binary: column.binary,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let mut made = allocated(raw::Answer::made(status), "PQmakeEmptyPGresult")?;
        // A result made has no columns yet, so libpq refuses to set them only
        // where it cannot allocate them (PostgreSQL 17.12, `fe-exec.c`).
        let set = attributes.is_empty() || made.set_attributes(&attributes);
        allocated(set.then_some(()), "PQsetResultAttrs")?;
        for (row, values) in rows.iter().enumerate() {
            if values.is_empty() || values.len() != columns.len() {
                return Err(Error::Made("PQsetvalue"));
            }
            for (column, value) in values.iter().enumerate() {
                if !made.set_value(row, column, *value) {
                    return Err(Error::Made("PQsetvalue"));
                }
            }
        }
        Ok(Self { raw: made })
    }

    /// `PQresultStatus()`: what the command came to.
    #[doc(alias = "PQresultStatus")]
    #[must_use]
    pub fn status(&self) -> Status {
        self.raw.status()
    }

    /// `PQntuples()`: how many rows the result holds.
    #[doc(alias = "PQntuples")]
    #[must_use]
    pub fn rows(&self) -> usize {
        self.raw.rows()
    }

    /// `PQnfields()`: how many columns each row holds.
    #[doc(alias = "PQnfields")]
    #[must_use]
    pub fn columns(&self) -> usize {
        self.raw.columns()
    }

    /// `PQfname()`: `column`'s name; none where the result has no such
    /// column, or its name is not UTF-8.
    #[doc(alias = "PQfname")]
    #[must_use]
    pub fn column_name(&self, column: usize) -> Option<&str> {
        atomos_foreign::text(self.raw.column_name(column)?).ok()
    }

    /// `PQftype()`: the OID of `column`'s type; none where the result has
    /// no such column.
    #[doc(alias = "PQftype")]
    #[must_use]
    pub fn column_type(&self, column: usize) -> Option<u32> {
        self.raw.column_type(column)
    }

    /// `PQfformat()`: whether `column`'s values are binary, else text; none
    /// where the result has no such column.
    #[doc(alias = "PQfformat")]
    #[must_use]
    pub fn column_binary(&self, column: usize) -> Option<bool> {
        self.raw.column_format(column).map(|format| format == 1)
    }

    /// `PQgetisnull()`, `PQgetvalue()` and `PQgetlength()`: the value at
    /// `row` and `column`, none inside for SQL's NULL; none where the result
    /// has no such place.
    #[doc(alias = "PQgetvalue")]
    #[doc(alias = "PQgetlength")]
    #[doc(alias = "PQgetisnull")]
    #[must_use]
    pub fn value(&self, row: usize, column: usize) -> Option<Option<&[u8]>> {
        self.raw.value(row, column)
    }

    /// `PQresultErrorField()`: the fields of the result's error or notice.
    #[doc(alias = "PQresultErrorField")]
    #[must_use]
    pub fn diagnostic(&self) -> Diagnostic {
        self.raw.diagnostic()
    }

    /// `PQcmdTuples()`: how many rows the command touched, as its tag says;
    /// none where it says none -- a command that counts none, or a tag
    /// libpq cannot read.
    #[doc(alias = "PQcmdTuples")]
    #[must_use]
    pub fn affected(&self) -> Option<u64> {
        self.raw.command_tuples().to_str().ok()?.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Answer, Column, Status};
    use crate::error::Error;

    /// Every status this release names.
    const NAMED: [Status; 13] = [
        Status::EmptyQuery,
        Status::CommandOk,
        Status::TuplesOk,
        Status::CopyOut,
        Status::CopyIn,
        Status::BadResponse,
        Status::NonfatalError,
        Status::FatalError,
        Status::CopyBoth,
        Status::SingleTuple,
        Status::PipelineSync,
        Status::PipelineAborted,
        Status::TuplesChunk,
    ];

    /// A column of `kind` named `name`, in binary.
    fn column(name: &str, kind: u32) -> Column {
        Column {
            name: name.to_owned(),
            kind,
            binary: true,
        }
    }

    /// Verifies: REQ-DATABASE-201. Technique: equivalence partitioning --
    /// every status libpq 17 names, and one it does not. Oracle: libpq
    /// itself -- `PQresultStatus()` answers the status
    /// `PQmakeEmptyPGresult()` was made with (section 32.12).
    #[test]
    fn every_status_is_read_as_libpq_made_it() {
        for status in NAMED.into_iter().chain([Status::Other(4_000)]) {
            let made = Answer::made(status, &[], &[]).expect("made");
            assert_eq!(made.status(), status);
            assert_eq!((made.rows(), made.columns()), (0, 0));
        }
    }

    /// Verifies: REQ-DATABASE-201, PQ-3, PQ-6. Technique: boundary values --
    /// the first and last row and column, one past each, a NULL, an empty
    /// value. Oracle: libpq itself, which holds what `PQsetvalue()` was
    /// given; a place outside the result is none, never asked of libpq.
    #[test]
    fn a_value_is_read_only_inside_the_result_and_as_it_was_set() {
        let made = Answer::made(
            Status::TuplesOk,
            &[column("id", 20), column("note", 25)],
            &[
                vec![Some(&[0, 0, 0, 0, 0, 0, 0, 7][..]), None],
                vec![Some(&[1][..]), Some(&b""[..])],
            ],
        )
        .expect("made");
        assert_eq!((made.rows(), made.columns()), (2, 2));
        assert_eq!(made.value(0, 0), Some(Some(&[0, 0, 0, 0, 0, 0, 0, 7][..])));
        assert_eq!(made.value(0, 1), Some(None));
        assert_eq!(made.value(1, 1), Some(Some(&b""[..])));
        assert_eq!(made.value(2, 0), None);
        assert_eq!(made.value(0, 2), None);
        assert_eq!(made.value(usize::MAX, usize::MAX), None);
        assert_eq!(
            (made.column_name(1), made.column_type(1)),
            (Some("note"), Some(25))
        );
        assert_eq!(made.column_binary(0), Some(true));
        assert_eq!(
            (
                made.column_name(2),
                made.column_type(2),
                made.column_binary(2)
            ),
            (None, None, None)
        );
        assert_eq!(made.affected(), None);
        assert_eq!(made.diagnostic().message(), None);
    }

    /// Verifies: REQ-DATABASE-201. Technique: error guessing -- a name with
    /// a NUL, a row wider than the columns, a row narrower or empty.
    /// Oracle: the specification and libpq's refusal of a value outside
    /// the columns.
    #[test]
    fn a_result_that_cannot_be_made_as_asked_is_refused() {
        assert!(matches!(
            Answer::made(Status::TuplesOk, &[column("a\0b", 23)], &[]),
            Err(Error::Text(_))
        ));
        assert_eq!(
            Answer::made(Status::TuplesOk, &[column("a", 23)], &[vec![None, None]]).map(|_| ()),
            Err(Error::Made("PQsetvalue"))
        );
        assert_eq!(
            Answer::made(Status::TuplesOk, &[], &[vec![None]]).map(|_| ()),
            Err(Error::Made("PQsetvalue"))
        );
        // Rows libpq would drop unsaid: one of no values, and one narrower
        // than the columns.
        assert_eq!(
            Answer::made(Status::TuplesOk, &[], &[vec![]]).map(|_| ()),
            Err(Error::Made("PQsetvalue"))
        );
        assert_eq!(
            Answer::made(
                Status::TuplesOk,
                &[column("a", 23), column("b", 23)],
                &[vec![None]]
            )
            .map(|_| ()),
            Err(Error::Made("PQsetvalue"))
        );
        // A value longer than libpq's `int` counts, in memory the allocator
        // zeroes without touching it.
        let large = vec![0_u8; usize::try_from(i32::MAX).expect("an int's most") + 1];
        assert_eq!(
            Answer::made(
                Status::TuplesOk,
                &[column("a", 17)],
                &[vec![Some(&large[..])]]
            )
            .map(|_| ()),
            Err(Error::Made("PQsetvalue"))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DATABASE-201, PQ-6. Technique: property-based, any
        /// shape and any values. Oracle: libpq itself -- every value set is
        /// read back as set, and every place outside the shape is none.
        #[test]
        fn any_result_is_read_back_as_it_was_made(
            columns in 1_usize..6,
            rows in proptest::collection::vec(proptest::collection::vec(proptest::option::of(proptest::collection::vec(any::<u8>(), 0..24)), 6), 0..6),
        ) {
            let shape: Vec<Column> = (0..columns).map(|index| column(&format!("c{index}"), 17)).collect();
            let values: Vec<Vec<Option<&[u8]>>> = rows
                .iter()
                .map(|row| row.iter().take(columns).map(|value| value.as_deref()).collect())
                .collect();
            let made = Answer::made(Status::TuplesOk, &shape, &values).expect("made");
            prop_assert_eq!((made.rows(), made.columns()), (values.len(), columns));
            for (row, cells) in values.iter().enumerate() {
                for (column, cell) in cells.iter().enumerate() {
                    prop_assert_eq!(made.value(row, column), Some(*cell));
                }
                prop_assert_eq!(made.value(row, columns), None);
            }
            prop_assert_eq!(made.value(values.len(), 0), None);
        }
    }
}
