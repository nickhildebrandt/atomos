// SPDX-License-Identifier: Apache-2.0

//! The fields of an error or a notice the server sent, or libpq made,
//! as `PQresultErrorField()` reads them (`libpq-fe.h`, PostgreSQL 17's
//! documentation, section 32.3.1; the protocol's "Error and Notice Message
//! Fields", section 53.8).

/// A field of an error or a notice (`postgres_ext.h`'s `PG_DIAG_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Field {
    /// `PG_DIAG_SEVERITY_NONLOCALIZED`: the severity, never translated.
    Severity,
    /// `PG_DIAG_SQLSTATE`: the SQLSTATE code.
    Code,
    /// `PG_DIAG_MESSAGE_PRIMARY`: the primary message.
    Message,
    /// `PG_DIAG_MESSAGE_DETAIL`: the detail.
    Detail,
    /// `PG_DIAG_MESSAGE_HINT`: the hint.
    Hint,
    /// `PG_DIAG_STATEMENT_POSITION`: where in the statement, in characters
    /// counted from one.
    Position,
    /// `PG_DIAG_SCHEMA_NAME`: the schema of the object concerned.
    Schema,
    /// `PG_DIAG_TABLE_NAME`: the table concerned.
    Table,
    /// `PG_DIAG_COLUMN_NAME`: the column concerned.
    Column,
    /// `PG_DIAG_CONSTRAINT_NAME`: the constraint concerned.
    Constraint,
}

/// An error's or a notice's fields, each as the server or libpq gave it,
/// none where it gave none. A field is read as UTF-8 -- the client
/// encoding a connection asks for -- and one that is not is kept as none,
/// counted in [`Diagnostic::unreadable`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Diagnostic {
    /// `PG_DIAG_SEVERITY_NONLOCALIZED`.
    severity: Option<String>,
    /// `PG_DIAG_SQLSTATE`.
    code: Option<String>,
    /// `PG_DIAG_MESSAGE_PRIMARY`.
    message: Option<String>,
    /// `PG_DIAG_MESSAGE_DETAIL`.
    detail: Option<String>,
    /// `PG_DIAG_MESSAGE_HINT`.
    hint: Option<String>,
    /// `PG_DIAG_STATEMENT_POSITION`, read as a number.
    position: Option<u32>,
    /// `PG_DIAG_SCHEMA_NAME`.
    schema: Option<String>,
    /// `PG_DIAG_TABLE_NAME`.
    table: Option<String>,
    /// `PG_DIAG_COLUMN_NAME`.
    column: Option<String>,
    /// `PG_DIAG_CONSTRAINT_NAME`.
    constraint: Option<String>,
    /// How many fields were given and could not be read.
    unreadable: usize,
}

impl Diagnostic {
    /// The fields `read` answers for each, the bytes of one it gives.
    pub(crate) fn read(read: impl Fn(Field) -> Option<Vec<u8>>) -> Self {
        let mut unreadable = 0;
        let mut text = |field: Field| {
            let bytes = read(field)?;
            let text = String::from_utf8(bytes).ok();
            if text.is_none() {
                unreadable += 1;
            }
            text
        };
        let severity = text(Field::Severity);
        let code = text(Field::Code);
        let message = text(Field::Message);
        let detail = text(Field::Detail);
        let hint = text(Field::Hint);
        let position = text(Field::Position);
        let schema = text(Field::Schema);
        let table = text(Field::Table);
        let column = text(Field::Column);
        let constraint = text(Field::Constraint);
        let position = position.and_then(|position| {
            let number = position.parse().ok();
            if number.is_none() {
                unreadable += 1;
            }
            number
        });
        Self {
            severity,
            code,
            message,
            detail,
            hint,
            position,
            schema,
            table,
            column,
            constraint,
            unreadable,
        }
    }

    /// The severity, as the server names it whatever its language:
    /// `ERROR`, `FATAL`, `PANIC`, `WARNING`, `NOTICE`, `DEBUG`, `INFO` or
    /// `LOG`.
    #[doc(alias = "PG_DIAG_SEVERITY_NONLOCALIZED")]
    #[must_use]
    pub fn severity(&self) -> Option<&str> {
        self.severity.as_deref()
    }

    /// The SQLSTATE code (PostgreSQL 17's documentation, appendix A).
    #[doc(alias = "PG_DIAG_SQLSTATE")]
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }

    /// The primary message.
    #[doc(alias = "PG_DIAG_MESSAGE_PRIMARY")]
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// The detail.
    #[doc(alias = "PG_DIAG_MESSAGE_DETAIL")]
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    /// The hint.
    #[doc(alias = "PG_DIAG_MESSAGE_HINT")]
    #[must_use]
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// Where in the statement the error lies, in characters counted from
    /// one.
    #[doc(alias = "PG_DIAG_STATEMENT_POSITION")]
    #[must_use]
    pub fn position(&self) -> Option<u32> {
        self.position
    }

    /// The schema of the object concerned.
    #[doc(alias = "PG_DIAG_SCHEMA_NAME")]
    #[must_use]
    pub fn schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    /// The table concerned.
    #[doc(alias = "PG_DIAG_TABLE_NAME")]
    #[must_use]
    pub fn table(&self) -> Option<&str> {
        self.table.as_deref()
    }

    /// The column concerned.
    #[doc(alias = "PG_DIAG_COLUMN_NAME")]
    #[must_use]
    pub fn column(&self) -> Option<&str> {
        self.column.as_deref()
    }

    /// The constraint concerned.
    #[doc(alias = "PG_DIAG_CONSTRAINT_NAME")]
    #[must_use]
    pub fn constraint(&self) -> Option<&str> {
        self.constraint.as_deref()
    }

    /// How many fields were given and could not be read: not UTF-8, or a
    /// position that is no number.
    #[must_use]
    pub fn unreadable(&self) -> usize {
        self.unreadable
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Diagnostic, Field};

    /// Verifies: REQ-DATABASE-205. Technique: equivalence partitioning --
    /// every field given, none given, and each kind of unreadable field.
    /// Oracle: the protocol's "Error and Notice Message Fields" (PostgreSQL
    /// 17's documentation, section 53.8) -- each field is the text given,
    /// the position a number of characters, and a field that is not UTF-8
    /// or a position that is no number is none and counted.
    #[test]
    fn every_field_is_read_as_given_and_an_unreadable_one_is_counted() {
        let given = Diagnostic::read(|field| {
            Some(
                match field {
                    Field::Severity => "ERROR",
                    Field::Code => "23505",
                    Field::Message => "duplicate key value",
                    Field::Detail => "Key (id)=(1) already exists.",
                    Field::Hint => "drop it",
                    Field::Position => "17",
                    Field::Schema => "public",
                    Field::Table => "items",
                    Field::Column => "id",
                    Field::Constraint => "items_pkey",
                }
                .as_bytes()
                .to_vec(),
            )
        });
        assert_eq!(
            (
                given.severity(),
                given.code(),
                given.message(),
                given.detail(),
                given.hint(),
                given.position(),
            ),
            (
                Some("ERROR"),
                Some("23505"),
                Some("duplicate key value"),
                Some("Key (id)=(1) already exists."),
                Some("drop it"),
                Some(17),
            )
        );
        assert_eq!(
            (
                given.schema(),
                given.table(),
                given.column(),
                given.constraint()
            ),
            (
                Some("public"),
                Some("items"),
                Some("id"),
                Some("items_pkey")
            )
        );
        assert_eq!(given.unreadable(), 0);
        assert_eq!(Diagnostic::read(|_| None), Diagnostic::default());
        let unreadable = Diagnostic::read(|field| match field {
            Field::Message => Some(vec![0xff, b'a']),
            Field::Position => Some(b"seventeen".to_vec()),
            Field::Code => Some(b"42601".to_vec()),
            _ => None,
        });
        assert_eq!(
            (
                unreadable.message(),
                unreadable.position(),
                unreadable.code()
            ),
            (None, None, Some("42601"))
        );
        assert_eq!(unreadable.unreadable(), 2);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DATABASE-205. Technique: property-based, any bytes
        /// for every field. Oracle: the specification -- a field is kept
        /// exactly where its bytes are UTF-8, and every other one given is
        /// counted, none lost and none made up.
        #[test]
        fn a_field_is_kept_exactly_where_it_is_utf_8(bytes in proptest::collection::vec(any::<u8>(), 0..16)) {
            let read = Diagnostic::read(|_| Some(bytes.clone()));
            let text = String::from_utf8(bytes.clone()).ok();
            prop_assert_eq!(read.message().map(str::to_owned), text.clone());
            let numbered = text.as_deref().and_then(|text| text.parse::<u32>().ok());
            prop_assert_eq!(read.position(), numbered);
            let expected = if text.is_some() { usize::from(numbered.is_none()) } else { 10 };
            prop_assert_eq!(read.unreadable(), expected);
        }
    }
}
