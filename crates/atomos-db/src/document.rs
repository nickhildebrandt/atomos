// SPDX-License-Identifier: Apache-2.0

//! The checked layer for `jsonb` (DAS-700 to DAS-702, DDS-323, DDS-324):
//! every `jsonb` column is read and written as a [`Document`] of the Rust
//! type that is its document, never as an untyped value.
//!
//! - **Written within its bound, before it is sent.** A column's `CHECK`
//!   bounds `octet_length(column::text)`, the length of the text PostgreSQL
//!   prints the stored document as -- with a space after each colon and
//!   comma, its numbers as `numeric` writes them -- which is not the length
//!   of the text sent. A document is measured as PostgreSQL will print it
//!   ([`printed_length`]), and one over its column's bound is never made,
//!   so that it never reaches the server to be refused there as a defect
//!   (`23514`). A string holding U+0000, which `jsonb` refuses (`22P05`),
//!   is refused the same way.
//! - **Read in its type's own form.** A document is read into its type, and
//!   then held to be the very document its type writes: a member the type
//!   does not know, a default its type would fill in, a value of another
//!   form, each is refused, whatever the type's own reader lets pass --
//!   since every document is written through its type, a stored document
//!   is always in that form.
//! - **Said without its content.** A document may hold personal data
//!   (DAS-702): a refusal names the table, the column and the kind of its
//!   fault, never a value, and the row where its reader knows it.
//!
//! Diesel's `jsonb` is written in PostgreSQL's binary form, a version byte
//! of 1 and the document's text; this module writes and reads it so, with
//! no JSON value tree of Diesel's own (Diesel's JSON feature stays off).

use std::fmt;

use atomos_json::{Number, Value};
use diesel::deserialize::{self, FromSql, FromSqlRow};
use diesel::expression::AsExpression;
use diesel::pg::{Pg, PgValue};
use diesel::serialize::{self, IsNull, Output, ToSql};
use diesel::sql_types::Jsonb;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// The largest bound a column may have (DDS-324: at most 64 KiB).
pub const LARGEST: usize = 64 * 1024;

/// The version of `jsonb`'s binary form, its first byte.
const VERSION: u8 = 1;

/// A Rust type that is a `jsonb` column's document: where it is stored,
/// and the column's bound.
pub trait Documented: Serialize + DeserializeOwned {
    /// The table.
    const TABLE: &'static str;
    /// The column.
    const COLUMN: &'static str;
    /// The column's `CHECK`: at most this many bytes of the text PostgreSQL
    /// prints the document as, itself at most [`LARGEST`] (DDS-324).
    const BOUND: usize;
}

/// A document of type `T`, as its `jsonb` column holds it.
#[derive(Debug, Clone, PartialEq, AsExpression, FromSqlRow)]
#[diesel(sql_type = Jsonb)]
pub struct Document<T: Documented> {
    /// The document.
    value: T,
    /// Its text, as it is sent.
    text: String,
}

impl<T: Documented> Document<T> {
    /// The bound of `T`'s column, refused where it exceeds [`LARGEST`] by
    /// the compiler, at the first use of the type's document.
    const BOUND: usize = {
        assert!(
            T::BOUND <= LARGEST,
            "a jsonb column is bounded at 64 KiB (DDS-324)"
        );
        T::BOUND
    };

    /// The document `value`, as its column will hold it.
    ///
    /// # Errors
    ///
    /// [`Unwritten`] where `T` does not write it as JSON, where it holds a
    /// string with U+0000, where PostgreSQL would print it longer than its
    /// column's bound, or where what it writes does not read back as
    /// itself.
    pub fn new(value: T) -> Result<Document<T>, Unwritten> {
        let unwritten = |fault| Unwritten {
            table: T::TABLE,
            column: T::COLUMN,
            fault,
        };
        let (text, _) = written(&value).map_err(unwritten)?;
        let length = printed_length(&text).ok_or(unwritten(Fault::Nul))?;
        if length > Self::BOUND {
            return Err(unwritten(Fault::Over {
                length,
                bound: Self::BOUND,
            }));
        }
        Self::parsed(&text).map_err(|refused| unwritten(refused.fault))?;
        Ok(Document { value, text })
    }

    /// The document.
    #[must_use]
    pub fn value(&self) -> &T {
        &self.value
    }

    /// The document, taken out.
    #[must_use]
    pub fn into_value(self) -> T {
        self.value
    }

    /// The document `text` holds, in `T`'s own form.
    fn parsed(text: &str) -> Result<Document<T>, Unread> {
        let unread = |fault| Unread {
            table: T::TABLE,
            column: T::COLUMN,
            row: None,
            fault,
        };
        let unparsed = |error: atomos_json::Error| unread(Fault::Unparsed(error.fault()));
        let value: T = atomos_json::from_str(text).map_err(unparsed)?;
        let read: Value = atomos_json::from_str(text).map_err(unparsed)?;
        // No column holds one, but a document is what its type writes.
        if printed_length(text).is_none() {
            return Err(unread(Fault::Nul));
        }
        let (_, written) = written(&value).map_err(unread)?;
        if !same(&written, &read) {
            return Err(unread(Fault::NotItsForm));
        }
        Ok(Document {
            value,
            text: text.to_owned(),
        })
    }

    /// The document `bytes` hold in `jsonb`'s binary form: its version
    /// byte, then its text.
    ///
    /// # Errors
    ///
    /// [`Unread`] where the bytes are not version 1 of the form, are no
    /// UTF-8, are no JSON `T` reads, or are not the document `T` writes.
    pub fn read(bytes: &[u8]) -> Result<Document<T>, Unread> {
        let unread = |fault| Unread {
            table: T::TABLE,
            column: T::COLUMN,
            row: None,
            fault,
        };
        let Some((&VERSION, text)) = bytes.split_first() else {
            return Err(unread(Fault::Form));
        };
        let text = std::str::from_utf8(text).map_err(|_| unread(Fault::Form))?;
        Self::parsed(text)
    }

    /// The document in `jsonb`'s binary form.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(1 + self.text.len());
        bytes.push(VERSION);
        bytes.extend(self.text.as_bytes());
        bytes
    }
}

impl<T: Documented + fmt::Debug> ToSql<Jsonb, Pg> for Document<T> {
    fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, Pg>) -> serialize::Result {
        std::io::Write::write_all(out, &self.write())?;
        Ok(IsNull::No)
    }
}

impl<T: Documented> FromSql<Jsonb, Pg> for Document<T> {
    fn from_sql(value: PgValue<'_>) -> deserialize::Result<Self> {
        Ok(Self::read(value.as_bytes())?)
    }
}

/// Why a document was not written or not read: its kind alone, never what
/// it held (DAS-702).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fault {
    /// Its type does not write it as JSON: the kind of the fault.
    Unwritable(&'static str),
    /// A string of it holds U+0000, which `jsonb` refuses.
    Nul,
    /// PostgreSQL would print it longer than its column's bound.
    Over {
        /// How long it would print.
        length: usize,
        /// The bound.
        bound: usize,
    },
    /// Its bytes are not `jsonb`'s binary form of version 1 in UTF-8.
    Form,
    /// It is no JSON its type reads: the kind of the fault.
    Unparsed(&'static str),
    /// It is not the document its type writes: a member the type does not
    /// know, a value of another form, or one its type fills in.
    NotItsForm,
}

/// The fault in words.
impl fmt::Display for Fault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Unwritable(kind) => write!(formatter, "its type does not write it: {kind}"),
            Fault::Nul => formatter.write_str("a string of it holds U+0000, which jsonb refuses"),
            Fault::Over { length, bound } => write!(
                formatter,
                "it prints as {length} bytes, over its column's bound of {bound}"
            ),
            Fault::Form => formatter.write_str("it is not jsonb's binary form of version 1"),
            Fault::Unparsed(kind) => write!(formatter, "its type does not read it: {kind}"),
            Fault::NotItsForm => formatter.write_str(
                "it is not the document its type writes: a member, a value or a default its \
                 type does not keep",
            ),
        }
    }
}

atomos_error::error! {
    /// A document not written.
    #[error("a document for {table}.{column} is not written: {fault}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unwritten {
        /// The table.
        pub table: &'static str,
        /// The column.
        pub column: &'static str,
        /// Why.
        pub fault: Fault,
    }
}

atomos_error::error! {
    /// A document not read: an error naming the table, the column, and the
    /// row where its reader knows it (DAS-700), never a default.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unread {
        /// The table.
        pub table: &'static str,
        /// The column.
        pub column: &'static str,
        /// The row's key, where the reader knows it.
        pub row: Option<String>,
        /// Why.
        pub fault: Fault,
    }
}

impl Unread {
    /// The same, of the row whose key is `key`: what a query that read the
    /// column with the row's key adds.
    #[must_use]
    pub fn in_row(self, key: impl fmt::Display) -> Unread {
        Unread {
            row: Some(key.to_string()),
            ..self
        }
    }
}

/// Where, and why.
impl fmt::Display for Unread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "the document of {}.{}", self.table, self.column)?;
        if let Some(row) = &self.row {
            write!(formatter, " in the row {row}")?;
        }
        write!(formatter, " is not read: {}", self.fault)
    }
}

/// The text `value`'s type writes it as, in the type's own order of
/// members, and the tree that text reads as: read from the text, so that a
/// number is the number written -- an `f32`'s `0.1` is `0.1`, not the
/// `0.10000000149011612` its widening to `f64` would make it.
fn written<T: Serialize>(value: &T) -> Result<(String, Value), Fault> {
    atomos_json::to_string(value)
        .and_then(|text| atomos_json::from_str(&text).map(|tree| (text, tree)))
        .map_err(|error| Fault::Unwritable(error.fault()))
}

/// Whether `read`, a document as its column gave it back, is `written`, the
/// document its type writes: the same members, items and values, each
/// number the same number in whichever form `numeric` printed it --
/// `1e16` written comes back as `10000000000000000`, an integer.
fn same(written: &Value, read: &Value) -> bool {
    match (written, read) {
        (Value::Number(written), Value::Number(read)) => {
            let integer = |number: &Number| {
                number
                    .as_i64()
                    .map(i128::from)
                    .or_else(|| number.as_u64().map(i128::from))
            };
            match (integer(written), integer(read)) {
                (Some(written), Some(read)) => written == read,
                _ => written.as_f64() == read.as_f64(),
            }
        }
        (Value::Array(written), Value::Array(read)) => {
            written.len() == read.len()
                && written
                    .iter()
                    .zip(read)
                    .all(|(written, read)| same(written, read))
        }
        (Value::Object(written), Value::Object(read)) => {
            written.len() == read.len()
                && written
                    .iter()
                    .all(|(key, written)| read.get(key).is_some_and(|read| same(written, read)))
        }
        (written, read) => written == read,
    }
}

/// How many bytes of text PostgreSQL prints the JSON `text` as when it is
/// stored as `jsonb` and cast to `text` (`jsonb_out`): a space after each
/// colon and comma and none elsewhere, keys in its order -- which changes no
/// length -- strings escaped as it escapes them, and each number as
/// `numeric` writes the number it reads from the number's own text, which a
/// tree of JSON values would lose: an `f32`'s `-8.333636e13` is printed
/// `-83336360000000`. `None` where a string holds U+0000, which `jsonb`
/// refuses, or where `text` is no JSON.
#[must_use]
pub fn printed_length(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut length = 0;
    let mut at = 0;
    while let Some(byte) = bytes.get(at) {
        match byte {
            b'"' => {
                let end = string_end(bytes, at)?;
                let decoded: String = atomos_json::from_str(text.get(at..end)?).ok()?;
                length += string_length(&decoded)?;
                at = end;
            }
            b',' | b':' => {
                length += 2;
                at += 1;
            }
            b' ' | b'\t' | b'\n' | b'\r' => at += 1,
            b'-' | b'0'..=b'9' => {
                let end = bytes
                    .iter()
                    .skip(at)
                    .position(|byte| {
                        !matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                    })
                    .map_or(bytes.len(), |count| at + count);
                length += numeric_length(text.get(at..end)?);
                at = end;
            }
            _ => {
                length += 1;
                at += 1;
            }
        }
    }
    Some(length)
}

/// Where the JSON string that begins with the quote at `start` of `bytes`
/// ends: just after its closing quote, an escaped one passed over.
fn string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut at = start + 1;
    loop {
        match bytes.get(at)? {
            b'\\' => at += 2,
            b'"' => return Some(at + 1),
            _ => at += 1,
        }
    }
}

/// The length of `text` as a JSON string PostgreSQL prints (its
/// `escape_json`): quotes around it; `"` and `\` and the five controls JSON
/// names escaped in two bytes, the other controls in six; everything else
/// as its UTF-8. `None` for U+0000.
fn string_length(text: &str) -> Option<usize> {
    text.chars().try_fold(2, |length, character| {
        let escaped = match character {
            '\0' => return None,
            '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
            control if u32::from(control) < 0x20 => 6,
            other => other.len_utf8(),
        };
        Some(length + escaped)
    })
}

/// The length of the number JSON writes as `text` once `numeric` has read
/// it and writes it back: in plain decimal, its exponent applied, its scale
/// the digits after the point less the exponent (PostgreSQL's `numeric_in`
/// and `numeric_out`), no leading zeros but one before the point, and no
/// sign on zero.
fn numeric_length(text: &str) -> usize {
    let (negative, unsigned) = text
        .strip_prefix('-')
        .map_or((false, text), |rest| (true, rest));
    let (mantissa, exponent) = unsigned
        .split_once(['e', 'E'])
        .map_or((unsigned, 0), |(mantissa, exponent)| {
            (mantissa, exponent.parse::<i64>().unwrap_or(0))
        });
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits: Vec<u8> = whole.bytes().chain(fraction.bytes()).collect();
    let length = |text: &str| i64::try_from(text.len()).unwrap_or(i64::MAX);
    let point = length(whole).saturating_add(exponent);
    let scale = usize::try_from(length(fraction).saturating_sub(exponent)).unwrap_or(0);
    let zero = digits.iter().all(|digit| *digit == b'0');
    let before = usize::try_from(point).unwrap_or(0);
    let leading = digits
        .iter()
        .take(before)
        .take_while(|digit| **digit == b'0')
        .count();
    let integer = if zero || before <= leading {
        1
    } else {
        before - leading
    };
    usize::from(negative && !zero) + integer + if scale > 0 { 1 + scale } else { 0 }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_json::json;
    use diesel::deserialize::FromSql;
    use diesel::pg::{Pg, PgMetadataLookup, PgTypeMetadata, PgValue};
    use diesel::query_builder::BindCollector;
    use diesel::query_builder::bind_collector::RawBytesBindCollector;
    use diesel::sql_types::Jsonb;
    use proptest::prelude::{Strategy, any, prop_assert_eq, proptest};
    use serde::{Deserialize, Serialize};

    use super::{Document, Documented, Fault, LARGEST, Unread, Unwritten, printed_length};

    /// A registration's metadata, as a service would keep it.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Metadata {
        /// A name.
        name: String,
        /// Its scopes.
        scopes: Vec<String>,
        /// A count.
        count: u32,
    }

    impl Documented for Metadata {
        const TABLE: &'static str = "registrations";
        const COLUMN: &'static str = "metadata";
        const BOUND: usize = 64;
    }

    /// A type that lets an unknown member pass and fills in a default:
    /// what the check of its form refuses all the same.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Lenient {
        /// A name.
        name: String,
        /// A count it fills in.
        #[serde(default)]
        count: u32,
    }

    impl Documented for Lenient {
        const TABLE: &'static str = "lenient";
        const COLUMN: &'static str = "document";
        const BOUND: usize = LARGEST;
    }

    /// A lookup no `jsonb` asks: its type is built in.
    struct Builtin;

    impl PgMetadataLookup for Builtin {
        fn lookup_type(&mut self, name: &str, _: Option<&str>) -> PgTypeMetadata {
            unreachable!("jsonb looks up no type, and {name} was asked")
        }
    }

    /// `document` as Diesel binds it: the bytes its `ToSql` writes.
    fn bound<T: Documented + std::fmt::Debug>(document: &Document<T>) -> Vec<u8> {
        let mut collector = RawBytesBindCollector::<Pg>::new();
        collector
            .push_bound_value::<Jsonb, _>(document, &mut Builtin)
            .expect("bound");
        collector.binds.remove(0).expect("not null")
    }

    /// `bytes` as Diesel reads a `jsonb` column.
    fn read<T: Documented>(bytes: &[u8]) -> Result<Document<T>, String> {
        let oid = std::num::NonZeroU32::new(3802).expect("jsonb's oid");
        <Document<T> as FromSql<Jsonb, Pg>>::from_sql(PgValue::new(bytes, &oid))
            .map_err(|error| atomos_error::said(error.as_ref()))
    }

    /// Verifies: REQ-DATABASE-197, REQ-DATABASE-198. Technique: state
    /// transition: written, bound by Diesel, read back. Oracle: `jsonb`'s
    /// binary form (PG `jsonb_send`: a version byte of 1 and the text) and
    /// DAS-700.
    #[test]
    fn a_document_is_bound_in_jsonb_s_binary_form_and_read_back_as_itself() {
        let metadata = Metadata {
            name: "a".to_owned(),
            scopes: vec!["read".to_owned()],
            count: 2,
        };
        let document = Document::new(metadata.clone()).expect("within its bound");
        let bytes = bound(&document);
        assert_eq!(
            bytes,
            b"\x01{\"name\":\"a\",\"scopes\":[\"read\"],\"count\":2}"
        );
        assert_eq!(bytes, document.write());
        let back = read::<Metadata>(&bytes).expect("read");
        assert_eq!(back.value(), &metadata);
        assert_eq!(back.into_value(), metadata);
        assert_eq!(
            read::<Metadata>(b"\x02{}"),
            Err(
                "the document of registrations.metadata is not read: it is not jsonb's binary \
                 form of version 1"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-DATABASE-198. Technique: partition over what a stored
    /// document may hold that its type does not write. Oracle: DAS-700
    /// (unknown members refused, never a default) and DAS-702 (no content
    /// in the refusal).
    #[test]
    fn a_document_not_in_its_type_s_own_form_is_refused_without_its_content() {
        let refused = |bytes: &[u8]| Document::<Lenient>::read(bytes).expect_err("refused");
        for bytes in [
            &b"\x01{\"name\":\"secret\",\"count\":1,\"extra\":true}"[..],
            b"\x01{\"name\":\"secret\"}",
        ] {
            let refusal = refused(bytes);
            assert_eq!(refusal.fault, Fault::NotItsForm);
            assert!(!refusal.to_string().contains("secret"), "{refusal}");
        }
        for (bytes, fault) in [
            (&b""[..], Fault::Form),
            (b"\x01\xff", Fault::Form),
            (
                b"\x01{\"name\":",
                Fault::Unparsed("it ends before it is whole"),
            ),
            (
                b"\x01[1]",
                Fault::Unparsed("a value is not what the document holds there"),
            ),
            (b"\x01{\"name\":\"\\u0000\",\"count\":1}", Fault::Nul),
        ] {
            assert_eq!(refused(bytes).fault, fault, "{bytes:?}");
        }
        let refusal =
            refused(b"\x01{\"name\":\"secret\"}").in_row("018f0c2e-0000-7000-8000-000000000001");
        assert_eq!(
            refusal.to_string(),
            "the document of lenient.document in the row 018f0c2e-0000-7000-8000-000000000001 is \
             not read: it is not the document its type writes: a member, a value or a default \
             its type does not keep"
        );
        assert_eq!(
            Unread {
                table: "t",
                column: "c",
                row: None,
                fault: Fault::Unparsed("it is no JSON"),
            }
            .to_string(),
            "the document of t.c is not read: its type does not read it: it is no JSON"
        );
    }

    /// Verifies: REQ-DATABASE-197. Technique: boundary at the bound and one
    /// byte over, and partition: U+0000, and a value its type cannot write.
    /// Oracle: DDS-324 (`octet_length(column::text) <= bound`) and `jsonb`'s
    /// refusal of U+0000 (PG §8.14).
    #[test]
    fn a_document_over_its_bound_or_with_u0000_is_never_made() {
        // {"name": "<n>", "scopes": [], "count": 0} printed: 38 bytes and
        // the name's.
        let named = |length: usize| Metadata {
            name: "n".repeat(length),
            scopes: Vec::new(),
            count: 0,
        };
        let at = Document::new(named(26)).expect("at its bound");
        assert_eq!(
            printed_length(&atomos_json::to_string(at.value()).expect("a text")),
            Some(64)
        );
        let over = Document::new(named(27)).expect_err("a byte over");
        assert_eq!(
            over,
            Unwritten {
                table: "registrations",
                column: "metadata",
                fault: Fault::Over {
                    length: 65,
                    bound: 64
                }
            }
        );
        assert_eq!(
            over.to_string(),
            "a document for registrations.metadata is not written: it prints as 65 bytes, over \
             its column's bound of 64"
        );
        let nul = Document::new(named(0).with_name("a\0b")).expect_err("U+0000");
        assert_eq!(nul.fault, Fault::Nul);
        assert_eq!(
            nul.fault.to_string(),
            "a string of it holds U+0000, which jsonb refuses"
        );
        let unwritable = BTreeMap::from([(vec![1_u8], 1)]);
        let refusal = Document::new(Unwritable(unwritable)).expect_err("no JSON key");
        assert_eq!(refusal.fault, Fault::Unwritable("it is no JSON"));
        assert_eq!(
            refusal.fault.to_string(),
            "its type does not write it: it is no JSON"
        );
        let lenient = Document::new(Lenient {
            name: String::new(),
            count: 0,
        });
        assert!(lenient.is_ok(), "{lenient:?}");
    }

    impl Metadata {
        /// The same, named `name`.
        fn with_name(self, name: &str) -> Metadata {
            Metadata {
                name: name.to_owned(),
                ..self
            }
        }
    }

    /// A map whose keys JSON cannot write.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Unwritable(BTreeMap<Vec<u8>, u8>);

    impl Documented for Unwritable {
        const TABLE: &'static str = "unwritable";
        const COLUMN: &'static str = "document";
        const BOUND: usize = LARGEST;
    }

    /// Verifies: REQ-DATABASE-197. Technique: partition over JSON's kinds
    /// of value and `numeric`'s forms of a number. Oracle: PostgreSQL's
    /// `jsonb_out` and `numeric_out` as their manual pages show them (PG
    /// §8.14: `SELECT '{"a": 1}'::jsonb`; §8.1.2: `numeric`'s scale) --
    /// each length the text PostgreSQL 17 prints, which the oracle test
    /// holds to the server itself.
    #[test]
    fn a_document_is_measured_as_postgresql_prints_it() {
        for (value, printed) in [
            (json!(null), "null"),
            (json!(true), "true"),
            (json!(false), "false"),
            (json!([]), "[]"),
            (json!({}), "{}"),
            (json!([1, "a"]), "[1, \"a\"]"),
            (json!({"a": {"b": [true]}}), "{\"a\": {\"b\": [true]}}"),
            (
                json!("\"\\\n\t\u{1}\u{e9}"),
                "\"\\\"\\\\\\n\\t\\u0001\u{e9}\"",
            ),
            (json!(-12), "-12"),
            (json!(100.0), "100.0"),
            (json!(0.5), "0.5"),
            (json!(-0.0), "0.0"),
            (json!(1e16), "10000000000000000"),
            (json!(1.5e-7), "0.00000015"),
            (json!(1.25e3), "1250.0"),
            (json!(u64::MAX), "18446744073709551615"),
        ] {
            assert_eq!(
                printed_length(&value.to_string()),
                Some(printed.len()),
                "{value}"
            );
        }
        // Text as any writer may write it: its whitespace, its escapes and
        // its numbers' forms are the text's, not PostgreSQL's.
        for (text, printed) in [
            ("{ \"a\" :\n1 }", "{\"a\": 1}"),
            ("[\"\\u0041\\/\"]", "[\"A/\"]"),
            ("1e2", "100"),
            ("-8.333636e13", "-83336360000000"),
            ("\"\\ud83d\\ude00\"", "\"\u{1f600}\""),
        ] {
            assert_eq!(printed_length(text), Some(printed.len()), "{text}");
        }
        for refused in [
            "{\"a\\u0000\": 1}",
            "[[\"\\u0000\"]]",
            "\"never closed",
            "\"\\x\"",
        ] {
            assert_eq!(printed_length(refused), None, "{refused}");
        }
        assert_eq!(super::numeric_length("0e5"), 1);
        assert_eq!(super::numeric_length("1E2"), 3);
        assert_eq!(super::numeric_length("0.000"), 5);
        assert_eq!(super::numeric_length("-0012.50e-1"), 6);
    }

    /// Verifies: REQ-DATABASE-198. Technique: partition over JSON's kinds
    /// of value, each the same and each not. Oracle: `jsonb`'s storage (PG
    /// §8.14: keys in its own order, numbers as `numeric`), which changes
    /// no document but its form.
    #[test]
    fn a_document_read_back_is_its_own_whatever_form_postgresql_printed_it_in() {
        for (written, read) in [
            (json!(1e16), json!(10_000_000_000_000_000_u64)),
            (json!(-3), json!(-3)),
            (json!(0.5), json!(0.5)),
            (
                json!({"a": [1, "b"], "c": null}),
                json!({"c": null, "a": [1, "b"]}),
            ),
        ] {
            assert!(super::same(&written, &read), "{written} {read}");
        }
        for (written, read) in [
            (json!(2), json!(3)),
            (json!(0.5), json!(0.25)),
            (json!([1]), json!([1, 2])),
            (json!([1]), json!([2])),
            (json!({"a": 1}), json!({"b": 1})),
            (json!({"a": 1}), json!({"a": 1, "b": 1})),
            (json!("1"), json!(1)),
        ] {
            assert!(!super::same(&written, &read), "{written} {read}");
        }
    }

    /// A share, a number of single precision.
    #[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
    struct Share {
        /// The share.
        share: f32,
    }

    impl Documented for Share {
        const TABLE: &'static str = "shares";
        const COLUMN: &'static str = "share";
        const BOUND: usize = LARGEST;
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DATABASE-197, REQ-DATABASE-198. Technique:
        /// property: every value of the type round-trips through its
        /// binary form unchanged -- the pattern every service's `T`
        /// follows. Oracle: DAS-701.
        #[test]
        fn every_value_of_a_type_round_trips_through_its_binary_form(
            name in "[^\u{0}]{0,8}",
            scopes in proptest::collection::vec("[a-z]{0,4}", 0..3),
            count in any::<u32>(),
        ) {
            let metadata = Metadata { name, scopes, count };
            match Document::new(metadata.clone()) {
                Ok(document) => {
                    let back = Document::<Metadata>::read(&document.write())
                        .expect("read back");
                    prop_assert_eq!(back.into_value(), metadata);
                }
                Err(refused) => {
                    let text = atomos_json::to_string(&metadata).expect("a text");
                    let length = printed_length(&text).expect("no U+0000");
                    prop_assert_eq!(refused.fault, Fault::Over { length, bound: 64 });
                }
            }
        }

        /// Verifies: REQ-DATABASE-197, REQ-DATABASE-198. Technique:
        /// property: a number of single precision round-trips as the
        /// number its type writes, `0.1` as `0.1`. Oracle: DAS-701 and
        /// atomos-json's shortest form of an `f32`.
        #[test]
        fn every_single_precision_number_round_trips_as_written(
            share in any::<f32>().prop_filter("a number JSON writes", |share| share.is_finite()),
        ) {
            let document = Document::new(Share { share }).expect("written");
            let back = Document::<Share>::read(&document.write()).expect("read back");
            prop_assert_eq!(back.value(), &Share { share });
            let tenth = Document::new(Share { share: 0.1 }).expect("written");
            prop_assert_eq!(tenth.write(), b"\x01{\"share\":0.1}".to_vec());
        }
    }
}
