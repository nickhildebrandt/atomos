// SPDX-License-Identifier: Apache-2.0

//! A statement before it is signed: its namespace and its fields, and the
//! canonical bytes every signature over it is made over.

use std::fmt;
use std::str::FromStr;

use crate::digest::Digest;
use crate::signed::{Error, LONGEST};

/// A statement's first line: the form's name alone, no number (Q-535).
pub const FIRST_LINE: &str = "atomos-statement";

/// The domain a statement's name is the digest of its bytes under.
const DOMAIN: &str = "atomos-statement";

/// The longest key of a field, in bytes.
const LONGEST_KEY: usize = 32;

/// The longest value of a field, in bytes: half a statement. A key, a
/// sentence of why, and the longest values a register's act carries -- a
/// right on 256 machines of 63-letter names is 16,416 bytes, a TPM's
/// certificate, public area or quote of 4,096 bytes 5,464 in base64
/// (`atomos_register::act::PLACES`, `atomos_register::device::PART`). A
/// kind holds its own fields to bounds of their own below it.
pub const LONGEST_VALUE: usize = 32 * 1024;

/// The longest namespace, in bytes.
const LONGEST_NAMESPACE: usize = 64;

/// The keys no field may have: the statement's own line, and the line a
/// signature begins with, so that where the fields end is never in doubt.
const RESERVED: [&str; 2] = ["namespace", "signature"];

atomos_error::error! {
    /// What is wrong with a statement's namespace or one of its fields.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// The namespace is not `<ledger>/<kind>`.
        #[error(
            "{namespace:?} is no namespace: a ledger's name, `/` and a kind, each lower-case letters, \
             digits and `-` (a kind `.` too), beginning with a letter, {LONGEST_NAMESPACE} bytes at \
             most"
        )]
        Namespace {
            /// The namespace.
            namespace: String,
        },
        /// A key is not one a field may have.
        #[error(
            "{key:?} is no field's key: lower-case letters, digits and `-`, beginning with a letter, \
             {LONGEST_KEY} bytes at most, and neither `namespace` nor `signature`"
        )]
        Key {
            /// The key.
            key: String,
        },
        /// A value is not one a field may hold.
        #[error(
            "the value of {key} is none a statement holds: printable ASCII, no space at either end, \
             one byte to {LONGEST_VALUE}"
        )]
        Value {
            /// The field's key.
            key: String,
        },
    }
}

/// Whether `word` is lower-case letters, digits and `-`, and `.` where
/// `dotted`, beginning with a letter.
fn worded(word: &str, dotted: bool) -> bool {
    word.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && word.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || byte == b'-'
                || (dotted && byte == b'.')
        })
}

/// A ledger and a kind of act in it, `<ledger>/<kind>`: the second line of
/// every statement, and the namespace each signature over one is made in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Namespace(String);

impl Namespace {
    /// The namespace of `kind` in `ledger`.
    ///
    /// # Errors
    ///
    /// [`Malformed::Namespace`] where either is no word of its form, or
    /// both together are longer than a namespace is.
    pub fn new(ledger: &str, kind: &str) -> Result<Self, Malformed> {
        let namespace = format!("{ledger}/{kind}");
        if worded(ledger, false) && worded(kind, true) && namespace.len() <= LONGEST_NAMESPACE {
            return Ok(Self(namespace));
        }
        Err(Malformed::Namespace { namespace })
    }

    /// The ledger's part.
    #[must_use]
    pub fn ledger(&self) -> &str {
        self.0.split_once('/').map_or("", |(ledger, _)| ledger)
    }

    /// The kind's part.
    #[must_use]
    pub fn kind(&self) -> &str {
        self.0.split_once('/').map_or("", |(_, kind)| kind)
    }

    /// The namespace as its line and its signatures write it.
    #[must_use]
    pub fn word(&self) -> &str {
        &self.0
    }

    /// The namespace `text` writes.
    fn read(text: &str) -> Result<Self, Malformed> {
        let refused = || Malformed::Namespace {
            namespace: text.to_owned(),
        };
        let (ledger, kind) = text.split_once('/').ok_or_else(refused)?;
        Self::new(ledger, kind).map_err(|_| refused())
    }
}

impl FromStr for Namespace {
    type Err = Malformed;

    /// The namespace `text` writes, `<ledger>/<kind>`.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        Self::read(text)
    }
}

impl fmt::Display for Namespace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// One line of a statement after its namespace: a key and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    key: String,
    value: String,
}

impl Field {
    /// The field `key` holding `value`.
    ///
    /// # Errors
    ///
    /// [`Malformed::Key`] where `key` is no field's key, and
    /// [`Malformed::Value`] where `value` is none a statement holds.
    pub fn new(key: &str, value: &str) -> Result<Self, Malformed> {
        if !worded(key, false) || key.len() > LONGEST_KEY || RESERVED.contains(&key) {
            return Err(Malformed::Key {
                key: key.to_owned(),
            });
        }
        let printable = value.bytes().all(|byte| (b' '..=b'~').contains(&byte));
        if !printable || value.is_empty() || value.len() > LONGEST_VALUE || value.trim() != value {
            return Err(Malformed::Value {
                key: key.to_owned(),
            });
        }
        Ok(Self {
            key: key.to_owned(),
            value: value.to_owned(),
        })
    }

    /// Its key.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Its value.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// The field a statement's line writes, `key value`: what a kind
    /// whose lines another reader writes -- the hardware's bounds of an
    /// update's manifest -- holds them as fields by.
    ///
    /// # Errors
    ///
    /// [`Malformed::Key`] for a line with no space or a key no field has,
    /// and [`Malformed::Value`] for a value none holds.
    pub fn read(line: &str) -> Result<Self, Malformed> {
        let (key, value) = line.split_once(' ').ok_or_else(|| Malformed::Key {
            key: line.to_owned(),
        })?;
        Self::new(key, value)
    }
}

/// What is signed: a namespace and its fields, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    namespace: Namespace,
    fields: Vec<Field>,
}

impl Statement {
    /// The statement of `fields`, in their order, in `namespace`.
    #[must_use]
    pub fn new(namespace: Namespace, fields: Vec<Field>) -> Self {
        Self { namespace, fields }
    }

    /// Its namespace.
    #[must_use]
    pub fn namespace(&self) -> &Namespace {
        &self.namespace
    }

    /// Its fields, in order.
    #[must_use]
    pub fn fields(&self) -> &[Field] {
        &self.fields
    }

    /// Its canonical bytes: the first line, the namespace's, then a line for
    /// each field -- what every signature over it is made over.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        self.text().into_bytes()
    }

    /// Its canonical bytes as the text they are, printable ASCII a line
    /// each.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = format!("{FIRST_LINE}\nnamespace {}\n", self.namespace);
        for field in &self.fields {
            text.push_str(&field.key);
            text.push(' ');
            text.push_str(&field.value);
            text.push('\n');
        }
        text
    }

    /// Its name: the SHA-512 of its canonical bytes under the domain
    /// `atomos-statement`, whatever signatures it carries.
    #[must_use]
    pub fn digest(&self) -> Digest {
        Digest::of(DOMAIN, &self.bytes())
    }

    /// The statement `bytes` write -- its lines alone, no signature after
    /// them -- in the one way [`Statement::bytes`] writes it: what a reader
    /// that checked the signatures over these bytes first reads them by
    /// (REQ-SIGN-215), and [`crate::read`] after it held them apart; and
    /// what a ledger whose entries another key than an administrator's
    /// signs reads of an entry before its signature -- a space's log of
    /// the drive, which its device's drive key signs (40-drivecrypt).
    ///
    /// # Errors
    ///
    /// [`Error::Long`] past a ledger's entry, [`Error::Text`] for what is
    /// not printable ASCII a line each, every line ended, and
    /// [`Error::Line`] for a line that is not the form's -- a signature's
    /// among them.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > LONGEST {
            return Err(Error::Long {
                length: bytes.len(),
            });
        }
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Text)?;
        let printable = text
            .bytes()
            .all(|byte| byte == b'\n' || (b' '..=b'~').contains(&byte));
        if !printable || !text.ends_with('\n') {
            return Err(Error::Text);
        }
        Self::lines(text.lines()).map_err(|(line, why)| Error::Line { line, why })
    }

    /// The statement whose canonical lines are `lines`, its first line, the
    /// namespace's, then the fields'; each line's number, from one, is
    /// handed back with what is wrong at it.
    fn lines<'a>(
        mut lines: impl Iterator<Item = &'a str>,
    ) -> Result<Self, (usize, Option<Malformed>)> {
        if lines.next() != Some(FIRST_LINE) {
            return Err((1, None));
        }
        let namespace = lines
            .next()
            .and_then(|line| line.strip_prefix("namespace "))
            .ok_or((2, None))?;
        let namespace = Namespace::read(namespace).map_err(|why| (2, Some(why)))?;
        let fields = lines
            .enumerate()
            .map(|(place, line)| Field::read(line).map_err(|why| (place + 3, Some(why))))
            .collect::<Result<_, _>>()?;
        Ok(Self { namespace, fields })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{Field, LONGEST_VALUE, Malformed, Namespace, Statement};
    use crate::signed::{Error, LONGEST};

    #[test]
    fn a_namespace_is_a_ledger_and_a_kind_each_of_its_form() {
        // Technique: equivalence partitioning with boundary values over
        // each part's alphabet, its first character and the length;
        // oracle: the form `<ledger>/<kind>` of decision 0349.
        let namespace = Namespace::new("atomos-project", "vault.write").expect("a namespace");
        assert_eq!(namespace.word(), "atomos-project/vault.write");
        assert_eq!(namespace.ledger(), "atomos-project");
        assert_eq!(namespace.kind(), "vault.write");
        assert_eq!(namespace.to_string(), namespace.word());
        let longest = "k".repeat(64 - "atomos-project/".len());
        assert!(Namespace::new("atomos-project", &longest).is_ok());
        for (ledger, kind) in [
            ("atomos-project", &format!("{longest}k")[..]),
            ("atomos.project", "version"),
            ("Atomos", "version"),
            ("1atomos", "version"),
            ("", "version"),
            ("atomos", ""),
            ("atomos", ".version"),
            ("atomos", "ver sion"),
            ("atomos", "ver/sion"),
        ] {
            let error = Namespace::new(ledger, kind).expect_err(kind);
            assert_eq!(
                error,
                Malformed::Namespace {
                    namespace: format!("{ledger}/{kind}")
                }
            );
        }
        assert!(Namespace::read("no-kind").is_err());
        assert_eq!(
            "atomos-update/manifest".parse::<Namespace>(),
            Namespace::new("atomos-update", "manifest")
        );
    }

    #[test]
    fn a_field_takes_only_a_key_and_a_value_of_their_forms() {
        // Technique: equivalence partitioning with boundary values over the
        // key's alphabet, the reserved keys, the value's alphabet, its ends
        // and its length; oracle: the field's form of decision 0349.
        let field = Field::new("after", "7 ab").expect("a field");
        assert_eq!((field.key(), field.value()), ("after", "7 ab"));
        assert!(Field::new(&"k".repeat(32), "v").is_ok());
        assert!(Field::new("key", &"v".repeat(LONGEST_VALUE)).is_ok());
        for key in [
            "",
            "Key",
            "1key",
            "ke y",
            "k.ey",
            "namespace",
            "signature",
            &"k".repeat(33),
        ] {
            assert_eq!(
                Field::new(key, "v"),
                Err(Malformed::Key {
                    key: key.to_owned()
                })
            );
        }
        for value in [
            "",
            " v",
            "v ",
            "v\n",
            "v\tv",
            "\u{e9}",
            &"v".repeat(LONGEST_VALUE + 1),
        ] {
            assert_eq!(
                Field::new("key", value),
                Err(Malformed::Value {
                    key: "key".to_owned()
                }),
                "{value:?}"
            );
        }
        assert!(matches!(Field::read("lonely"), Err(Malformed::Key { .. })));
    }

    #[test]
    fn a_statement_s_bytes_alone_read_back_and_anything_else_is_refused() {
        // Technique: equivalence partitioning of what bytes are -- the
        // canonical lines, too long, no text, an unended line, a line not
        // the form's, a signature after the lines -- with the boundary of
        // the length; oracle: the one way of writing of decision 0349.
        let statement = Statement::new(
            Namespace::new("atomos-drive", "move").expect("a namespace"),
            vec![Field::new("node", "5 3").expect("a field")],
        );
        let bytes = statement.bytes();
        assert!(Statement::read(&bytes).is_ok_and(|read| read == statement));
        let mut signed = bytes.clone();
        signed.extend_from_slice(b"signature ed25519\n");
        for (refused, at) in [
            (&signed[..], 4),
            (b"atomos-statement\nday 2026-12-24\n", 2),
            (b"statement\n", 1),
        ] {
            assert!(
                matches!(Statement::read(refused), Err(Error::Line { line, .. }) if line == at),
                "{at}"
            );
        }
        for refused in [&bytes[..bytes.len() - 1], b"atomos-statement\n\x01\n"] {
            assert!(matches!(Statement::read(refused), Err(Error::Text)));
        }
        let long = vec![b'a'; LONGEST + 1];
        assert!(matches!(
            Statement::read(&long),
            Err(Error::Long { length }) if length == LONGEST + 1
        ));
    }

    #[test]
    fn the_canonical_bytes_are_the_first_line_the_namespace_and_a_line_each_field() {
        // Technique: known answer; oracle: the form decision 0349 writes.
        let statement = Statement::new(
            Namespace::new("atomos-test", "act").expect("a namespace"),
            vec![
                Field::new("day", "2026-12-24").expect("a field"),
                Field::new("because", "a reason, said").expect("a field"),
            ],
        );
        assert_eq!(
            String::from_utf8(statement.bytes()).expect("text"),
            "atomos-statement\nnamespace atomos-test/act\nday 2026-12-24\nbecause a reason, said\n"
        );
        assert_eq!(statement.fields().len(), 2);
        assert_eq!(statement.namespace().kind(), "act");
        let empty = Statement::new(statement.namespace().clone(), Vec::new());
        assert_ne!(statement.digest(), empty.digest());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_statement_reads_back_from_its_canonical_lines(
            fields in proptest::collection::vec(("[a-z][a-z0-9-]{0,8}", "[!-~]([ -~]{0,20}[!-~])?"), 0..6),
        ) {
            // Technique: property-based (round trip); oracle: reading is
            // the inverse of writing, so the name of what is read is the
            // name of what was written.
            let fields: Vec<Field> = fields
                .iter()
                .filter_map(|(key, value)| Field::new(key, value).ok())
                .collect();
            let statement = Statement::new(
                Namespace::new("atomos-test", "act").expect("a namespace"),
                fields,
            );
            let bytes = statement.bytes();
            let read = Statement::read(&bytes).expect("it reads");
            prop_assert_eq!(read.digest(), statement.digest());
            prop_assert!(read == statement);
            prop_assert_eq!(read.bytes(), bytes);
        }
    }
}
