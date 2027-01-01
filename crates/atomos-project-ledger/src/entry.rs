// SPDX-License-Identifier: Apache-2.0

//! An entry of the project ledger: a statement of the one form
//! (`atomos-statement`) in the namespace of its [`Kind`], its fields the
//! envelope every kind has and the body of its own.
//!
//! **The envelope**, first in every entry:
//!
//! - `day <YYYY-MM-DD>`: the day its actor signed on, its key held to
//!   the days it signs on (decision 0060, Q-389);
//! - `after <size> <root>`: the checkpoint of the ledger its actor saw --
//!   the size and the root of the tree, in hexadecimal -- which must be a
//!   prefix of the ledger it is appended to. So an entry made on one ledger
//!   is none of another, and one made on a fork is refused where the fork
//!   shows (research `project-store.md` §6.3, §6.7);
//! - `register <size> <root>`: the head of the project's admission register
//!   (decision 0379) its actor was judged against -- who may sign is the
//!   register's alone -- so that a later change of rights neither voids nor
//!   forges it (decision 0349 as amended on 2026-12-27).
//!
//! **The bodies** this crate types, each a line a field in this order:
//!
//! | Kind | Fields |
//! | --- | --- |
//! | `version` | `parent` (a version's digest, or `none`), `tree`, `message` |
//! | `publish` | `version`, `plan` |
//! | `incident.close` | `why`, a sentence, first; then the incident's fields |
//!
//! The other kinds' fields, and an incident's beyond `why`, are another
//! row's to type (the incidents' roadmap M4.42's), and are read as the
//! form's fields until then.
//!
//! An administrator is named by no field: the signatures name their keys,
//! which the register names by person, never by their name -- **no
//! personal data in a statement** (research `project-store.md` §6.10).
//!
//! Every entry is written in one way: what is read is written again and
//! compared, so that no two spellings of one act are two entries.

use std::str::FromStr;

use atomos_ledger::hash::{self, Hash};
use atomos_statement::{Digest, Field, Malformed, Statement};
use atomos_vault::administrator::Day;

use crate::kind::{Kind, LEDGER};

/// The longest value of an entry's field, in bytes: a digest, a log's
/// head, a day, a line of why -- below the form's own bound, which holds a
/// register's act's longer parts (`atomos_statement::LONGEST_VALUE`).
pub const LONGEST_VALUE: usize = 1024;

/// A log's head an entry names: the size of the log, and the root of its
/// tree -- the ledger's its actor saw, or the register's its actor was
/// judged against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// How many entries it held.
    pub size: u64,
    /// The root of their tree (RFC 9162, section 2.1.1).
    pub root: Hash,
}

impl Seen {
    /// The empty log's: no entry, the empty tree's root.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            size: 0,
            root: hash::EMPTY,
        }
    }

    /// It as its field writes it: the size, a space and the root in
    /// lower-case hexadecimal.
    fn written(self) -> String {
        format!("{} {}", self.size, atomos_hexadecimal::encode(self.root))
    }
}

/// The fields of an entry after its envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// `version`: a proposal after its parent.
    Version {
        /// The version it follows, by its entry's digest: none for the
        /// first.
        parent: Option<Digest>,
        /// The tree of its files (roadmap M9.38).
        tree: Digest,
        /// What it changes, in a line, as its author says it.
        message: String,
    },
    /// `publish`: a version published, by its actor alone
    /// (D-20261227-1912).
    Publish {
        /// The version, by its entry's digest.
        version: Digest,
        /// The plan's digest (Q-358), the one its publisher signs.
        plan: Digest,
    },
    /// The fields of a kind another row types (decision 0349), as
    /// the form reads them: an incident closed has its `why` first.
    Fields {
        /// The kind.
        kind: Kind,
        /// Its fields after the envelope.
        fields: Vec<Field>,
    },
}

impl Body {
    /// The kind it is the body of.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        match self {
            Self::Version { .. } => Kind::Version,
            Self::Publish { .. } => Kind::Publish,
            Self::Fields { kind, .. } => *kind,
        }
    }
}

/// An entry: its envelope and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The day its actor signed on.
    pub day: Day,
    /// The checkpoint of the ledger its actor saw.
    pub after: Seen,
    /// The head of the admission register its actor was judged against.
    pub register: Seen,
    /// Its kind's fields.
    pub body: Body,
}

atomos_error::error! {
    /// Why a statement is no entry of the project ledger.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A statement of another ledger.
        #[error("the statement is of the ledger {ledger:?}, not the project's ({LEDGER:?})")]
        Ledger {
            /// The ledger its namespace names.
            ledger: String,
        },
        /// A kind the catalogue does not hold.
        #[error("{word:?} is no kind of act the project ledger records")]
        Kind {
            /// The kind its namespace names.
            word: String,
        },
        /// A field that is not the one its kind writes there.
        #[error("field {place} of the entry is {found}, where its kind writes `{expected}`")]
        Order {
            /// Its place among the fields, from one.
            place: usize,
            /// What the kind writes there.
            expected: &'static str,
            /// What is there: a key, or nothing.
            found: String,
        },
        /// A value its field does not hold.
        #[error("the entry's `{key}` is {value:?}, and holds {holds}")]
        Value {
            /// The field.
            key: &'static str,
            /// What it says.
            value: String,
            /// What it holds.
            holds: &'static str,
        },
        /// A value longer than a field of the project ledger holds.
        #[error(
            "the entry's `{key}` is {length} bytes, and a field of the ledger holds at most \
             {LONGEST_VALUE}"
        )]
        Long {
            /// The field.
            key: String,
            /// How long its value is.
            length: usize,
        },
        /// A value no statement of the form holds.
        #[error("the entry is no statement of the one form")]
        Form(#[source] Malformed),
        /// A statement that reads, and is not written in the one way its
        /// entry is.
        #[error("the entry is not written in its one way: `{key}` is written {written:?}")]
        Spelling {
            /// The first field that differs.
            key: String,
            /// How it is written.
            written: String,
        },
    }
}

/// The fields of a statement, read one after another in the order a kind
/// writes them.
struct Cursor<'a> {
    fields: &'a [Field],
    place: usize,
}

impl<'a> Cursor<'a> {
    /// The value of the next field, which must be `key`'s.
    fn next(&mut self, key: &'static str) -> Result<&'a str, Error> {
        self.field(key).map(Field::value)
    }

    /// The next field, which must be `key`'s.
    fn field(&mut self, key: &'static str) -> Result<&'a Field, Error> {
        match self.fields.get(self.place) {
            Some(field) if field.key() == key => {
                self.place += 1;
                Ok(field)
            }
            other => Err(Error::Order {
                place: self.place + 1,
                expected: key,
                found: other.map_or_else(
                    || "nothing".to_owned(),
                    |field| format!("`{}`", field.key()),
                ),
            }),
        }
    }

    /// The fields not yet read.
    fn rest(&mut self) -> &'a [Field] {
        let rest = &self.fields[self.place..];
        self.place = self.fields.len();
        rest
    }

    /// Nothing more: a field left over is refused.
    fn end(&self) -> Result<(), Error> {
        match self.fields.get(self.place) {
            None => Ok(()),
            Some(field) => Err(Error::Order {
                place: self.place + 1,
                expected: "the entry's end",
                found: format!("`{}`", field.key()),
            }),
        }
    }
}

/// `value` read as `T`, or refused as what `key` does not hold.
fn value<T: FromStr>(key: &'static str, value: &str, holds: &'static str) -> Result<T, Error> {
    value.parse().map_err(|_| Error::Value {
        key,
        value: value.to_owned(),
        holds,
    })
}

/// A digest's field.
fn digest(key: &'static str, written: &str) -> Result<Digest, Error> {
    value(
        key,
        written,
        "a digest, `sha512:` and 128 hexadecimal digits",
    )
}

/// A log head's field, `after` or `register`: a size, a space and the root
/// in lower-case hexadecimal.
fn seen(key: &'static str, written: &str) -> Result<Seen, Error> {
    let refused = || Error::Value {
        key,
        value: written.to_owned(),
        holds: "a log's size and its root in 64 hexadecimal digits",
    };
    let (size, root) = written.split_once(' ').ok_or_else(refused)?;
    let size = size.parse().map_err(|_| refused())?;
    // Either case: a root written in upper case is read, and refused after
    // as a spelling other than the one way it is written, by its field.
    let root = atomos_hexadecimal::decode_either_case(root).map_err(|_| refused())?;
    Ok(Seen { size, root })
}

/// A field this crate writes, within the ledger's bound of a value.
fn field(key: &str, value: &str) -> Result<Field, Error> {
    if value.len() > LONGEST_VALUE {
        return Err(Error::Long {
            key: key.to_owned(),
            length: value.len(),
        });
    }
    Field::new(key, value).map_err(Error::Form)
}

impl Entry {
    /// Its kind.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.body.kind()
    }

    /// The statement it is: its kind's namespace, its envelope and its
    /// body, each in the one way it is written.
    ///
    /// # Errors
    ///
    /// [`Error::Long`] for a value longer than [`LONGEST_VALUE`], and
    /// [`Error::Form`] for one no statement holds: a message that is not
    /// printable ASCII.
    pub fn statement(&self) -> Result<Statement, Error> {
        let mut fields = vec![
            field("day", &self.day.to_string())?,
            field("after", &self.after.written())?,
            field("register", &self.register.written())?,
        ];
        match &self.body {
            Body::Version {
                parent,
                tree,
                message,
            } => {
                let parent = parent
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), ToString::to_string);
                fields.push(field("parent", &parent)?);
                fields.push(field("tree", &tree.to_string())?);
                fields.push(field("message", message)?);
            }
            Body::Publish { version, plan } => {
                fields.push(field("version", &version.to_string())?);
                fields.push(field("plan", &plan.to_string())?);
            }
            Body::Fields { fields: rest, .. } => {
                for each in rest {
                    fields.push(field(each.key(), each.value())?);
                }
            }
        }
        Ok(Statement::new(
            self.kind().namespace().map_err(Error::Form)?,
            fields,
        ))
    }

    /// The entry `statement` is.
    ///
    /// # Errors
    ///
    /// [`Error::Ledger`] and [`Error::Kind`] for a namespace that is no
    /// kind of this ledger's, [`Error::Long`] for a value longer than
    /// [`LONGEST_VALUE`], [`Error::Order`] for a field out of its
    /// kind's order, [`Error::Value`] for a value its field does not hold,
    /// and [`Error::Spelling`] for an entry written in another way than its
    /// one.
    pub fn read(statement: &Statement) -> Result<Self, Error> {
        let namespace = statement.namespace();
        if namespace.ledger() != LEDGER {
            return Err(Error::Ledger {
                ledger: namespace.ledger().to_owned(),
            });
        }
        let kind = Kind::read(namespace.kind()).ok_or_else(|| Error::Kind {
            word: namespace.kind().to_owned(),
        })?;
        if let Some(long) = statement
            .fields()
            .iter()
            .find(|field| field.value().len() > LONGEST_VALUE)
        {
            return Err(Error::Long {
                key: long.key().to_owned(),
                length: long.value().len(),
            });
        }
        let mut cursor = Cursor {
            fields: statement.fields(),
            place: 0,
        };
        let signed_on = value("day", cursor.next("day")?, "a day, YYYY-MM-DD")?;
        let after = seen("after", cursor.next("after")?)?;
        let register = seen("register", cursor.next("register")?)?;
        let body = match kind {
            Kind::Version => Body::Version {
                parent: match cursor.next("parent")? {
                    "none" => None,
                    written => Some(digest("parent", written)?),
                },
                tree: digest("tree", cursor.next("tree")?)?,
                message: cursor.next("message")?.to_owned(),
            },
            Kind::Publish => Body::Publish {
                version: digest("version", cursor.next("version")?)?,
                plan: digest("plan", cursor.next("plan")?)?,
            },
            // One owner closes an incident by a sentence why, which every
            // other administrator is told (D-20261227-1912).
            Kind::IncidentClose => {
                let mut fields = vec![cursor.field("why")?.clone()];
                fields.extend_from_slice(cursor.rest());
                Body::Fields { kind, fields }
            }
            Kind::VaultWrite
            | Kind::IncidentOpen
            | Kind::IncidentRecord
            | Kind::LockRaise
            | Kind::Erase => Body::Fields {
                kind,
                fields: cursor.rest().to_vec(),
            },
        };
        cursor.end()?;
        let entry = Self {
            day: signed_on,
            after,
            register,
            body,
        };
        spelled(&entry, statement)?;
        Ok(entry)
    }
}

/// `entry`, read from `statement`, held to being written as `statement` is:
/// the first field written otherwise is named.
fn spelled(entry: &Entry, statement: &Statement) -> Result<(), Error> {
    let again = entry.statement().ok();
    if again.as_ref() == Some(statement) {
        return Ok(());
    }
    let written = again.as_ref().map_or(&[][..], Statement::fields);
    let field = statement
        .fields()
        .iter()
        .enumerate()
        .find(|(place, field)| written.get(*place) != Some(*field))
        .map(|(_, field)| field);
    Err(Error::Spelling {
        key: field.map_or_else(String::new, |field| field.key().to_owned()),
        written: field.map_or_else(String::new, |field| field.value().to_owned()),
    })
}

#[cfg(test)]
mod tests {
    use atomos_statement::{Field, Namespace, Statement};

    use super::{Body, Entry, Error, Seen};
    use crate::kind::{Kind, LEDGER};

    /// The empty log's head, as a field writes it.
    const EMPTY: &str = "0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// A digest's field value.
    const DIGEST: &str = "sha512:00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

    /// The statement of `kind` with `fields` read as an entry.
    fn statement(kind: &str, fields: &[(&str, &str)]) -> Result<Entry, Error> {
        let namespace = Namespace::new(LEDGER, kind).expect("a namespace");
        let fields = fields
            .iter()
            .map(|(key, value)| Field::new(key, value).expect("a field"))
            .collect();
        Entry::read(&Statement::new(namespace, fields))
    }

    /// The entry the statement of `kind` with `fields` after an envelope of
    /// a day and two empty heads is read as.
    fn read(kind: &str, fields: &[(&str, &str)]) -> Result<Entry, Error> {
        let mut all = vec![("day", "2026-12-24"), ("after", EMPTY), ("register", EMPTY)];
        all.extend_from_slice(fields);
        statement(kind, &all)
    }

    /// What `read` refused.
    fn refused(kind: &str, fields: &[(&str, &str)]) -> Error {
        read(kind, fields).expect_err("refused")
    }

    #[test]
    fn every_typed_body_reads_back_from_the_statement_it_writes() {
        // Technique: round trip over each body this crate types and a kind
        // it reads as the form's fields; oracle: decision 0349 -- one way
        // of writing, the envelope first.
        let digest = DIGEST.parse().expect("a digest");
        for body in [
            Body::Version {
                parent: None,
                tree: digest,
                message: "the first".to_owned(),
            },
            Body::Version {
                parent: Some(digest),
                tree: digest,
                message: "a second".to_owned(),
            },
            Body::Publish {
                version: digest,
                plan: digest,
            },
            Body::Fields {
                kind: Kind::Erase,
                fields: vec![Field::new("body", DIGEST).expect("a field")],
            },
            Body::Fields {
                kind: Kind::IncidentClose,
                fields: vec![
                    Field::new("why", "the key was found again").expect("a field"),
                    Field::new("incident", DIGEST).expect("a field"),
                ],
            },
        ] {
            let entry = Entry {
                day: "2026-12-27".parse().expect("a day"),
                after: Seen::empty(),
                register: Seen {
                    size: 3,
                    root: [7; 32],
                },
                body,
            };
            let statement = entry.statement().expect("a statement");
            assert_eq!(statement.fields()[2].key(), "register");
            assert_eq!(Entry::read(&statement).expect("it reads"), entry);
        }
    }

    #[test]
    fn a_value_longer_than_the_ledger_holds_is_neither_written_nor_read() {
        // Technique: boundary values at the ledger's bound of a value;
        // oracle: decision 0349 as amended by onestatement -- the form holds
        // a register's longer parts, and an entry of the project ledger
        // keeps the bound of 1,024 bytes it had, refused when it is written
        // and when it is read.
        let longest = "m".repeat(super::LONGEST_VALUE);
        assert!(
            read(
                "version",
                &[("parent", "none"), ("tree", DIGEST), ("message", &longest)]
            )
            .is_ok()
        );
        let long = format!("{longest}m");
        assert_eq!(
            refused(
                "version",
                &[("parent", "none"), ("tree", DIGEST), ("message", &long)]
            ),
            Error::Long {
                key: "message".to_owned(),
                length: super::LONGEST_VALUE + 1
            }
        );
        let entry = Entry {
            day: "2026-12-27".parse().expect("a day"),
            after: Seen::empty(),
            register: Seen::empty(),
            body: Body::Version {
                parent: None,
                tree: DIGEST.parse().expect("a digest"),
                message: long,
            },
        };
        let error = entry.statement().expect_err("too long");
        assert_eq!(
            error.to_string(),
            "the entry's `message` is 1025 bytes, and a field of the ledger holds at most 1024"
        );
        let unprintable = Entry {
            body: Body::Version {
                parent: None,
                tree: DIGEST.parse().expect("a digest"),
                message: "tab\there".to_owned(),
            },
            ..entry
        };
        assert!(matches!(
            unprintable.statement(),
            Err(Error::Form(atomos_statement::Malformed::Value { .. }))
        ));
    }

    #[test]
    fn a_kind_outside_the_catalogue_or_another_ledger_is_no_entry() {
        // Technique: equivalence classes (an unknown kind, another ledger);
        // oracle: decision 0349 -- the kinds are one closed catalogue of
        // the ledger `atomos-project`.
        assert_eq!(
            refused("admin.admit", &[]),
            Error::Kind {
                word: "admin.admit".to_owned()
            }
        );
        let namespace = Namespace::new("atomos-other", "version").expect("a namespace");
        assert_eq!(
            Entry::read(&Statement::new(namespace, Vec::new())).expect_err("refused"),
            Error::Ledger {
                ledger: "atomos-other".to_owned()
            }
        );
    }

    #[test]
    fn a_field_missing_misplaced_or_left_over_is_named_with_its_place() {
        // Technique: equivalence partitioning of the order; oracle:
        // decision 0349 -- each kind writes its fields in one order, the
        // envelope's three first.
        assert_eq!(
            refused("publish", &[]),
            Error::Order {
                place: 4,
                expected: "version",
                found: "nothing".to_owned()
            }
        );
        assert_eq!(
            refused("publish", &[("plan", DIGEST)]),
            Error::Order {
                place: 4,
                expected: "version",
                found: "`plan`".to_owned()
            }
        );
        assert_eq!(
            refused(
                "publish",
                &[("version", DIGEST), ("plan", DIGEST), ("approval", DIGEST)]
            ),
            Error::Order {
                place: 6,
                expected: "the entry's end",
                found: "`approval`".to_owned()
            }
        );
        // An incident is closed with its sentence why first
        // (D-20261227-1912).
        assert_eq!(
            refused("incident.close", &[]),
            Error::Order {
                place: 4,
                expected: "why",
                found: "nothing".to_owned()
            }
        );
        assert_eq!(
            refused("incident.close", &[("incident", DIGEST), ("why", "found")]),
            Error::Order {
                place: 4,
                expected: "why",
                found: "`incident`".to_owned()
            }
        );
        assert_eq!(
            statement("incident.open", &[("day", "2026-12-24"), ("after", EMPTY)])
                .expect_err("no register"),
            Error::Order {
                place: 3,
                expected: "register",
                found: "nothing".to_owned()
            }
        );
    }

    #[test]
    fn a_value_its_field_does_not_hold_is_named_with_what_it_holds() {
        // Technique: equivalence partitioning, one invalid class per
        // field's reader; oracle: decision 0349's fields.
        let envelope = |day: &'static str, after: &'static str, register: &'static str| {
            statement(
                "incident.open",
                &[("day", day), ("after", after), ("register", register)],
            )
        };
        let cases: [(Result<Entry, Error>, &str, &str); 8] = [
            (envelope("2026-13-40", EMPTY, EMPTY), "day", "2026-13-40"),
            (envelope("2026-12-24", "0", EMPTY), "after", "0"),
            (envelope("2026-12-24", "zero 00", EMPTY), "after", "zero 00"),
            (envelope("2026-12-24", EMPTY, "0 00"), "register", "0 00"),
            (envelope("2026-12-24", EMPTY, "-1 00"), "register", "-1 00"),
            (
                read("publish", &[("version", "none"), ("plan", DIGEST)]),
                "version",
                "none",
            ),
            (
                read(
                    "version",
                    &[("parent", "sha512:00"), ("tree", DIGEST), ("message", "m")],
                ),
                "parent",
                "sha512:00",
            ),
            (
                read("publish", &[("version", DIGEST), ("plan", "a plan")]),
                "plan",
                "a plan",
            ),
        ];
        for (result, key, value) in cases {
            match result {
                Err(Error::Value {
                    key: found,
                    value: written,
                    ..
                }) => assert_eq!((found, written.as_str()), (key, value)),
                other => panic!("{key} {value:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn an_entry_written_otherwise_than_its_one_way_names_the_first_field_that_differs() {
        // Technique: equivalence class (a value read and written back
        // otherwise); oracle: decision 0349 -- one way of writing.
        let upper = "0 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";
        assert_eq!(
            statement(
                "incident.open",
                &[("day", "2026-12-24"), ("after", EMPTY), ("register", upper)]
            )
            .expect_err("refused"),
            Error::Spelling {
                key: "register".to_owned(),
                written: upper.to_owned()
            }
        );
        let entry = read("incident.open", &[]).expect("an incident");
        assert_eq!(entry.kind(), Kind::IncidentOpen);
    }
}
