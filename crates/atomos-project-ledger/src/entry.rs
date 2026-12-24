// SPDX-License-Identifier: Apache-2.0

//! An entry of the project ledger: a statement of the one form
//! (`atomos-statement`) in the namespace of its [`Kind`], its fields the
//! envelope every kind has and the body of its own.
//!
//! **The envelope**, first in every entry:
//!
//! - `day <YYYY-MM-DD>`: the day its signers signed on, each key held to
//!   the days it signs on (decision 0060);
//! - `after <size> <root>`: the checkpoint of the ledger its actor saw --
//!   the size and the root of the tree, in hexadecimal -- which must be a
//!   prefix of the ledger it is appended to. So an entry made on one ledger
//!   is none of another, one made on a fork is refused where the fork shows,
//!   and an approval proves which entries its approver saw (research
//!   `project-store.md` §6.3, §6.7).
//!
//! **The bodies** this crate types, each a line a field in this order:
//!
//! | Kind | Fields |
//! | --- | --- |
//! | `version` | `parent` (a version's digest, or `none`), `tree` |
//! | `approval` | `version`, `plan` |
//! | `publish` | `version`, `plan`, an `approval` for each approval it carries |
//! | `admin.admit` | `key`, `created`, `expires`, `person`, `external`, a `right` for each grant |
//! | `admin.renew` | `administrator`, `key`, `created`, `expires` |
//! | `admin.remove` | `administrator` |
//! | `admin.grant` | `administrator`, `external`, a `right` for each grant |
//! | `recovery.key` | `key`, `created` |
//! | `recovery.acknowledgement` | `entry`, `because` |
//!
//! An administrator is named by the digest of the entry that admitted them,
//! never by their name: **no personal data in a statement** (research
//! `project-store.md` §6.10). Their name and mail are a body encrypted
//! apart and named by its digest, `person`, which erasure removes while
//! the entry stays (roadmap M9.43, M9.44).
//!
//! Every entry is written in one way: what is read is written again and
//! compared, so that no two spellings of one act are two entries.

use std::str::FromStr;

use atomos_ledger::hash::{self, Hash};
use atomos_statement::{Digest, Field, Malformed, Statement};
use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};
use atomos_vault::administrator::{Day, PublicKey};

use crate::kind::{Kind, LEDGER};

/// A checkpoint its actor saw: the size of the ledger, and the root of its
/// tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// How many entries it held.
    pub size: u64,
    /// The root of their tree (RFC 9162, section 2.1.1).
    pub root: Hash,
}

impl Seen {
    /// The empty ledger's: no entry, the empty tree's root.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            size: 0,
            root: hash::EMPTY,
        }
    }
}

/// A key, and the days it signs on (decision 0060).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keyed {
    /// The key.
    pub key: PublicKey,
    /// The day it was made: it signs from then.
    pub created: Day,
    /// The day it expires: it signs until the day before.
    pub expires: Day,
}

/// What an appointment grants, beside the person (decision 0096).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appointed {
    /// Whether the person is no member of the organisation's staff.
    pub external: bool,
    /// The rights, and where.
    pub grants: Grants,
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
    /// `approval`: a version and its plan approved.
    Approval {
        /// The version, by its entry's digest.
        version: Digest,
        /// The plan's digest (Q-358).
        plan: Digest,
    },
    /// `publish`: a version published with its approvals.
    Publish {
        /// The version, by its entry's digest.
        version: Digest,
        /// The plan's digest, the one its approvals signed.
        plan: Digest,
        /// The approvals it carries, by their entries' digests.
        approvals: Vec<Digest>,
    },
    /// `admin.admit`: an administrator admitted.
    Admission {
        /// Their key and its days.
        key: Keyed,
        /// Their name and mail, encrypted apart, by its digest.
        person: Digest,
        /// What they are appointed to.
        appointed: Appointed,
    },
    /// `admin.renew`: an administrator's key renewed by the key before.
    Renewal {
        /// The administrator, by their admission's digest.
        administrator: Digest,
        /// The key after, and its days.
        key: Keyed,
    },
    /// `admin.remove`: an administrator removed.
    Removal {
        /// The administrator, by their admission's digest.
        administrator: Digest,
    },
    /// `admin.grant`: an administrator appointed anew.
    Grant {
        /// The administrator, by their admission's digest.
        administrator: Digest,
        /// What they are appointed to from now on.
        appointed: Appointed,
    },
    /// `recovery.key`: the project's recovery key, vouched for or replaced.
    RecoveryKey {
        /// Its public half.
        key: PublicKey,
        /// The day it was made.
        created: Day,
    },
    /// `recovery.acknowledgement`: a use of the recovery key acknowledged.
    RecoveryAcknowledgement {
        /// The entry the recovery key signed, by its digest.
        entry: Digest,
        /// Why the use was right, in a sentence.
        because: String,
    },
    /// The fields of a kind another row types (decision 0349), as
    /// the form reads them.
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
            Self::Approval { .. } => Kind::Approval,
            Self::Publish { .. } => Kind::Publish,
            Self::Admission { .. } => Kind::Admission,
            Self::Renewal { .. } => Kind::Renewal,
            Self::Removal { .. } => Kind::Removal,
            Self::Grant { .. } => Kind::Grant,
            Self::RecoveryKey { .. } => Kind::RecoveryKey,
            Self::RecoveryAcknowledgement { .. } => Kind::RecoveryAcknowledgement,
            Self::Fields { kind, .. } => *kind,
        }
    }

    /// The administrator it is about, where it names one.
    #[must_use]
    pub const fn administrator(&self) -> Option<&Digest> {
        match self {
            Self::Renewal { administrator, .. }
            | Self::Removal { administrator }
            | Self::Grant { administrator, .. } => Some(administrator),
            _ => None,
        }
    }
}

/// An entry: its envelope and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The day its signers signed on.
    pub day: Day,
    /// The checkpoint its actor saw.
    pub after: Seen,
    /// Its kind's fields.
    pub body: Body,
}

/// Why a statement is no entry of the project ledger.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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

/// The fields of a statement, read one after another in the order a kind
/// writes them.
struct Cursor<'a> {
    fields: &'a [Field],
    place: usize,
}

impl<'a> Cursor<'a> {
    /// The value of the next field, which must be `key`'s.
    fn next(&mut self, key: &'static str) -> Result<&'a str, Error> {
        match self.fields.get(self.place) {
            Some(field) if field.key() == key => {
                self.place += 1;
                Ok(field.value())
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

    /// The values of every next field of `key`, in order: none or more.
    fn every(&mut self, key: &'static str) -> Vec<&'a str> {
        let mut values = Vec::new();
        while let Some(field) = self
            .fields
            .get(self.place)
            .filter(|field| field.key() == key)
        {
            values.push(field.value());
            self.place += 1;
        }
        values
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

/// A day's field.
fn day(key: &'static str, written: &str) -> Result<Day, Error> {
    value(key, written, "a day, YYYY-MM-DD")
}

/// A key's field.
fn key(written: &str) -> Result<PublicKey, Error> {
    PublicKey::read(written).map_err(|_| Error::Value {
        key: "key",
        value: written.to_owned(),
        holds: "an administrator's key, `ssh-ed25519` and its base64",
    })
}

/// `external`'s field.
fn external(written: &str) -> Result<bool, Error> {
    match written {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(Error::Value {
            key: "external",
            value: written.to_owned(),
            holds: "`yes` or `no`",
        }),
    }
}

/// The grants of `right` fields: each a right of the catalogue, then
/// nothing for the project, or `machines` or `sites` and their names --
/// held to the catalogue's rules (decision 0096).
fn grants(written: &[&str]) -> Result<Grants, Error> {
    let refused = |value: &str, holds| Error::Value {
        key: "right",
        value: value.to_owned(),
        holds,
    };
    let mut granted = Vec::with_capacity(written.len());
    for value in written {
        let mut words = value.split(' ');
        let right = words
            .next()
            .and_then(Right::read)
            .ok_or_else(|| refused(value, "a right of the catalogue, then where"))?;
        let names = |words: std::str::Split<'_, char>| words.map(str::to_owned).collect();
        let scope = match words.next() {
            None => Scope::Project,
            Some("machines") => Scope::Machines(names(words)),
            Some("sites") => Scope::Sites(names(words)),
            Some(_) => {
                return Err(refused(
                    value,
                    "nothing, `machines` or `sites` after the right",
                ));
            }
        };
        granted.push(Grant { right, scope });
    }
    Grants::new(granted).map_err(|why| {
        refused(
            written.get(why.index()).copied().unwrap_or_default(),
            "a grant decision 0096's catalogue takes",
        )
    })
}

/// An appointment's fields: `external`, then a `right` each.
fn appointed(cursor: &mut Cursor<'_>) -> Result<Appointed, Error> {
    let external = external(cursor.next("external")?)?;
    let mut rights = vec![cursor.next("right")?];
    rights.extend(cursor.every("right"));
    let grants = grants(&rights)?;
    Ok(Appointed { external, grants })
}

/// A key's fields: `key`, `created` and `expires`.
fn keyed(cursor: &mut Cursor<'_>) -> Result<Keyed, Error> {
    Ok(Keyed {
        key: key(cursor.next("key")?)?,
        created: day("created", cursor.next("created")?)?,
        expires: day("expires", cursor.next("expires")?)?,
    })
}

/// `after`'s field: a size, a space and the root in lower-case hexadecimal.
fn seen(written: &str) -> Result<Seen, Error> {
    let refused = || Error::Value {
        key: "after",
        value: written.to_owned(),
        holds: "a ledger's size and its root in 64 hexadecimal digits",
    };
    let (size, root) = written.split_once(' ').ok_or_else(refused)?;
    let size = size.parse().map_err(|_| refused())?;
    let mut bytes = [0; hash::SIZE];
    hex::decode_to_slice(root, &mut bytes).map_err(|_| refused())?;
    Ok(Seen { size, root: bytes })
}

/// A field this crate writes: its values are its own, and always a field's.
fn field(key: &str, value: &str) -> Result<Field, Malformed> {
    Field::new(key, value)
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
    /// [`Malformed`] for a value no statement holds: a reason that is not
    /// printable ASCII, or longer than a field is.
    pub fn statement(&self) -> Result<Statement, Malformed> {
        let mut fields = vec![
            field("day", &self.day.to_string())?,
            field(
                "after",
                &format!("{} {}", self.after.size, hex::encode(self.after.root)),
            )?,
        ];
        let rights = |grants: &Grants| -> Result<Vec<Field>, Malformed> {
            grants
                .said()
                .lines()
                .map(|line| field("right", line.strip_prefix("right: ").unwrap_or(line)))
                .collect()
        };
        let keyed = |keyed: &Keyed| -> Result<Vec<Field>, Malformed> {
            Ok(vec![
                field("key", &keyed.key.to_string())?,
                field("created", &keyed.created.to_string())?,
                field("expires", &keyed.expires.to_string())?,
            ])
        };
        let yes = |external: bool| if external { "yes" } else { "no" };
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
            Body::Approval { version, plan } => {
                fields.push(field("version", &version.to_string())?);
                fields.push(field("plan", &plan.to_string())?);
            }
            Body::Publish {
                version,
                plan,
                approvals,
            } => {
                fields.push(field("version", &version.to_string())?);
                fields.push(field("plan", &plan.to_string())?);
                for approval in approvals {
                    fields.push(field("approval", &approval.to_string())?);
                }
            }
            Body::Admission {
                key,
                person,
                appointed,
            } => {
                fields.extend(keyed(key)?);
                fields.push(field("person", &person.to_string())?);
                fields.push(field("external", yes(appointed.external))?);
                fields.extend(rights(&appointed.grants)?);
            }
            Body::Renewal { administrator, key } => {
                fields.push(field("administrator", &administrator.to_string())?);
                fields.extend(keyed(key)?);
            }
            Body::Removal { administrator } => {
                fields.push(field("administrator", &administrator.to_string())?);
            }
            Body::Grant {
                administrator,
                appointed,
            } => {
                fields.push(field("administrator", &administrator.to_string())?);
                fields.push(field("external", yes(appointed.external))?);
                fields.extend(rights(&appointed.grants)?);
            }
            Body::RecoveryKey { key, created } => {
                fields.push(field("key", &key.to_string())?);
                fields.push(field("created", &created.to_string())?);
            }
            Body::RecoveryAcknowledgement { entry, because } => {
                fields.push(field("entry", &entry.to_string())?);
                fields.push(field("because", because)?);
            }
            Body::Fields { fields: rest, .. } => fields.extend(rest.iter().cloned()),
        }
        Ok(Statement::new(self.kind().namespace()?, fields))
    }

    /// The entry `statement` is.
    ///
    /// # Errors
    ///
    /// [`Error::Ledger`] and [`Error::Kind`] for a namespace that is no
    /// kind of this ledger's, [`Error::Order`] for a field out of its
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
        let mut cursor = Cursor {
            fields: statement.fields(),
            place: 0,
        };
        let signed_on = day("day", cursor.next("day")?)?;
        let after = seen(cursor.next("after")?)?;
        let body = match kind {
            Kind::Version => Body::Version {
                parent: match cursor.next("parent")? {
                    "none" => None,
                    written => Some(digest("parent", written)?),
                },
                tree: digest("tree", cursor.next("tree")?)?,
                message: cursor.next("message")?.to_owned(),
            },
            Kind::Approval => Body::Approval {
                version: digest("version", cursor.next("version")?)?,
                plan: digest("plan", cursor.next("plan")?)?,
            },
            Kind::Publish => Body::Publish {
                version: digest("version", cursor.next("version")?)?,
                plan: digest("plan", cursor.next("plan")?)?,
                approvals: cursor
                    .every("approval")
                    .into_iter()
                    .map(|written| digest("approval", written))
                    .collect::<Result<_, _>>()?,
            },
            Kind::Admission => Body::Admission {
                key: keyed(&mut cursor)?,
                person: digest("person", cursor.next("person")?)?,
                appointed: appointed(&mut cursor)?,
            },
            Kind::Renewal => Body::Renewal {
                administrator: digest("administrator", cursor.next("administrator")?)?,
                key: keyed(&mut cursor)?,
            },
            Kind::Removal => Body::Removal {
                administrator: digest("administrator", cursor.next("administrator")?)?,
            },
            Kind::Grant => Body::Grant {
                administrator: digest("administrator", cursor.next("administrator")?)?,
                appointed: appointed(&mut cursor)?,
            },
            Kind::RecoveryKey => Body::RecoveryKey {
                key: key(cursor.next("key")?)?,
                created: day("created", cursor.next("created")?)?,
            },
            Kind::RecoveryAcknowledgement => Body::RecoveryAcknowledgement {
                entry: digest("entry", cursor.next("entry")?)?,
                because: cursor.next("because")?.to_owned(),
            },
            Kind::VaultWrite
            | Kind::DirectoryAdmission
            | Kind::DirectoryRevocation
            | Kind::DirectoryName
            | Kind::DirectoryNetwork
            | Kind::IncidentOpen
            | Kind::IncidentRecord
            | Kind::IncidentAcknowledgement
            | Kind::IncidentClose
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

    use super::{Entry, Error};
    use crate::kind::{Kind, LEDGER};

    /// The envelope every entry here opens with: a day and the empty
    /// ledger's checkpoint.
    const ENVELOPE: [(&str, &str); 2] = [
        ("day", "2026-12-24"),
        (
            "after",
            "0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
    ];

    /// A digest's field value.
    const DIGEST: &str = "sha512:00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

    /// The entry the statement of `kind` with `fields` after the envelope
    /// is read as.
    fn read(kind: &str, fields: &[(&str, &str)]) -> Result<Entry, Error> {
        let namespace = Namespace::new(LEDGER, kind).expect("a namespace");
        let fields = ENVELOPE
            .iter()
            .chain(fields)
            .map(|(key, value)| Field::new(key, value).expect("a field"))
            .collect();
        Entry::read(&Statement::new(namespace, fields))
    }

    /// What `read` refused.
    fn refused(kind: &str, fields: &[(&str, &str)]) -> Error {
        read(kind, fields).expect_err("refused")
    }

    #[test]
    fn a_kind_outside_the_catalogue_is_no_entry() {
        // Technique: equivalence class (an unknown kind); oracle: decision
        // 0349 -- the kinds are one closed catalogue.
        assert_eq!(
            refused("admin.promote", &[]),
            Error::Kind {
                word: "admin.promote".to_owned()
            }
        );
    }

    #[test]
    fn a_field_missing_misplaced_or_left_over_is_named_with_its_place() {
        // Technique: equivalence partitioning of the order; oracle:
        // decision 0349 -- each kind writes its fields in one order.
        assert_eq!(
            refused("admin.remove", &[]),
            Error::Order {
                place: 3,
                expected: "administrator",
                found: "nothing".to_owned()
            }
        );
        assert_eq!(
            refused("admin.remove", &[("person", DIGEST)]),
            Error::Order {
                place: 3,
                expected: "administrator",
                found: "`person`".to_owned()
            }
        );
        assert_eq!(
            refused(
                "admin.remove",
                &[("administrator", DIGEST), ("person", DIGEST)]
            ),
            Error::Order {
                place: 4,
                expected: "the entry's end",
                found: "`person`".to_owned()
            }
        );
    }

    #[test]
    fn a_value_its_field_does_not_hold_is_named_with_what_it_holds() {
        // Technique: equivalence partitioning, one invalid class per
        // field's reader; oracle: decision 0349's fields and decision
        // 0096's catalogue of rights.
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIhErS580S9wQIqNcfPAqQggMKTe9r+P/dMNyC/paLzV";
        let admission = |external: &str, rights: &[&str]| {
            let mut fields = vec![
                ("key", key),
                ("created", "2026-12-01"),
                ("expires", "2027-12-01"),
                ("person", DIGEST),
                ("external", external),
            ];
            fields.extend(rights.iter().map(|right| ("right", *right)));
            read("admin.admit", &fields)
        };
        admission("no", &["diagnostics sites berlin"]).expect("a right on a site");
        let cases: [(Result<Entry, Error>, &str, &str); 9] = [
            (
                read(
                    "recovery.key",
                    &[("key", "ssh-ed25519"), ("created", "2026-12-01")],
                ),
                "key",
                "ssh-ed25519",
            ),
            (
                read("recovery.key", &[("key", key), ("created", "2026-13-40")]),
                "created",
                "2026-13-40",
            ),
            (admission("maybe", &["full"]), "external", "maybe"),
            (admission("no", &["everything"]), "right", "everything"),
            (
                admission("no", &["diagnostics elsewhere"]),
                "right",
                "diagnostics elsewhere",
            ),
            (admission("no", &["full", "full"]), "right", "full"),
            (
                read(
                    "publish",
                    &[("version", DIGEST), ("plan", DIGEST), ("approval", "none")],
                ),
                "approval",
                "none",
            ),
            (read_after("0"), "after", "0"),
            (read_after("zero 00"), "after", "zero 00"),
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

    /// An incident opened after the checkpoint `after` says.
    fn read_after(after: &str) -> Result<Entry, Error> {
        let namespace = Namespace::new(LEDGER, "incident.open").expect("a namespace");
        let fields = [("day", "2026-12-24"), ("after", after)]
            .iter()
            .map(|(key, value)| Field::new(key, value).expect("a field"))
            .collect();
        Entry::read(&Statement::new(namespace, fields))
    }

    #[test]
    fn an_entry_written_otherwise_than_its_one_way_names_the_first_field_that_differs() {
        // Technique: equivalence class (a value read and written back
        // otherwise); oracle: decision 0349 -- one way of writing.
        let upper = "0 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";
        assert_eq!(
            read_after(upper).expect_err("refused"),
            Error::Spelling {
                key: "after".to_owned(),
                written: upper.to_owned()
            }
        );
    }

    #[test]
    fn only_the_kinds_about_an_administrator_name_one() {
        // Technique: equivalence class; oracle: decision 0349's catalogue
        // -- renewals, removals and grants name the administrator.
        let entry = read("incident.open", &[]).expect("an incident");
        assert_eq!(entry.kind(), Kind::IncidentOpen);
        assert!(entry.body.administrator().is_none());
    }
}
