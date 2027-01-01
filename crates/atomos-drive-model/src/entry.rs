// SPDX-License-Identifier: Apache-2.0

//! An entry of a space's log: a statement of the one form
//! (`atomos-statement`, decision 0349) of the ledger `atomos-drive`, in the
//! namespace of its [`Kind`], its fields the envelope every kind has and the
//! body of its own. Its leaf in the space's log of the one engine
//! (`atomos-ledger`, decision 0307) is the statement and its author device's
//! signature after it, which 40-drivecrypt makes and checks; the model
//! reads the statement alone.
//!
//! **The envelope**, first in every entry and in this order:
//!
//! | Field | Value |
//! | --- | --- |
//! | `space` | the space whose log it is appended to |
//! | `generation` | the space key's generation its author sealed under |
//! | `account` | the person whose device signs it, by her account's number |
//! | `device` | the device that signs it |
//! | `after` | the last checkpoint of the log its author saw |
//!
//! **The bodies**, each a line a field in this order; a node an entry
//! changes, and the folder it names, is written with its base -- the
//! version its author last saw of it -- as `<node> <version>`:
//!
//! | Kind | Fields |
//! | --- | --- |
//! | `create` | `node` (new), `parent` and its base, `name`, `digest`, `form` (`file` or `folder`), and for a file `object` and `size` |
//! | `change` | `node` and its base, `object`, `size` |
//! | `move` | `node` and its base, `parent` (the new one) and its base |
//! | `rename` | `node` and its base, `parent` (its own) and its base, `name`, `digest` |
//! | `delete`, `restore` | `node` and its base |
//! | `member` | `member` (an account), `role` (`read`, `write` or `manage`) |
//! | `rotate` | `excluded` once for each person it excludes, by account in ascending order -- an account alone, or for a person Identity deleted her account and the name of Identity's statement --, `parts` (how many `redigest` entries follow it), then `digest` for each node of its part, by node in ascending order: the node and its name's digest under the new generation's key |
//! | `redigest` | `digest` for each node of its part, as a rotation writes them |
//! | `mount` | `node` (new), `parent` and its base, `name`, `digest`, `target` (the space shown there) |
//!
//! Every entry is written in one way: each value has one spelling and its
//! place, so that what is read is what is written (a property the tests
//! hold over any entry), and no two spellings of one act are two entries.
//!
//! **A rotation is written in parts** ([`Entry::parted`]): every node's new
//! digest is about a hundred bytes, and a ledger's entry holds at most
//! [`LONGEST`] signed, so the digests are spread over the `rotate` and the
//! `redigest` entries after it, each statement within the room its
//! signature leaves.
//! The fields 40-drivecrypt adds -- the wraps of a member or a rotation, a
//! version's key commitment and segment digest, the state map's root --
//! are its to add to these kinds.

use std::collections::BTreeMap;
use std::str::FromStr;

use atomos_statement::{Field, LONGEST, Malformed, Namespace, Statement};

use crate::identifier::{Account, Device, Generation, Node, Seen, Space, Unread, Version, decimal};
use crate::sealed::{NameDigest, Object, SealedName, Testimony};

/// The ledger every entry of a space's log is a statement of.
pub const LEDGER: &str = "atomos-drive";

/// The kinds of entry, each a namespace of the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A file or a folder made.
    Create,
    /// A file's content replaced by a new version.
    Change,
    /// A node moved into another folder.
    Move,
    /// A node named anew in its folder.
    Rename,
    /// A node put in the space's trash, with what lies below it.
    Delete,
    /// A node taken back out of the trash.
    Restore,
    /// A person's role in the space set: a member is taken out only by a
    /// rotation, which renews the key at once.
    Member,
    /// The space's key renewed: a new generation, excluding whom it names.
    Rotate,
    /// A part of a rotation after its first: more of the new generation's
    /// name digests.
    Redigest,
    /// Another space shown at a node of this one.
    Mount,
}

impl Kind {
    /// Every kind, in the order of the variants.
    pub const ALL: [Kind; 10] = [
        Kind::Create,
        Kind::Change,
        Kind::Move,
        Kind::Rename,
        Kind::Delete,
        Kind::Restore,
        Kind::Member,
        Kind::Rotate,
        Kind::Redigest,
        Kind::Mount,
    ];

    /// Its word, the kind in its namespace.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Kind::Create => "create",
            Kind::Change => "change",
            Kind::Move => "move",
            Kind::Rename => "rename",
            Kind::Delete => "delete",
            Kind::Restore => "restore",
            Kind::Member => "member",
            Kind::Rotate => "rotate",
            Kind::Redigest => "redigest",
            Kind::Mount => "mount",
        }
    }
}

impl FromStr for Kind {
    type Err = Unread;

    fn from_str(word: &str) -> Result<Self, Unread> {
        Kind::ALL
            .into_iter()
            .find(|kind| kind.word() == word)
            .ok_or(Unread { holds: "kind" })
    }
}

/// What a member may do in a space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// Read its files.
    Read,
    /// Read and write them: make, change, move, rename, delete and
    /// restore nodes, and mount a space.
    Write,
    /// Write, set others' roles, renew the key, and delete the space's root.
    Manage,
}

impl Role {
    /// Every role, the least first.
    pub const ALL: [Role; 3] = [Role::Read, Role::Write, Role::Manage];

    /// Its word, as a `role` field writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Role::Read => "read",
            Role::Write => "write",
            Role::Manage => "manage",
        }
    }

    /// Whether it writes: [`Role::Write`] or [`Role::Manage`].
    #[must_use]
    pub const fn writes(self) -> bool {
        matches!(self, Role::Write | Role::Manage)
    }
}

/// A node an entry changes or names as a folder, and the version its
/// author last saw of it: its base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Based {
    /// The node.
    pub node: Node,
    /// Its version as the entry's author last saw it.
    pub base: Version,
}

/// A node's name: sealed, and its digest, which the server keeps one name
/// per folder by.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Name {
    /// The name, sealed.
    pub sealed: SealedName,
    /// Its digest.
    pub digest: NameDigest,
}

/// A file's version: its object and its size, padded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Content {
    /// The object its sealed content is stored under.
    pub object: Object,
    /// Its size, padded up to the next of the server's sizes
    /// (40-driveserver2), in bytes.
    pub size: u64,
}

/// What a `create` makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Form {
    /// A file, with its first version.
    File(Content),
    /// A folder.
    Folder,
}

/// The fields of an entry after its envelope.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Body {
    /// `create`: a node made in a folder.
    Create {
        /// The new node.
        node: Node,
        /// The folder it is made in.
        parent: Based,
        /// Its name there.
        name: Name,
        /// A file with its content, or a folder.
        form: Form,
    },
    /// `change`: a file's new version.
    Change {
        /// The file.
        node: Based,
        /// Its new version's content.
        content: Content,
    },
    /// `move`: a node, with what lies below it, into another folder, its
    /// name kept.
    Move {
        /// The node.
        node: Based,
        /// The folder it moves into.
        parent: Based,
    },
    /// `rename`: a node named anew in its own folder.
    Rename {
        /// The node.
        node: Based,
        /// Its folder.
        parent: Based,
        /// Its new name.
        name: Name,
    },
    /// `delete`: a node, with what lies below it, into the trash.
    Delete {
        /// The node.
        node: Based,
    },
    /// `restore`: a node out of the trash, to its folder and name.
    Restore {
        /// The node.
        node: Based,
    },
    /// `member`: a person's role set, a newcomer's or a member's; taking
    /// her out is a rotation's ([`Body::Rotate`]), so that the key she held
    /// is renewed in the same act (drivestudy-report.md §4.3).
    Member {
        /// The person.
        account: Account,
        /// Her role from this entry on.
        role: Role,
    },
    /// `rotate`: the space key's next generation, which the entry's own
    /// `generation` names, the persons it excludes, and the first part of
    /// every name's digest under the new generation's digest key
    /// (drivestudy-report.md §4.3: a rotation re-digests the space's names
    /// in the same act, so that a removed member keeps no name oracle).
    Rotate {
        /// Those it takes out of the space, each with Identity's statement
        /// of her deletion where it is the automatic exclusion of a person
        /// Identity deleted (D-20261229-2306-2).
        excluded: BTreeMap<Account, Option<Testimony>>,
        /// How many `redigest` entries follow it with the rest of the
        /// digests.
        parts: u64,
        /// Its part of the nodes' name digests under the new generation:
        /// with its parts', every node of the space but the root, the
        /// trash's among them.
        digests: BTreeMap<Node, NameDigest>,
    },
    /// `redigest`: a further part of a rotation's digests.
    Redigest {
        /// Its part of the nodes' name digests under the new generation.
        digests: BTreeMap<Node, NameDigest>,
    },
    /// `mount`: another space shown at a node of this one.
    Mount {
        /// The new node.
        node: Node,
        /// The folder it is made in.
        parent: Based,
        /// Its name there.
        name: Name,
        /// The space shown there.
        target: Space,
    },
}

impl Body {
    /// The kind it is the body of.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        match self {
            Body::Create { .. } => Kind::Create,
            Body::Change { .. } => Kind::Change,
            Body::Move { .. } => Kind::Move,
            Body::Rename { .. } => Kind::Rename,
            Body::Delete { .. } => Kind::Delete,
            Body::Restore { .. } => Kind::Restore,
            Body::Member { .. } => Kind::Member,
            Body::Rotate { .. } => Kind::Rotate,
            Body::Redigest { .. } => Kind::Redigest,
            Body::Mount { .. } => Kind::Mount,
        }
    }

    /// The name digests it carries, where it is a part of a rotation.
    #[must_use]
    pub fn digests(&self) -> Option<&BTreeMap<Node, NameDigest>> {
        match self {
            Body::Rotate { digests, .. } | Body::Redigest { digests } => Some(digests),
            _ => None,
        }
    }

    /// The nodes it names with their bases, the node it changes first and
    /// the folder after it.
    #[must_use]
    pub fn named(&self) -> Vec<Based> {
        match self {
            Body::Create { parent, .. } | Body::Mount { parent, .. } => vec![*parent],
            Body::Change { node, .. } | Body::Delete { node } | Body::Restore { node } => {
                vec![*node]
            }
            Body::Move { node, parent } | Body::Rename { node, parent, .. } => {
                vec![*node, *parent]
            }
            Body::Member { .. } | Body::Rotate { .. } | Body::Redigest { .. } => Vec::new(),
        }
    }
}

/// An entry: its envelope and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The space whose log it is appended to.
    pub space: Space,
    /// The space key's generation its author sealed under: the space's
    /// current one, or for a rotation the next.
    pub generation: Generation,
    /// The person whose device signs it.
    pub account: Account,
    /// The device that signs it.
    pub device: Device,
    /// The last checkpoint of the space's log its author saw.
    pub after: Seen,
    /// Its kind's fields.
    pub body: Body,
}

atomos_error::error! {
    /// Why a statement is no entry of a space's log.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A statement of another ledger.
        #[error("the statement is of another ledger than the drive's ({LEDGER})")]
        Ledger,
        /// A kind no entry is.
        #[error("the statement's kind is no kind of entry of a space's log")]
        Kind,
        /// A field that is not the one its kind writes there.
        #[error("field {place} of the entry is not `{expected}`, which its kind writes there")]
        Order {
            /// Its place among the fields, from one.
            place: usize,
            /// What the kind writes there: a key, or the entry's end.
            expected: &'static str,
        },
        /// A value its field does not hold.
        #[error("the entry's `{key}` holds no {holds}")]
        Value {
            /// The field.
            key: &'static str,
            /// What it should hold.
            holds: &'static str,
        },
    }
}

atomos_error::error! {
    /// Why a rotation cannot be written in parts.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unparted {
        /// A value an entry holds that no field does: none, which the tests
        /// hold over any entry.
        #[error("the entry holds a value no field does")]
        Malformed(#[from] Malformed),
        /// The rotation's exclusions alone take more than the room, and it is to
        /// exclude fewer persons at once; or a part of one digest does, and the
        /// room is too small for any rotation.
        #[error("a part of the rotation takes {length} bytes at the least, beyond the {room} it has")]
        Long {
            /// The least its part takes.
            length: usize,
            /// The room an entry's statement has.
            room: usize,
        },
    }
}

/// The fields of a statement, read one after another in the order its
/// kind writes them.
struct Fields<'a> {
    fields: &'a [Field],
    place: usize,
}

impl<'a> Fields<'a> {
    /// Whether the next field is `key`'s.
    fn at(&self, key: &str) -> bool {
        self.fields
            .get(self.place)
            .is_some_and(|field| field.key() == key)
    }

    /// The value of the next field, which must be `key`'s.
    fn next(&mut self, key: &'static str) -> Result<&'a str, Error> {
        if !self.at(key) {
            return Err(Error::Order {
                place: self.place + 1,
                expected: key,
            });
        }
        let value = self.fields[self.place].value();
        self.place += 1;
        Ok(value)
    }

    /// The value of the next field, `key`'s, read as `T`.
    fn read<T: FromStr<Err = Unread>>(&mut self, key: &'static str) -> Result<T, Error> {
        let written = self.next(key)?;
        written
            .parse()
            .map_err(|Unread { holds }| Error::Value { key, holds })
    }

    /// The next field, `key`'s, read as a node and its base.
    fn based(&mut self, key: &'static str) -> Result<Based, Error> {
        let written = self.next(key)?;
        let refused = Error::Value {
            key,
            holds: "node and its base",
        };
        let (node, base) = written.split_once(' ').ok_or(refused.clone())?;
        match (node.parse(), base.parse()) {
            (Ok(node), Ok(base)) => Ok(Based { node, base }),
            _ => Err(refused),
        }
    }

    /// The next field, `excluded`: an account, and the name of Identity's
    /// statement of her deletion where one follows it.
    fn excluded(&mut self) -> Result<(Account, Option<Testimony>), Error> {
        let written = self.next("excluded")?;
        let refused = |Unread { holds }| Error::Value {
            key: "excluded",
            holds,
        };
        match written.split_once(' ') {
            Some((account, testimony)) => Ok((
                account.parse().map_err(refused)?,
                Some(testimony.parse().map_err(refused)?),
            )),
            None => Ok((written.parse().map_err(refused)?, None)),
        }
    }

    /// The next field, `digest` of a rotation: a node and its name's digest.
    fn digest(&mut self) -> Result<(Node, NameDigest), Error> {
        let written = self.next("digest")?;
        let refused = Error::Value {
            key: "digest",
            holds: "node and its name's digest",
        };
        let (node, digest) = written.split_once(' ').ok_or(refused.clone())?;
        match (node.parse(), digest.parse()) {
            (Ok(node), Ok(digest)) => Ok((node, digest)),
            _ => Err(refused),
        }
    }

    /// The `digest` fields that follow, each a node above the one before.
    fn digests(&mut self) -> Result<BTreeMap<Node, NameDigest>, Error> {
        let mut digests = BTreeMap::new();
        while self.at("digest") {
            let (node, digest) = self.digest()?;
            if digests
                .last_key_value()
                .is_some_and(|(last, _)| *last >= node)
            {
                return Err(Error::Value {
                    key: "digest",
                    holds: "node above the one before it",
                });
            }
            digests.insert(node, digest);
        }
        Ok(digests)
    }

    /// The next two fields, `name` and `digest`.
    fn name(&mut self) -> Result<Name, Error> {
        Ok(Name {
            sealed: self.read("name")?,
            digest: self.read("digest")?,
        })
    }

    /// The next two fields, `object` and `size`.
    fn content(&mut self) -> Result<Content, Error> {
        let object = self.read("object")?;
        let size = decimal(self.next("size")?, "size")
            .map_err(|Unread { holds }| Error::Value { key: "size", holds })?;
        Ok(Content { object, size })
    }

    /// Nothing more: a field left over is refused.
    fn end(&self) -> Result<(), Error> {
        if self.place == self.fields.len() {
            Ok(())
        } else {
            Err(Error::Order {
                place: self.place + 1,
                expected: "the entry's end",
            })
        }
    }
}

impl FromStr for Role {
    type Err = Unread;

    fn from_str(word: &str) -> Result<Self, Unread> {
        Role::ALL
            .into_iter()
            .find(|role| role.word() == word)
            .ok_or(Unread { holds: "role" })
    }
}

/// A node and its base, as its field writes them.
fn based(based: Based) -> String {
    format!("{} {}", based.node, based.base)
}

/// The fields of `name`.
fn named(fields: &mut Vec<Field>, name: &Name) -> Result<(), Malformed> {
    fields.push(Field::new("name", &name.sealed.to_string())?);
    fields.push(Field::new("digest", &name.digest.to_string())?);
    Ok(())
}

/// The `digest` fields of a rotation's part.
fn digested(
    fields: &mut Vec<Field>,
    digests: &BTreeMap<Node, NameDigest>,
) -> Result<(), Malformed> {
    for (node, digest) in digests {
        fields.push(Field::new("digest", &format!("{node} {digest}"))?);
    }
    Ok(())
}

/// The fields of `content`.
fn contained(fields: &mut Vec<Field>, content: Content) -> Result<(), Malformed> {
    fields.push(Field::new("object", &content.object.to_string())?);
    fields.push(Field::new("size", &content.size.to_string())?);
    Ok(())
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
    /// [`Malformed`] for nothing an entry holds: every value it writes is
    /// one a field holds, which the tests hold over any entry.
    pub fn statement(&self) -> Result<Statement, Malformed> {
        let mut fields = vec![
            Field::new("space", &self.space.to_string())?,
            Field::new("generation", &self.generation.to_string())?,
            Field::new("account", &self.account.to_string())?,
            Field::new("device", &self.device.to_string())?,
            Field::new("after", &self.after.to_string())?,
        ];
        match &self.body {
            Body::Create {
                node,
                parent,
                name,
                form,
            } => {
                fields.push(Field::new("node", &node.to_string())?);
                fields.push(Field::new("parent", &based(*parent))?);
                named(&mut fields, name)?;
                match form {
                    Form::File(content) => {
                        fields.push(Field::new("form", "file")?);
                        contained(&mut fields, *content)?;
                    }
                    Form::Folder => fields.push(Field::new("form", "folder")?),
                }
            }
            Body::Change { node, content } => {
                fields.push(Field::new("node", &based(*node))?);
                contained(&mut fields, *content)?;
            }
            Body::Move { node, parent } => {
                fields.push(Field::new("node", &based(*node))?);
                fields.push(Field::new("parent", &based(*parent))?);
            }
            Body::Rename { node, parent, name } => {
                fields.push(Field::new("node", &based(*node))?);
                fields.push(Field::new("parent", &based(*parent))?);
                named(&mut fields, name)?;
            }
            Body::Delete { node } | Body::Restore { node } => {
                fields.push(Field::new("node", &based(*node))?);
            }
            Body::Member { account, role } => {
                fields.push(Field::new("member", &account.to_string())?);
                fields.push(Field::new("role", role.word())?);
            }
            Body::Rotate {
                excluded,
                parts,
                digests,
            } => {
                for (account, testimony) in excluded {
                    let written = match testimony {
                        Some(testimony) => format!("{account} {testimony}"),
                        None => account.to_string(),
                    };
                    fields.push(Field::new("excluded", &written)?);
                }
                fields.push(Field::new("parts", &parts.to_string())?);
                digested(&mut fields, digests)?;
            }
            Body::Redigest { digests } => digested(&mut fields, digests)?,
            Body::Mount {
                node,
                parent,
                name,
                target,
            } => {
                fields.push(Field::new("node", &node.to_string())?);
                fields.push(Field::new("parent", &based(*parent))?);
                named(&mut fields, name)?;
                fields.push(Field::new("target", &target.to_string())?);
            }
        }
        Ok(Statement::new(
            Namespace::new(LEDGER, self.kind().word())?,
            fields,
        ))
    }

    /// The entry `statement` is.
    ///
    /// # Errors
    ///
    /// [`Error::Ledger`] and [`Error::Kind`] for a namespace that is no
    /// kind of entry, [`Error::Order`] for a field out of its kind's order
    /// or one left over, and [`Error::Value`] for a value its field does not
    /// hold -- written in another way than its one among them.
    pub fn read(statement: &Statement) -> Result<Entry, Error> {
        let namespace = statement.namespace();
        if namespace.ledger() != LEDGER {
            return Err(Error::Ledger);
        }
        let kind: Kind = namespace.kind().parse().map_err(|_| Error::Kind)?;
        let mut fields = Fields {
            fields: statement.fields(),
            place: 0,
        };
        let space = fields.read("space")?;
        let generation = fields.read("generation")?;
        let account = fields.read("account")?;
        let device = fields.read("device")?;
        let after = fields.read("after")?;
        let body = match kind {
            Kind::Create => Body::Create {
                node: fields.read("node")?,
                parent: fields.based("parent")?,
                name: fields.name()?,
                form: match fields.next("form")? {
                    "file" => Form::File(fields.content()?),
                    "folder" => Form::Folder,
                    _ => {
                        return Err(Error::Value {
                            key: "form",
                            holds: "form, `file` or `folder`",
                        });
                    }
                },
            },
            Kind::Change => Body::Change {
                node: fields.based("node")?,
                content: fields.content()?,
            },
            Kind::Move => Body::Move {
                node: fields.based("node")?,
                parent: fields.based("parent")?,
            },
            Kind::Rename => Body::Rename {
                node: fields.based("node")?,
                parent: fields.based("parent")?,
                name: fields.name()?,
            },
            Kind::Delete => Body::Delete {
                node: fields.based("node")?,
            },
            Kind::Restore => Body::Restore {
                node: fields.based("node")?,
            },
            Kind::Member => Body::Member {
                account: fields.read("member")?,
                role: fields.read("role")?,
            },
            Kind::Rotate => {
                let mut excluded = BTreeMap::new();
                while fields.at("excluded") {
                    let (account, testimony) = fields.excluded()?;
                    if excluded
                        .last_key_value()
                        .is_some_and(|(last, _)| *last >= account)
                    {
                        return Err(Error::Value {
                            key: "excluded",
                            holds: "account above the one before it",
                        });
                    }
                    excluded.insert(account, testimony);
                }
                let parts = decimal(fields.next("parts")?, "count of parts").map_err(
                    |Unread { holds }| Error::Value {
                        key: "parts",
                        holds,
                    },
                )?;
                Body::Rotate {
                    excluded,
                    parts,
                    digests: fields.digests()?,
                }
            }
            Kind::Redigest => Body::Redigest {
                digests: fields.digests()?,
            },
            Kind::Mount => Body::Mount {
                node: fields.read("node")?,
                parent: fields.based("parent")?,
                name: fields.name()?,
                target: fields.read("target")?,
            },
        };
        fields.end()?;
        Ok(Entry {
            space,
            generation,
            account,
            device,
            after,
            body,
        })
    }

    /// The entries the log takes it as, each statement at most `room`
    /// bytes -- [`LONGEST`] less its signature's length, which is
    /// 40-drivecrypt's: a rotation its `rotate` and the `redigest` entries
    /// after it, its digests spread over them in ascending order, as many
    /// in each as the room holds and its `parts` their count; any other
    /// entry itself.
    ///
    /// # Errors
    ///
    /// [`Unparted::Long`] for a rotation whose exclusions alone pass the
    /// room, or a room no part of one digest fits in, and [`Unparted::Malformed`] for nothing an entry holds.
    pub fn parted(self, room: usize) -> Result<Vec<Entry>, Unparted> {
        let Entry {
            space,
            generation,
            account,
            device,
            after,
            body,
        } = self;
        let Body::Rotate {
            excluded, digests, ..
        } = body
        else {
            return Ok(vec![Entry {
                space,
                generation,
                account,
                device,
                after,
                body,
            }]);
        };
        let room = room.min(LONGEST);
        let envelope = |body| Entry {
            space,
            generation,
            account,
            device,
            after,
            body,
        };
        let length =
            |entry: &Entry| -> Result<usize, Unparted> { Ok(entry.statement()?.bytes().len()) };
        // A digest's line, and the rotation with its count of parts at its
        // longest spelling.
        let line = format!("digest {} {}\n", Node(0), NameDigest([0; 32])).len();
        let head = length(&envelope(Body::Rotate {
            excluded: excluded.clone(),
            parts: u64::MAX,
            digests: BTreeMap::new(),
        }))?;
        if head > room {
            return Err(Unparted::Long { length: head, room });
        }
        let redigest = length(&envelope(Body::Redigest {
            digests: BTreeMap::new(),
        }))?;
        let mut rest = digests.into_iter();
        let first: BTreeMap<Node, NameDigest> = rest.by_ref().take((room - head) / line).collect();
        let rest: Vec<(Node, NameDigest)> = rest.collect();
        let each = room.saturating_sub(redigest) / line;
        if each == 0 && !rest.is_empty() {
            return Err(Unparted::Long {
                length: redigest + line,
                room,
            });
        }
        let each = each.max(1);
        let mut entries = vec![envelope(Body::Rotate {
            excluded,
            parts: u64::try_from(rest.len().div_ceil(each)).unwrap_or(u64::MAX),
            digests: first,
        })];
        entries.extend(rest.chunks(each).map(|part| {
            envelope(Body::Redigest {
                digests: part.iter().copied().collect(),
            })
        }));
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_statement::{Field, LONGEST, Namespace, Statement};

    use super::{Based, Body, Content, Entry, Error, Form, Kind, LEDGER, Name, Role, Unparted};
    use crate::identifier::{Account, Device, Generation, Node, Seen, Space, Version};
    use crate::sealed::{NameDigest, Object, SealedName, Testimony};

    /// A name whose sealed bytes and digest are `byte`.
    fn named_by(byte: u8) -> Name {
        Name {
            sealed: SealedName::new(vec![byte; 3]).expect("a sealed name"),
            digest: NameDigest([byte; 32]),
        }
    }

    /// An entry of `body` in space 1 by account 7 on device 2.
    fn entry(body: Body) -> Entry {
        Entry {
            space: Space(1),
            generation: Generation(3),
            account: Account(7),
            device: Device(2),
            after: Seen::empty(),
            body,
        }
    }

    /// A node and its base.
    fn based(node: u128, base: u64) -> Based {
        Based {
            node: Node(node),
            base: Version(base),
        }
    }

    /// One entry of every kind, and of each form and role.
    fn every_kind() -> Vec<Entry> {
        let content = Content {
            object: Object([9; 32]),
            size: 4096,
        };
        [
            Body::Create {
                node: Node(5),
                parent: based(0, 0),
                name: named_by(1),
                form: Form::File(content),
            },
            Body::Create {
                node: Node(6),
                parent: based(0, 1),
                name: named_by(2),
                form: Form::Folder,
            },
            Body::Change {
                node: based(5, 1),
                content,
            },
            Body::Move {
                node: based(5, 3),
                parent: based(6, 2),
            },
            Body::Rename {
                node: based(5, 4),
                parent: based(6, 2),
                name: named_by(3),
            },
            Body::Delete { node: based(5, 5) },
            Body::Restore { node: based(5, 6) },
            Body::Member {
                account: Account(8),
                role: Role::Write,
            },
            Body::Member {
                account: Account(8),
                role: Role::Read,
            },
            Body::Rotate {
                excluded: BTreeMap::from([
                    (Account(8), None),
                    (Account(9), Some(Testimony([0x9d; 64]))),
                ]),
                parts: 1,
                digests: BTreeMap::from([
                    (Node(5), NameDigest([1; 32])),
                    (Node(6), NameDigest([2; 32])),
                ]),
            },
            Body::Rotate {
                excluded: BTreeMap::new(),
                parts: 0,
                digests: BTreeMap::new(),
            },
            Body::Redigest {
                digests: BTreeMap::from([(Node(7), NameDigest([3; 32]))]),
            },
            Body::Mount {
                node: Node(7),
                parent: based(0, 0),
                name: named_by(4),
                target: Space(2),
            },
        ]
        .into_iter()
        .map(entry)
        .collect()
    }

    /// Verifies: REQ-DRIVE-1. Technique: partition. Oracle: relation.
    #[test]
    fn an_entry_of_every_kind_reads_back_as_it_was_written() {
        // Technique: equivalence partitioning, one class per kind, form and
        // role; oracle: the entry itself, read from its own statement.
        let entries = every_kind();
        let kinds: Vec<Kind> = entries.iter().map(Entry::kind).collect();
        for kind in Kind::ALL {
            assert!(kinds.contains(&kind), "{}", kind.word());
            assert_eq!(kind.word().parse(), Ok(kind));
        }
        for entry in entries {
            let statement = entry.statement().expect("a statement");
            assert_eq!(statement.namespace().ledger(), LEDGER);
            assert_eq!(statement.namespace().kind(), entry.kind().word());
            assert_eq!(Entry::read(&statement), Ok(entry));
        }
    }

    /// Verifies: REQ-DRIVE-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_move_is_written_as_its_lines_say() {
        // Technique: a known answer; oracle: the form this module's
        // documentation writes.
        let statement = entry(Body::Move {
            node: based(5, 3),
            parent: based(6, 2),
        })
        .statement()
        .expect("a statement");
        let empty = "0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let expected = format!(
            "atomos-statement\nnamespace atomos-drive/move\nspace {}\ngeneration 3\naccount \
             7\ndevice {}\nafter {empty}\nnode {} 3\nparent {} 2\n",
            format_args!("{:032x}", 1),
            format_args!("{:032x}", 2),
            format_args!("{:032x}", 5),
            format_args!("{:032x}", 6),
        );
        assert_eq!(String::from_utf8(statement.bytes()), Ok(expected));
    }

    /// The statement of `kind` with `fields`, read as an entry.
    fn read(ledger: &str, kind: &str, fields: &[(&str, &str)]) -> Result<Entry, Error> {
        let fields = fields
            .iter()
            .map(|(key, value)| Field::new(key, value).expect("a field"))
            .collect();
        Entry::read(&Statement::new(
            Namespace::new(ledger, kind).expect("a namespace"),
            fields,
        ))
    }

    /// The envelope's fields, as `entry` writes them.
    fn envelope() -> Vec<(String, String)> {
        entry(Body::Redigest {
            digests: BTreeMap::new(),
        })
        .statement()
        .expect("a statement")
        .fields()
        .iter()
        .map(|field| (field.key().to_owned(), field.value().to_owned()))
        .collect()
    }

    /// The envelope's fields followed by `body`, read as an entry of
    /// `kind`.
    fn after_envelope(kind: &str, body: &[(&str, &str)]) -> Result<Entry, Error> {
        let envelope = envelope();
        let mut fields: Vec<(&str, &str)> = envelope
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        fields.extend_from_slice(body);
        read(LEDGER, kind, &fields)
    }

    /// Verifies: REQ-DRIVE-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_statement_of_another_ledger_or_kind_is_no_entry() {
        // Technique: equivalence partitioning of the namespace; oracle:
        // decision 0349 -- a namespace per kind of a ledger.
        assert_eq!(read("atomos-project", "move", &[]), Err(Error::Ledger));
        assert_eq!(read(LEDGER, "epoch", &[]), Err(Error::Kind));
        assert_eq!(read(LEDGER, "copy", &[]), Err(Error::Kind));
    }

    /// Verifies: REQ-DRIVE-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_field_out_of_its_place_or_left_over_is_named_by_its_place() {
        // Technique: equivalence partitioning (a field missing, out of
        // order, left over); oracle: the order this module writes.
        assert_eq!(
            read(LEDGER, "delete", &[]),
            Err(Error::Order {
                place: 1,
                expected: "space"
            })
        );
        assert_eq!(
            after_envelope("delete", &[("parent", "x")]),
            Err(Error::Order {
                place: 6,
                expected: "node"
            })
        );
        let node = format!("{:032x} 4", 5);
        assert_eq!(
            after_envelope("delete", &[("node", &node), ("node", &node)]),
            Err(Error::Order {
                place: 7,
                expected: "the entry's end"
            })
        );
        assert_eq!(
            after_envelope("rotate", &[("member", "8")]),
            Err(Error::Order {
                place: 6,
                expected: "parts"
            })
        );
        assert_eq!(
            after_envelope("rotate", &[("parts", "0"), ("member", "8")]),
            Err(Error::Order {
                place: 7,
                expected: "the entry's end"
            })
        );
        assert_eq!(
            after_envelope("redigest", &[("excluded", "8")]),
            Err(Error::Order {
                place: 6,
                expected: "the entry's end"
            })
        );
    }

    /// A kind, its fields, the key refused and what that key holds.
    type Unreadable<'a> = (
        &'static str,
        Vec<(&'static str, &'a str)>,
        &'static str,
        &'static str,
    );

    /// Verifies: REQ-DRIVE-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_value_its_field_does_not_hold_is_named_with_what_it_holds() {
        // Technique: equivalence partitioning, one invalid class per
        // field's reader; oracle: this module's form.
        let node = format!("{:032x}", 5);
        let root = format!("{:032x} 0", 0);
        let digest = "11".repeat(32);
        let testimony = format!("8 {}", "9d".repeat(63));
        let late = format!("{} {}", "0".repeat(31) + "6", digest);
        let early = format!("{} {}", "0".repeat(31) + "5", digest);
        let cases: [Unreadable<'_>; 18] = [
            ("delete", vec![("node", &node)], "node", "node and its base"),
            ("delete", vec![("node", "5 4")], "node", "node and its base"),
            ("member", vec![("member", "08")], "member", "account"),
            (
                "member",
                vec![("member", "8"), ("role", "owner")],
                "role",
                "role",
            ),
            (
                "create",
                vec![
                    ("node", &node),
                    ("parent", &root),
                    ("name", "aa"),
                    ("digest", &digest),
                    ("form", "link"),
                ],
                "form",
                "form, `file` or `folder`",
            ),
            (
                "change",
                vec![("node", &root), ("object", &digest), ("size", "-1")],
                "size",
                "size",
            ),
            (
                "rotate",
                vec![("excluded", "9"), ("excluded", "8")],
                "excluded",
                "account above the one before it",
            ),
            (
                "rotate",
                vec![("excluded", "8"), ("excluded", "8")],
                "excluded",
                "account above the one before it",
            ),
            ("rotate", vec![("excluded", "08")], "excluded", "account"),
            (
                "rotate",
                vec![("excluded", &testimony)],
                "excluded",
                "statement's name",
            ),
            ("rotate", vec![("excluded", "x 11")], "excluded", "account"),
            (
                "rotate",
                vec![("parts", "0"), ("digest", &late), ("digest", &early)],
                "digest",
                "node above the one before it",
            ),
            (
                "redigest",
                vec![("digest", &late), ("digest", &late)],
                "digest",
                "node above the one before it",
            ),
            (
                "rotate",
                vec![("parts", "0"), ("digest", &node)],
                "digest",
                "node and its name's digest",
            ),
            (
                "redigest",
                vec![("digest", "5 11")],
                "digest",
                "node and its name's digest",
            ),
            ("rotate", vec![("parts", "01")], "parts", "count of parts"),
            ("rotate", vec![("parts", "-1")], "parts", "count of parts"),
            (
                "mount",
                vec![
                    ("node", &node),
                    ("parent", &root),
                    ("name", "aa"),
                    ("digest", &digest),
                    ("target", "2"),
                ],
                "target",
                "space",
            ),
        ];
        for (kind, body, key, holds) in cases {
            assert_eq!(
                after_envelope(kind, &body),
                Err(Error::Value { key, holds }),
                "{kind} {key}"
            );
        }
    }

    /// Verifies: REQ-DRIVE-3. Technique: partition. Oracle: specification.
    #[test]
    fn the_nodes_an_entry_names_are_the_node_first_and_its_folder_after() {
        // Technique: equivalence partitioning, one class per kind; oracle:
        // the bases each kind writes (drivestudy-report.md §4.6).
        let named: Vec<Vec<Based>> = every_kind()
            .iter()
            .map(|entry| entry.body.named())
            .collect();
        assert_eq!(
            named,
            [
                vec![based(0, 0)],
                vec![based(0, 1)],
                vec![based(5, 1)],
                vec![based(5, 3), based(6, 2)],
                vec![based(5, 4), based(6, 2)],
                vec![based(5, 5)],
                vec![based(5, 6)],
                vec![],
                vec![],
                vec![],
                vec![],
                vec![],
                vec![based(0, 0)],
            ]
        );
        assert!(Role::Write.writes() && Role::Manage.writes() && !Role::Read.writes());
    }

    /// Room for a device's signature: what an ML-DSA one, armored, takes,
    /// and more.
    const SIGNATURE: usize = 8 * 1024;

    /// A rotation of `nodes` nodes' digests that excludes `excluded`
    /// persons Identity deleted.
    fn rotation(nodes: u128, excluded: u64) -> Entry {
        let mut rotation = entry(Body::Rotate {
            excluded: (0..excluded)
                .map(|account| (Account(account), Some(Testimony([0x5e; 64]))))
                .collect(),
            parts: 0,
            digests: (1..=nodes)
                .map(|node| {
                    (
                        Node(node),
                        NameDigest([u8::try_from(node % 251).expect("small"); 32]),
                    )
                })
                .collect(),
        });
        rotation.generation = Generation(4);
        rotation
    }

    /// Verifies: REQ-DRIVE-1, REQ-DRIVE-5. Technique: boundary. Oracle: specification, relation.
    #[test]
    fn a_rotation_past_a_ledger_s_entry_is_written_in_parts_each_within_it() {
        // Technique: boundary values of the digests against the room a
        // ledger's entry leaves; oracle: atomos-ledger's bundle (0307) --
        // every statement, signed, at most LONGEST bytes -- and the digests
        // given back whole, in order, the rotation naming its parts.
        let room = LONGEST - SIGNATURE;
        let whole = rotation(1_000, 2);
        let length = whole.statement().expect("a statement").bytes().len();
        assert!(length > LONGEST, "{length}");
        let entries = whole.clone().parted(room).expect("in parts");
        let mut given = BTreeMap::new();
        for part in &entries {
            let bytes = part.statement().expect("a statement").bytes();
            assert!(bytes.len() <= room, "{}", bytes.len());
            let read = Statement::read(&bytes).expect("a statement's bytes");
            assert_eq!(Entry::read(&read).as_ref(), Ok(part));
            assert_eq!(
                (part.space, part.generation, part.after),
                (whole.space, whole.generation, whole.after)
            );
            let digests = part.body.digests().expect("a part of a rotation");
            assert!(given.last_key_value() < digests.first_key_value());
            given.extend(digests.iter().map(|(node, digest)| (*node, *digest)));
        }
        assert_eq!(Some(&given), whole.body.digests());
        assert_eq!(other_digests(), None);
        let kinds: Vec<Kind> = entries.iter().map(Entry::kind).collect();
        assert_eq!(kinds[0], Kind::Rotate);
        assert!(kinds[1..].iter().all(|kind| *kind == Kind::Redigest));
        assert!(matches!(
            &entries[0].body,
            Body::Rotate { parts, excluded, .. }
                if *parts == 1 && excluded.len() == 2
        ));
        // Within the room, it is one entry, and so is any other kind.
        let small = rotation(10, 2);
        assert_eq!(small.clone().parted(room), Ok(vec![small]));
        let other = entry(Body::Delete { node: based(5, 1) });
        assert_eq!(other.clone().parted(room), Ok(vec![other]));
        // A room beyond a ledger's entry is a ledger's entry's.
        let beyond = rotation(1_000, 0).parted(usize::MAX).expect("in parts");
        assert_eq!(beyond.len(), 2);
    }

    /// The digests of an entry that is no rotation's part.
    fn other_digests() -> Option<BTreeMap<Node, NameDigest>> {
        entry(Body::Restore { node: based(5, 1) })
            .body
            .digests()
            .cloned()
    }

    /// Verifies: REQ-DRIVE-5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_rotation_no_part_of_which_fits_the_room_is_not_written() {
        // Technique: boundary of the exclusions, and of the room, against
        // a part's least length; oracle: a rotation is to exclude fewer
        // persons at once (REQ-DRIVE-15).
        let room = LONGEST - SIGNATURE;
        let fits = rotation(0, 300).parted(room).expect("one entry");
        assert_eq!(fits.len(), 1);
        let refused = rotation(0, 450).parted(room);
        assert!(
            matches!(refused, Err(Unparted::Long { length, room: told }) if length > room && told == room),
            "{refused:?}"
        );
        // A room that holds the rotation but no part of a digest.
        let mut bare = rotation(0, 0);
        bare.body = Body::Rotate {
            excluded: BTreeMap::new(),
            parts: u64::MAX,
            digests: BTreeMap::new(),
        };
        let head = bare.statement().expect("a statement").bytes().len();
        assert_eq!(rotation(0, 0).parted(head).map(|parts| parts.len()), Ok(1));
        let refused = rotation(2, 0).parted(head);
        assert!(
            matches!(refused, Err(Unparted::Long { length, room }) if length > head && room == head),
            "{refused:?}"
        );
    }
}
